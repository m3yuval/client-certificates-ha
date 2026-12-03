"""Synthetic Core API lifecycle and loopback transport tests."""
import json
import ssl
import tempfile
import unittest
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Thread
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID
from websockets.sync.server import serve

from client_certificates_ha import link_setup
from client_certificates_ha.link_setup import CA_PATH, REQUIRE_REMOTE, CoreHTTP, LinkSetup, LinkSetupError
from client_certificates_ha.pki import Store


class FakeCore:
    def __init__(self):
        self.calls = []
        self.serial = 0
        self.state = {
            "stable": {"created_at": "stable", "error": None, "error_message": None,
                       "server_port": 80, "server_host": ["0.0.0.0", "::"], "ip_ban_enabled": True,
                       "ssl_profile": "modern", "use_x_forwarded_for": True,
                       "trusted_proxies": ["192.0.2.0/24", "2001:db8::/32"]},
            "pending": None, "active_config_type": "stable", "revert_at": None, "default": {},
        }

    def command(self, kind, **args):
        self.calls.append((kind, deepcopy(args)))
        match kind:
            case "http/config":
                return deepcopy(self.state)
            case "http/config/configure":
                config = args["config"]
                self.serial += 1
                self.state["pending"] = {
                    **config, "created_at": datetime.now(UTC).isoformat(), "error": None, "error_message": None,
                } if config is not None else None
                return {"restart": True}
            case "http/config/promote":
                self.state["stable"] = self.state["pending"]
                self.state["pending"] = None
                self.state["active_config_type"] = "stable"
                self.state["revert_at"] = None
            case _:
                raise AssertionError(kind)

    def boot(self):
        self.state["active_config_type"] = "pending"
        self.state["revert_at"] = (datetime.now(UTC) + timedelta(minutes=5)).isoformat()


class LinkSetupTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as root:
            store = Store(Path(root) / "pki")
            store.initialize("Synthetic CA password 281")
            cls.pem = store.ca_pem()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.core = FakeCore()
        self.wizard = LinkSetup(self.core, self.directory)

    def test_view_is_read_only_and_trial_preserves_full_config(self):
        self.assertEqual(self.wizard.status("a", self.pem), "ready")
        self.assertFalse(list(self.directory.iterdir()))
        self.assertEqual(self.core.calls, [("http/config", {})])
        before = deepcopy(self.core.state["stable"])
        self.wizard.start("a", self.pem)
        self.assertEqual(before, self.core.state["stable"])
        pending = self.core.state["pending"]
        for key in before.keys() - link_setup.META:
            self.assertEqual(pending[key], before[key])
        self.assertTrue(pending[REQUIRE_REMOTE])
        leaf = Path(pending[CA_PATH])
        self.assertEqual(list(self.directory.iterdir()), [leaf])
        self.assertEqual(leaf.read_bytes(), self.pem)
        self.assertNotIn(b"PRIVATE KEY", leaf.read_bytes())

    def test_only_original_admin_can_keep_the_active_trial(self):
        self.wizard.start("a", self.pem)
        self.wizard.refresh_trial("a")
        with self.assertRaisesRegex(LinkSetupError, "not active"):
            self.wizard.finish("a", keep=True, pem=self.pem)
        self.core.boot()
        self.assertEqual(self.wizard.status("a", self.pem), "trial")
        self.assertEqual(self.wizard.status("b", self.pem), "busy")
        with self.assertRaises(LinkSetupError):
            self.wizard.finish("b", keep=True, pem=self.pem)
        self.wizard.finish("a", keep=True, pem=self.pem)
        self.assertEqual(self.wizard.status("a", self.pem), "configured")
        self.assertIsNone(self.core.state["pending"])

    def test_promote_requires_the_same_pending_revision_and_intact_ca(self):
        self.wizard.start("a", self.pem)
        self.core.boot()
        self.wizard.refresh_trial("a")
        source = Path(self.core.state["pending"][CA_PATH])
        source.unlink()
        with self.assertRaisesRegex(LinkSetupError, "intact public CA"):
            self.wizard.finish("a", keep=True, pem=self.pem)
        source.write_bytes(self.pem)
        self.core.state["pending"]["created_at"] = "different trial"
        with self.assertRaisesRegex(LinkSetupError, "No matching"):
            self.wizard.finish("a", keep=True, pem=self.pem)

    def test_revert_uses_the_existing_stable_snapshot(self):
        stable = deepcopy(self.core.state["stable"])
        self.wizard.start("a", self.pem)
        self.core.boot()
        self.wizard.refresh_trial("a")
        self.wizard.finish("a", keep=False)
        self.assertIsNone(self.core.state["pending"])
        self.assertEqual(self.core.state["stable"], stable)
        self.assertEqual(self.core.calls[-1], ("http/config/configure", {"config": None}))

    def test_refuses_unrelated_pending_foreign_ca_and_local_https(self):
        for other in ({"pending": {"server_port": 84}}, {"stable": {CA_PATH: "/ssl/other.pem"}},
                      {"stable": {"ssl_certificate": "/ssl/server.pem", "ssl_key": "/ssl/server-key.pem"}}):
            with self.subTest(other=other):
                self.core = FakeCore()
                self.wizard = LinkSetup(self.core, self.directory)
                self.core.state["stable"].update(other.get("stable", {}))
                self.core.state.update({k: v for k, v in other.items() if k != "stable"})
                with self.assertRaises(LinkSetupError):
                    self.wizard.start("a", self.pem)
                self.assertFalse(list(self.directory.iterdir()))
                self.assertEqual(self.core.calls, [("http/config", {})])

    def test_never_overwrites_existing_path_or_follows_symlink(self):
        destination = self.wizard._target(self.pem)
        destination.write_bytes(b"unchanged")
        with self.assertRaises(LinkSetupError):
            self.wizard.start("a", self.pem)
        self.assertEqual(destination.read_bytes(), b"unchanged")
        destination.unlink()
        unrelated = self.directory / "synthetic.txt"
        unrelated.write_bytes(b"unrelated")
        destination.symlink_to(unrelated)
        with self.assertRaises(LinkSetupError):
            self.wizard.start("a", self.pem)
        self.assertEqual(unrelated.read_bytes(), b"unrelated")

    def test_no_private_pem_or_recovery_mode(self):
        with self.assertRaises(LinkSetupError):
            self.wizard.start("a", b"-----BEGIN PRIVATE KEY-----\n")
        self.assertFalse(self.core.calls)
        self.core.state["active_config_type"] = "default"
        with self.assertRaises(LinkSetupError):
            self.wizard.start("a", self.pem)
        self.assertFalse(list(self.directory.iterdir()))

    def test_no_adoption_after_addon_restart_and_retry_after_known_failure(self):
        self.wizard.start("a", self.pem)
        self.core.boot()
        replacement = LinkSetup(self.core, self.directory)
        replacement.refresh_trial("a")
        with self.assertRaises(LinkSetupError):
            replacement.finish("a", keep=True, pem=self.pem)
        self.core.state["pending"]["error"] = "not_promoted"
        self.core.state["active_config_type"] = "stable"
        self.core.state["revert_at"] = None
        self.assertEqual(replacement.status("a", self.pem), "failed")
        replacement.start("a", self.pem)
        self.assertIsNone(self.core.state["pending"]["error"])

    def test_force_opts_in_to_local_https_without_replacing_server_certificate(self):
        self.core.state["stable"].update(ssl_certificate="/ssl/server.pem", ssl_key="/ssl/server-key.pem")
        before = deepcopy(self.core.state["stable"])
        self.assertEqual(self.wizard.status("a", self.pem), "local_tls")
        with self.assertRaisesRegex(LinkSetupError, "separate Force"):
            self.wizard.start("a", self.pem)
        self.wizard.start("a", self.pem, force_local_tls=True)
        self.assertEqual(self.core.state["stable"], before)
        pending = self.core.state["pending"]
        self.assertEqual(pending["ssl_certificate"], before["ssl_certificate"])
        self.assertEqual(pending["ssl_key"], before["ssl_key"])
        self.assertTrue(pending[REQUIRE_REMOTE])
        self.assertIsNone(self.core.state["revert_at"])
        self.core.boot()
        self.wizard.refresh_trial("a")
        self.wizard.finish("a", keep=False)
        self.assertEqual(self.core.state["stable"], before)

    def test_force_preserves_unrelated_conflict_protection(self):
        with self.assertRaisesRegex(LinkSetupError, "only for direct Core HTTPS"):
            self.wizard.start("a", self.pem, force_local_tls=True)
        self.core.state["stable"].update(ssl_certificate="/ssl/server.pem", ssl_key="/ssl/server-key.pem")
        self.core.state["pending"] = {"server_port": 84, "error": "apply_failed"}
        self.assertEqual(self.wizard.status("a", self.pem), "busy")
        with self.assertRaisesRegex(LinkSetupError, "Another HTTP configuration"):
            self.wizard.start("a", self.pem, force_local_tls=True)
        self.core.state["pending"] = None
        self.core.state["stable"][CA_PATH] = "/ssl/other.pem"
        with self.assertRaisesRegex(LinkSetupError, "existing"):
            self.wizard.start("a", self.pem, force_local_tls=True)
        self.assertFalse(list(self.directory.iterdir()))

    def test_failed_force_trial_still_requires_force(self):
        self.core.state["stable"]["ssl_certificate"] = "/ssl/server.pem"
        self.wizard.start("a", self.pem, force_local_tls=True)
        self.core.state["pending"]["error"] = "not_promoted"
        self.assertEqual(self.wizard.status("a", self.pem), "force_retry")
        with self.assertRaisesRegex(LinkSetupError, "separate Force"):
            self.wizard.start("a", self.pem)
        self.wizard.start("a", self.pem, force_local_tls=True)
        self.assertIsNone(self.core.state["pending"]["error"])

    def test_transport_real_websocket_envelope_no_remote_access(self):
        received = []
        def mock_peer(ws):
            ws.send(json.dumps({"type": "auth_required"}))
            received.append(json.loads(ws.recv(timeout=2)))
            ws.send(json.dumps({"type": "auth_ok"}))
            received.append(json.loads(ws.recv(timeout=2)))
            ws.send(json.dumps({"id": 1, "type": "result", "success": True, "result": {"sentinel": True}}))

        with serve(mock_peer, "127.0.0.1", 0) as server:
            addr = f"ws://127.0.0.1:{server.socket.getsockname()[1]}/core/websocket"
            worker = Thread(target=server.serve_forever)
            worker.start()
            try:
                with patch.object(link_setup, "CORE_SOCKET", addr):
                    self.assertEqual(CoreHTTP("synthetic-token").command("http/config"), {"sentinel": True})
                self.assertEqual(received, [{"type": "auth", "access_token": "synthetic-token"},
                                            {"id": 1, "type": "http/config"}])
            finally:
                server.shutdown()
                worker.join()


class ManagedLinkSetupTest(unittest.TestCase):
    CA_PASSWORD = "Synthetic CA password 986"
    P12_PASSWORD = "Synthetic bundle password 165"

    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as root:
            store = Store(Path(root) / "pki")
            store.initialize(cls.CA_PASSWORD)
            cls.legacy = store.ca_pem()
            cls.legacy_client = store.issue("Sample legacy client", cls.CA_PASSWORD, cls.P12_PASSWORD)
            cls.client_a = store.issue("Sample first client", cls.CA_PASSWORD, cls.P12_PASSWORD, dedicated=True)
            cls.client_b = store.issue("Sample second client", cls.CA_PASSWORD, cls.P12_PASSWORD, dedicated=True)
            cls.root_a, cls.root_b = [
                pkcs12.load_key_and_certificates(bundle, cls.P12_PASSWORD.encode())[2][0].public_bytes(
                    serialization.Encoding.PEM)
                for bundle in (cls.client_a, cls.client_b)
            ]
            old_time = datetime.now(UTC).replace(microsecond=0) - timedelta(days=3)
            with patch("client_certificates_ha.pki._now", return_value=old_time):
                expired = store.issue("Sample expired client", cls.CA_PASSWORD, cls.P12_PASSWORD,
                                      days=1, dedicated=True)
            cls.expired_root = pkcs12.load_key_and_certificates(expired, cls.P12_PASSWORD.encode())[2][0].public_bytes(
                serialization.Encoding.PEM)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.ssl_dir = self.directory / "ssl"
        self.ssl_dir.mkdir()
        self.managed_dir = self.directory / "link-trust"
        self.core = FakeCore()
        self.wizard = LinkSetup(self.core, self.ssl_dir, managed_dir=self.managed_dir)

    def managed_status(self, roots, *, keep_legacy=True, owner="a"):
        return self.wizard.managed_status(owner, self.legacy, roots, keep_legacy=keep_legacy)

    def start(self, roots, *, keep_legacy=True, owner="a", force=False):
        return self.wizard.start_managed(owner, self.legacy, roots, keep_legacy=keep_legacy, force_local_tls=force)

    def finish(self, roots, *, keep=True, keep_legacy=True, owner="a"):
        return self.wizard.finish_managed(owner, self.legacy, roots, keep=keep, keep_legacy=keep_legacy)

    def promote(self, roots, *, keep_legacy=True):
        self.start(roots, keep_legacy=keep_legacy)
        self.core.boot()
        self.assertEqual(self.managed_status(roots, keep_legacy=keep_legacy), "trial")
        self.finish(roots, keep_legacy=keep_legacy)

    def test_read_only_preview_and_deterministic_staged_legacy_migration(self):
        self.assertEqual(self.managed_status([self.root_a, self.root_b]), "ready")
        self.assertEqual(self.wizard.legacy_trust_status(self.legacy), "not_configured")
        self.assertFalse(self.managed_dir.exists())
        self.assertFalse(list(self.ssl_dir.iterdir()))
        self.wizard.start("a", self.legacy)
        self.core.boot()
        self.wizard.refresh_trial("a")
        self.wizard.finish("a", keep=True, pem=self.legacy)
        stable = deepcopy(self.core.state["stable"])
        old_path = Path(stable[CA_PATH])
        old_data = old_path.read_bytes()
        self.assertEqual(self.managed_status([self.root_a, self.root_b]), "update")

        self.start([self.root_a, self.root_b])
        pending = self.core.state["pending"]
        self.assertEqual(self.core.state["stable"], stable)
        for field in stable.keys() - link_setup.META - {CA_PATH, REQUIRE_REMOTE}:
            self.assertEqual(pending[field], stable[field])
        self.assertEqual(pending["server_host"], ["0.0.0.0", "::"])
        self.assertEqual(pending["trusted_proxies"], ["192.0.2.0/24", "2001:db8::/32"])
        self.assertEqual(old_path.read_bytes(), old_data)
        self.assertTrue(pending[REQUIRE_REMOTE])
        candidate = Path(pending[CA_PATH])
        self.assertNotEqual(candidate, old_path)
        self.assertIn(self.legacy, candidate.read_bytes())
        self.assertIn(self.root_a, candidate.read_bytes())
        self.assertIn(self.root_b, candidate.read_bytes())
        self.assertNotIn(b"PRIVATE KEY", candidate.read_bytes())
        self.assertTrue(self.managed_dir.is_dir())
        self.assertEqual((self.managed_dir.stat().st_mode & 0o777), 0o700)
        self.assertEqual(self.managed_status([self.root_b, self.root_a]), "starting")
        self.core.boot()
        self.finish([self.root_b, self.root_a])
        self.assertEqual(self.managed_status([self.root_b, self.root_a]), "configured")
        self.assertEqual(self.wizard.legacy_trust_status(self.legacy), "included")
        old_file_set = set(self.ssl_dir.iterdir())
        with self.assertRaisesRegex(LinkSetupError, "already matches"):
            self.start([self.root_b, self.root_a])
        self.assertEqual(set(self.ssl_dir.iterdir()), old_file_set)

    def test_revoke_only_one_issuer_preserves_other_and_rollback(self):
        self.promote([self.root_a, self.root_b])
        old_path = Path(self.core.state["stable"][CA_PATH])
        old_contents = old_path.read_bytes()
        self.start([self.root_b])
        candidate_path = Path(self.core.state["pending"][CA_PATH])
        self.assertEqual(old_path.read_bytes(), old_contents)
        self.assertNotIn(self.root_a, candidate_path.read_bytes())
        self.assertIn(self.root_b, candidate_path.read_bytes())
        self.assertIn(self.legacy, candidate_path.read_bytes())
        self.core.boot()
        self.assertEqual(self.managed_status([self.root_b]), "trial")
        self.assert_tls_matrix(old_path, [(self.client_a, True), (self.client_b, True), (self.legacy_client, True)])
        self.assert_tls_matrix(candidate_path, [(self.client_a, False), (self.client_b, True), (self.legacy_client, True)])
        self.finish([self.root_b], keep=False)
        self.assertEqual(Path(self.core.state["stable"][CA_PATH]), old_path)
        self.assertEqual(old_path.read_bytes(), old_contents)

    def assert_tls_matrix(self, trust_path, cases):
        # In-memory synthetic TLS checks demonstrate trust-by-issuer behavior,
        # without claiming to exercise the Home Assistant or Nabu Casa path.
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        now = datetime.now(UTC)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
                .not_valid_after(now + timedelta(days=1))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
                .sign(key, hashes.SHA256()))

        files = self.directory / "fixture"
        files.mkdir(exist_ok=True)
        def write_pair(stem, cert, key):
            public, private = files / f"{stem}.pem", files / f"{stem}.key"
            public.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))
            return public, private

        public, private = write_pair("server", cert, key)
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.minimum_version = server.maximum_version = ssl.TLSVersion.TLSv1_2
        server.load_cert_chain(public, private)
        server.load_verify_locations(trust_path)
        server.verify_mode = ssl.CERT_REQUIRED
        for number, (bundle, accepted) in enumerate(cases):
            client = ssl.create_default_context(cafile=str(public))
            client.minimum_version = client.maximum_version = ssl.TLSVersion.TLSv1_2
            client_key, client_cert, _ = pkcs12.load_key_and_certificates(bundle, self.P12_PASSWORD.encode())
            client.load_cert_chain(*write_pair(str(number), client_cert, client_key))
            recv_client, send_client, recv_server, send_server = [ssl.MemoryBIO() for _ in range(4)]
            client_link = client.wrap_bio(recv_client, send_client, server_hostname="localhost")
            server_link = server.wrap_bio(recv_server, send_server, server_side=True)
            finished = False
            for _ in range(20):
                try:
                    client_link.do_handshake()
                except ssl.SSLWantReadError:
                    pass
                recv_server.write(send_client.read())
                try:
                    server_link.do_handshake()
                except ssl.SSLWantReadError:
                    pass
                except ssl.SSLCertVerificationError:
                    self.assertFalse(accepted)
                    finished = True
                    break
                else:
                    self.assertTrue(accepted)
                    finished = True
                    break
                recv_client.write(send_server.read())
            self.assertTrue(finished)

    def test_retirement_is_stable_only_and_cannot_readd_legacy(self):
        self.promote([self.root_a])
        self.start([self.root_a], keep_legacy=False)
        self.core.boot()
        self.assertEqual(self.wizard.legacy_trust_status(self.legacy), "included")
        self.finish([self.root_a], keep_legacy=False)
        self.assertEqual(self.wizard.legacy_trust_status(self.legacy), "retired")
        self.assertEqual(self.managed_status([self.root_a]), "retired")
        self.assertEqual(self.managed_status([self.root_a], keep_legacy=False), "configured")
        with self.assertRaisesRegex(LinkSetupError, "retired"):
            self.start([self.root_a, self.root_b])
        with self.assertRaisesRegex(LinkSetupError, "currently valid CA"):
            self.start([self.expired_root], keep_legacy=False)
        with self.assertRaisesRegex(LinkSetupError, "currently valid CA"):
            self.start([], keep_legacy=False)
        self.start([self.root_b], keep_legacy=False)
        self.assertIsNotNone(self.core.state["pending"])

    def test_unknown_owner_stale_candidate_and_changed_core_never_promote(self):
        self.start([self.root_a, self.root_b])
        self.core.boot()
        self.assertEqual(self.managed_status([self.root_a, self.root_b]), "trial")
        self.assertEqual(self.managed_status([self.root_a, self.root_b], owner="b"), "busy")
        with self.assertRaisesRegex(LinkSetupError, "No matching"):
            self.finish([self.root_a, self.root_b], owner="b")
        self.assertEqual(self.managed_status([self.root_b]), "stale")
        with self.assertRaisesRegex(LinkSetupError, "no longer matches"):
            self.finish([self.root_b])
        with self.assertRaisesRegex(LinkSetupError, "no longer matches"):
            expired_selection = [self.root_a, self.root_b, self.expired_root]
            self.finish(expired_selection)
        prev = deepcopy(self.core.state)
        self.core.state["stable"]["trusted_proxies"].append("203.0.113.0/24")
        with self.assertRaisesRegex(LinkSetupError, "No matching"):
            self.finish([self.root_a, self.root_b])
        self.core.state = prev
        with patch.object(self.wizard, "_state", side_effect=[prev, {**prev, "revert_at": None}]):
            with self.assertRaisesRegex(LinkSetupError, "configuration changed"):
                self.finish([self.root_a, self.root_b])
        self.assertNotIn(("http/config/promote", {}), self.core.calls)
        self.finish([], keep=False)
        self.assertIsNone(self.core.state["pending"])

    def test_tamper_foreign_lookalike_and_addon_restart(self):
        desired = link_setup._managed_bundle(self.legacy, [self.root_a], True)
        destination = self.wizard._managed_target(desired)
        destination.write_bytes(desired)
        with self.assertRaisesRegex(LinkSetupError, "not owned"):
            self.start([self.root_a])
        self.core.state["stable"][CA_PATH] = str(destination)
        self.assertEqual(self.managed_status([self.root_a]), "existing")
        with self.assertRaisesRegex(LinkSetupError, "not owned"):
            self.start([self.root_a, self.root_b])
        del self.core.state["stable"][CA_PATH]
        destination.unlink()
        self.start([self.root_a])
        self.core.boot()
        self.assertEqual(self.managed_status([self.root_a]), "trial")
        new_wizard = LinkSetup(self.core, self.ssl_dir, managed_dir=self.managed_dir)
        self.assertEqual(new_wizard.managed_status("a", self.legacy, [self.root_a]), "busy")
        with self.assertRaisesRegex(LinkSetupError, "No matching"):
            new_wizard.finish_managed("a", self.legacy, [self.root_a], keep=True)
        destination.write_bytes(b"unexpected contents")
        self.assertEqual(self.managed_status([self.root_a]), "stale")
        with self.assertRaisesRegex(LinkSetupError, "no longer matches"):
            self.finish([self.root_a])
        destination.write_bytes(desired)
        self.finish([self.root_a])
        self.assertEqual(new_wizard.managed_status("a", self.legacy, [self.root_a]), "configured")
        destination.unlink()
        self.assertEqual(new_wizard.managed_status("a", self.legacy, [self.root_b]), "missing")

    def test_strict_validation_and_fresh_revision(self):
        for roots in ([self.root_a, self.root_a], [self.legacy], [self.root_a + b"\n"],
                      [self.root_a + self.root_b], [b"-----BEGIN PRIVATE KEY-----\n"]):
            with self.subTest(roots=len(roots)), self.assertRaises(LinkSetupError):
                self.start(roots)
        self.assertFalse(self.core.calls)
        self.assertFalse(self.managed_dir.exists())
        self.start([self.root_a])
        self.core.boot()
        self.core.state["pending"]["created_at"] = "2001-01-01T00:00:00+00:00"
        self.assertEqual(self.managed_status([self.root_a]), "busy")
        with self.assertRaisesRegex(LinkSetupError, "No matching"):
            self.finish([self.root_a])
