"""Synthetic Core API lifecycle and loopback transport tests."""
import json
import tempfile
import unittest
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path
from threading import Thread
from unittest.mock import patch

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
                       "server_port": 80, "server_host": ["0.0.0.0"], "ip_ban_enabled": True,
                       "ssl_profile": "modern", "use_x_forwarded_for": True,
                       "trusted_proxies": ["192.0.2.0/24"]},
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
                    **config, "created_at": str(self.serial), "error": None, "error_message": None,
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
        self.state["revert_at"] = datetime.now(UTC).isoformat()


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
