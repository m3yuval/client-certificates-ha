"""Tests use only ephemeral directories and synthetic identities/passphrases."""
import json
import stat
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from client_certificates_ha import pki

CA = "synthetic-ca-passphrase"
DEVICE = "synthetic-device-passphrase"
NOW = datetime(2030, 1, 1, tzinfo=timezone.utc)


class PkiTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.store = pki.Store(self.directory / "first")
        self.clock = patch.object(pki, "_now", return_value=NOW).start()
        self.addCleanup(patch.stopall)
        self.store.initialize(CA)

    def test_locked_and_persistence(self):
        second = pki.Store(self.store.root)
        ca = x509.load_pem_x509_certificate(second.ca_pem())
        ca.verify_directly_issued_by(ca)
        self.assertTrue(ca.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign)
        self.assertEqual(ca.extensions.get_extension_for_class(x509.BasicConstraints).value,
                         x509.BasicConstraints(ca=True, path_length=0))
        self.assertEqual(second.status()["ca"]["fingerprint"], ca.fingerprint(hashes.SHA256()).hex(":").upper())
        self.assertEqual(stat.S_IMODE(second.path.stat().st_mode), 0o600)
        with self.assertRaises(ValueError):
            second.initialize(CA)

    def test_client_auth_and_one_time_private_material(self):
        blob = self.store.issue("Test Device", CA, DEVICE, days=31)
        with self.assertRaises(ValueError):
            pkcs12.load_key_and_certificates(blob, b"wrong")
        key, leaf, chain = pkcs12.load_key_and_certificates(blob, DEVICE.encode())
        ca = x509.load_pem_x509_certificate(self.store.ca_pem())
        self.assertEqual(chain, [ca])
        leaf.verify_directly_issued_by(ca)
        self.assertEqual(key.public_key().public_numbers(), leaf.public_key().public_numbers())
        self.assertEqual(leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value, "Test Device")
        self.assertEqual(list(leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value),
                         [ExtendedKeyUsageOID.CLIENT_AUTH])
        self.assertFalse(leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
        usage = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
        self.assertTrue(usage.digital_signature)
        self.assertFalse(usage.key_cert_sign)
        self.assertEqual(leaf.not_valid_after_utc, NOW + timedelta(days=31))
        row, = pki.Store(self.store.root).status()["devices"]
        self.assertEqual(row, {"serial": format(leaf.serial_number, "X"), "label": "Test Device",
                               "expires": leaf.not_valid_after_utc.isoformat()})
        files = list(self.store.root.iterdir())
        self.assertEqual({f.name for f in files}, {".lock", "state.json"})
        state = self.store.path.read_bytes()
        self.assertNotIn(b"PRIVATE KEY", state)
        for secret in [CA.encode(), DEVICE.encode(), blob]:
            self.assertNotIn(secret, state)
        plain = pki._open(self.store.export_backup(), CA.encode())
        self.assertEqual(set(plain), {"key", "cert", "devices"})
        ca_key = serialization.load_pem_private_key(plain["key"].encode(), None)
        self.assertEqual(ca_key.public_key().public_numbers(), ca.public_key().public_numbers())
        self.assertNotEqual(ca_key.public_key().public_numbers(), key.public_key().public_numbers())

    def test_bad_inputs_leave_inventory_unchanged(self):
        for args in [("", CA, DEVICE), (" leading space", CA, DEVICE), ("x\n", CA, DEVICE),
                     ("a"*65, CA, DEVICE), ("Test", CA, "short"), ("Test", "synthetic-wrong", DEVICE),
                     ("Test", CA, CA), ("Test", CA, DEVICE, 0), ("Test", CA, DEVICE, 366),
                     ("Test", CA, DEVICE, True)]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.store.issue(*args)
        self.assertEqual(self.store.status()["devices"], [])
        blank = pki.Store(self.directory / "empty")
        with self.assertRaises(ValueError):
            blank.initialize("weak")
        self.assertEqual(blank.status(), {"ca": None, "devices": []})

    def test_concurrent_issuance_no_lost_updates(self):
        def worker(tag):
            return pki.Store(self.store.root).issue(tag, CA, DEVICE)
        with ThreadPoolExecutor(2) as pool:
            list(pool.map(worker, ["Fixture A", "Fixture B"]))
        rows = self.store.status()["devices"]
        self.assertEqual({d["label"] for d in rows}, {"Fixture A", "Fixture B"})
        self.assertEqual(len({d["serial"] for d in rows}), 2)

    def test_expiry_bounds(self):
        self.clock.return_value = NOW + timedelta(days=3649)
        with self.assertRaises(ValueError):
            self.store.issue("Too long", CA, DEVICE, days=2)
        self.store.issue("Last day", CA, DEVICE, days=1)
        self.clock.return_value = NOW + timedelta(days=3650)
        with self.assertRaises(ValueError):
            self.store.issue("Expired", CA, DEVICE, days=1)
        with self.assertRaises(ValueError):
            pki.Store(self.directory / "empty").restore_backup(self.store.export_backup(), CA)

    def test_backup_restore_and_tamper(self):
        self.store.issue("Fixture Label", CA, DEVICE)
        blob = self.store.export_backup()
        for value in [CA.encode(), b"Fixture Label", b"PRIVATE KEY", b"CERTIFICATE"]:
            self.assertNotIn(value, blob)
        blank = pki.Store(self.directory / "restore")
        for data, password in [(blob, "wrong-fixture-password"), (blob[:-1], CA),
                               (blob[:-2] + bytes([blob[-2] ^ 1]) + blob[-1:], CA),
                               (b"x" * (pki.MAX_BACKUP+1), CA)]:
            with self.assertRaises(ValueError):
                blank.restore_backup(data, password)
            self.assertIsNone(blank.status()["ca"])
        blank.restore_backup(blob, CA)
        self.assertEqual(blank.status(), self.store.status())
        self.assertEqual(blank.ca_pem(), self.store.ca_pem())
        _, leaf, _ = pkcs12.load_key_and_certificates(blank.issue("After recovery", CA, DEVICE), DEVICE.encode())
        leaf.verify_directly_issued_by(x509.load_pem_x509_certificate(self.store.ca_pem()))
        with self.assertRaises(ValueError):
            blank.restore_backup(blob, CA)

    def test_wrong_key_in_authenticated_backup(self):
        content = pki._open(self.store.export_backup(), CA.encode())
        other = pki.Store(self.directory / "other")
        other.initialize(CA)
        content["cert"] = other.ca_pem().decode()
        blank = pki.Store(self.directory / "blank")
        with self.assertRaises(ValueError):
            blank.restore_backup(pki._seal(content, CA.encode()), CA)
        self.assertIsNone(blank.status()["ca"])

    def test_locked_index_tamper_fails_closed_at_issuance(self):
        data = json.loads(self.store.path.read_bytes())
        data["devices"] = [{"label": "Fabricated", "serial": "A", "expires": NOW.isoformat()}]
        self.store.path.write_text(json.dumps(data))
        with self.assertRaises(ValueError):
            self.store.issue("Next", CA, DEVICE)
