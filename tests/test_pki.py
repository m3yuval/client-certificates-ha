"""Tests use only ephemeral directories and synthetic identities/passphrases."""
import base64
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
        self.assertEqual(second.status()["ca"]["name"], ca.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value)
        self.assertEqual(second.status()["ca"]["expires"], ca.not_valid_after_utc.isoformat())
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
                               "expires": leaf.not_valid_after_utc.isoformat(), "retained": False})
        with self.assertRaisesRegex(ValueError, "No retained bundle"):
            self.store.download(row["serial"], CA)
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

    def test_retained_bundle_exact_after_restart_and_restore(self):
        bundle = self.store.issue("Saved Device", CA, DEVICE, retain=True)
        reopened = pki.Store(self.store.root)
        row, = reopened.status()["devices"]
        self.assertIs(row["retained"], True)
        with self.assertRaises(ValueError):
            reopened.download(row["serial"], "wrong-ca-passphrase")
        backup = reopened.export_backup()
        state = reopened.path.read_bytes()
        self.assertEqual(reopened.download(row["serial"], CA), bundle)
        self.assertEqual(reopened.path.read_bytes(), state)
        restored = pki.Store(self.directory / "new")
        restored.restore_backup(backup, CA)
        self.assertEqual(restored.download(row["serial"], CA), bundle)
        with self.assertRaises(ValueError):
            pkcs12.load_key_and_certificates(bundle, CA.encode())
        key, _, _ = pkcs12.load_key_and_certificates(bundle, DEVICE.encode())
        private = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
        for payload in [backup, state]:
            for secret in [CA.encode(), DEVICE.encode(), bundle, base64.b64encode(bundle),
                           private, base64.b64encode(private), b"PRIVATE KEY"]:
                self.assertNotIn(secret, payload)

    def test_retained_bundle_limit_leaves_state_unchanged(self):
        self.store.issue("Saved", CA, DEVICE, retain=True)
        original = self.store.path.read_bytes()
        with patch.object(pki, "MAX_RETAINED_BUNDLES", 1):
            with self.assertRaisesRegex(ValueError, "storage is full"):
                self.store.issue("Another", CA, DEVICE, retain=True)
            self.assertEqual(self.store.path.read_bytes(), original)
            self.store.issue("Not saved", CA, DEVICE)
        saved, not_saved = self.store.status()["devices"]
        self.assertIs(saved["retained"], True)
        self.assertIs(not_saved["retained"], False)

    def test_legacy_backup_restores_without_retained_bundles(self):
        self.store.issue("Legacy", CA, DEVICE)
        snapshot = self.store.export_backup()
        legacy = pki._open(snapshot, CA.encode())
        self.assertNotIn("bundles", legacy)
        for record in legacy["devices"]:
            self.assertNotIn("retained", record)
        restored = pki.Store(self.directory / "legacy-restore")
        restored.restore_backup(snapshot, CA)
        row, = restored.status()["devices"]
        self.assertIs(row["retained"], False)
        with self.assertRaisesRegex(ValueError, "No retained bundle"):
            restored.download(row["serial"], CA)
        retained = restored.issue("New", CA, DEVICE, retain=True)
        _, new = restored.status()["devices"]
        self.assertEqual(restored.download(new["serial"], CA), retained)

    def test_rejects_bad_retention_choice(self):
        for choice in ["false", 0, None]:
            with self.subTest(choice=choice), self.assertRaises(ValueError):
                self.store.issue("Fixture", CA, DEVICE, retain=choice)
        self.assertEqual(self.store.status()["devices"], [])

    def test_restore_rejects_inconsistent_retention_metadata(self):
        self.store.issue("Fixture", CA, DEVICE, retain=True)
        snapshot = pki._open(self.store.export_backup(), CA.encode())
        blank = pki.Store(self.directory / "invalid")
        serial, = snapshot["bundles"]
        for bundles in [{}, {serial: "not valid base64"}]:
            with self.subTest(bundles=bundles), self.assertRaises(ValueError):
                blank.restore_backup(pki._seal({**snapshot, "bundles": bundles}, CA.encode()), CA)
            self.assertIsNone(blank.status()["ca"])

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

    def test_delete_removes_exact_record_and_leaves_certificate_intact(self):
        first_bundle = self.store.issue("Repeated label", CA, DEVICE, retain=True)
        second_bundle = self.store.issue("Repeated label", CA, DEVICE, retain=True)
        old_status = self.store.status()
        first, second = old_status["devices"]
        older_backup = self.store.export_backup()
        ca_pem = self.store.ca_pem()

        self.store.delete(first["serial"], CA)
        reopened = pki.Store(self.store.root)
        self.assertEqual(reopened.status(), {"ca": old_status["ca"], "devices": [second]})
        self.assertEqual(reopened.ca_pem(), ca_pem)
        self.assertNotIn(first["serial"].encode(), reopened.path.read_bytes())
        with self.assertRaisesRegex(ValueError, "No retained bundle"):
            reopened.download(first["serial"], CA)
        self.assertEqual(reopened.download(second["serial"], CA), second_bundle)

        new_copy = pki.Store(self.directory / "new-copy")
        new_copy.restore_backup(reopened.export_backup(), CA)
        self.assertEqual(new_copy.status(), reopened.status())
        with self.assertRaisesRegex(ValueError, "No retained bundle"):
            new_copy.download(first["serial"], CA)
        old_copy = pki.Store(self.directory / "old-copy")
        old_copy.restore_backup(older_backup, CA)
        self.assertEqual(old_copy.status(), old_status)
        self.assertEqual(old_copy.download(first["serial"], CA), first_bundle)
        _, leaf, _ = pkcs12.load_key_and_certificates(first_bundle, DEVICE.encode())
        leaf.verify_directly_issued_by(x509.load_pem_x509_certificate(reopened.ca_pem()))
        reopened.delete(second["serial"], CA)
        self.assertNotIn("bundles", pki._open(reopened.export_backup(), CA.encode()))

    def test_delete_rejects_invalid_serial_or_password_without_change(self):
        self.store.issue("Keep", CA, DEVICE)
        serial = self.store.status()["devices"][0]["serial"]
        original = self.store.path.read_bytes()
        for args in [("0"+serial, CA), ("a", CA), ("", CA), (" " + serial, CA),
                     (1234, CA), ("F"*40, CA), ("A" if serial != "A" else "B", CA),
                     (serial, "wrong-ca-passphrase")]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.store.delete(*args)
            self.assertEqual(self.store.path.read_bytes(), original)

    def test_delete_allows_cleanup_after_ca_expiry(self):
        self.store.issue("Old device", CA, DEVICE)
        initial = self.store.status()
        self.clock.return_value = NOW + timedelta(days=3650)
        self.store.delete(initial["devices"][0]["serial"], CA)
        self.assertEqual(self.store.status(), {"ca": initial["ca"], "devices": []})

    def test_rename_only_changes_selected_label_and_keeps_original_bundle(self):
        saved = self.store.issue("Original", CA, DEVICE, retain=True)
        self.store.issue("Original", CA, DEVICE)
        before = self.store.status()["devices"]
        self.store.rename(before[0]["serial"], "New display label", CA)
        reopened = pki.Store(self.store.root)
        self.assertEqual(reopened.status()["devices"],
                         [{**before[0], "label": "New display label"}, before[1]])
        self.assertEqual(reopened.download(before[0]["serial"], CA), saved)
        _, original, _ = pkcs12.load_key_and_certificates(saved, DEVICE.encode())
        self.assertEqual(original.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value,
                         "Original")
        restored = pki.Store(self.directory / "renamed-restore")
        restored.restore_backup(reopened.export_backup(), CA)
        self.assertEqual(restored.status(), reopened.status())
        self.assertEqual(restored.download(before[0]["serial"], CA), saved)

    def test_rotate_uses_current_label_and_preserves_previous_issuance(self):
        original = self.store.issue("Original", CA, DEVICE, days=1, retain=True)
        serial = self.store.status()["devices"][0]["serial"]
        self.store.rename(serial, "Current display label", CA)
        before, = self.store.status()["devices"]
        self.clock.return_value = NOW + timedelta(days=2)
        new_password = "new-synthetic-device-passphrase"
        replacement = self.store.rotate(serial, CA, new_password, days=45, retain=True)
        old_key, old_leaf, _ = pkcs12.load_key_and_certificates(original, DEVICE.encode())
        new_key, new_leaf, chain = pkcs12.load_key_and_certificates(replacement, new_password.encode())
        authority = x509.load_pem_x509_certificate(self.store.ca_pem())
        self.assertEqual(chain, [authority])
        old_leaf.verify_directly_issued_by(authority)
        new_leaf.verify_directly_issued_by(authority)
        self.assertNotEqual(old_leaf.serial_number, new_leaf.serial_number)
        self.assertNotEqual(old_key.public_key().public_numbers(), new_key.public_key().public_numbers())
        self.assertEqual(new_leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value,
                         "Current display label")
        self.assertEqual(new_leaf.not_valid_after_utc, NOW + timedelta(days=47))
        old_row, new_row = self.store.status()["devices"]
        self.assertEqual(old_row, before)
        self.assertEqual(new_row, {"label": "Current display label",
                                   "serial": format(new_leaf.serial_number, "X"),
                                   "expires": new_leaf.not_valid_after_utc.isoformat(),
                                   "retained": True})
        self.assertEqual(self.store.download(serial, CA), original)
        self.assertEqual(self.store.download(new_row["serial"], CA), replacement)

    def test_rotate_and_rename_rejections_leave_snapshot_unchanged(self):
        self.store.issue("Kept", CA, DEVICE, retain=True)
        serial = self.store.status()["devices"][0]["serial"]
        unknown = "A" if serial != "A" else "B"
        before = self.store.path.read_bytes()
        operations = (
            lambda: self.store.rename(serial, "Fixture", "wrong-ca-passphrase"),
            lambda: self.store.rename(unknown, "Fixture", CA),
            lambda: self.store.rename(serial, "x" * 65, CA),
            lambda: self.store.rotate(serial, "wrong-ca-passphrase", DEVICE),
            lambda: self.store.rotate(unknown, CA, DEVICE),
            lambda: self.store.rotate("0"+serial, CA, DEVICE),
            lambda: self.store.rotate(serial, CA, CA),
            lambda: self.store.rotate(serial, CA, DEVICE, days=366),
            lambda: self.store.rotate(serial, CA, DEVICE, retain="yes"),
        )
        for operation in operations:
            with self.assertRaises(ValueError):
                operation()
            self.assertEqual(self.store.path.read_bytes(), before)
        with patch.object(pki, "MAX_RETAINED_BUNDLES", 1):
            with self.assertRaisesRegex(ValueError, "storage is full"):
                self.store.rotate(serial, CA, DEVICE, retain=True)
        self.assertEqual(self.store.path.read_bytes(), before)
        self.store.delete(serial, CA)
        deleted = self.store.path.read_bytes()
        with self.assertRaisesRegex(ValueError, "No certificate record"):
            self.store.rotate(serial, CA, DEVICE)
        self.assertEqual(self.store.path.read_bytes(), deleted)

    def test_rename_after_ca_expiry_does_not_allow_rotation(self):
        self.store.issue("Old display label", CA, DEVICE)
        serial = self.store.status()["devices"][0]["serial"]
        self.clock.return_value = NOW + timedelta(days=3650)
        self.store.rename(serial, "Archive label", CA)
        self.assertEqual(self.store.status()["devices"][0]["label"], "Archive label")
        before = self.store.path.read_bytes()
        with self.assertRaises(ValueError):
            self.store.rotate(serial, CA, DEVICE)
        self.assertEqual(self.store.path.read_bytes(), before)

    def test_dedicated_issuer_signs_one_leaf_and_never_saves_issuer_key(self):
        legacy_pem = self.store.ca_pem()
        generate = pki.ec.generate_private_key
        generated = []

        def capture_key(curve):
            key = generate(curve)
            generated.append(key)
            return key

        with patch.object(pki.ec, "generate_private_key", side_effect=capture_key):
            first = self.store.issue("Fixture", CA, DEVICE, days=40, retain=True, dedicated=True)
            second = self.store.issue("Fixture", CA, DEVICE, days=41, dedicated=True)

        rows = self.store.status()["devices"]
        self.assertEqual(len(rows), 2)
        self.assertEqual(len(generated), 4)  # distinct issuer and client key per issuance
        content = pki._open(self.store.export_backup(), CA.encode())
        for index, (blob, row) in enumerate(zip((first, second), rows)):
            issuer_key, leaf_key = generated[index*2:index*2+2]
            restored_key, leaf, (issuer,) = pkcs12.load_key_and_certificates(blob, DEVICE.encode())
            leaf.verify_directly_issued_by(issuer)
            issuer.verify_directly_issued_by(issuer)
            self.assertEqual(restored_key.public_key().public_numbers(), leaf_key.public_key().public_numbers())
            self.assertEqual(issuer.public_key().public_numbers(), issuer_key.public_key().public_numbers())
            self.assertNotEqual(leaf.public_key().public_numbers(), issuer.public_key().public_numbers())
            self.assertEqual(issuer.not_valid_before_utc, leaf.not_valid_before_utc)
            self.assertEqual(issuer.not_valid_after_utc, leaf.not_valid_after_utc)
            self.assertEqual(row["expires"], leaf.not_valid_after_utc.isoformat())
            self.assertEqual(issuer.public_bytes(serialization.Encoding.PEM), row["issuer_ca"].encode())
            self.assertNotEqual(row["issuer_ca"].encode(), legacy_pem)
            issuer_secret = issuer_key.private_bytes(serialization.Encoding.PEM,
                                                     serialization.PrivateFormat.PKCS8,
                                                     serialization.NoEncryption()).decode()
            self.assertNotIn(json.dumps(issuer_secret), json.dumps(content))
            self.assertNotIn(json.dumps(issuer_secret).encode(), self.store.path.read_bytes())
            self.assertNotEqual(issuer_secret, content["key"])
        self.assertNotEqual(rows[0]["issuer_ca"], rows[1]["issuer_ca"])
        issuers = [x509.load_pem_x509_certificate(row["issuer_ca"].encode()) for row in rows]
        self.assertNotEqual(issuers[0].subject, issuers[1].subject)
        self.assertEqual(self.store.trust_snapshot(CA),
                         {**self.store.status(), "legacy_ca_pem": legacy_pem.decode()})

    def test_dedicated_revocation_is_idempotent_and_rotation_does_not_revive_old_issuer(self):
        saved = self.store.issue("Fixture", CA, DEVICE, dedicated=True, retain=True)
        old, = self.store.status()["devices"]
        serial = old["serial"]
        before = self.store.path.read_bytes()
        for operation in (lambda: self.store.request_revocation(serial, "incorrect-password"),
                          lambda: self.store.delete(serial, CA)):
            with self.assertRaises(ValueError):
                operation()
            self.assertEqual(self.store.path.read_bytes(), before)

        self.store.request_revocation(serial, CA)
        marked = self.store.path.read_bytes()
        self.assertNotEqual(marked, before)
        self.store.request_revocation(serial, CA)
        self.assertEqual(self.store.path.read_bytes(), marked)
        with self.assertRaises(ValueError):
            self.store.delete(serial, CA)
        self.assertEqual(self.store.path.read_bytes(), marked)

        replacement = self.store.rotate(serial, CA, DEVICE, days=10)
        old_row, new_row = self.store.trust_snapshot(CA)["devices"]
        self.assertEqual(old_row, {**old, "revocation_requested": True})
        self.assertNotIn("revocation_requested", new_row)
        self.assertEqual(old["label"], new_row["label"])
        self.assertNotEqual(old["issuer_ca"], new_row["issuer_ca"])
        _, fresh_leaf, (fresh_issuer,) = pkcs12.load_key_and_certificates(replacement, DEVICE.encode())
        fresh_leaf.verify_directly_issued_by(fresh_issuer)
        self.assertEqual(fresh_issuer.public_bytes(serialization.Encoding.PEM).decode(), new_row["issuer_ca"])
        self.assertEqual(self.store.download(serial, CA), saved)
        restored = pki.Store(self.directory / "restored-dedicated")
        restored.restore_backup(self.store.export_backup(), CA)
        self.assertEqual(restored.trust_snapshot(CA), self.store.trust_snapshot(CA))
        self.assertEqual(restored.download(serial, CA), saved)

    def test_legacy_revocation_refused_but_can_rotate_to_dedicated(self):
        self.store.issue("Legacy", CA, DEVICE)
        serial = self.store.status()["devices"][0]["serial"]
        before = self.store.path.read_bytes()
        with self.assertRaisesRegex(ValueError, "shared CA"):
            self.store.request_revocation(serial, CA)
        with self.assertRaises(ValueError):
            self.store.rotate(serial, CA, DEVICE, dedicated="yes")
        self.assertEqual(self.store.path.read_bytes(), before)
        self.store.rotate(serial, CA, DEVICE, dedicated=True)
        legacy, dedicated = self.store.trust_snapshot(CA)["devices"]
        self.assertNotIn("issuer_ca", legacy)
        self.assertIn("issuer_ca", dedicated)

    def test_dedicated_issuance_and_restore_are_independent_of_legacy_expiry(self):
        shared_expiry = NOW + timedelta(days=3650)
        self.clock.return_value = shared_expiry - timedelta(days=1)
        self.store.issue("Still-valid legacy", CA, DEVICE, days=1)
        crossing = self.store.issue("Dedicated across legacy expiry", CA, DEVICE, days=2,
                                    dedicated=True, retain=True)
        _, leaf, (issuer,) = pkcs12.load_key_and_certificates(crossing, DEVICE.encode())
        self.assertEqual(issuer.not_valid_after_utc, shared_expiry + timedelta(days=1))
        self.assertEqual(issuer.not_valid_after_utc, leaf.not_valid_after_utc)

        self.clock.return_value = shared_expiry
        legacy, old_dedicated = self.store.trust_snapshot(CA)["devices"]
        with self.assertRaisesRegex(ValueError, "shared CA"):
            self.store.issue("Rejected legacy", CA, DEVICE)
        with self.assertRaisesRegex(ValueError, "shared CA"):
            self.store.rotate(legacy["serial"], CA, DEVICE)
        self.store.rotate(old_dedicated["serial"], CA, DEVICE, days=2)
        self.store.issue("Dedicated after legacy expiry", CA, DEVICE, days=10, dedicated=True)
        restored = pki.Store(self.directory / "past-legacy-expiry")
        restored.restore_backup(self.store.export_backup(), CA)
        self.assertEqual(restored.trust_snapshot(CA), self.store.trust_snapshot(CA))
        self.assertEqual(restored.download(old_dedicated["serial"], CA), crossing)

    def test_auth_trust_snapshot_rejects_locked_index_and_unsafe_issuer_metadata(self):
        self.store.issue("Fixture", CA, DEVICE, dedicated=True)
        self.store.issue("Another fixture", CA, DEVICE, dedicated=True)
        content = pki._open(self.store.export_backup(), CA.encode())
        first, second = content["devices"]
        for revision in (
            [{**first, "issuer_ca": first["issuer_ca"] + content["key"]}, second],
            [{**first, "issuer_ca": content["cert"]}, second],
            [first, {**second, "expires": first["expires"], "issuer_ca": first["issuer_ca"]}],
            [{**first, "revocation_requested": "yes"}, second],
            [{**first, "expires": (NOW + timedelta(days=1)).isoformat()}, second],
            [{k: v for k, v in dict(first, revocation_requested=True).items() if k != "issuer_ca"}, second],
        ):
            with self.subTest(revision_count=len(revision)):
                invalid = pki._seal({**content, "devices": revision}, CA.encode())
                blank = pki.Store(self.directory / "bad-restore")
                with self.assertRaises(ValueError):
                    blank.restore_backup(invalid, CA)
                self.assertFalse(blank.path.exists())
        data = json.loads(self.store.path.read_bytes())
        data["devices"][0]["revocation_requested"] = True
        self.store.path.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "Stored index does not match"):
            self.store.trust_snapshot(CA)
        with self.assertRaisesRegex(ValueError, "Stored index does not match"):
            self.store.request_revocation(first["serial"], CA)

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
        with self.assertRaisesRegex(ValueError, "Stored index does not match"):
            self.store.delete("A", CA)
        before = self.store.path.read_bytes()
        with self.assertRaisesRegex(ValueError, "Stored index does not match"):
            self.store.rename("A", "Changed fake", CA)
        with self.assertRaisesRegex(ValueError, "Stored index does not match"):
            self.store.rotate("A", CA, DEVICE)
        self.assertEqual(self.store.path.read_bytes(), before)
