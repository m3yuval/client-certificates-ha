"""Transactional inventory and encrypted backup coverage for queued changes."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.serialization import pkcs12
from client_certificates_ha import pki

CA = "synthetic-authority-password"
BUNDLE = "synthetic-device-password"


class QueueTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.store = pki.Store(self.root / "source")
        self.store.initialize(CA)

    def issue(self, *, dedicated=True):
        return self.store.issue("Test device", CA, BUNDLE, retain=True, dedicated=dedicated)

    def rotate(self, serial):
        return self.store.rotate(serial, CA, BUNDLE, retain=True, replace_existing=True)

    def test_rotate_queue_finalize_restore(self):
        original = self.issue()
        first_key, first_cert, first_chain = pkcs12.load_key_and_certificates(original, BUNDLE.encode())
        old = format(first_cert.serial_number, "X")
        new_bundle = self.rotate(old)
        key, cert, chain = pkcs12.load_key_and_certificates(new_bundle, BUNDLE.encode())
        new = format(cert.serial_number, "X")
        self.assertNotEqual(new, old)
        self.assertNotEqual(key.public_key().public_numbers(), first_key.public_key().public_numbers())
        self.assertNotEqual(chain[0].subject, first_chain[0].subject)
        self.assertEqual(cert.subject, first_cert.subject)
        first_cert.verify_directly_issued_by(first_chain[0])
        cert.verify_directly_issued_by(chain[0])
        source, replacement = self.store.status()["devices"]
        self.assertEqual(source["replacement_serial"], new)
        self.assertTrue(source["revocation_requested"] and source["removal_pending"] and source["retained"])
        self.assertEqual(source["label"], replacement["label"])
        for action in (lambda: self.rotate(old), lambda: self.rotate(new),
                       lambda: self.store.rotate(new, CA, BUNDLE),
                       lambda: self.store.download(old, CA), lambda: self.store.rename(old, "X", CA),
                       lambda: self.store.queue_delete(new, CA),
                       lambda: self.store.request_revocation(new, CA)):
            with self.assertRaises(ValueError):
                action()
        self.assertEqual(self.store.download(new, CA), new_bundle)
        snapshot = self.store.export_backup()
        with self.assertRaises(ValueError):
            self.store.finalize_removals([old, new], CA)
        self.assertEqual(snapshot, self.store.export_backup())
        self.store.finalize_removals([old, old], CA)
        self.store.finalize_removals([old], CA)
        self.assertEqual([r["serial"] for r in self.store.status()["devices"]], [new])
        tomb, _ = self.store.trust_snapshot(CA)["devices"]
        self.assertTrue(tomb["archived"] and tomb["revocation_requested"])
        self.assertNotEqual(tomb["label"], source["label"])
        self.assertNotIn("replacement_serial", tomb)
        self.assertNotIn("removal_pending", tomb)
        self.assertFalse(tomb["retained"])
        self.assertEqual(tomb["issuer_ca"], source["issuer_ca"])
        sealed = self.store.export_backup()
        self.assertNotIn(old, pki._open(sealed, CA.encode())["bundles"])
        restored = pki.Store(self.root / "restored")
        restored.restore_backup(sealed, CA)
        self.assertEqual(restored.status(), self.store.status())
        self.assertEqual(restored.trust_snapshot(CA), self.store.trust_snapshot(CA))
        with self.assertRaises(ValueError):
            restored.download(old, CA)
        restored.queue_delete(new, CA)
        restored.finalize_removals([new], CA)
        self.assertEqual(restored.status()["devices"], [])
        self.assertNotIn("bundles", pki._open(restored.export_backup(), CA.encode()))

    def test_rotation_failure_does_not_queue_or_modify_source(self):
        original = self.issue()
        source = self.store.status()["devices"][0]["serial"]
        before = self.store.path.read_bytes()
        with patch.object(pki, "_seal", side_effect=ValueError("full")), self.assertRaises(ValueError):
            self.rotate(source)
        self.assertEqual(self.store.path.read_bytes(), before)
        self.assertEqual(self.store.download(source, CA), original)
        with self.assertRaises(ValueError):
            self.store.queue_delete(source, "incorrect-ca-password")
        self.assertEqual(self.store.path.read_bytes(), before)
        self.store.request_revocation(source, CA)
        with self.assertRaises(ValueError):
            self.rotate(source)
        self.store.queue_delete(source, CA)
        self.store.queue_delete(source, CA)
        self.store.finalize_removals([source], CA)
        self.assertEqual(self.store.status()["devices"], [])
        self.assertTrue(self.store.trust_snapshot(CA)["devices"][0]["archived"])

    def test_legacy_issuer_never_claims_individual_revocation(self):
        self.issue(dedicated=False)
        source = self.store.status()["devices"][0]["serial"]
        with self.assertRaisesRegex(ValueError, "dedicated"):
            self.rotate(source)
        self.assertFalse(self.store.trust_snapshot(CA)["devices"][0].get("revocation_requested"))
        self.store.queue_delete(source, CA)
        self.assertEqual(self.store.trust_snapshot(CA)["devices"], [])
        with self.assertRaises(ValueError):
            self.store.download(source, CA)

    def test_pending_state_must_be_authenticated(self):
        self.issue()
        state = json.loads(self.store.path.read_bytes())
        source = state["devices"][0]["serial"]
        state["devices"][0].update(revocation_requested=True, removal_pending=True)
        self.store.path.write_text(json.dumps(state))
        with self.assertRaisesRegex(ValueError, "index"):
            self.store.finalize_removals([source], CA)
