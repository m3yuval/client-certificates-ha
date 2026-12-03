"""Audit entries never include raw credentials or arbitrary request fields."""

from http import HTTPStatus
import re
import unittest

from client_certificates_ha.audit import log_action


class TestAudit(unittest.TestCase):
    def test_safe_semantics_and_deterministic_references(self):
        actor = "2a65d2fd4143ac2c237b741d79e77e2d"
        serial = "2A65D2FD4143AC2C237B741D79E77E2D"

        with self.assertLogs("client_certificates_ha.audit", level="INFO") as capture:
            log_action("rotate", "success", actor=actor, target=serial, http_status=201)
            log_action("rename", "rejected", actor=actor, target=serial, http_status=400)
            log_action("rotate", "success", actor=actor, target=actor.upper(), http_status=201)

        lines = capture.output
        for line in lines:
            self.assertNotIn(actor, line)
            self.assertNotIn(serial, line)
        self.assertIn("action=rotate outcome=success", lines[0])
        self.assertIn("action=rename outcome=rejected", lines[1])
        self.assertIn("http_status=400", lines[1])
        identifiers = [re.search(r"actor=([a-f0-9]{16}) target=([a-f0-9]{16})", line).groups() for line in lines]
        self.assertEqual(identifiers[0], identifiers[1])
        self.assertNotEqual(*identifiers[0])

    def test_injection_unexpected_types_and_identifiers_are_omitted(self):
        secret = "synthetic-token-for-log-test"
        request_value = f"https://private.example/{secret}\nFORGED EVENT"
        with self.assertLogs("client_certificates_ha.audit", level="INFO") as capture:
            log_action(request_value, secret, actor=request_value, target=secret, http_status=True)
            log_action(["issue"], {"outcome": "success"}, actor={"token": secret}, target=["123"], http_status=999)
        for line in capture.output:
            self.assertIn("action=unknown outcome=unknown actor=- target=- http_status=-", line)
            self.assertNotIn(secret, line)
            self.assertNotIn("private.example", line)
            self.assertNotIn("FORGED EVENT", line)

    def test_known_denial_and_no_identifiers(self):
        with self.assertLogs("client_certificates_ha.audit", level="INFO") as capture:
            log_action("fetch_download", "denied", http_status=HTTPStatus.FORBIDDEN.value)
        self.assertIn("action=fetch_download outcome=denied actor=- target=- http_status=403", capture.output[0])
