"""Dashboard coverage for the shared Submit changes workflow."""
import unittest
from urllib.parse import urljoin

from client_certificates_ha.presentation import dashboard_html


class SubmitLayoutTests(unittest.TestCase):
    expires = "2099-01-01T00:00:00+00:00"

    def render(self, *devices):
        return dashboard_html({
            "ca": {"name": "Test CA", "expires": self.expires, "fingerprint": "AA:BB"},
            "devices": list(devices),
        }, "test-csrf", False, "")

    def cert(self, label, serial, **extra):
        return {"label": label, "serial": serial, "expires": self.expires, **extra}

    def test_submit_is_the_last_dashboard_action_without_caption(self):
        html = self.render(self.cert("Example", "AA"))
        action = 'class="action primary" href="trust-setup">Submit changes</a>'
        self.assertEqual(html.count(action), 1)
        for section in ("ca-card", "inventory", "issue-panel", "settings-status"):
            self.assertLess(html.index(f'class="{section}"'), html.index(action))
        self.assertTrue(html.strip().endswith(f'<footer class="submit-changes">\n<a {action}\n</footer>'))
        self.assertNotIn("Apply certificate changes in a reversible trial.", html)
        self.assertNotIn('href="link-setup"', html)
        self.assertNotIn("Manage certificate trust", html)
        origin = "https://example.invalid/api/hassio_ingress/token/"
        self.assertEqual(urljoin(origin, "trust-setup"), origin + "trust-setup")

    def test_only_visible_non_pending_records_offer_delete(self):
        html = self.render(
            self.cert("Legacy", "AA"),
            self.cert("Dedicated", "BB", issuer_ca="fixture"),
            self.cert("Pending", "CC", issuer_ca="fixture", removal_pending=True,
                      revocation_requested=True, retained=True),
            self.cert("Archive marker only", "DD", issuer_ca="fixture", archived=True),
        )
        self.assertIn('href="delete/AA"', html)
        self.assertIn('href="delete/BB"', html)
        self.assertIn('href="revoke/BB"', html)
        for action in ["delete", "rotate", "rename", "revoke", "download-again"]:
            self.assertNotIn(f'href="{action}/CC"', html)
        self.assertIn('>Pending removal</span>', html)
        self.assertNotIn("Archive marker only", html)
        self.assertIn('class="count">3</span>', html)
        self.assertEqual(html.count('class="cert-card"'), 3)

    def test_archived_only_inventory_is_empty(self):
        html = self.render(self.cert("Never rendered", "EE", archived=True))
        self.assertNotIn("Never rendered", html)
        self.assertIn('class="count">0</span>', html)
        self.assertIn("No client certificates yet.", html)
        self.assertIn("<details open>", html)
        self.assertLess(html.index("No client certificates yet."), html.index(">Submit changes</a>"))
