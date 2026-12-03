"""Synthetic fixtures for the responsive inventory markup."""
import unittest

from client_certificates_ha.web import _dashboard_html, CSS


class LayoutTests(unittest.TestCase):
    def test_certificates_show_core_facts_actions_and_expandable_details(self):
        serial = "AB" * 20
        expires = "2099-12-31T12:34:56+00:00"
        page = _dashboard_html({
            "ca": {"expires": expires, "fingerprint": "AA:BB"},
            "devices": [
                {"label": "Demo <phone>", "serial": serial, "expires": expires, "retained": True},
                {"label": "Demo <phone>", "serial": "FF12", "expires": expires, "retained": False},
            ],
        }, "test-csrf", False, "")
        self.assertIn('class="cert-list" role="list"', page)
        self.assertEqual(page.count('class="cert-card"'), 2)
        self.assertNotIn("<table", page)
        self.assertIn("<h3>Demo &lt;phone&gt;</h3>", page)
        self.assertIn(f'<time datetime="{expires}" title="{expires}">2099-12-31</time>', page)
        self.assertIn(f'<details><summary>Certificate serial</summary><code>{serial}</code></details>', page)
        self.assertIn(f'href="download-again/{serial}"', page)
        self.assertIn(f'href="delete/{serial}"', page)
        self.assertNotIn('href="download-again/FF12"', page)
        self.assertIn("No saved bundle", page)
        self.assertIn("minmax(min(100%,22rem),1fr)", CSS)

    def test_empty_inventory_is_plain_text(self):
        page = _dashboard_html(
            {"ca": {"expires": "2099-12-31T00:00:00+00:00", "fingerprint": "AA"}, "devices": []},
            "test-csrf", False, "",
        )
        self.assertIn("No client certificates yet.", page)
        self.assertNotIn('class="cert-card"', page)
