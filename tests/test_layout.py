"""Synthetic fixtures for the responsive inventory markup."""
import re
import unittest
from datetime import UTC, datetime
from urllib.parse import urljoin
from unittest.mock import patch

from client_certificates_ha.presentation import PRESENTATION_CSS, dashboard_html


class LayoutTests(unittest.TestCase):
    def setUp(self):
        self.expires = "2099-12-31T12:34:56+00:00"
        self.ca = {"name": "Demo <CA>", "expires": self.expires, "fingerprint": "AA:BB"}

    def test_certificates_show_core_facts_with_compact_actions(self):
        serial = "AB" * 20
        html = dashboard_html({
            "ca": self.ca,
            "devices": [
                {"label": "Demo <phone>", "serial": serial, "expires": self.expires, "retained": True},
                {"label": "Demo <phone>", "serial": "FF12", "expires": self.expires, "retained": False, "issuer_ca": "fixture"},
            ],
        }, "test-csrf", False, "")
        self.assertIn('class="cert-list" role="list"', html)
        self.assertEqual(html.count('class="cert-card"'), 2)
        self.assertNotIn("<table", html)
        folds = re.findall(r'<details class="cert-fold" name="client-certificates">\s*<summary>(.*?)</summary>(.*?)</details>',
                           html, re.DOTALL)
        self.assertEqual(len(folds), 2)
        self.assertNotIn('name="client-certificates" open', html)
        for row, expanded in folds:
            self.assertIn('<span class="cert-name">Demo &lt;phone&gt;</span>', row)
            self.assertIn('>Valid</span>', row)
            self.assertNotIn('href=', row)
            self.assertNotIn('<time', row)
            self.assertIn('<time', expanded)
        self.assertEqual(sum('>Rotate</a>' in expanded for _, expanded in folds), 1)
        self.assertIn('href="rotate/FF12"', html)
        self.assertIn(f'<time datetime="{self.expires}" title="{self.expires}">2099-12-31</time>', html)
        self.assertIn(f'<p class="metadata">Earlier issuance · Shared CA<br>Serial <code>{serial}</code>', html)
        self.assertIn("Rotation unavailable", html)
        self.assertIn(f'href="rename/{serial}"', html)
        self.assertIn(f'href="download-again/{serial}"', html)
        self.assertIn(f'href="delete/{serial}"', html)
        self.assertNotIn('href="download-again/FF12"', html)
        self.assertIn("No saved bundle", html)
        self.assertIn("grid-template-columns:minmax(0,1fr) auto auto", PRESENTATION_CSS)
        self.assertIn("grid-template-columns:repeat(2,minmax(0,1fr))", PRESENTATION_CSS)
        ingress = "https://synthetic.example.invalid/api/hassio_ingress/example/"
        self.assertEqual(urljoin(ingress, f"rotate/{serial}"), ingress + f"rotate/{serial}")

    def test_expiry_is_color_coded_and_visible_without_expanding(self):
        now = datetime(2027, 4, 1, tzinfo=UTC)
        with patch("client_certificates_ha.presentation.datetime", wraps=datetime) as clock:
            clock.now.return_value = now
            html = dashboard_html({
                "ca": self.ca,
                "devices": [
                    {"label": "One", "serial": "AB", "expires": "2027-03-31T00:00:00+00:00"},
                    {"label": "Two", "serial": "BC", "expires": "2027-04-02T00:00:00+00:00"},
                ],
            }, "test-csrf", True, "", daily_alerts=True)
        rows = re.findall(r'<details class="cert-fold" name="client-certificates">\s*<summary>(.*?)</summary>', html)
        self.assertEqual(len(rows), 2)
        self.assertTrue(any('class="pill danger">Expired</span>' in row and '>One</span>' in row for row in rows))
        self.assertTrue(any('class="pill warn">Expires soon</span>' in row and '>Two</span>' in row for row in rows))
        self.assertIn("Daily expiry alerts on · from 60 days", html)
        self.assertIn("Expiry summary on", html)
        self.assertIn("@media(prefers-color-scheme:dark)", PRESENTATION_CSS)
        self.assertIn(":focus-visible", PRESENTATION_CSS)

    def test_empty_inventory_lists_core_controls_and_collapses_technical_details(self):
        html = dashboard_html({"ca": self.ca, "devices": []}, "test-csrf", False, "")
        self.assertIn("No client certificates yet.", html)
        self.assertNotIn('class="cert-card"', html)
        ca_header = html.split('<details class="ca-details">', 1)[0]
        self.assertIn('<p class="ca-name">Demo &lt;CA&gt;</p>', ca_header)
        self.assertIn('<time datetime="2099-12-31T12:34:56+00:00">2099-12-31</time>', ca_header)
        self.assertIn('<details class="ca-details">', html)
        self.assertIn('<details open>', html)
        self.assertIn('href="trust-setup"', html)
        self.assertNotIn('href="link-setup"', html)
        self.assertIn('href="ca.pem"', html)
        self.assertIn('action="backup"', html)
        self.assertIn('action="issue"', html)

    def test_initial_setup_and_untrusted_content_remain_safe(self):
        html = dashboard_html({"ca": None, "devices": []}, 'x" autofocus', False, "<script>test</script>")
        self.assertIn('action="initialize"', html)
        self.assertIn('action="restore" enctype="multipart/form-data"', html)
        self.assertIn('value="x&quot; autofocus"', html)
        self.assertIn("&lt;script&gt;test&lt;/script&gt;", html)
        self.assertNotIn("<script>", html)
        self.assertNotIn("<html", html)
