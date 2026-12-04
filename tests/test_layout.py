"""Synthetic fixtures for the responsive inventory markup."""
import re
import unittest
from datetime import UTC, datetime, timedelta
from urllib.parse import urljoin
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from client_certificates_ha import pki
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
        self.assertIn(f'<p class="metadata">Issue date not recorded · Shared CA<br>Serial <code>{serial}</code>', html)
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

    def test_issue_dates_replace_name_based_labels_and_stay_inside_cards(self):
        expiry = datetime.fromisoformat(self.expires)
        records = []
        for days, serial in [(45, "AA"), (46, "BB")]:
            issued = expiry - timedelta(days=days)
            key = ec.generate_private_key(ec.SECP256R1())
            pub = key.public_key()
            name = pki._device_ca_name(pub)
            cert = pki._builder(name, name, pub, pub, issued - timedelta(minutes=5),
                                expiry, ca=True).sign(key, hashes.SHA256())
            records.append({"label": "Same name", "expires": self.expires, "serial": serial,
                            "issuer_ca": cert.public_bytes(serialization.Encoding.PEM).decode()})
        html = dashboard_html({"ca": self.ca, "devices": records}, "csrf", False, "")
        self.assertIn('Issued <time datetime="2099-11-16T12:34:56+00:00">16/11/99 12:34 UTC</time>', html)
        self.assertIn('Issued <time datetime="2099-11-15T12:34:56+00:00">15/11/99 12:34 UTC</time>', html)
        self.assertNotIn("Latest issued", html)
        self.assertNotIn("Earlier issuance", html)
        self.assertNotIn("Dedicated CA", html)
        self.assertNotIn(" · <br>", html)
        self.assertNotIn("Issued <time", html.split('</summary>', 1)[0])

    def test_hiding_dedicated_ca_keeps_revocation_state_visible(self):
        html = dashboard_html({
            "ca": self.ca,
            "devices": [
                {"label": "Requested", "serial": "AA", "expires": self.expires,
                 "issuer_ca": "fixture", "revocation_requested": True},
                {"label": "Pending", "serial": "BB", "expires": self.expires,
                 "issuer_ca": "fixture", "revocation_requested": True, "removal_pending": True},
            ],
        }, "test-csrf", False, "")
        self.assertNotIn("Dedicated CA", html)
        self.assertIn(" · revocation requested<br>", html)
        self.assertIn(">Pending removal</span>", html)

    def test_inconsistent_issuer_expiry_does_not_invent_a_date(self):
        expiry = datetime.fromisoformat(self.expires)
        issued = expiry - timedelta(days=45)
        key = ec.generate_private_key(ec.SECP256R1())
        pub = key.public_key()
        name = pki._device_ca_name(pub)
        cert = pki._builder(name, name, pub, pub, issued - timedelta(minutes=5),
                            expiry, ca=True).sign(key, hashes.SHA256())
        pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        row = {"label": "Test", "serial": "AB", "expires": self.expires, "issuer_ca": pem}
        self.assertEqual(pki.issued_at_for_display(row), issued)
        self.assertIsNone(pki.issued_at_for_display({**row, "expires": (expiry + timedelta(days=1)).isoformat()}))
        self.assertIsNone(pki.issued_at_for_display({**row, "issuer_ca": "invalid"}))
        self.assertIsNone(pki.issued_at_for_display({"expires": self.expires}))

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
