"""Synthetic Ingress HTTP and notification tests. No Supervisor is contacted."""

import http.client
import io
import json
import re
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Thread
from time import monotonic, sleep
from unittest.mock import patch
from urllib.parse import urlencode, urljoin

from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs12

from client_certificates_ha import alerts, web
from client_certificates_ha.link_setup import LinkSetup
from test_link_setup import FakeCore
from client_certificates_ha.pki import Store

ADMIN = {"X-Remote-User-Id": "a" * 32, "X-Remote-User-Groups": "system-admin,system-users"}
ADMIN_2 = {**ADMIN, "X-Remote-User-Id": "b" * 32}
NON_ADMIN = {**ADMIN, "X-Remote-User-Groups": "fake-system-admin, system-users"}
CA_PASSWORD = "Example CA passphrase 441"
BUNDLE_PASSWORD = "Synthetic client phrase 382"
LABEL = "Sample tablet <img>"
INGRESS_ROOT = "https://ha.example.invalid/api/hassio_ingress/example/"


def browser_form(data, backup):
    boundary = "----SyntheticBrowserBoundary"
    parts = []
    for name, value in data.items():
        parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
        )
    parts.append(
        f'--{boundary}\r\nContent-Disposition: form-data; name="backup"; filename="demo.backup"\r\n'
        f'Content-Type: application/octet-stream\r\n\r\n'.encode() + backup + b"\r\n"
    )
    parts.append(f"--{boundary}--\r\n".encode())
    return (f"multipart/form-data; boundary={boundary}", b"".join(parts))


class IngressTest(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.tmp = Path(root.name)
        self.store = Store(self.tmp / "pki")
        self.server = self.start_server(self.store)

    def start_server(self, store, *, supported=True, trusted_peer="127.0.0.1"):
        server = web.IngressServer(("127.0.0.1", 0), store, trusted_peer=trusted_peer,
                                   supported_supervisor=lambda: supported)
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()

        def cleanup():
            server.shutdown()
            thread.join()
            server.server_close()

        self.addCleanup(cleanup)
        return server

    def http(self, method, path, *, headers=None, data=None, server=None):
        server = server or self.server
        conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        try:
            conn.request(method, path, body=data, headers=ADMIN if headers is None else headers)
            response = conn.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            conn.close()

    def form(self, path, data, *, admin=ADMIN, server=None, extra=None):
        return self.http("POST", path,
                         headers={**admin, "Content-Type": "application/x-www-form-urlencoded", **(extra or {})},
                         data=urlencode(data).encode(), server=server)

    def csrf(self, *, server=None):
        code, headers, response = self.http("GET", "/", server=server)
        self.assertEqual(code, 200)
        self.assertEqual(headers["X-Frame-Options"], "SAMEORIGIN")
        self.assertIn("frame-ancestors 'self'", headers["Content-Security-Policy"])
        self.assertNotIn("Access-Control-Allow-Origin", headers)
        self.assertIn("no-store", headers["Cache-Control"])
        return re.search(rb'name="csrf" value="([a-f0-9]{64})"', response)[1].decode()

    def initialize(self):
        csrf = self.csrf()
        code, headers, _ = self.form("/initialize", {"csrf": csrf, "ca_password": CA_PASSWORD,
                                                     "confirm": CA_PASSWORD})
        self.assertEqual(code, 303)
        self.assertEqual(urljoin(INGRESS_ROOT + "initialize", headers["Location"]), INGRESS_ROOT)
        return csrf

    def issue(self, csrf, *, retain=False):
        fields = {
            "csrf": csrf, "label": LABEL, "ca_password": CA_PASSWORD,
            "bundle_password": BUNDLE_PASSWORD, "confirm": BUNDLE_PASSWORD, "days": 7,
        }
        if retain:
            fields["retain"] = "yes"
        return self.form("/issue", fields)

    def download_path(self, response, post_path="issue"):
        code, headers, page = response
        self.assertEqual(code, 200, page)
        self.assertNotIn("Content-Disposition", headers)
        self.assertIn("no-store", headers["Cache-Control"])
        self.assertNotIn(CA_PASSWORD.encode(), page)
        self.assertNotIn(BUNDLE_PASSWORD.encode(), page)
        link = re.search(rb'href="(download/[a-f0-9]{48})"', page)[1].decode()
        self.assertEqual(urljoin(INGRESS_ROOT + post_path, link), INGRESS_ROOT + link)
        return "/" + link

    def test_direct_peer_and_untrusted_forwarding_denied(self):
        server = self.start_server(self.store, trusted_peer=web.SUPERVISOR_IP)
        fake = {**ADMIN, "X-Forwarded-For": web.SUPERVISOR_IP, "Forwarded": f"for={web.SUPERVISOR_IP}"}
        for path in ("/", "/ca.pem", "/backup"):
            self.assertEqual(self.http("GET", path, headers=fake, server=server)[0], 403)

    def test_unknown_non_admin_and_old_supervisor_denied(self):
        for headers in ({}, NON_ADMIN, {"X-Remote-User-Id": "a" * 32}):
            self.assertEqual(self.http("GET", "/", headers=headers)[0], 403)
            self.assertEqual(self.form("/initialize", {}, admin=headers)[0], 403)
        other = self.start_server(self.store, supported=False)
        self.assertEqual(self.http("GET", "/", server=other)[0], 503)
        self.assertEqual(self.form("/initialize", {}, server=other)[0], 503)
        self.assertIsNone(self.store.status()["ca"])

    def test_csrf_role_and_user_binding(self):
        data = {"csrf": self.csrf(), "ca_password": CA_PASSWORD, "confirm": CA_PASSWORD}
        self.assertEqual(self.form("/initialize", data, extra={"Sec-Fetch-Site": "cross-site"})[0], 403)
        self.assertEqual(self.form("/initialize", data, admin=ADMIN_2)[0], 403)
        self.assertEqual(self.form("/initialize", {**data, "csrf": "0" * 64})[0], 403)
        self.assertIsNone(self.store.status()["ca"])

    def test_link_setup_in_ingress_requires_confirmed_admin_and_fresh_trial(self):
        core = FakeCore()
        self.server.link_setup = LinkSetup(core, self.tmp)
        csrf = self.initialize()
        self.assertEqual(self.http("GET", "/link-setup", headers=NON_ADMIN)[0], 403)
        self.assertEqual(self.http("GET", "/link-setup")[0], 200)
        self.assertIsNone(core.state["pending"])
        self.assertEqual(self.form("/link-start", {"csrf": csrf, "confirm": "yes"})[0], 409)
        self.store.issue(LABEL, CA_PASSWORD, BUNDLE_PASSWORD, days=7)
        self.assertEqual(self.form("/link-start", {"csrf": csrf, "confirm": "yes"}, admin=ADMIN_2)[0], 403)
        self.assertEqual(self.form("/link-start", {"csrf": csrf, "confirm": "no"})[0], 409)
        self.assertEqual(self.form("/link-start", {"csrf": csrf, "confirm": "yes"},
                                   extra={"Sec-Fetch-Site": "cross-site"})[0], 403)
        self.assertIsNone(core.state["pending"])
        self.assertEqual(self.form("/link-start", {"csrf": csrf, "confirm": "yes"})[0], 200)
        self.assertNotIn(b'Keep certificate enforcement', self.http("GET", "/link-setup")[2])
        core.boot()
        self.assertIn(b'Keep certificate enforcement', self.http("GET", "/link-setup")[2])
        self.assertNotIn(b'Keep certificate enforcement', self.http("GET", "/link-setup", headers=ADMIN_2)[2])
        self.assertEqual(self.form("/link-keep", {"csrf": csrf, "confirm": "yes"})[0], 200)
        self.assertTrue(core.state["stable"]["ssl_peer_certificate_remote"])

    def test_force_route_requires_admin_csrf_and_exact_confirmation(self):
        core = FakeCore()
        core.state["stable"].update(ssl_certificate="/ssl/test.pem", ssl_key="/ssl/test-key.pem")
        self.server.link_setup = LinkSetup(core, self.tmp)
        csrf = self.initialize()
        self.store.issue(LABEL, CA_PASSWORD, BUNDLE_PASSWORD, days=7)
        status, _, page = self.http("GET", "/link-setup")
        self.assertEqual(status, 200)
        self.assertIn(b'action="link-force"', page)
        self.assertIn(b"Force affects local HTTPS as well as Link", page)
        self.assertNotIn(b'action="link-start"', page)
        data = {"csrf": csrf, "confirm": "yes", "phrase": web.FORCE_PHRASE}
        self.assertEqual(self.form("/link-start", {"csrf": csrf, "confirm": "yes"})[0], 409)
        self.assertEqual(self.form("/link-force", {**data, "phrase": "yes"})[0], 409)
        self.assertEqual(self.form("/link-force", data, admin=NON_ADMIN)[0], 403)
        self.assertEqual(self.form("/link-force", {**data, "confirm": "no"})[0], 409)
        self.assertEqual(self.form("/link-force", {**data, "csrf": "0" * 64})[0], 403)
        self.assertIsNone(core.state["pending"])
        self.assertEqual(self.form("/link-force", data)[0], 200)
        self.assertNotIn("ssl_peer_certificate", core.state["stable"])
        self.assertEqual(core.state["pending"]["ssl_certificate"], "/ssl/test.pem")
        self.assertTrue(core.state["pending"]["ssl_peer_certificate_remote"])
        self.assertTrue(all(cmd != "http/config/promote" for cmd, _ in core.calls))

    def test_initialize_issue_and_renew_over_http(self):
        csrf = self.initialize()
        _, _, page = self.http("GET", "/")
        link = re.search(rb'href="([^"]*ca.pem)"', page)[1].decode()
        self.assertEqual(urljoin(INGRESS_ROOT, link), INGRESS_ROOT + "ca.pem")
        self.assertIn(b'action="issue"', page)
        self.assertIn(b'action="backup"', page)
        self.assertIn(b'name="retain" value="yes" checked', page)
        code, headers, pem = self.http("GET", "/ca.pem")
        self.assertEqual(code, 200)
        self.assertIn("attachment", headers["Content-Disposition"])
        ca = x509.load_pem_x509_certificate(pem)

        serials = []
        expected_issuance = []
        for _ in range(2):
            path = self.download_path(self.issue(csrf))
            code, headers, bundle = self.http("GET", path)
            self.assertEqual(code, 200)
            self.assertIn("no-store", headers["Cache-Control"])
            self.assertEqual(headers["Content-Type"], "application/x-pkcs12")
            self.assertRegex(headers["Content-Disposition"], r'attachment; filename="[A-Za-z0-9_-]+-[a-f0-9]{12}\.p12"')
            _, leaf, chain = pkcs12.load_key_and_certificates(bundle, BUNDLE_PASSWORD.encode())
            self.assertNotEqual(chain[0], ca)
            leaf.verify_directly_issued_by(chain[0])
            self.assertEqual(leaf.not_valid_after_utc, chain[0].not_valid_after_utc)
            serials.append(leaf.serial_number)
            issued = leaf.not_valid_before_utc + timedelta(minutes=5)
            expected_issuance.append(
                f'Issued <time datetime="{issued.isoformat()}">{issued:%d/%m/%y %H:%M} UTC</time>'.encode()
            )

        self.assertNotEqual(serials[0], serials[1])
        self.assertFalse(any(row["retained"] for row in self.store.status()["devices"]))
        _, _, page = self.http("GET", "/")
        self.assertNotIn(LABEL.encode(), page)
        self.assertEqual(page.count(b"Sample tablet &lt;img&gt;"), 2)
        self.assertEqual(page.count(b"Issued <time"), 2)
        for markup in expected_issuance:
            self.assertIn(markup, page)
        self.assertNotIn(b"Earlier issuance", page)
        self.assertNotIn(b"Latest issued", page)
        self.assertNotIn(CA_PASSWORD.encode(), page)
        self.assertNotIn(BUNDLE_PASSWORD.encode(), page)

    def test_attachment_handoff_requires_same_admin_and_handles_webview_replay(self):
        csrf = self.initialize()
        self.assertEqual(self.http("GET", "/issue")[0], 404)
        path = self.download_path(self.issue(csrf))
        self.assertEqual(self.http("GET", path, headers={})[0], 403)
        self.assertEqual(self.http("GET", path, headers=NON_ADMIN)[0], 403)
        self.assertEqual(self.http("GET", path, headers=ADMIN_2)[0], 404)
        self.assertEqual(self.http("GET", path, headers={**ADMIN, "Sec-Fetch-Site": "cross-site"})[0], 403)
        code, headers, head_body = self.http("HEAD", path)
        self.assertEqual((code, head_body), (200, b""))
        self.assertGreater(int(headers["Content-Length"]), 0)
        copies = []
        for _ in range(web.DOWNLOAD_READS):
            code, _, bundle = self.http("GET", path)
            self.assertEqual(code, 200)
            copies.append(bundle)
        self.assertEqual(len(set(copies)), 1)
        self.assertEqual(self.http("GET", path)[0], 404)

    def test_secure_bundle_page_keeps_script_scoped_and_secrets_out_of_markup(self):
        csrf = self.initialize()
        result = self.issue(csrf)
        path = self.download_path(result)
        _, headers, page = result
        self.assertIn("script-src 'sha256-" + web.P12_SCRIPT_HASH + "'", headers["Content-Security-Policy"])
        self.assertIn("connect-src 'self'", headers["Content-Security-Policy"])
        self.assertIn(b'Prepare secure download', page)
        self.assertIn(b'Browser download fallback', page)
        _, headers, payload = self.http("GET", path)
        self.assertNotIn("script-src", headers["Content-Security-Policy"])
        self.assertEqual(headers["Content-Type"], "application/x-pkcs12")
        self.assertTrue(payload)
        _, headers, _ = self.http("GET", "/")
        self.assertNotIn("script-src", headers["Content-Security-Policy"])
        self.assertNotIn("connect-src", headers["Content-Security-Policy"])

    def test_handoff_quota_applies_before_issuance_and_expires(self):
        csrf = self.initialize()
        with patch("client_certificates_ha.web.monotonic", return_value=1000):
            paths = [self.download_path(self.issue(csrf)) for _ in range(web.DOWNLOAD_PER_USER)]
            self.assertEqual(self.issue(csrf)[0], 429)
            self.assertEqual(len(self.store.status()["devices"]), web.DOWNLOAD_PER_USER)
            self.assertEqual(self.http("GET", paths[0])[0], 200)
        with patch("client_certificates_ha.web.monotonic", return_value=1000 + web.DOWNLOAD_TTL + 1):
            self.assertEqual(self.http("GET", paths[0])[0], 404)
            self.assertEqual(self.issue(csrf)[0], 200)

    def test_delete_confirmation_password_and_inventory_only(self):
        csrf = self.initialize()
        bundle = self.store.issue(LABEL, CA_PASSWORD, BUNDLE_PASSWORD, days=7)
        _, cert, authorities = pkcs12.load_key_and_certificates(bundle, BUNDLE_PASSWORD.encode())
        serial = format(cert.serial_number, "X")
        action = f"/delete/{serial}"
        self.assertEqual(self.http("GET", action, headers=NON_ADMIN)[0], 403)
        code, _, confirmation = self.http("GET", action)
        self.assertEqual(code, 200)
        self.assertIn(b"is not revoked", confirmation)
        self.assertIn(b"Sample tablet &lt;img&gt;", confirmation)
        fields = {"csrf": csrf, "serial": serial, "ca_password": CA_PASSWORD, "confirm": "yes"}
        self.assertEqual(self.form("/delete", {**fields, "csrf": "0" * 64})[0], 403)
        self.assertEqual(self.form("/delete", {**fields, "confirm": "no"})[0], 400)
        self.assertEqual(self.form("/delete", {**fields, "ca_password": "Synthetic wrong phrase"})[0], 400)
        self.assertEqual(len(self.store.status()["devices"]), 1)
        code, headers, _ = self.form("/delete", fields)
        self.assertEqual(code, 303)
        self.assertEqual(headers.get("Location"), "./")
        self.assertEqual(self.store.status()["devices"], [])
        self.assertEqual(self.http("GET", action)[0], 404)
        cert.verify_directly_issued_by(authorities[0])

    def test_opt_in_retained_bundle_redownload_is_identical(self):
        csrf = self.initialize()
        path = self.download_path(self.issue(csrf, retain=True))
        original = self.http("GET", path)[2]
        device = self.store.status()["devices"][0]
        self.assertTrue(device["retained"])
        route = f"/download-again/{device['serial']}"
        code, _, page = self.http("GET", route)
        self.assertEqual(code, 200)
        self.assertIn(b"original bundle passphrase", page)
        fields = {"csrf": csrf, "serial": device["serial"], "ca_password": CA_PASSWORD}
        self.assertEqual(self.form("/download-again", fields, admin=ADMIN_2)[0], 403)
        self.assertEqual(self.form("/download-again", {**fields, "ca_password": "Synthetic wrong phrase"})[0], 400)
        next_path = self.download_path(self.form("/download-again", fields), post_path="download-again")
        self.assertNotEqual(path, next_path)
        self.assertEqual(self.http("GET", next_path)[2], original)
        self.assertEqual(len(self.store.status()["devices"]), 1)
        self.assertEqual(self.form("/delete", {**fields, "confirm": "yes"})[0], 200)
        self.assertEqual(self.http("GET", route)[0], 409)
        self.assertEqual(self.http("GET", next_path)[0], 404)
        self.assertTrue(self.store.status()["devices"][0]["removal_pending"])

    def test_ingress_audit_records_operations_without_raw_context(self):
        csrf = self.initialize()
        data = {"csrf": csrf, "label": LABEL, "ca_password": CA_PASSWORD,
                "bundle_password": BUNDLE_PASSWORD, "confirm": BUNDLE_PASSWORD, "days": 7}
        with self.assertLogs("client_certificates_ha.audit", level="INFO") as captured:
            self.assertEqual(self.form("/issue", data, admin=ADMIN_2)[0], 403)
            route = self.download_path(self.form("/issue", data))
            self.assertEqual(self.http("GET", route)[0], 200)
            deadline = monotonic() + 2
            while not any("fetch_download" in line for line in captured.output) and monotonic() < deadline:
                sleep(0.01)
        logs = "\n".join(captured.output)
        for term in ("issue", "denied", "success", "fetch_download"):
            self.assertIn(term, logs)
        for private in (LABEL, CA_PASSWORD, BUNDLE_PASSWORD, ADMIN["X-Remote-User-Id"], csrf, route, route.split("/")[-1]):
            self.assertNotIn(private, logs)

    def test_59_day_issuance_notifies_worker_and_appears_in_same_day_check(self):
        from datetime import datetime, UTC
        changed = []
        self.server.inventory_changed = lambda: changed.append(True)
        csrf = self.initialize()
        data = {"csrf": csrf, "label": LABEL, "ca_password": CA_PASSWORD,
                "bundle_password": BUNDLE_PASSWORD, "confirm": BUNDLE_PASSWORD, "days": 59}
        self.assertEqual(self.form("/issue", data)[0], 200)
        self.assertEqual(changed, [True])
        messages = []
        alerts.check_daily(self.store.status(), self.tmp / "daily.json",
                           lambda *notice: messages.append(notice), now=datetime.now(UTC))
        self.assertEqual(len(messages), 1)
        self.assertIn("Critical:", messages[0][1])

    def test_rename_then_rotate_keeps_the_old_record_until_confirmed(self):
        csrf = self.initialize()
        first_path = self.download_path(self.issue(csrf, retain=True))
        first_bundle = self.http("GET", first_path)[2]
        first_key, first_cert, _ = pkcs12.load_key_and_certificates(first_bundle, BUNDLE_PASSWORD.encode())
        serial = format(first_cert.serial_number, "X")
        rename_get = self.http("GET", "/rename/" + serial)
        self.assertEqual(rename_get[0], 200)
        self.assertIn(b'display name only', rename_get[2])
        self.assertIn(b'Sample tablet &lt;img&gt;', rename_get[2])
        self.assertEqual(self.http("GET", "/rotate/" + serial, headers=NON_ADMIN)[0], 403)
        label = 'New tablet <tag>'
        fields = {"csrf": csrf, "serial": serial, "ca_password": CA_PASSWORD, "label": label}
        self.assertEqual(self.form("/rename", fields, admin=ADMIN_2)[0], 403)
        self.assertEqual(self.form("/rename", {**fields, "ca_password": "Wrong sample password"})[0], 400)
        self.assertEqual(self.form("/rename", fields)[0], 303)
        self.assertEqual(self.store.status()["devices"][0]["label"], label)
        rotation_page = self.http("GET", "/rotate/" + serial)[2]
        self.assertIn(b"New tablet &lt;tag&gt;", rotation_page)
        self.assertIn(b"removed after you keep the change", rotation_page)
        fresh_password = "Synthetic replacement phrase"
        data = {"csrf": csrf, "serial": serial, "ca_password": CA_PASSWORD, "bundle_password": fresh_password,
                "confirm": fresh_password, "days": 90, "retain": "yes"}
        self.assertEqual(self.form("/rotate", data, extra={"Sec-Fetch-Site": "cross-site"})[0], 403)
        self.assertEqual(self.form("/rotate", {**data, "label": "forged display name"})[0], 400)
        self.assertEqual(self.form("/rotate", {**data, "serial": "ABCD"})[0], 400)
        self.assertEqual(len(self.store.status()["devices"]), 1)
        rotated_path = self.download_path(self.form("/rotate", data), post_path="rotate")
        self.assertEqual(self.http("GET", rotated_path, headers=ADMIN_2)[0], 404)
        replacement = self.http("GET", rotated_path)[2]
        key, cert, authorities = pkcs12.load_key_and_certificates(replacement, fresh_password.encode())
        self.assertNotEqual(key.public_key().public_numbers(), first_key.public_key().public_numbers())
        self.assertNotEqual(cert.serial_number, first_cert.serial_number)
        self.assertEqual(cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value, label)
        cert.verify_directly_issued_by(authorities[0])
        self.assertEqual(len(self.store.status()["devices"]), 2)
        old = next(r for r in self.store.trust_snapshot(CA_PASSWORD)["devices"] if r["serial"] == serial)
        self.assertTrue(old["removal_pending"])
        self.assertTrue(old["retained"])
        self.assertEqual(old["replacement_serial"], format(cert.serial_number, "X"))

    def test_dedicated_revocation_changes_only_explicitly_staged_trust(self):
        csrf = self.initialize()
        core = FakeCore()
        self.server.link_setup = LinkSetup(core, self.tmp, managed_dir=self.tmp / "managed")
        for _ in range(2):
            self.assertEqual(self.issue(csrf)[0], 200)
        first, second = self.store.trust_snapshot(CA_PASSWORD)["devices"]
        cert_a, cert_b = (x509.load_pem_x509_certificate(x["issuer_ca"].encode()) for x in (first, second))
        self.assertNotEqual(cert_a.subject, cert_b.subject)
        self.assertEqual(self.http("GET", "/trust-setup", headers=NON_ADMIN)[0], 403)
        self.assertIn(b"Submit changes", self.http("GET", "/trust-setup")[2])
        settings = {"csrf": csrf, "ca_password": CA_PASSWORD, "confirm": "yes"}
        self.assertEqual(self.form("/trust-start", {**settings, "phrase": ""}, admin=ADMIN_2)[0], 403)
        self.assertEqual(self.form("/trust-start", {**settings, "ca_password": "Fake incorrect phrase!", "phrase": ""})[0], 409)
        self.assertEqual(self.form("/trust-start", {**settings, "phrase": ""})[0], 200)
        original = Path(core.state["pending"]["ssl_peer_certificate"])
        self.assertIn(first["issuer_ca"].encode(), original.read_bytes())
        self.assertIn(second["issuer_ca"].encode(), original.read_bytes())
        self.assertEqual(self.form("/trust-keep", settings)[0], 409)
        core.boot()
        self.assertIn(b"Keep trust bundle", self.http("GET", "/trust-setup")[2])
        self.assertEqual(self.form("/trust-keep", settings)[0], 200)
        action = {"csrf": csrf, "serial": first["serial"], "ca_password": CA_PASSWORD, "confirm": "yes"}
        self.assertEqual(self.form("/revoke", action, admin=ADMIN_2)[0], 403)
        self.assertEqual(self.form("/revoke", action)[0], 200)
        self.assertEqual(core.state["stable"]["ssl_peer_certificate"], str(original))
        self.assertIsNone(core.state["pending"])
        self.assertEqual(self.form("/trust-start", {**settings, "phrase": ""})[0], 200)
        replacement = Path(core.state["pending"]["ssl_peer_certificate"])
        self.assertNotEqual(replacement, original)
        self.assertNotIn(first["issuer_ca"].encode(), replacement.read_bytes())
        self.assertIn(second["issuer_ca"].encode(), replacement.read_bytes())
        self.assertIn(first["issuer_ca"].encode(), original.read_bytes())
        core.boot()
        self.assertIn(b"Keep trust bundle", self.http("GET", "/trust-setup")[2])
        self.assertEqual(self.form("/trust-keep", settings)[0], 200)
        self.assertEqual(core.state["stable"]["ssl_peer_certificate"], str(replacement))

    def test_submit_confirms_rotation_and_delete_without_erasing_pending_data(self):
        csrf = self.initialize()
        core = FakeCore()
        self.server.link_setup = LinkSetup(core, self.tmp, managed_dir=self.tmp / "managed")
        submit = {"csrf": csrf, "ca_password": CA_PASSWORD, "confirm": "yes"}
        tickets = [self.download_path(self.issue(csrf, retain=True)) for _ in range(2)]
        for ticket in tickets:
            for _ in range(web.DOWNLOAD_READS):
                self.assertEqual(self.http("GET", ticket)[0], 200)
        before = self.store.trust_snapshot(CA_PASSWORD)["devices"]
        first, other = before
        self.assertEqual(self.form("/trust-start", {**submit, "phrase": ""})[0], 200)
        core.boot()
        self.assertEqual(self.form("/trust-keep", submit)[0], 200)
        original = Path(core.state["stable"]["ssl_peer_certificate"])
        self.assertNotIn(self.store.ca_pem(), original.read_bytes())
        fresh_pass = "Synthetic replacement phrase"
        rotate = {**submit, "serial": first["serial"], "days": 21, "bundle_password": fresh_pass,
                  "confirm": fresh_pass, "retain": "yes"}
        result = self.form("/rotate", rotate)
        self.assertEqual(result[0], 200)
        replacement = self.store.status()["devices"][-1]
        self.assertIn(first["issuer_ca"].encode(), original.read_bytes())
        self.assertEqual(self.form("/trust-start", {**submit, "phrase": ""})[0], 200)
        next_path = Path(core.state["pending"]["ssl_peer_certificate"])
        self.assertNotIn(first["issuer_ca"].encode(), next_path.read_bytes())
        self.assertIn(replacement["issuer_ca"].encode(), next_path.read_bytes())
        self.assertEqual(self.form("/trust-keep", submit)[0], 409)
        self.assertEqual(len(self.store.status()["devices"]), 3)
        core.boot()
        self.assertEqual(self.form("/trust-revert", submit)[0], 200)
        core.state["active_config_type"] = "stable"
        core.state["revert_at"] = None
        self.assertEqual(len(self.store.status()["devices"]), 3)
        self.assertEqual(core.state["stable"]["ssl_peer_certificate"], str(original))
        self.assertEqual(self.form("/trust-start", {**submit, "phrase": ""})[0], 200)
        core.boot()
        self.assertEqual(self.form("/trust-keep", submit)[0], 200)
        self.assertEqual({r["serial"] for r in self.store.status()["devices"]},
                         {other["serial"], replacement["serial"]})
        self.assertTrue(next(r for r in self.store.trust_snapshot(CA_PASSWORD)["devices"]
                             if r["serial"] == first["serial"])["archived"])
        with self.assertRaises(ValueError):
            self.store.download(first["serial"], CA_PASSWORD)

        self.assertEqual(self.form("/delete", {**submit, "serial": other["serial"]})[0], 200)
        self.assertEqual(self.form("/trust-start", {**submit, "phrase": ""})[0], 200)
        core.boot()
        self.assertEqual(self.form("/trust-keep", submit)[0], 200)
        self.assertEqual([r["serial"] for r in self.store.status()["devices"]], [replacement["serial"]])
        public_bundle = Path(core.state["stable"]["ssl_peer_certificate"]).read_bytes()
        self.assertIn(replacement["issuer_ca"].encode(), public_bundle)
        self.assertNotIn(other["issuer_ca"].encode(), public_bundle)

    def test_backup_export_and_upload_are_protected(self):
        csrf = self.initialize()
        self.assertEqual(self.form("/backup", {"csrf": "0" * 64})[0], 403)
        self.assertEqual(self.form("/backup", {"csrf": csrf}, admin=NON_ADMIN)[0], 403)
        self.assertEqual(self.issue(csrf)[0], 200)
        path = self.download_path(self.form("/backup", {"csrf": csrf}), post_path="backup")
        code, headers, backup = self.http("GET", path)
        self.assertEqual(code, 200)
        self.assertIn("no-store", headers["Cache-Control"])
        self.assertNotIn(b"PRIVATE KEY", backup)
        self.assertNotIn(CA_PASSWORD.encode(), backup)
        other_store = Store(self.tmp / "restored")
        restore = self.start_server(other_store)
        csrf_restore = self.csrf(server=restore)
        for password, expected in (("Synthetic wrong phrase", 400), (CA_PASSWORD, 303), (CA_PASSWORD, 400)):
            content_type, data = browser_form({"csrf": csrf_restore, "ca_password": password}, backup)
            code, headers, page = self.http("POST", "/restore",
                                            headers={**ADMIN, "Content-Type": content_type},
                                            data=data, server=restore)
            self.assertEqual(code, expected, page)
            self.assertNotIn(password.encode(), page)
        self.assertEqual(self.store.status(), other_store.status())

    def test_malformed_and_oversized_forms_rejected_without_state_change(self):
        csrf = self.csrf()
        for data, expected in (
            (f"csrf={csrf}&csrf={csrf}".encode(), 400),
            (f"csrf={csrf}&ca_password=%FF&confirm=one".encode(), 400),
            (b"x" * (web.FORM_LIMIT + 1), 413),
        ):
            code, _, _ = self.http("POST", "/initialize",
                                   headers={**ADMIN, "Content-Type": "application/x-www-form-urlencoded"}, data=data)
            self.assertEqual(code, expected)
        content_type, data = browser_form({"csrf": csrf, "ca_password": CA_PASSWORD}, b"\x00" * (web.MAX_BACKUP + 1))
        self.assertEqual(self.http("POST", "/restore", headers={**ADMIN, "Content-Type": content_type}, data=data)[0], 413)
        self.assertIsNone(self.store.status()["ca"])


class SupervisorApiTest(unittest.TestCase):
    def test_version_is_separate_from_core_and_fails_closed(self):
        for supervisor, result, expected in (
            ("2026.10.2", "ok", False), ("2026.11.0", "ok", True), ("2026.11.1", "ok", True),
            ("2026.12.0", "ok", True), ("2027.1.1", "ok", True),
            ("2026.12.0.dev0", "ok", False), ("2026.12.0", "error", False), (None, "ok", False),
        ):
            with self.subTest(version=supervisor, result=result), patch("client_certificates_ha.web.http.client.HTTPConnection") as mocked:
                conn = mocked.return_value
                response = conn.getresponse.return_value
                response.status = 200
                response.read.side_effect = io.BytesIO(json.dumps({
                    "result": result, "data": {"supervisor": supervisor, "homeassistant": "2099.1.0"},
                }).encode()).read
                self.assertEqual(web._supported_supervisor("fake-supervisor-token"), expected)
                mocked.assert_called_once_with(web.SUPERVISOR_IP, 80, timeout=3)
                conn.request.assert_called_once_with("GET", "/info", headers={"Authorization": "Bearer fake-supervisor-token"})
                self.assertTrue(conn.close.called)

    def test_alerts_use_fixed_internal_endpoint_without_credentials_in_payload(self):
        with patch("client_certificates_ha.alerts.http.client.HTTPConnection") as mocked:
            conn = mocked.return_value
            conn.getresponse.return_value.status = 200
            alerts.send_notification("synthetic-token-1", "count only")
            method, endpoint = conn.request.call_args.args
            self.assertEqual(method, "POST")
            self.assertEqual(endpoint, "/core/api/services/persistent_notification/create")
            kwargs = conn.request.call_args.kwargs
            self.assertEqual(kwargs["headers"]["Authorization"], "Bearer synthetic-token-1")
            self.assertNotIn(b"synthetic-token-1", kwargs["body"])
            self.assertEqual(json.loads(kwargs["body"])["notification_id"], alerts.NOTIFICATION_ID)
            self.assertTrue(conn.close.called)

            alerts.send_notification("synthetic-token-1", "")
            self.assertEqual(conn.request.call_args.args[1], "/core/api/services/persistent_notification/dismiss")
            conn.getresponse.return_value.status = 302
            with self.assertRaises(OSError):
                alerts.send_notification("synthetic-token-1", "count only")
            self.assertEqual(conn.request.call_count, 3)


class ExpiryTest(unittest.TestCase):
    def test_thresholds_retries_no_private_data_and_restart_dedupe(self):
        now = datetime(2026, 1, 1, tzinfo=UTC)
        expires = (now + timedelta(days=30)).isoformat()
        meta = {"ca": None, "devices": [{"label": "Hidden sample tablet", "serial": "FA9E", "expires": expires}]}
        messages = []
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "alerts"
            alerts.check_expiry(meta, path, messages.append, now=now - timedelta(seconds=1))
            self.assertEqual(messages, [])

            def unavailable(_):
                raise OSError("synthetic failure")

            with self.assertRaises(OSError):
                alerts.check_expiry(meta, path, unavailable, now=now)
            self.assertFalse(path.exists())
            for day in (0, 1, 23, 24, 29, 29, 30):
                alerts.check_expiry(meta, path, messages.append, now=now + timedelta(days=day))
            self.assertEqual(len(messages), 4)
            for summary, band in zip(messages, reversed(alerts.BANDS)):
                self.assertIn(band.capitalize(), summary)
                self.assertNotIn("Hidden sample tablet", summary)
                self.assertNotIn("FA9E", summary)
            self.assertRegex(path.read_text(), r"^[a-f0-9]{64}$")
            alerts.check_expiry({"ca": None, "devices": []}, path, messages.append, now=now)
            self.assertEqual(messages[-1], "")


class TrustConfirmationCopyTests(unittest.TestCase):
    def test_additive_trial_does_not_claim_a_certificate_was_removed(self):
        html = web._trust_html("synthetic-csrf", "trial")
        self.assertIn("Keep trust bundle", html)
        self.assertIn("tested a fresh connection", html)
        self.assertNotIn("migration", html)
        self.assertNotIn("the removed certificate is rejected", html)
