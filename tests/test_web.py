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
from unittest.mock import patch
from urllib.parse import urlencode, urljoin

from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs12

from client_certificates_ha import alerts, web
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

    def issue(self, csrf):
        return self.form("/issue", {
            "csrf": csrf, "label": LABEL, "ca_password": CA_PASSWORD,
            "bundle_password": BUNDLE_PASSWORD, "confirm": BUNDLE_PASSWORD, "days": 7,
        })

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

    def test_initialize_issue_and_renew_over_http(self):
        csrf = self.initialize()
        _, _, page = self.http("GET", "/")
        link = re.search(rb'href="([^"]*ca.pem)"', page)[1].decode()
        self.assertEqual(urljoin(INGRESS_ROOT, link), INGRESS_ROOT + "ca.pem")
        self.assertIn(b'action="issue"', page)
        self.assertIn(b'action="backup"', page)
        code, headers, pem = self.http("GET", "/ca.pem")
        self.assertEqual(code, 200)
        self.assertIn("attachment", headers["Content-Disposition"])
        ca = x509.load_pem_x509_certificate(pem)

        serials = []
        for _ in range(2):
            code, headers, bundle = self.issue(csrf)
            self.assertEqual(code, 200)
            self.assertIn("no-store", headers["Cache-Control"])
            self.assertEqual(headers["Content-Type"], "application/x-pkcs12")
            self.assertRegex(headers["Content-Disposition"], r'attachment; filename="[A-Za-z0-9_-]+-certificate\.p12"')
            _, leaf, _ = pkcs12.load_key_and_certificates(bundle, BUNDLE_PASSWORD.encode())
            leaf.verify_directly_issued_by(ca)
            serials.append(leaf.serial_number)

        self.assertNotEqual(serials[0], serials[1])
        _, _, page = self.http("GET", "/")
        self.assertNotIn(LABEL.encode(), page)
        self.assertEqual(page.count(b"Sample tablet &lt;img&gt;"), 2)
        self.assertIn(b"Earlier issuance", page)
        self.assertIn(b"Latest issued", page)
        self.assertNotIn(CA_PASSWORD.encode(), page)
        self.assertNotIn(BUNDLE_PASSWORD.encode(), page)

    def test_backup_export_and_upload_are_protected(self):
        csrf = self.initialize()
        self.assertEqual(self.form("/backup", {"csrf": "0" * 64})[0], 403)
        self.assertEqual(self.form("/backup", {"csrf": csrf}, admin=NON_ADMIN)[0], 403)
        self.assertEqual(self.issue(csrf)[0], 200)
        code, headers, backup = self.form("/backup", {"csrf": csrf})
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
