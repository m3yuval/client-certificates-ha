"""Admin-only Home Assistant Ingress UI for the local certificate store."""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import logging
import os
import re
import secrets
from datetime import UTC, datetime
from collections.abc import Callable
from email import policy
from email.parser import BytesParser
from html import escape
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import BoundedSemaphore, Event, Thread
from urllib.parse import parse_qs

from .alerts import expiry_band, run_checks
from .pki import MAX_BACKUP, Store

SUPERVISOR_IP = "172.30.32.2"
MIN_SUPERVISOR = (2026, 11, 0)
MIN_SUPERVISOR_TEXT = ".".join(map(str, MIN_SUPERVISOR))
FORM_LIMIT = 8192
MULTIPART_LIMIT = MAX_BACKUP + FORM_LIMIT
LOG = logging.getLogger(__name__)
ADMIN_GROUP = "system-admin"
USER_ID = re.compile(r"[0-9a-f]{32}")
DECIMAL = re.compile(r"[0-9]{1,10}")
POST_FIELDS = {
    "/initialize": {"csrf", "ca_password", "confirm"},
    "/issue": {"csrf", "label", "ca_password", "bundle_password", "confirm", "days"},
    "/backup": {"csrf"},
    "/restore": {"csrf", "ca_password", "backup"},
}
FORM_ERRORS = {
    "/initialize": "Couldn't create the CA. Check the passphrase or whether a CA already exists.",
    "/issue": "Couldn't issue the client certificate. Check the CA passphrase, device label, and requested validity.",
    "/backup": "Couldn't export an encrypted backup. Check that the CA is initialized.",
    "/restore": "Couldn't restore the backup. Check the file and its CA passphrase. Restore requires an empty store.",
}
CSS = """
:root{color-scheme:light dark;font:16px system-ui,sans-serif}
body{max-width:58rem;margin:2rem auto;padding:0 1rem}
section{border:1px solid #777;border-radius:.5rem;padding:1rem;margin:1rem 0}
form{display:grid;gap:.7rem;max-width:32rem}
label{display:grid;gap:.25rem}
input,button{font:inherit;padding:.4rem}
button{justify-self:start}
table{width:100%;border-collapse:collapse;text-align:left}
th,td{padding:.5rem;border-bottom:1px solid #777}
td,code{overflow-wrap:anywhere}
.status{background:#805014;color:white;padding:.75rem;border-radius:.3rem}
"""
CSS_HASH = base64.b64encode(hashlib.sha256(CSS.encode()).digest()).decode()
CSP = (
    "default-src 'none'; base-uri 'none'; object-src 'none'; "
    f"style-src 'sha256-{CSS_HASH}'; frame-ancestors 'self'; form-action 'self'"
)


class FormError(ValueError):
    """An explicitly user-facing validation error, never containing input."""


class PayloadTooLarge(FormError):
    pass


def _password(name: str, label: str, *, new: bool = False) -> str:
    options = ' minlength="12" autocomplete="new-password"' if new else ' autocomplete="off"'
    return f'<label>{label}<input name="{name}" type="password" required{options}></label>'


def _text(value: bytes | str) -> str:
    if isinstance(value, str):
        return value
    return value.decode("utf-8", errors="strict")


def _multipart(content_type: str, body: bytes) -> dict[str, bytes]:
    if "\r" in content_type or "\n" in content_type:
        raise FormError("Invalid form format.")
    encoded = ("Content-Type: " + content_type + "\r\nMIME-Version: 1.0\r\n\r\n").encode("ascii")
    parts = BytesParser(policy=policy.default).parsebytes(encoded + body)
    boundary = parts.get_boundary()
    if not parts.is_multipart() or parts.defects or not boundary or len(boundary) > 70:
        raise FormError("Invalid upload format.")
    fields = {}
    for part in parts.iter_parts():
        name = part.get_param("name", header="Content-Disposition")
        if (
            part.defects
            or part.is_multipart()
            or part.get_content_disposition() != "form-data"
            or name not in POST_FIELDS["/restore"]
            or name in fields
            or part.get("Content-Transfer-Encoding", "binary").lower() not in ("binary", "8bit")
        ):
            raise FormError("Invalid upload fields.")
        payload = part.get_payload(decode=True)
        if payload is None or len(payload) > (MAX_BACKUP if name == "backup" else 1024):
            raise PayloadTooLarge("The upload is too large.")
        fields[name] = payload
    return fields


class IngressServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        store: Store,
        *,
        supported_supervisor: Callable[[], bool],
        notifications: bool = False,
        trusted_peer: str = SUPERVISOR_IP,
    ):
        self.store = store
        self.notifications = notifications
        self.supported_supervisor = supported_supervisor
        # Constructor parameter allows loopback integration tests only. The
        # production launcher fixes the trusted peer to the Supervisor IP.
        self.trusted_peer = trusted_peer
        self.csrf_key = secrets.token_bytes(32)
        self._workers = BoundedSemaphore(8)
        super().__init__(address, IngressHandler)

    def process_request(self, request, client_address):
        if not self._workers.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._workers.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._workers.release()

    def handle_error(self, request, client_address):
        LOG.warning("An internal request failed")

    def csrf_token(self, user_id: str) -> str:
        return hmac.new(self.csrf_key, user_id.encode("ascii"), "sha256").hexdigest()


class IngressHandler(BaseHTTPRequestHandler):
    server: IngressServer
    protocol_version = "HTTP/1.0"
    timeout = 10

    def log_message(self, format, *args):
        # No URLs (which could contain ingress IDs), headers, or bodies.
        pass

    def send_error(self, code, message=None, explain=None):
        self._respond(code, b"Request rejected.\n")

    def _respond(
        self, code: int, body: bytes, *, content_type: str = "text/plain; charset=utf-8",
        filename: str | None = None, location: str | None = None,
    ) -> None:
        self.close_connection = True
        self.send_response_only(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Connection", "close")
        if filename is not None:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        if location is not None:
            self.send_header("Location", location)
        self.end_headers()
        if getattr(self, "command", None) != "HEAD":
            self.wfile.write(body)

    def _header(self, name: str) -> str:
        tokens = self.headers.get_all(name, [])
        return tokens[0] if len(tokens) == 1 else ""

    def _admin(self) -> str | None:
        # Supervisor 2026.11.0+ strips incoming X-Remote-User-* identity/group
        # headers and supplies its own effective group memberships. Ignore all
        # forwarded addresses; account role headers only count from its TCP IP.
        if self.client_address[0] != self.server.trusted_peer:
            return None
        user_id = self._header("X-Remote-User-Id")
        group_list = self._header("X-Remote-User-Groups")
        if USER_ID.fullmatch(user_id) and ADMIN_GROUP in {g.strip() for g in group_list.split(",")}:
            return user_id
        return None

    def _authorize(self) -> str | None:
        user_id = self._admin()
        if user_id is None:
            self._respond(HTTPStatus.FORBIDDEN, b"Requires a Home Assistant administrator through supported Ingress.\n")
            return None
        # On older Supervisors, the group header could have been forwarded
        # from the browser without sanitization. Recheck the version before
        # relying on it; do not cache across an in-place Supervisor downgrade.
        if not self.server.supported_supervisor():
            self._respond(HTTPStatus.SERVICE_UNAVAILABLE, f"Requires Home Assistant Supervisor {MIN_SUPERVISOR_TEXT} or newer.\n".encode())
            return None
        return user_id

    def _dashboard(self, user_id: str, message: str = "", code: int = 200) -> None:
        body = _dashboard_html(self.server.store.status(), self.server.csrf_token(user_id),
                               self.server.notifications, message)
        self._respond(code, body.encode(), content_type="text/html; charset=utf-8")

    def do_GET(self):
        if (user_id := self._authorize()) is None:
            return
        try:
            if self.path == "/":
                self._dashboard(user_id)
            elif self.path == "/ca.pem":
                self._respond(200, self.server.store.ca_pem(), content_type="application/x-pem-file",
                              filename="client-ca.pem")
            else:
                self._respond(404, b"Not found.\n")
        except ValueError:
            self._respond(409, b"No certificate is available or certificate data could not be read.\n")
        except OSError:
            LOG.error("Certificate store could not be read")
            self._respond(500, b"Certificate store unavailable.\n")

    def _fields(self, path: str) -> dict[str, str | bytes]:
        header = self._header("Content-Length")
        if self.headers.get_all("Transfer-Encoding") or not DECIMAL.fullmatch(header):
            raise FormError("A bounded form with a valid content length is required.")
        length = int(header)
        limit = MULTIPART_LIMIT if path == "/restore" else FORM_LIMIT
        if length > limit:
            raise PayloadTooLarge("The upload is too large.")
        content_type = self._header("Content-Type")
        kind = content_type.split(";", 1)[0].strip().lower()
        expected = "multipart/form-data" if path == "/restore" else "application/x-www-form-urlencoded"
        if kind != expected:
            raise FormError("Invalid form format.")
        payload = self.rfile.read(length)
        if len(payload) != length:
            raise FormError("Incomplete form.")
        if path == "/restore":
            fields = _multipart(content_type, payload)
        else:
            parsed = parse_qs(payload.decode("ascii"), keep_blank_values=True,
                              strict_parsing=True, errors="strict", max_num_fields=8)
            if any(len(values) != 1 for values in parsed.values()):
                raise FormError("Duplicate field.")
            fields = {key: values[0] for key, values in parsed.items()}
        if fields.keys() != POST_FIELDS[path]:
            raise FormError("Invalid form fields.")
        return fields

    def do_POST(self):
        if (user_id := self._authorize()) is None:
            return
        if self.path not in POST_FIELDS:
            self._respond(404, b"Not found.\n")
            return
        fetch_sites = self.headers.get_all("Sec-Fetch-Site") or []
        if fetch_sites and fetch_sites != ["same-origin"]:
            self._respond(403, b"Cross-origin form submission rejected.\n")
            return
        try:
            fields = self._fields(self.path)
            token = _text(fields["csrf"])
            if not re.fullmatch(r"[a-f0-9]{64}", token) or not hmac.compare_digest(
                token, self.server.csrf_token(user_id)
            ):
                self._respond(403, b"Form expired. Open Client Certificates again and retry.\n")
                return
            self._apply(fields)
        except PayloadTooLarge as error:
            self._form_error(user_id, str(error), 413)
        except FormError as error:
            self._form_error(user_id, str(error), 400)
        except ValueError:
            self._form_error(user_id, FORM_ERRORS[self.path], 400)
        except OSError:
            LOG.error("Certificate request could not be completed")
            self._respond(500, b"Certificate operation failed.\n")

    def _form_error(self, user_id: str, message: str, code: int) -> None:
        try:
            self._dashboard(user_id, message, code)
        except (ValueError, OSError):
            self._respond(code, message.encode())

    def _apply(self, fields: dict[str, str | bytes]) -> None:
        store = self.server.store
        if self.path == "/initialize":
            password = _text(fields["ca_password"])
            if password != _text(fields["confirm"]):
                raise FormError("The CA passphrases do not match.")
            store.initialize(password)
            self._respond(303, b"", location="./")
        elif self.path == "/issue":
            bundle_password = _text(fields["bundle_password"])
            if bundle_password != _text(fields["confirm"]):
                raise FormError("The bundle passphrases do not match.")
            raw_days = _text(fields["days"])
            if not re.fullmatch(r"[0-9]{1,3}", raw_days) or not 1 <= int(raw_days) <= 365:
                raise FormError("Validity must be 1–365 days.")
            label = _text(fields["label"])
            bundle = store.issue(label, _text(fields["ca_password"]), bundle_password, days=int(raw_days))
            slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", label).strip("-_")[:40]
            self._respond(200, bundle, content_type="application/x-pkcs12",
                          filename=f"{slug or 'client'}-certificate.p12")
        elif self.path == "/backup":
            self._respond(200, store.export_backup(), content_type="application/octet-stream",
                          filename="client-ca.backup")
        elif self.path == "/restore":
            backup = fields["backup"]
            assert isinstance(backup, bytes)
            store.restore_backup(backup, _text(fields["ca_password"]))
            self._respond(303, b"", location="./")


def _dashboard_html(snapshot: dict, csrf: str, notifications: bool, message: str) -> str:
    """Render local HTML; every dynamic value other than trusted markup is escaped."""

    hidden = f'<input type="hidden" name="csrf" value="{escape(csrf, quote=True)}">'
    error = f'<p class="status" role="alert">{escape(message)}</p>' if message else ""
    notices = "On (checked hourly)" if notifications else "Off (enable in the app configuration)"
    ca = snapshot["ca"]
    if ca:
        now = datetime.now(UTC)
        rows = ["<tr><td colspan=\"5\">No client certificates yet.</td></tr>"]
        if snapshot["devices"]:
            rows = []
            seen = set()
            for device in reversed(snapshot["devices"]):
                band = expiry_band(device["expires"], now) or "Valid"
                label = device["label"]
                generation = "Earlier issuance" if label in seen else "Latest issued"
                seen.add(label)
                values = (label, device["serial"], device["expires"], band.capitalize(), generation)
                rows.append("<tr>" + "".join(f"<td>{escape(value)}</td>" for value in values) + "</tr>")
        ca_state = escape((expiry_band(ca["expires"], now) or "Valid").capitalize())
        contents = f"""
<section>
<h2>Certificate authority</h2>
<p>Expires: {escape(ca["expires"])} ({ca_state})</p>
<p>SHA-256 fingerprint: <code>{escape(ca["fingerprint"])}</code></p>
<p><a href="ca.pem">Download public CA certificate (PEM)</a></p>
<form method="post" action="backup">{hidden}<button type="submit">Download encrypted CA backup</button></form>
<p>Keep the backup offline and the CA passphrase separately. If you lose that passphrase,
you cannot restore this backup or issue more certificates from this CA.</p>
</section>
<section>
<h2>Client certificates</h2>
<table><thead><tr><th scope="col">Device</th><th scope="col">Serial</th><th scope="col">Expires (UTC)</th>
<th scope="col">Expiry status</th><th scope="col">Issuance</th></tr></thead><tbody>{''.join(rows)}</tbody></table>
<p>The inventory shows issuances, not which certificate is installed or accepted by a verifier.</p>
</section>
<section>
<h2>Issue or renew a client certificate</h2>
<p>Use the same device label to renew. Both issuances remain in the inventory.
Renewal does not revoke the previous certificate, which may remain valid until it expires.
The new private key is available only in this download. Use a different passphrase from the CA.
Refresh this page afterward to update the inventory.</p>
<form method="post" action="issue">
{hidden}
<label>Device label<input name="label" maxlength="64" required></label>
<label>Validity (days)<input name="days" type="number" min="1" max="365" value="365" required></label>
{_password("ca_password", "CA passphrase")}
{_password("bundle_password", "New bundle passphrase", new=True)}
{_password("confirm", "Confirm bundle passphrase", new=True)}
<button type="submit">Issue and download .p12</button>
</form>
</section>"""
    else:
        contents = f"""
<section>
<h2>Create a certificate authority</h2>
<p>Choose a strong, unique CA passphrase, at least 12 characters. Keep it offline;
you will need it to issue certificates or restore an encrypted CA backup.</p>
<form method="post" action="initialize">
{hidden}
{_password("ca_password", "New CA passphrase", new=True)}
{_password("confirm", "Confirm CA passphrase", new=True)}
<button type="submit">Create CA</button>
</form>
</section>
<section>
<h2>Restore from backup</h2>
<p>With no CA configured you can restore an encrypted CA backup and its certificate inventory.</p>
<form method="post" action="restore" enctype="multipart/form-data">
{hidden}
<label>Encrypted backup file<input type="file" name="backup" accept=".backup" required></label>
{_password("ca_password", "Original CA passphrase")}
<button type="submit">Restore CA</button>
</form>
</section>"""
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Client Certificates</title><style>{CSS}</style></head>
<body><main><h1>Client Certificates</h1>
<p>Manage a local certificate authority and client certificates. This app does not configure a verifier or change access policy.</p>
<p>Expiry notifications: {notices}.</p>
{error}{contents}</main></body></html>"""


def _notification_option(options_path: Path) -> bool:
    try:
        with options_path.open(encoding="utf-8") as file:
            settings = json.load(file)
        if isinstance(settings, dict):
            return settings.get("notifications") is True
    except FileNotFoundError:
        return False
    except (OSError, ValueError):
        LOG.warning("Could not load app options; expiry notifications disabled")
    return False


def _supported_supervisor(token: str) -> bool:
    """Check the installed Supervisor, not the separate Core version."""
    if not token:
        return False
    conn = http.client.HTTPConnection(SUPERVISOR_IP, 80, timeout=3)
    try:
        conn.request("GET", "/info", headers={"Authorization": f"Bearer {token}"})
        result = conn.getresponse()
        if result.status != HTTPStatus.OK:
            return False
        limit = 64 * 1024
        payload = result.read(limit + 1)
        if len(payload) > limit:
            return False
        envelope = json.loads(payload)
        if envelope["result"] != "ok":
            return False
        version = envelope["data"]["supervisor"]
        parsed = re.fullmatch(r"(\d{4})\.(\d{1,2})\.(\d{1,3})", version, re.ASCII)
        return bool(parsed and tuple(map(int, parsed.groups())) >= MIN_SUPERVISOR)
    except (OSError, ValueError, TypeError, KeyError, http.client.HTTPException):
        return False
    finally:
        conn.close()


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    os.umask(0o077)
    data = Path("/data")
    store = Store(data / "pki")
    enable_notifications = _notification_option(data / "options.json")
    token = os.environ.get("SUPERVISOR_TOKEN", "")
    if not token:
        raise SystemExit("The Supervisor token is required to confirm secure Ingress support")
    stop = Event()
    with IngressServer(("0.0.0.0", 8099), store, notifications=enable_notifications,
                       supported_supervisor=lambda: _supported_supervisor(token)) as server:
        if enable_notifications:
            Thread(
                target=run_checks,
                args=(store.status, data / "expiry-alert-state.json", token, stop),
                name="certificate-expiry",
                daemon=True,
            ).start()
        try:
            LOG.info("Client Certificates is listening for Home Assistant Ingress")
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            stop.set()


if __name__ == "__main__":
    main()
