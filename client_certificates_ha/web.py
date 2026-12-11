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
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from email import policy
from email.parser import BytesParser
from html import escape
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import BoundedSemaphore, Event, Lock, Thread, Timer
from time import monotonic
from urllib.parse import parse_qs

from .alerts import run_checks
from .audit import log_action
from .presentation import INSTALL_FIRST_WARNING, PRESENTATION_CSS, dashboard_html
from .link_setup import CoreHTTP, LinkSetup, LinkSetupError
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
EDIT_PATH = re.compile(r"/(rotate|rename|revoke)/([1-9A-F][0-9A-F]{0,39})")
DELETE_PATH = re.compile(r"/delete/([1-9A-F][0-9A-F]{0,39})")
REDOWNLOAD_PATH = re.compile(r"/download-again/([1-9A-F][0-9A-F]{0,39})")
DOWNLOAD_PATH = re.compile(r"/download/([0-9a-f]{48})")
FORCE_PHRASE = "REQUIRE LOCAL CERTIFICATES"
DOWNLOAD_TTL = 120
DOWNLOAD_READS = 4
DOWNLOAD_PER_USER = 2
DOWNLOAD_MAX_PENDING = 8
POST_FIELDS = {
    "/initialize": {"csrf", "ca_password", "confirm"},
    "/issue": {"csrf", "label", "ca_password", "bundle_password", "confirm", "days"},
    "/backup": {"csrf"},
    "/rotate": {"csrf", "serial", "ca_password", "bundle_password", "confirm", "days"},
    "/rename": {"csrf", "serial", "label", "ca_password"},
    "/revoke": {"csrf", "serial", "ca_password", "confirm"},
    "/trust-start": {"csrf", "ca_password", "confirm", "phrase"},
    "/trust-keep": {"csrf", "ca_password", "confirm"},
    "/trust-revert": {"csrf", "ca_password", "confirm"},
    "/restore": {"csrf", "ca_password", "backup"},
    "/delete": {"csrf", "ca_password", "serial", "confirm"},
    "/download-again": {"csrf", "ca_password", "serial"},
    "/link-start": {"csrf", "confirm"},
    "/link-force": {"csrf", "confirm", "phrase"},
    "/link-keep": {"csrf", "confirm"},
    "/link-revert": {"csrf", "confirm"},
}
TRUST_MUTATIONS = frozenset({"/initialize", "/issue", "/rotate", "/rename", "/restore", "/delete", "/revoke",
                             "/trust-start", "/trust-keep", "/trust-revert", "/download-again",
                             "/link-start", "/link-force", "/link-keep", "/link-revert"})
FORM_ERRORS = {
    "/link-start": "Could not start the Link trial.",
    "/link-force": "Could not start the local HTTPS and Link trial.",
    "/link-keep": "Could not confirm the Link trial.",
    "/link-revert": "Could not revert the Link trial.",
    "/initialize": "Couldn't create the CA. Check the passphrase or whether a CA already exists.",
    "/issue": "Couldn't issue the client certificate. Check the CA passphrase, device label, and requested validity.",
    "/rotate": "Could not rotate the certificate. Check the record, passphrase and validity.",
    "/rename": "Could not rename the record. Check the record, name and CA passphrase.",
    "/revoke": "Could not prepare revocation. Check the record and CA passphrase.",
    "/trust-start": "Could not stage managed trust. Check the CA passphrase and the certificate inventory.",
    "/trust-keep": "Could not confirm managed trust. Check the CA passphrase and the trial status.",
    "/trust-revert": "Could not revert managed trust. Check the CA passphrase and the trial status.",
    "/backup": "Couldn't export an encrypted backup. Check that the CA is initialized.",
    "/restore": "Couldn't restore the backup. Check the file and its CA passphrase. Restore requires an empty store.",
    "/delete": "Couldn't delete the inventory record. Check the CA passphrase and that the record still exists.",
    "/download-again": "Couldn't unlock a saved bundle. Check the CA passphrase and that an encrypted copy was kept.",
}
CSS = PRESENTATION_CSS
CSS_HASH = base64.b64encode(hashlib.sha256(CSS.encode()).digest()).decode()
CSP = (
    "default-src 'none'; base-uri 'none'; object-src 'none'; "
    f"style-src 'sha256-{CSS_HASH}'; frame-ancestors 'self'; form-action 'self'"
)

P12_DOWNLOAD_SCRIPT = r"""(() => {
  const direct = document.getElementById("direct-bundle");
  const prepare = document.getElementById("prepare-bundle");
  const save = document.getElementById("save-bundle");
  const status = document.getElementById("bundle-status");
  let objectUrl;
  let expired = false;
  const discard = () => {
    expired = true;
    if (objectUrl) URL.revokeObjectURL(objectUrl);
    save.removeAttribute("href");
    save.hidden = true;
    prepare.disabled = true;
    status.textContent = "This download expired. Use Download again in the inventory.";
  };
  window.addEventListener("pagehide", discard, {once: true});
  window.setTimeout(discard, 120000);
  prepare.hidden = false;
  prepare.addEventListener("click", async () => {
    prepare.disabled = true;
    status.textContent = "Preparing download…";
    try {
      const url = new URL(direct.getAttribute("href"), window.location.href);
      if (url.origin !== window.location.origin || !/\/download\/[a-f0-9]{48}$/.test(url.pathname)) {
        throw Error();
      }
      const response = await fetch(url, {
        credentials: "same-origin", mode: "same-origin", redirect: "error", cache: "no-store",
        signal: AbortSignal.timeout(12000),
      });
      const type = response.headers.get("Content-Type");
      if (!response.ok || type !== "application/x-pkcs12" || !response.body) throw Error();
      const reader = response.body.getReader();
      const chunks = [];
      let length = 0;
      try {
        while (true) {
          const {done, value} = await reader.read();
          if (done) break;
          length += value.byteLength;
          if (length > 16384) throw Error();
          chunks.push(value);
        }
      } catch (error) {
        await reader.cancel().catch(() => {});
        throw error;
      } finally {
        reader.releaseLock();
      }
      if (expired) return;
      if (!length) throw Error();
      objectUrl = URL.createObjectURL(new Blob(chunks, {type}));
      save.href = objectUrl;
      save.hidden = false;
      prepare.hidden = true;
      status.textContent = "Ready. Tap Save to download the certificate.";
      save.focus();
    } catch (_) {
      if (expired) return;
      status.textContent = "Could not prepare the file. If it has expired, use Download again in the inventory.";
      prepare.disabled = false;
    }
  });
})();"""
P12_SCRIPT_HASH = base64.b64encode(hashlib.sha256(P12_DOWNLOAD_SCRIPT.encode()).digest()).decode()
P12_CSP = CSP + f"; script-src 'sha256-{P12_SCRIPT_HASH}'; connect-src 'self'"


class FormError(ValueError):
    """An explicitly user-facing validation error, never containing input."""


class PayloadTooLarge(FormError):
    pass


class DownloadCapacity(FormError):
    pass


@dataclass
class PendingDownload:
    owner: str
    deadline: float
    timer: Timer
    payload: tuple[bytes, str, str] | None = None
    reads: int = 0


class DownloadHandoffs:
    """Brief nonpersistent handoff for Android WebView's separate native GET."""

    def __init__(self):
        self._lock = Lock()
        self._pending: dict[str, PendingDownload] = {}

    def reserve(self, owner: str) -> str:
        with self._lock:
            for handle, item in list(self._pending.items()):
                if item.deadline <= monotonic():
                    self._remove(handle)
            if (len(self._pending) >= DOWNLOAD_MAX_PENDING
                or sum(item.owner == owner for item in self._pending.values()) >= DOWNLOAD_PER_USER):
                raise DownloadCapacity("Too many pending downloads. Wait for a previous link to expire and try again.")
            handle = secrets.token_hex(24)
            timer = Timer(DOWNLOAD_TTL, self.cancel, args=(handle,))
            timer.daemon = True
            self._pending[handle] = PendingDownload(owner, monotonic() + DOWNLOAD_TTL, timer)
            timer.start()
            return handle

    def publish(self, handle: str, body: bytes, media: str, filename: str) -> None:
        with self._lock:
            item = self._pending.get(handle)
            if item is None or item.deadline <= monotonic() or len(body) > MAX_BACKUP:
                raise DownloadCapacity("The file could not be kept for download. Return to the inventory before retrying.")
            item.payload = (body, media, filename)

    def get(self, handle: str, owner: str, *, head_only: bool = False) -> tuple[bytes, str, str] | None:
        with self._lock:
            item = self._pending.get(handle)
            if item is None or item.owner != owner or item.payload is None:
                return None
            if item.deadline <= monotonic():
                self._remove(handle)
                return None
            if not head_only:
                item.reads += 1
                if item.reads >= DOWNLOAD_READS:
                    self._remove(handle)
            return item.payload

    def _remove(self, handle: str) -> None:
        if item := self._pending.pop(handle, None):
            item.timer.cancel()

    def cancel(self, handle: str) -> None:
        with self._lock:
            self._remove(handle)

    def purge_certificate_handoffs(self) -> None:
        # Invalidate certificate tickets without touching independent CA exports.
        with self._lock:
            for handle, item in list(self._pending.items()):
                if item.payload is not None and item.payload[1] == "application/x-pkcs12":
                    self._remove(handle)

    def close(self) -> None:
        with self._lock:
            for handle in list(self._pending):
                self._remove(handle)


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
        daily_expiry_alerts: bool = True,
        inventory_changed: Callable[[], None] = lambda: None,
        trusted_peer: str = SUPERVISOR_IP,
        link_setup: LinkSetup | None = None,
    ):
        self.store = store
        self.notifications = notifications
        self.daily_expiry_alerts = daily_expiry_alerts
        self.inventory_changed = inventory_changed
        self.link_setup = link_setup
        self.supported_supervisor = supported_supervisor
        # Constructor parameter allows loopback integration tests only. The
        # production launcher fixes the trusted peer to the Supervisor IP.
        self.trusted_peer = trusted_peer
        self.trust_lock = Lock()
        self.csrf_key = secrets.token_bytes(32)
        self._workers = BoundedSemaphore(8)
        self.downloads = DownloadHandoffs()
        super().__init__(address, IngressHandler)

    def server_close(self):
        self.downloads.close()
        super().server_close()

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

    def _audit_response(self, code: int, *, transfer_complete: bool = True) -> None:
        method = getattr(self, "command", None)
        path = getattr(self, "path", "")
        if method not in {"GET", "POST"}:
            return
        actor = getattr(self, "_audit_actor", None)
        target = getattr(self, "_audit_serial", None)
        action = "unknown"
        if method == "POST" and path in POST_FIELDS:
            action = path.lstrip("/").replace("-", "_")
        elif method == "GET":
            if path == "/":
                action = "view_inventory"
            elif path == "/link-setup":
                action = "view_link_setup"
            elif path == "/trust-setup":
                action = "view_trust_setup"
            elif path == "/ca.pem":
                action = "export_public_ca"
            elif (match := EDIT_PATH.fullmatch(path)) is not None:
                action, target = "view_" + match[1], match[2]
            elif (match := DELETE_PATH.fullmatch(path)) is not None:
                action, target = "view_delete", match[1]
            elif (match := REDOWNLOAD_PATH.fullmatch(path)) is not None:
                action, target = "view_saved_bundle", match[1]
            elif DOWNLOAD_PATH.fullmatch(path):
                action = "fetch_download"
        if not transfer_complete and method == "GET" and code < 400:
            log_action(action, "error", actor=actor, target=target if actor else None)
            return
        if 200 <= code < 400:
            outcome = "success"
        elif code in (401, 403):
            outcome = "denied"
        elif code == 404:
            outcome = "not_found"
        elif code == 503:
            outcome = "unavailable"
        elif code >= 500:
            outcome = "error"
        else:
            outcome = "rejected"
        log_action(action, outcome, actor=actor, target=target if actor else None, http_status=int(code))

    def _respond(
        self, code: int, body: bytes, *, content_type: str = "text/plain; charset=utf-8",
        filename: str | None = None, location: str | None = None, csp: str = CSP,
    ) -> None:
        self.close_connection = True
        # POST effects have already occurred. Record them even if the client
        # disconnects while receiving the answer. GET delivery is logged after
        # sending it and does not imply Android successfully saved a file.
        if getattr(self, "command", None) == "POST":
            self._audit_response(code)
        try:
            self._write_response(code, body, content_type, filename, location, csp)
        except OSError:
            if getattr(self, "command", None) == "GET":
                self._audit_response(code, transfer_complete=False)
            return
        if getattr(self, "command", None) == "GET":
            self._audit_response(code)

    def _write_response(self, code: int, body: bytes, content_type: str, filename: str | None,
                        location: str | None, csp: str) -> None:
        self.send_response_only(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.send_header("Content-Security-Policy", csp)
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
        self._audit_actor = user_id
        return user_id

    def _dashboard(self, user_id: str, message: str = "", code: int = 200) -> None:
        body = _dashboard_html(self.server.store.status(), self.server.csrf_token(user_id),
                               self.server.notifications, message, daily_alerts=self.server.daily_expiry_alerts)
        self._respond(code, body.encode(), content_type="text/html; charset=utf-8")

    def do_GET(self):
        if (user_id := self._authorize()) is None:
            return
        try:
            if self.path == "/":
                self._dashboard(user_id)
            elif self.path == "/link-setup":
                self._link_page(user_id)
            elif self.path == "/trust-setup":
                self._trust_page(user_id)
            elif self.path == "/ca.pem":
                self._respond(200, self.server.store.ca_pem(), content_type="application/x-pem-file",
                              filename="client-ca.pem")
            elif match := DOWNLOAD_PATH.fullmatch(self.path):
                self._send_download(user_id, match[1])
            elif match := EDIT_PATH.fullmatch(self.path):
                self._edit_form(user_id, match[2], match[1])
            elif match := DELETE_PATH.fullmatch(self.path):
                self._record_form(user_id, match[1], delete=True)
            elif match := REDOWNLOAD_PATH.fullmatch(self.path):
                self._record_form(user_id, match[1], delete=False)
            else:
                self._respond(404, b"Not found.\n")
        except ValueError:
            self._respond(409, b"No certificate is available or certificate data could not be read.\n")
        except OSError:
            LOG.error("Certificate store could not be read")
            self._respond(500, b"Certificate store unavailable.\n")

    def _link_page(self, user_id: str, message: str = "", code: int = 200) -> None:
        setup = self.server.link_setup
        state = "unavailable"
        if not message and setup is not None:
            try:
                pem = self.server.store.ca_pem()
                setup.refresh_trial(user_id)
                state = setup.status(user_id, pem)
            except (LinkSetupError, OSError, ValueError) as exc:
                message = str(exc) if isinstance(exc, LinkSetupError) else "Initialize a CA first, or check that it is available."
        body = _link_html(self.server.csrf_token(user_id), state, message)
        self._respond(code, body.encode(), content_type="text/html; charset=utf-8")

    def _trust_page(self, user_id: str, message: str = "", code: int = 200) -> None:
        state = "unavailable"
        cleanup = False
        if not message and self.server.link_setup is not None:
            try:
                store = self.server.store
                snapshot, legacy = store.status(), store.ca_pem()
                pems = _eligible_issuers(snapshot)
                if not pems:
                    message = "Keep at least one valid dedicated certificate before submitting changes."
                else:
                    keep_legacy = self.server.link_setup.legacy_trust_status(legacy) == "included"
                    state = self.server.link_setup.managed_status(
                        user_id, legacy, pems, keep_legacy=keep_legacy
                    )
                    cleanup = state == "configured" and any(
                        row.get("removal_pending") for row in snapshot["devices"]
                    )
            except (LinkSetupError, ValueError, OSError) as exc:
                message = str(exc) if isinstance(exc, LinkSetupError) else "The trust inventory or Core is unavailable."
        markup = _trust_html(self.server.csrf_token(user_id), state, message, cleanup=cleanup)
        self._respond(code, markup.encode(), content_type="text/html; charset=utf-8")

    def do_HEAD(self):
        if (user_id := self._authorize()) is None:
            return
        if match := DOWNLOAD_PATH.fullmatch(self.path):
            self._send_download(user_id, match[1])
        else:
            self._respond(404, b"Not found.\n")

    def _send_download(self, user_id: str, handle: str) -> None:
        # Native DownloadManager requests may omit fetch metadata. They must
        # still arrive via the same logged-in HA admin, enforced in _authorize.
        fetch_sites = self.headers.get_all("Sec-Fetch-Site") or []
        if fetch_sites and fetch_sites != ["same-origin"]:
            self._respond(403, b"Cross-origin download rejected.\n")
            return
        payload = self.server.downloads.get(handle, user_id, head_only=self.command == "HEAD")
        if payload is None:
            self._respond(404, b"Download unavailable. Return to Client Certificates to request another.\n")
            return
        body, media, filename = payload
        self._respond(200, body, content_type=media, filename=filename)

    def _edit_form(self, user_id: str, serial: str, action: str) -> None:
        row = next((record for record in self.server.store.status()["devices"] if record["serial"] == serial), None)
        if row is None:
            self._respond(404, b"Certificate record not found.\n")
            return
        csrf = self.server.csrf_token(user_id)
        hidden = (
            f'<input type="hidden" name="csrf" value="{csrf}">'
            f'<input type="hidden" name="serial" value="{serial}">'
        )
        label = escape(row["label"], quote=True)
        ca = _password("ca_password", "CA passphrase")
        if row.get("removal_pending") and action in {"rotate", "revoke", "rename"}:
            self._respond(409, b"This certificate is already pending removal.\n")
            return
        if action == "rotate":
            if not row.get("issuer_ca"):
                self._respond(409, b"Shared CA certificates cannot be replaced and revoked individually. Issue a new certificate instead.\n")
                return
            title = "Rotate certificate"
            content = f"""
<section>
<p><strong>{label}</strong></p>
<p>Creates a new certificate with the same name. Download and install it before using Submit changes. Test it during the trial. The old certificate and its saved copy are removed after you keep the change.</p>
<form method="post" action="../rotate">{hidden}
<label>Validity (days)<input name="days" type="number" min="1" max="365" value="365" required></label>
{ca}{_password("bundle_password", "New bundle passphrase", new=True)}
{_password("confirm", "Confirm bundle passphrase", new=True)}
<label><span><input type="checkbox" name="retain" value="yes" checked> Keep an encrypted copy</span></label>
<button type="submit">Create replacement</button></form>
</section>"""
        elif action == "revoke":
            if not row.get("issuer_ca"):
                self._respond(409, b"Shared CA certificates cannot be revoked individually.\n")
                return
            title = "Prepare revocation"
            content = f"""
<section>
<p><strong>{label}</strong></p>
<p>This removes the dedicated issuer from the next trust bundle. The certificate is still trusted until you apply and keep that trial in Home Assistant.</p>
<form method="post" action="../revoke">{hidden}
{ca}<label><span><input type="checkbox" name="confirm" value="yes" required>
I understand I still need to use Submit changes.</span></label>
<button type="submit">Prepare revocation</button></form>
</section>"""
        else:
            title = "Rename certificate"
            content = f"""
<section>
<p>Changes the display name only. The installed certificate and saved bundle stay the same.</p>
<form method="post" action="../rename">{hidden}
<label>Display name<input name="label" maxlength="64" value="{label}" required></label>
{ca}<button type="submit">Save name</button></form>
</section>"""
        body = _page(title, content + '<p><a href="../">Back to certificates</a></p>')
        self._respond(200, body.encode(), content_type="text/html; charset=utf-8")

    def _record_form(self, user_id: str, serial: str, *, delete: bool) -> None:
        record = next((item for item in self.server.store.status()["devices"] if item["serial"] == serial), None)
        if record is None or not (delete or record.get("retained", False)):
            self._respond(404, b"Certificate record not found.\n")
            return
        if record.get("removal_pending"):
            self._respond(409, b"This certificate is already pending removal.\n")
            return
        csrf = self.server.csrf_token(user_id)
        shared_fields = f"""
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="serial" value="{serial}">
{_password('ca_password', 'CA passphrase')}"""
        if delete:
            dedicated = bool(record.get("issuer_ca"))
            info = ("Queues revocation. Use Submit changes to apply it. The record and saved copy are removed after you keep the trial."
                    if dedicated else "Deletes the local record, its saved copy and alerts. A shared-CA certificate is not revoked.")
            button = "Queue deletion" if dedicated else "Delete certificate record"
            html = _page("Delete inventory record", f"""
<p>Delete the local record for <strong>{escape(record['label'])}</strong>, serial <code>{serial}</code>?</p>
<p>{info} Older backups and files already installed on devices are unchanged.</p>
<form method="post" action="../delete">
{shared_fields}
<label><span><input type="checkbox" name="confirm" value="yes" required>
I confirm this action.</span></label>
<button type="submit">{button}</button>
</form><p><a href="../">Cancel and return to inventory</a></p>""")
        else:
            html = _page("Download saved client certificate", f"""
<p><strong>{escape(record['label'])}</strong> · <code>{serial}</code></p>
<p>Unlock with the CA passphrase. Install with the original bundle passphrase.</p>
<form method="post" action="../download-again">
{shared_fields}<button type="submit">Unlock saved bundle</button>
</form><p><a href="../">Cancel and return to inventory</a></p>""")
        self._respond(200, html.encode(), content_type="text/html; charset=utf-8")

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
        expected_fields = POST_FIELDS[path]
        if fields.keys() != expected_fields and (path not in {"/issue", "/rotate"} or fields.keys() != (expected_fields | {"retain"})):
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
            if isinstance(serial := fields.get("serial"), str):
                self._audit_serial = serial
            if self.path in TRUST_MUTATIONS:
                with self.server.trust_lock:
                    self._apply(fields, user_id)
            else:
                self._apply(fields, user_id)
        except LinkSetupError as error:
            if self.path.startswith("/trust-"):
                self._trust_page(user_id, str(error), 409)
            else:
                self._link_page(user_id, str(error), 409)
        except DownloadCapacity as error:
            self._form_error(user_id, str(error), 429)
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

    def _apply(self, fields: dict[str, str | bytes], user_id: str) -> None:
        store = self.server.store
        if self.path in {"/trust-start", "/trust-keep", "/trust-revert"}:
            self._managed_action(fields, user_id)
        elif self.path == "/revoke":
            if fields["confirm"] != "yes":
                raise FormError("Confirm preparation of revocation.")
            store.request_revocation(_text(fields["serial"]), _text(fields["ca_password"]))
            self._trust_page(user_id, "Revocation queued. Use Submit changes to activate it.")
        elif self.path in {"/link-start", "/link-force", "/link-keep", "/link-revert"}:
            if (setup := self.server.link_setup) is None:
                raise LinkSetupError("Link setup is unavailable.")
            if fields["confirm"] != "yes":
                raise LinkSetupError("Confirm the action before continuing.")
            if self.path in {"/link-start", "/link-force"}:
                force = self.path == "/link-force"
                if force and fields["phrase"] != FORCE_PHRASE:
                    raise LinkSetupError(f"To start the Force trial, type {FORCE_PHRASE} exactly.")
                snapshot = store.status()
                now = datetime.now(UTC)
                if not snapshot["ca"] or not any(
                    not row.get("issuer_ca") and datetime.fromisoformat(row["expires"]) > now
                    for row in snapshot["devices"]
                ):
                    raise LinkSetupError("This screen needs a valid shared-CA certificate. Use Submit changes for dedicated certificates.")
                setup.start(user_id, store.ca_pem(), force_local_tls=force)
                self._link_page(user_id, "Trial requested. Core is restarting. Reopen this screen from the local network when Core is ready.")
            else:
                keep = self.path == "/link-keep"
                setup.finish(user_id, keep=keep, pem=store.ca_pem() if keep else None)
                self._link_page(user_id, "Link certificate requirement saved." if keep else
                                "Revert requested. Core is restarting with the previous settings.")
        elif self.path == "/initialize":
            password = _text(fields["ca_password"])
            if password != _text(fields["confirm"]):
                raise FormError("The CA passphrases do not match.")
            store.initialize(password)
            self._respond(303, b"", location="./")
        elif self.path in {"/issue", "/rotate"}:
            bundle_password = _text(fields["bundle_password"])
            if bundle_password != _text(fields["confirm"]):
                raise FormError("The bundle passphrases do not match.")
            raw_days = _text(fields["days"])
            if not re.fullmatch(r"[0-9]{1,3}", raw_days) or not 1 <= int(raw_days) <= 365:
                raise FormError("Validity must be 1–365 days.")
            ca_password = _text(fields["ca_password"])
            if fields.get("retain", "yes") != "yes":
                raise FormError("Invalid encrypted copy option.")
            days = int(raw_days)
            retain = "retain" in fields
            if self.path == "/issue":
                label = _text(fields["label"])
                slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", label).strip("-_")[:40]
                filename = f"{slug or 'client'}-{secrets.token_hex(6)}.p12"
                def produce() -> bytes:
                    return self._issue_bundle(label, ca_password, bundle_password, days, retain)
            else:
                serial = _text(fields["serial"])
                filename = f"client-rotation-{secrets.token_hex(6)}.p12"
                def produce() -> bytes:
                    result = store.rotate(serial, ca_password, bundle_password, days=days, retain=retain,
                                          dedicated=True, replace_existing=True)
                    self.server.inventory_changed()
                    return result
            self._prepare_download(
                user_id, produce, "application/x-pkcs12", filename, "Download client certificate (.p12)",
            )
        elif self.path == "/rename":
            store.rename(_text(fields["serial"]), _text(fields["label"]), _text(fields["ca_password"]))
            self._respond(303, b"", location="./")
        elif self.path == "/backup":
            self._prepare_download(
                user_id, store.export_backup, "application/octet-stream",
                f"client-ca-{secrets.token_hex(6)}.backup", "Download encrypted CA backup",
            )
        elif self.path == "/restore":
            backup = fields["backup"]
            assert isinstance(backup, bytes)
            store.restore_backup(backup, _text(fields["ca_password"]))
            self.server.inventory_changed()
            self._respond(303, b"", location="./")
        elif self.path == "/delete":
            if fields["confirm"] != "yes":
                raise FormError("Confirm that you want to delete the certificate record.")
            serial = _text(fields["serial"])
            old = next((row for row in store.status()["devices"] if row["serial"] == serial), {})
            store.queue_delete(serial, _text(fields["ca_password"]))
            self.server.downloads.purge_certificate_handoffs()
            self.server.inventory_changed()
            if old.get("issuer_ca"):
                self._dashboard(user_id, "Deletion queued. Use Submit changes to apply revocation and remove the record.")
            else:
                self._respond(303, b"", location="./")
        elif self.path == "/download-again":
            serial, password = _text(fields["serial"]), _text(fields["ca_password"])
            self._prepare_download(
                user_id, lambda: store.download(serial, password), "application/x-pkcs12",
                f"client-{secrets.token_hex(6)}.p12", "Download original client certificate (.p12)",
            )

    def _managed_action(self, fields: dict[str, str | bytes], user_id: str) -> None:
        setup = self.server.link_setup
        if setup is None:
            raise LinkSetupError("Core configuration is not available.")
        if fields["confirm"] != "yes":
            raise LinkSetupError("Confirm the action before continuing.")
        store = self.server.store
        password = _text(fields["ca_password"])
        try:
            snapshot = store.trust_snapshot(password)
            legacy = snapshot["legacy_ca_pem"].encode("ascii")
            pems = _eligible_issuers(snapshot)
        except (ValueError, KeyError, TypeError) as exc:
            raise LinkSetupError("Could not authenticate the trust inventory. Check the CA passphrase.") from exc
        keep_legacy = setup.legacy_trust_status(legacy) == "included"
        if self.path == "/trust-revert":
            setup.finish_managed(user_id, legacy, pems, keep=False, keep_legacy=keep_legacy)
            self._trust_page(user_id, "Revert requested. Core will reload the previous trust bundle.")
            return
        if not pems:
            raise LinkSetupError("Keep at least one valid dedicated certificate before submitting changes.")
        eligible = set(pems)
        rows = {row["serial"]: row for row in snapshot["devices"]}
        removals = []
        for row in rows.values():
            if not row.get("removal_pending"):
                continue
            pem = row["issuer_ca"].encode("ascii")
            if pem in eligible:
                raise LinkSetupError("The removal is still in the desired trust bundle. No changes were saved.")
            if replacement := row.get("replacement_serial"):
                replacement_pem = rows.get(replacement, {}).get("issuer_ca", "").encode("ascii")
                if replacement_pem not in eligible:
                    raise LinkSetupError("Install a valid replacement certificate before completing rotation.")
            removals.append(row["serial"])
        if self.path == "/trust-start":
            phrase = fields["phrase"]
            if phrase and phrase != FORCE_PHRASE:
                raise LinkSetupError("For direct Core HTTPS, type the confirmation phrase exactly.")
            if setup.confirmed_managed_bundle(legacy, pems, keep_legacy=keep_legacy) is None:
                setup.start_managed(user_id, legacy, pems, keep_legacy=keep_legacy,
                                    force_local_tls=bool(phrase), preserve_existing_legacy=True)
                self._trust_page(user_id, "Trial requested. After Core restarts, test a fresh connection before keeping the change.")
                return
        else:
            setup.finish_managed(user_id, legacy, pems, keep=True, keep_legacy=keep_legacy)
        if removals:
            if setup.confirmed_managed_bundle(legacy, pems, keep_legacy=keep_legacy) is None:
                raise LinkSetupError("Core has not confirmed the exact trust bundle. The records were not removed. Refresh to retry.")
            try:
                store.finalize_removals(removals, password)
            except (ValueError, OSError):
                raise LinkSetupError("Trust was saved, but the record cleanup did not finish. Use Submit changes to retry.") from None
            self.server.downloads.purge_certificate_handoffs()
            self.server.inventory_changed()
        self._trust_page(user_id, "Trust bundle kept. Any confirmed removals have been applied.")

    def _issue_bundle(self, label: str, ca_password: str, bundle_password: str, days: int, retain: bool) -> bytes:
        result = self.server.store.issue(label, ca_password, bundle_password, days=days, retain=retain, dedicated=True)
        self.server.inventory_changed()
        return result

    def _prepare_download(self, user_id: str, produce: Callable[[], bytes], media: str, filename: str,
                          label: str) -> None:
        # Check capacity before issuing: if full, don't mint a certificate the
        # caller could never recover. Authenticated read attempts are bounded
        # rather than one-time to accommodate WebView then DownloadManager.
        queue = self.server.downloads
        handle = queue.reserve(user_id)
        try:
            queue.publish(handle, produce(), media, filename)
        except BaseException:
            queue.cancel(handle)
            raise
        inline_bundle = media == "application/x-pkcs12"
        if inline_bundle:
            actions = f"""
<p><button type="button" id="prepare-bundle" hidden>Prepare secure download</button></p>
<p><a id="save-bundle" download="{escape(filename, quote=True)}" hidden>Save client certificate (.p12)</a></p>
<p id="bundle-status" role="status"></p>
<details><summary>Browser download fallback</summary>
<p><a id="direct-bundle" href="download/{handle}">{escape(label)}</a></p>
<p>Use the fallback in a regular browser signed into Home Assistant, not Companion when client certificates are required.</p>
</details>"""
        else:
            actions = f'<p><a href="download/{handle}">{escape(label)}</a></p>'
        setup_hint = (
            '<p>The dedicated certificate is not trusted until you apply its issuer '
            'under <a href="trust-setup">Submit changes</a>.</p>'
            if self.path in {"/issue", "/rotate"} else ""
        )
        html = _page("Download ready", f"""
{actions}
{setup_hint}
<p>The download is held in memory for up to two minutes. It requires the same signed-in Home Assistant administrator.
Keep this page open until the file is saved.</p>
<p><a href="./">Return to certificate inventory</a></p>""",
                     script=P12_DOWNLOAD_SCRIPT if inline_bundle else "")
        self._respond(200, html.encode(), content_type="text/html; charset=utf-8",
                      csp=P12_CSP if inline_bundle else CSP)


def _eligible_issuers(snapshot: dict) -> list[bytes]:
    """Select only currently valid, non-revoked dedicated issuers."""
    now = datetime.now(UTC)
    return [
        row["issuer_ca"].encode("ascii") for row in snapshot["devices"]
        if row.get("issuer_ca") and not row.get("revocation_requested")
        and datetime.fromisoformat(row["expires"]) > now
    ]


def _trust_html(csrf: str, state: str, message: str = "", *, cleanup: bool = False) -> str:
    fields = (f'<input type="hidden" name="csrf" value="{escape(csrf, quote=True)}">'
              + _password("ca_password", "CA passphrase"))
    notice = f'<p class="status" role="alert">{escape(message)}</p>' if message else ""
    descriptions = {
        "configured": "No unapplied trust changes.",
        "starting": "Core is restarting. Reopen this screen when it is ready.",
        "trial": "Test fresh connections now, including with the replacement if you rotated a certificate.",
        "busy": "Another Core trial is pending. Wait for it to finish.",
        "stale": "The inventory changed during the trial. Revert before submitting again.",
        "existing": "The existing Core trust file is not managed by this app. It was not changed.",
        "missing": "The existing trust file cannot be verified.",
        "recovery": "Core is not using its stable HTTP settings.",
        "invalid": "Keep at least one valid dedicated certificate.",
        "failed": "The last trial rolled back. Check access before retrying.",
    }
    description = descriptions.get(state, "")
    startable = state in {"ready", "update", "failed", "local_tls", "force_retry"} or cleanup
    form = ""
    if startable:
        confirm = ("I installed a valid client certificate on at least one device I can use as an administrator "
                   "and verified an independent way to recover access.")
        extra = '<input type="hidden" name="phrase" value="">'
        if state in {"local_tls", "force_retry"}:
            description = "This will require a client certificate on local Core HTTPS too."
            extra = (f'<label>Type <code>{FORCE_PHRASE}</code> '
                     '<input name="phrase" required maxlength="26" autocomplete="off"></label>')
        if cleanup:
            description = "Trust is already confirmed. Submit to finish removing the queued records."
            confirm = "I verified the expected connections and want to finish removing the records."
        form = f"""<form method="post" action="trust-start">{fields}{extra}
<label><span><input type="checkbox" name="confirm" value="yes" required> {confirm}</span></label>
<button type="submit">Submit changes</button></form>"""
    if state == "trial":
        form = f"""<form method="post" action="trust-keep">{fields}
<label><span><input type="checkbox" name="confirm" value="yes" required>
I tested a fresh connection with the expected certificate and verified that clients which should be denied are rejected.</span></label>
<button type="submit">Keep trust bundle</button></form>"""
    if state in {"trial", "stale"}:
        form += f"""<form method="post" action="trust-revert">{fields}
<label><span><input type="checkbox" name="confirm" value="yes" required> Restore previous trust.</span></label>
<button type="submit">Revert trial</button></form>"""
    warning = INSTALL_FIRST_WARNING if startable and not cleanup else ""
    return _page("Submit changes", f"""{notice}{warning}
<p>Core restarts to test the changes.
If the result isn't kept, Core rolls back after about five minutes.</p>
<p>{description}</p>{form}
<p><a href="trust-setup">Refresh status</a> · <a href="./">Back to certificates</a></p>""")


def _link_html(csrf: str, state: str, message: str = "") -> str:
    def form(action: str, checkbox: str, button: str, extra: str = "") -> str:
        return (
            f'<form method="post" action="{action}"><input type="hidden" name="csrf" '
            f'value="{escape(csrf, quote=True)}"><label><span><input type="checkbox" '
            f'name="confirm" value="yes" required> {checkbox}</span></label>'
            f'{extra}<button type="submit">{button}</button></form>'
        )

    force_form = (
        "<p><strong>Force affects local HTTPS as well as Link.</strong> Local browsers, apps, and proxies "
        "that connect directly to Core HTTPS may stop working without a client certificate. "
        "Check any integrations and proxies that must stay connected. Do not change or disable your server TLS.</p>"
        "<p>Prepare a local admin browser with an installed certificate and a recovery path independent of "
        "Core HTTPS (for example, a working host console). Then test both routes before keeping the change.</p>"
        + form("link-force", "My local admin browser has a client certificate and my recovery path works.",
               "Force: start local HTTPS and Link trial",
               f'<label>Type <code>{FORCE_PHRASE}</code> to proceed '
               '<input name="phrase" required maxlength="26" autocomplete="off" spellcheck="false"></label>')
    )
    notice = f'<p class="status" role="alert">{escape(message)}</p>' if message else ""
    instructions = {
        "ready": "<p>This copies only the app’s public CA into the shared SSL folder and restarts Core for a trial. "
                 "No server certificate or Cloudflare setting changes.</p>" + form(
                     "link-start", "I have installed a device certificate and verified a separate local admin session.",
                     "Start Link enforcement trial"),
        "trial": "<p>Before keeping this setting, verify local admin access, then test a fresh Companion session "
                 "and a sensor update on cellular. Using the same Link address, confirm that a separate device "
                 "without a certificate cannot reach the login page.</p>" + form(
                     "link-keep", "Local access works, the certified client works, and the no-certificate client was rejected.",
                     "Keep certificate enforcement") + "<hr>" + form(
                     "link-revert", "Restore the previous HTTP configuration and restart Core.", "Revert trial now"),
        "starting": "<p>Core is restarting. Refresh when local Home Assistant is back.</p>",
        "busy": "<p>A pending HTTP change was not started by this session. The app will not change or confirm it.</p>",
        "failed": "<p>A previous HTTP trial failed or rolled back. If it was the same app trial, you may "
                  "retry after checking your device certificate and local access.</p>" + form(
                      "link-start", "I checked the certificate and can reach Home Assistant locally.",
                      "Retry Link enforcement trial"),
        "existing": "<p>Home Assistant already trusts a different CA. The app will not replace it.</p>",
        "local_tls": force_form,
        "force_retry": "<p>The previous trial failed or rolled back. Fix the cause before retrying.</p>" + force_form,
        "missing": "<p>Core is configured to use the app’s CA file, but the public file could not be found or read.</p>",
        "configured": "<p>The app’s CA is configured to be required by Link. This does not show whether your "
                      "Link tunnel or any particular device has authenticated.</p>",
    }
    warning = INSTALL_FIRST_WARNING if state in {"ready", "failed", "local_tls", "force_retry"} else ""
    return _page("Link certificate setup", f"""{notice}{warning}
<section>
<p>Enable remote access in Home Assistant Link before testing. Open this screen through a separate
local admin session before applying changes. The Link restart may disconnect remote clients.</p>
<p>Core rolls back an unconfirmed HTTP trial after about five minutes. Do not confirm it until you test both
allowed and blocked connections. The normal Home Assistant login is still required.</p>
{instructions.get(state, "")}
<p><a href="link-setup">Refresh Link setup status</a> · <a href="./">Back to certificates</a></p>
</section>""")


def _dashboard_html(snapshot: dict, csrf: str, notifications: bool, message: str, *, daily_alerts: bool = True) -> str:
    return _page("Client Certificates", dashboard_html(snapshot, csrf, notifications, message, daily_alerts=daily_alerts))


def _page(title: str, content: str, *, script: str = "") -> str:
    title = escape(title)
    script_element = f"<script>{script}</script>" if script else ""
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title><style>{CSS}</style></head>
<body><main><h1>{title}</h1>
{content}</main>{script_element}</body></html>"""


def _notification_options(options_path: Path) -> tuple[bool, bool]:
    try:
        with options_path.open(encoding="utf-8") as file:
            settings = json.load(file)
        if isinstance(settings, dict):
            return settings.get("notifications") is True, settings.get("daily_expiry_alerts", True) is True
    except FileNotFoundError:
        pass
    except (OSError, ValueError):
        LOG.warning("Could not load notification options; using defaults")
    return False, True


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
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    os.umask(0o077)
    data = Path("/data")
    store = Store(data / "pki")
    enable_notifications, daily_enabled = _notification_options(data / "options.json")
    token = os.environ.get("SUPERVISOR_TOKEN", "")
    if not token:
        raise SystemExit("The Supervisor token is required to confirm secure Ingress support")
    stop = Event()
    changed = Event()
    expiry_state = data / "expiry-alert-state.json"
    with IngressServer(("0.0.0.0", 8099), store, notifications=enable_notifications,
                       daily_expiry_alerts=daily_enabled, inventory_changed=changed.set,
                       supported_supervisor=lambda: _supported_supervisor(token),
                       link_setup=LinkSetup(CoreHTTP(token), Path("/ssl"), managed_dir=data / "link-trust")) as server:
        if enable_notifications or daily_enabled or (data / "expiry-daily-state.json").exists():
            Thread(
                target=run_checks,
                args=(store.status, expiry_state, token, stop),
                kwargs={"changed": changed, "summary": enable_notifications, "daily": daily_enabled},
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
            changed.set()


if __name__ == "__main__":
    main()
