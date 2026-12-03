"""Opt-in Link client authentication via the Core HTTP configuration trial."""
from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
from pathlib import Path
from datetime import UTC, datetime
from threading import Lock

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from websockets.exceptions import WebSocketException
from websockets.sync.client import connect

CORE_SOCKET = "ws://supervisor/core/websocket"
CA_PATH = "ssl_peer_certificate"
REQUIRE_REMOTE = "ssl_peer_certificate_remote"
META = frozenset({"created_at", "error", "error_message"})
SAFE_WS_ERROR = "Home Assistant Core did not confirm the request. Refresh after Core is ready; do not repeat a change that is already pending."


class LinkSetupError(Exception):
    """A safe, user-facing message with no credentials or server details."""


def _requires_local_override(config: dict) -> bool:
    return bool((config.get("ssl_certificate") or config.get("ssl_key")) and not config.get(CA_PATH))


def _config(slot: dict) -> dict:
    return {key: value for key, value in slot.items() if key not in META}


class CoreHTTP:
    """Speak only to the Supervisor's fixed internal Core proxy."""
    def __init__(self, token: str):
        self._token = token

    @staticmethod
    def _receive(ws) -> dict:
        msg = json.loads(ws.recv(timeout=4))
        if not isinstance(msg, dict):
            raise LinkSetupError(SAFE_WS_ERROR)
        return msg

    def command(self, kind: str, **fields):
        if kind not in {"http/config", "http/config/configure", "http/config/promote"}:
            raise ValueError("Unsupported Core command")
        try:
            with connect(CORE_SOCKET, proxy=None, open_timeout=4, close_timeout=0.3,
                         ping_interval=None, compression=None, max_size=131072) as ws:
                if self._receive(ws).get("type") != "auth_required":
                    raise LinkSetupError(SAFE_WS_ERROR)
                ws.send(json.dumps({"type": "auth", "access_token": self._token}))
                if self._receive(ws).get("type") != "auth_ok":
                    raise LinkSetupError("Supervisor could not authorize access to Core.")
                ws.send(json.dumps({"id": 1, "type": kind, **fields}))
                reply = self._receive(ws)
                if reply.get("type") != "result" or reply.get("id") != 1:
                    raise LinkSetupError(SAFE_WS_ERROR)
                if reply.get("success") is not True:
                    error = reply.get("error")
                    code = error.get("code") if isinstance(error, dict) else None
                    if code == "unknown_command":
                        raise LinkSetupError("This Core version does not provide HTTP configuration.")
                    if code == "invalid_ssl_peer_certificate":
                        raise LinkSetupError("Core could not read the public CA. Check that the shared SSL folder is available.")
                    raise LinkSetupError("Core rejected the HTTP configuration request. No existing config should be overwritten.")
                return reply.get("result")
        except (OSError, ValueError, WebSocketException):
            raise LinkSetupError(SAFE_WS_ERROR) from None


class LinkSetup:
    def __init__(self, core: CoreHTTP, ssl_dir: Path):
        self._core = core
        self._ssl_dir = ssl_dir
        self._lock = Lock()
        # Per-process binding. If the add-on itself restarts, we do not adopt or
        # promote pending changes we cannot prove we created.
        self._trial = None

    def _state(self) -> dict:
        state = self._core.command("http/config")
        if not isinstance(state, dict) or not isinstance(state.get("stable"), dict) or (
            "pending" not in state or state["pending"] is not None
            and not isinstance(state["pending"], dict)
        ) or not isinstance(state["stable"].get("server_port"), int):
            raise LinkSetupError(SAFE_WS_ERROR)
        return state

    def _target(self, pem: bytes) -> Path:
        return self._ssl_dir / f"client-certificates-ha-{hashlib.sha256(pem).hexdigest()}.pem"

    @staticmethod
    def _check_public_file(target: Path, pem: bytes) -> bool:
        try:
            fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return False
        with os.fdopen(fd, "rb") as existing:
            if not stat.S_ISREG(os.fstat(existing.fileno()).st_mode) or existing.read(len(pem) + 1) != pem:
                raise LinkSetupError("The app’s CA path already contains a different file. It was not overwritten.")
        return True

    def _install(self, target: Path, pem: bytes) -> None:
        try:
            if self._check_public_file(target, pem):
                return
            with tempfile.NamedTemporaryFile(dir=self._ssl_dir, prefix=".client-certificates-ha-") as scratch:
                scratch.write(pem)
                scratch.flush()
                os.fchmod(scratch.fileno(), 0o644)
                os.fsync(scratch.fileno())
                try:
                    os.link(scratch.name, target)
                except FileExistsError:
                    if not self._check_public_file(target, pem):
                        raise
        except OSError:
            raise LinkSetupError("Could not put the public CA in the shared SSL folder. No file was overwritten.") from None

    def _is_our_trial(self, state: dict, owner: str) -> bool:
        if self._trial is None or state["pending"] is None:
            return False
        user, old, desired, created = self._trial
        p = state["pending"]
        return (
            user == owner and _config(state["stable"]) == old
            and _config(p) == desired and p.get("created_at") == created
            and isinstance(created, str) and p.get("error") is None
        )

    def status(self, owner: str, pem: bytes) -> str:
        with self._lock:
            state = self._state()
            if self._is_our_trial(state, owner):
                return "trial" if state.get("active_config_type") == "pending" and state.get("revert_at") else "starting"
            stable = state["stable"]
            target = str(self._target(pem))
            pending = state["pending"]
            if pending is not None:
                desired = {**_config(stable), CA_PATH: target, REQUIRE_REMOTE: True}
                if pending.get("error") is not None and _config(pending) == desired:
                    return "force_retry" if _requires_local_override(stable) else "failed"
                return "busy"
            if stable.get(CA_PATH) not in (None, target):
                return "existing"
            if stable.get(CA_PATH) == str(self._target(pem)) and stable.get(REQUIRE_REMOTE) is True:
                try:
                    if not self._check_public_file(self._target(pem), pem):
                        return "missing"
                except OSError:
                    return "missing"
                return "configured"
            if _requires_local_override(stable):
                return "local_tls"
            return "ready"

    def start(self, owner: str, pem: bytes, *, force_local_tls: bool = False) -> None:
        try:
            cert = x509.load_pem_x509_certificate(pem)
            valid = (cert.public_bytes(Encoding.PEM) == pem
                     and cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                     and cert.not_valid_before_utc <= datetime.now(UTC) < cert.not_valid_after_utc)
        except (ValueError, x509.ExtensionNotFound):
            valid = False
        if not valid:
            raise LinkSetupError("A valid public CA certificate is required. No file was written.")
        with self._lock:
            state = self._state()
            stable = _config(state["stable"])
            target = self._target(pem)
            prior = stable.get(CA_PATH)
            if state.get("active_config_type") != "stable":
                raise LinkSetupError("Core must be using its stable HTTP settings before starting a trial.")
            if prior not in (None, str(target)):
                raise LinkSetupError("An existing Home Assistant CA is configured. The app will not replace it.")
            if _requires_local_override(stable) and not force_local_tls:
                raise LinkSetupError("Core serves HTTPS directly. This also affects local access; use the separate Force trial form.")
            if force_local_tls and not _requires_local_override(stable):
                raise LinkSetupError("Force is only for direct Core HTTPS without a peer CA. Refresh the setup screen.")
            if prior == str(target) and stable.get(REQUIRE_REMOTE) is True:
                raise LinkSetupError("The app CA is already configured for Link.")
            candidate = {**stable, CA_PATH: str(target), REQUIRE_REMOTE: True}
            previous = state["pending"]
            if previous is not None and not (
                previous.get("error") is not None and _config(previous) == candidate
            ):
                raise LinkSetupError("Another HTTP configuration is pending. Finish it in Home Assistant before using this app.")
            self._install(target, pem)
            if self._state() != state:
                raise LinkSetupError("Home Assistant’s HTTP settings changed. Refresh before trying again.")
            # Use the upstream API (it triggers the Core restart). Core's reply
            # deliberately has no trial ID; capture its own created_at when Core
            # is reachable again, but only for our exact candidate and baseline.
            self._trial = (owner, stable, candidate, None)
            try:
                reply = self._core.command("http/config/configure", config=candidate)
            except LinkSetupError:
                self._trial = None  # uncertain result: never adopt a pending change
                raise
            if not isinstance(reply, dict) or reply.get("restart") is not True:
                self._trial = None
                raise LinkSetupError(SAFE_WS_ERROR)

    def refresh_trial(self, owner: str) -> None:
        with self._lock:
            if self._trial is None or self._trial[0] != owner or self._trial[3] is not None:
                return
            _, old, desired, _ = self._trial
            state = self._state()
            if (p := state["pending"]) is not None and p.get("error") is None and (
                _config(state["stable"]) == old and _config(p) == desired
                and isinstance(p.get("created_at"), str)
            ):
                self._trial = (owner, old, desired, p["created_at"])

    def finish(self, owner: str, *, keep: bool, pem: bytes | None = None) -> None:
        with self._lock:
            state = self._state()
            if not self._is_our_trial(state, owner):
                raise LinkSetupError("No matching app trial is pending. Refresh; the trial may have expired.")
            if keep:
                if state.get("active_config_type") != "pending" or not state.get("revert_at"):
                    raise LinkSetupError("The trial is not active yet. Wait for Core to restart and test connections first.")
                try:
                    file_ok = (pem is not None and state["pending"].get(CA_PATH) == str(self._target(pem))
                               and self._check_public_file(self._target(pem), pem))
                except OSError:
                    file_ok = False
                if not file_ok:
                    raise LinkSetupError("The trial no longer points to the app’s intact public CA. It was not confirmed.")
                self._core.command("http/config/promote")
            else:
                self._core.command("http/config/configure", config=None)
            self._trial = None
