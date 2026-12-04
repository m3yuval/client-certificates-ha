"""Opt-in Link client authentication via the Core HTTP configuration trial."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from collections.abc import Iterable
from copy import deepcopy
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from threading import Lock

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from websockets.exceptions import WebSocketException
from websockets.sync.client import connect

CORE_SOCKET = "ws://supervisor/core/websocket"
CA_PATH = "ssl_peer_certificate"
REQUIRE_REMOTE = "ssl_peer_certificate_remote"
META = frozenset({"created_at", "error", "error_message"})
SAFE_WS_ERROR = "Home Assistant Core did not confirm the request. Refresh after Core is ready; do not repeat a change that is already pending."
_MANAGED_NAME = re.compile(r"client-certificates-ha-managed-([0-9a-f]{64})\.pem")
_MAX_ROOTS = 512
_MAX_CA_SIZE = 16 * 1024
_MAX_BUNDLE_SIZE = 1024 * 1024


class LinkSetupError(Exception):
    """A safe, user-facing message with no credentials or server details."""


def _requires_local_override(config: dict) -> bool:
    return bool((config.get("ssl_certificate") or config.get("ssl_key")) and not config.get(CA_PATH))


def _config(slot: dict) -> dict:
    return {key: value for key, value in slot.items() if key not in META}


def _timestamp(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.astimezone(UTC) if parsed.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def _ca_certificate(pem: bytes) -> x509.Certificate:
    """Accept exactly one canonical, self-signed public signing CA."""
    try:
        if not isinstance(pem, bytes) or not 0 < len(pem) <= _MAX_CA_SIZE:
            raise ValueError
        cert = x509.load_pem_x509_certificate(pem)
        if (cert.public_bytes(Encoding.PEM) != pem or cert.subject != cert.issuer
            or not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            or not cert.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign):
            raise ValueError
        cert.verify_directly_issued_by(cert)
        return cert
    except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm,
            x509.ExtensionNotFound, x509.DuplicateExtension):
        raise LinkSetupError("Only canonical, independent public CA certificates can be used in Link trust.") from None


def _managed_bundle(legacy_pem: bytes, dedicated_pems: Iterable[bytes], keep_legacy: bool) -> bytes:
    # Validate the legacy root even when excluded: it identifies the 0.1.10
    # configuration and must not sneak back in via the dedicated roots list.
    legacy = _ca_certificate(legacy_pem)
    public_keys = {legacy.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)}
    subjects = {legacy.subject}
    now = datetime.now(UTC)
    current = keep_legacy and legacy.not_valid_before_utc <= now < legacy.not_valid_after_utc
    parts = [legacy_pem] if keep_legacy else []
    total = len(legacy_pem) if keep_legacy else 0
    for pem in dedicated_pems:
        if len(parts) >= _MAX_ROOTS:
            raise LinkSetupError("Too many roots for the managed Link trust bundle.")
        cert = _ca_certificate(pem)
        key = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        if key in public_keys or cert.subject in subjects:
            raise LinkSetupError("Link trust roots must use independent keys and unique names; a root was repeated or reused.")
        public_keys.add(key)
        subjects.add(cert.subject)
        total += len(pem)
        if total > _MAX_BUNDLE_SIZE:
            raise LinkSetupError("The managed Link trust bundle exceeds the size limit.")
        parts.append(pem)
        current = current or cert.not_valid_before_utc <= now < cert.not_valid_after_utc
    if not current:
        raise LinkSetupError("Keep at least one currently valid CA in the Link trust bundle. No change was made.")
    return b"".join(sorted(parts, key=lambda pem: hashlib.sha256(pem).digest()))


@dataclass
class _ManagedTrial:
    owner: str
    baseline: dict
    desired: dict
    requested_at: datetime
    acknowledged_at: datetime
    created_at: str | None = None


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
    def __init__(self, core: CoreHTTP, ssl_dir: Path, *, managed_dir: Path | None = None):
        self._core = core
        self._ssl_dir = ssl_dir
        self._managed_dir = managed_dir
        self._lock = Lock()
        # Per-process binding. If the add-on itself restarts, we do not adopt or
        # promote pending changes we cannot prove we created.
        self._trial = None
        self._managed_trial: _ManagedTrial | None = None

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
    def _read_regular(target: Path, limit: int) -> bytes | None:
        try:
            fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as existing:
            if not stat.S_ISREG(os.fstat(existing.fileno()).st_mode):
                raise LinkSetupError("The expected CA file is not a regular file. It was not changed.")
            return existing.read(limit + 1)

    @classmethod
    def _check_public_file(cls, target: Path, pem: bytes) -> bool:
        current = cls._read_regular(target, len(pem))
        if current is None:
            return False
        if current != pem:
            raise LinkSetupError("The app’s CA path already contains a different file. It was not overwritten.")
        return True

    def _install(self, target: Path, pem: bytes, *, mode: int = 0o644) -> None:
        try:
            if self._check_public_file(target, pem):
                return
            with tempfile.NamedTemporaryFile(dir=target.parent, prefix=".client-certificates-ha-") as scratch:
                scratch.write(pem)
                scratch.flush()
                os.fchmod(scratch.fileno(), mode)
                os.fsync(scratch.fileno())
                try:
                    os.link(scratch.name, target)
                except FileExistsError:
                    if not self._check_public_file(target, pem):
                        raise
            directory = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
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

    def _managed_target(self, bundle: bytes) -> Path:
        return self._ssl_dir / f"client-certificates-ha-managed-{hashlib.sha256(bundle).hexdigest()}.pem"

    def _ownership_marker(self, target: Path) -> tuple[Path, bytes]:
        if self._managed_dir is None:
            raise LinkSetupError("Managed Link trust storage is not available.")
        return self._managed_dir / target.name, f"Client Certificates HA managed trust v1: {target.name}\n".encode()

    def _private_dir(self, *, create: bool = False) -> bool:
        directory = self._managed_dir
        if directory is None:
            return False
        try:
            if create:
                directory.mkdir(mode=0o700, exist_ok=True)
            details = directory.lstat()
            return stat.S_ISDIR(details.st_mode) and not details.st_mode & 0o077 and details.st_uid == os.getuid()
        except (OSError, ValueError):
            return False

    def _owns_managed_target(self, target: Path) -> bool:
        if not self._private_dir():
            return False
        marker, contents = self._ownership_marker(target)
        try:
            return self._check_public_file(marker, contents)
        except (OSError, LinkSetupError):
            return False

    def _install_managed(self, target: Path, bundle: bytes) -> None:
        if not self._private_dir(create=True):
            raise LinkSetupError("Could not verify private Link trust ownership storage. No Core settings were changed.")
        try:
            if not self._owns_managed_target(target):
                if self._read_regular(target, _MAX_BUNDLE_SIZE) is not None:
                    raise LinkSetupError("A file at the candidate path is not owned by this app. It was not used or changed.")
                marker, contents = self._ownership_marker(target)
                # Establish durable ownership before publishing the public
                # file. A crash can leave a marker without a file, but can't
                # make a pre-existing foreign public file eligible for reuse.
                self._install(marker, contents, mode=0o600)
            self._install(target, bundle)
        except OSError:
            raise LinkSetupError("The candidate trust path could not be checked. No Core settings were changed.") from None

    def _stable_trust(self, stable: dict, legacy_pem: bytes) -> tuple[str, bytes | None]:
        """Only advance from an intact, app-owned stable path (or no path)."""
        prior = stable.get(CA_PATH)
        if prior is None:
            return "none", None
        legacy_target = self._target(legacy_pem)
        if prior == str(legacy_target):
            try:
                if self._check_public_file(legacy_target, legacy_pem):
                    return "legacy", legacy_pem
            except (OSError, LinkSetupError):
                pass
            return "missing", None
        if not isinstance(prior, str):
            return "existing", None
        prior_path = Path(prior)
        match = _MANAGED_NAME.fullmatch(prior_path.name)
        if not match or str(self._ssl_dir / prior_path.name) != prior or not self._owns_managed_target(prior_path):
            return "existing", None
        try:
            existing = self._read_regular(prior_path, _MAX_BUNDLE_SIZE)
        except (OSError, LinkSetupError):
            return "missing", None
        if not existing or len(existing) > _MAX_BUNDLE_SIZE or hashlib.sha256(existing).hexdigest() != match[1]:
            return "missing", None
        return "managed", existing

    def legacy_trust_status(self, legacy_pem: bytes) -> str:
        """Describe the last confirmed stable slot, not tested remote access."""
        _ca_certificate(legacy_pem)
        with self._lock:
            state = self._state()
            kind, existing = self._stable_trust(state["stable"], legacy_pem)
            if kind == "none":
                return "not_configured"
            if existing is None:
                return "unknown"
            return "included" if legacy_pem in existing else "retired"

    def _matching_managed_trial(self, state: dict, owner: str) -> _ManagedTrial | None:
        trial, pending = self._managed_trial, state["pending"]
        if (trial is None or trial.owner != owner or pending is None
            or state["stable"] != trial.baseline or _config(pending) != trial.desired or pending.get("error") is not None):
            return None
        if trial.created_at is not None:
            return trial if pending.get("created_at") == trial.created_at else None
        # Configure supplies no compare-and-swap token or trial ID. Only adopt
        # the exact pending revision created in our acknowledged request's
        # window; an add-on restart deliberately discards this association.
        created = _timestamp(pending.get("created_at"))
        if created is not None and trial.requested_at <= created <= trial.acknowledged_at:
            trial.created_at = pending["created_at"]
            return trial
        return None

    @staticmethod
    def _managed_trial_active(state: dict) -> bool:
        deadline = _timestamp(state.get("revert_at"))
        return state.get("active_config_type") == "pending" and deadline is not None and deadline > datetime.now(UTC)

    def _intact_managed(self, target: Path, bundle: bytes) -> bool:
        try:
            return self._owns_managed_target(target) and self._check_public_file(target, bundle)
        except (OSError, LinkSetupError):
            return False

    @staticmethod
    def _legacy_retired(kind: str, existing: bytes | None, legacy_pem: bytes, keep_legacy: bool) -> bool:
        return keep_legacy and kind == "managed" and existing is not None and legacy_pem not in existing

    def managed_status(self, owner: str, legacy_pem: bytes, dedicated_pems: Iterable[bytes], *,
                       keep_legacy: bool = True) -> str:
        """Read-only description. `configured` means matching Core config, not verified Link connectivity."""
        with self._lock:
            state = self._state()
            trial = self._matching_managed_trial(state, owner)
            kind, existing = self._stable_trust(state["stable"], legacy_pem)
            if self._legacy_retired(kind, existing, legacy_pem, keep_legacy):
                return "retired"
            try:
                data = _managed_bundle(legacy_pem, dedicated_pems, keep_legacy)
            except LinkSetupError:
                return "stale" if trial else "invalid"
            target = self._managed_target(data)
            if trial:
                if trial.desired.get(CA_PATH) != str(target) or kind in {"existing", "missing"}:
                    return "stale"
                if not self._intact_managed(target, data):
                    return "stale"
                return "trial" if self._managed_trial_active(state) else "starting"
            stable, pending = state["stable"], state["pending"]
            if pending is not None:
                desired = {**_config(stable), CA_PATH: str(target), REQUIRE_REMOTE: True}
                if (pending.get("error") is not None and _config(pending) == desired
                    and kind not in {"existing", "missing"} and state.get("active_config_type") == "stable"):
                    return "force_retry" if _requires_local_override(stable) else "failed"
                return "busy"
            if state.get("active_config_type") != "stable" or stable.get("error") is not None:
                return "recovery"
            if kind in {"existing", "missing"}:
                return kind
            if stable.get(CA_PATH) == str(target) and stable.get(REQUIRE_REMOTE) is True:
                return "configured"
            if _requires_local_override(stable):
                return "local_tls"
            return "update" if kind in {"legacy", "managed"} else "ready"

    def _guard_owned_baseline(self, stable: dict, legacy_pem: bytes, keep_legacy: bool) -> None:
        kind, existing = self._stable_trust(stable, legacy_pem)
        if kind == "existing":
            raise LinkSetupError("An existing Home Assistant CA is not owned by this app. It will not be replaced.")
        if kind == "missing":
            raise LinkSetupError("The known stable trust file is missing or changed. It will not be replaced automatically.")
        if self._legacy_retired(kind, existing, legacy_pem, keep_legacy):
            raise LinkSetupError("The legacy CA is retired in stable Link trust and will not be restored by this app.")

    def confirmed_managed_bundle(self, legacy_pem: bytes, dedicated_pems: Iterable[bytes], *,
                                 keep_legacy: bool) -> bytes | None:
        """Prove this exact owned bundle is active and confirmed, not just pending."""
        with self._lock:
            state = self._state()
            stable, pending = state["stable"], state["pending"]
            if (state.get("active_config_type") != "stable" or stable.get("error") is not None
                    or (pending is not None and pending.get("error") is None)):
                return None
            bundle = _managed_bundle(legacy_pem, dedicated_pems, keep_legacy)
            target = self._managed_target(bundle)
            if (stable.get(CA_PATH) != str(target) or stable.get(REQUIRE_REMOTE) is not True
                    or not self._intact_managed(target, bundle)):
                return None
            return bundle

    def start_managed(self, owner: str, legacy_pem: bytes, dedicated_pems: Iterable[bytes], *,
                      keep_legacy: bool = True, force_local_tls: bool = False,
                      preserve_existing_legacy: bool = False) -> None:
        with self._lock:
            bundle = _managed_bundle(legacy_pem, dedicated_pems, keep_legacy)
            target = self._managed_target(bundle)
            state = self._state()
            stable = _config(state["stable"])
            if state.get("active_config_type") != "stable" or state["stable"].get("error") is not None:
                raise LinkSetupError("Core must be using its stable HTTP settings before starting a trial.")
            self._guard_owned_baseline(stable, legacy_pem, keep_legacy)
            if preserve_existing_legacy:
                _, existing = self._stable_trust(stable, legacy_pem)
                if keep_legacy != (existing is not None and legacy_pem in existing):
                    raise LinkSetupError("Existing Core trust changed. Refresh before submitting.")
            if _requires_local_override(stable) and not force_local_tls:
                raise LinkSetupError("Core serves HTTPS directly. This also affects local access; use the separate Force trial form.")
            if force_local_tls and not _requires_local_override(stable):
                raise LinkSetupError("Force is only for direct Core HTTPS without a peer CA. Refresh the setup screen.")
            if stable.get(CA_PATH) == str(target) and stable.get(REQUIRE_REMOTE) is True:
                raise LinkSetupError("Stable Link trust already matches the managed bundle.")
            candidate = {**stable, CA_PATH: str(target), REQUIRE_REMOTE: True}
            previous = state["pending"]
            if previous is not None and not (previous.get("error") is not None and _config(previous) == candidate):
                raise LinkSetupError("Another HTTP configuration is pending. Finish it in Home Assistant before using this app.")
            self._install_managed(target, bundle)
            self._guard_owned_baseline(stable, legacy_pem, keep_legacy)
            if not self._intact_managed(target, bundle) or self._state() != state:
                raise LinkSetupError("Home Assistant’s HTTP settings or CA files changed. Refresh before trying again.")
            self._trial = None
            self._managed_trial = None
            requested_at = datetime.now(UTC)
            reply = self._core.command("http/config/configure", config=candidate)
            if not isinstance(reply, dict) or reply.get("restart") is not True:
                raise LinkSetupError(SAFE_WS_ERROR)
            self._managed_trial = _ManagedTrial(owner, deepcopy(state["stable"]), deepcopy(candidate),
                                                requested_at, datetime.now(UTC))

    def finish_managed(self, owner: str, legacy_pem: bytes, dedicated_pems: Iterable[bytes], *,
                       keep: bool, keep_legacy: bool = True) -> None:
        with self._lock:
            state = self._state()
            trial = self._matching_managed_trial(state, owner)
            if trial is None:
                raise LinkSetupError("No matching managed app trial is pending. Refresh; the trial may have expired.")
            if keep:
                if not self._managed_trial_active(state):
                    raise LinkSetupError("The trial is not active. Wait for Core to restart and test connections first.")
                self._guard_owned_baseline(state["stable"], legacy_pem, keep_legacy)
                bundle = _managed_bundle(legacy_pem, dedicated_pems, keep_legacy)
                target = self._managed_target(bundle)
                if str(target) != trial.desired.get(CA_PATH) or not self._intact_managed(target, bundle):
                    raise LinkSetupError("The current desired trust or its file no longer matches the trial. Revert and stage a new trial.")
            if self._state() != state:
                raise LinkSetupError("The pending HTTP configuration changed. Refresh before trying again.")
            # Once the command is submitted its outcome can be uncertain, so
            # never re-adopt it after a lost reply. There's no upstream CAS.
            self._managed_trial = None
            if keep:
                self._core.command("http/config/promote")
            else:
                self._core.command("http/config/configure", config=None)
