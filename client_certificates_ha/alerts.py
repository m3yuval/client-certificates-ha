"""Optional certificate-expiry summaries via the internal Supervisor Core proxy."""

from __future__ import annotations

import hashlib
import http.client
import json
import logging
import os
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from threading import Event

BANDS = ("expired", "within 1 day", "in 1–7 days", "in 7–30 days")
SEVERITY = ((1, BANDS[1]), (7, BANDS[2]), (30, BANDS[3]))
NOTIFICATION_ID = "client_certificates_ha_expiry"
LOGGER = logging.getLogger(__name__)


def expiry_band(expires: str, now: datetime) -> str | None:
    remaining = (datetime.fromisoformat(expires) - now).total_seconds()
    if remaining <= 0:
        return BANDS[0]
    return next((band for days, band in SEVERITY if remaining <= days * 86400), None)


def _notification(status: dict, now: datetime) -> tuple[str, str]:
    related = []
    if ca := status["ca"]:
        if band := expiry_band(ca["expires"], now):
            related.append(("CA", ca["fingerprint"], band))
    for client in status["devices"]:
        if band := expiry_band(client["expires"], now):
            related.append(("Client", client["serial"], band))
    if not related:
        return "", ""
    # Persist neither the labels nor the certificate IDs; an ID only affects deduplication.
    digest = hashlib.sha256(json.dumps(sorted(related)).encode()).hexdigest()
    lines = []
    for band in BANDS:
        authorities = sum(item[0] == "CA" and item[2] == band for item in related)
        clients = sum(item[0] == "Client" and item[2] == band for item in related)
        if authorities or clients:
            lines.append(f"- {band.capitalize()}: {authorities} CA, {clients} client certificate(s)")
    message = "\n".join(lines) + "\n\nOpen Client Certificates in Home Assistant for details."
    return digest, message


def send_notification(token: str, message: str) -> None:
    """Create/update a summary, or dismiss it with an empty message."""

    body = {"notification_id": NOTIFICATION_ID}
    if message:
        action = "create"
        body.update(title="Client certificate expiry", message=message)
    else:
        action = "dismiss"
    # Fixed destination; http.client doesn't use ambient proxies or follow redirects.
    conn = http.client.HTTPConnection("supervisor", 80, timeout=5)
    try:
        conn.request(
            "POST",
            f"/core/api/services/persistent_notification/{action}",
            body=json.dumps(body).encode(),
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
        )
        response = conn.getresponse()
        if not 200 <= response.status < 300:
            raise OSError("Home Assistant rejected the notification")
    finally:
        conn.close()


def _save_digest(path: Path, digest: str) -> None:
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as tmp:
            temp_path = Path(tmp.name)
            tmp.write(digest)
            tmp.flush()
            os.fsync(tmp.fileno())
        temp_path.replace(path)
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)


def check_expiry(
    status: dict,
    state_path: Path,
    notify: Callable[[str], None],
    *,
    now: datetime | None = None,
) -> None:
    digest, message = _notification(status, now or datetime.now(UTC))
    try:
        previous = state_path.read_text()
    except FileNotFoundError:
        previous = ""
    if previous == digest:
        return
    notify(message)
    # Only advance after a successful HA response so outages are retried.
    _save_digest(state_path, digest)


def run_checks(
    snapshot: Callable[[], dict], state_path: Path, token: str, stop: Event
) -> None:
    # Check at startup and every hour. If the app was down, only the current
    # severity matters; thresholds already passed are not sent retroactively.
    while not stop.is_set():
        try:
            check_expiry(snapshot(), state_path, lambda message: send_notification(token, message))
        except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
            # Deliberately omit request, response, token, and certificate metadata.
            LOGGER.warning("Certificate expiry check did not complete; retrying in one hour")
        stop.wait(3600)
