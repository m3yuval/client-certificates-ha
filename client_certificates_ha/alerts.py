"""Certificate expiry reminders via the internal Supervisor Core proxy."""

from __future__ import annotations

import hashlib
import http.client
import json
import logging
import math
import os
import re
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Event

BANDS = ("expired", "within 1 day", "in 1–7 days", "in 7–30 days")
SEVERITY = ((1, BANDS[1]), (7, BANDS[2]), (30, BANDS[3]))
NOTIFICATION_ID = "client_certificates_ha_expiry"
DAILY_PREFIX = "client_certificates_ha_daily_"
DAILY_ID = re.compile(DAILY_PREFIX + r"[a-f0-9]{64}")
SERIAL = re.compile(r"[1-9A-F][0-9A-F]{0,39}")
DAILY_WINDOW = timedelta(days=60)
DAILY_INTERVAL = 86400
CHECK_INTERVAL = 900
ALERT_ERRORS = (OSError, ValueError, KeyError, TypeError, http.client.HTTPException)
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


def send_notification(token: str, message: str, *, notification_id: str = NOTIFICATION_ID,
                      title: str = "Client certificate expiry") -> None:
    """Create/update an app notification, or dismiss it with an empty message."""
    if notification_id != NOTIFICATION_ID and not DAILY_ID.fullmatch(notification_id):
        raise ValueError("Not a notification owned by this app")
    scope = "summary" if notification_id == NOTIFICATION_ID else "daily"
    body = {"notification_id": notification_id}
    if message:
        action = "create"
        body.update(title=title, message=message)
    else:
        action = "dismiss"
    # Fixed destination; http.client doesn't use ambient proxies or follow redirects.
    conn = http.client.HTTPConnection("supervisor", 80, timeout=5)
    try:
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
            status = conn.getresponse().status
        except (OSError, http.client.HTTPException):
            # The exception can contain private transport or HTTP details.
            LOGGER.warning("Expiry notification scope=%s action=%s outcome=transport_error", scope, action)
            raise OSError("Home Assistant notification transport failed") from None
        if not 200 <= status < 300:
            LOGGER.warning("Expiry notification scope=%s action=%s outcome=rejected http_status=%d", scope, action, status)
            raise OSError("Home Assistant rejected the notification")
        LOGGER.info("Expiry notification scope=%s action=%s outcome=accepted http_status=%d", scope, action, status)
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


def check_daily(
    status: dict, state_path: Path, notify: Callable[[str, str, str], None], *,
    enabled: bool = True, now: datetime | None = None,
) -> None:
    """Refresh one notification per due record, once per 24h after success."""
    now = now or datetime.now(UTC)
    epoch = int(now.timestamp())
    try:
        state = json.loads(state_path.read_text())
    except FileNotFoundError:
        state = {}
    if not isinstance(state, dict) or any(
        not DAILY_ID.fullmatch(key) or type(stamp) is not int or stamp < 0
        for key, stamp in state.items()
    ):
        raise ValueError("Invalid daily notification state")

    active = {}
    if enabled:
        for row in status["devices"]:
            serial = row["serial"]
            if not SERIAL.fullmatch(serial):
                raise ValueError("Invalid certificate inventory serial")
            expiry = datetime.fromisoformat(row["expires"])
            if expiry - now <= DAILY_WINDOW:
                key = DAILY_PREFIX + hashlib.sha256(serial.encode("ascii")).hexdigest()
                active[key] = (expiry, serial[-8:])

    failures = False
    for key in sorted(state.keys() - active.keys()):
        try:
            notify(key, "", "")
        except ALERT_ERRORS:
            failures = True
        else:
            del state[key]
            _save_digest(state_path, json.dumps(state, sort_keys=True))

    for key, (expiry, suffix) in active.items():
        previous = state.get(key)
        if previous is not None and 0 <= epoch - previous < DAILY_INTERVAL:
            continue
        remaining = (expiry - now).total_seconds()
        timing = "has expired" if remaining <= 0 else (
            "expires in less than one day" if remaining < DAILY_INTERVAL
            else f"expires in {math.ceil(remaining / DAILY_INTERVAL)} days"
        )
        title = f"Critical: client certificate {timing}"
        message = (
            f"Client certificate ending in `{suffix}` {timing}. "
            f"Expiry: {expiry.astimezone(UTC):%Y-%m-%d %H:%M UTC}.\n\n"
            "Open Client Certificates to replace it and remove the old entry when it is no longer needed. "
            "This reminder returns daily while the entry is in the inventory."
        )
        try:
            notify(key, title, message)
        except ALERT_ERRORS:
            failures = True
        else:
            state[key] = epoch
            _save_digest(state_path, json.dumps(state, sort_keys=True))
    if failures:
        raise OSError("One or more Home Assistant notifications will be retried")


def run_checks(
    snapshot: Callable[[], dict], state_path: Path, token: str, stop: Event,
    *, changed: Event, summary: bool, daily: bool,
) -> None:
    daily_path = state_path.with_name("expiry-daily-state.json")
    LOGGER.info("Certificate expiry worker started daily=%s summary=%s", daily, summary)
    while not stop.is_set():
        changed.clear()
        try:
            status = snapshot()
        except ALERT_ERRORS:
            LOGGER.warning("Certificate inventory unavailable for expiry checks")
        else:
            if daily or daily_path.exists():
                try:
                    check_daily(status, daily_path, lambda key, title, message: send_notification(
                        token, message, notification_id=key, title=title
                    ), enabled=daily)
                except ALERT_ERRORS:
                    LOGGER.warning("Daily certificate expiry check did not complete; will retry")
            if summary:
                try:
                    check_expiry(status, state_path, lambda message: send_notification(token, message))
                except ALERT_ERRORS:
                    LOGGER.warning("Certificate expiry summary did not complete; will retry")
        changed.wait(CHECK_INTERVAL)
