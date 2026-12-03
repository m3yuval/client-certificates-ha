"""Privacy-preserving user activity logs for the local add-on log screen."""

from __future__ import annotations

import hashlib
import logging
import re

LOGGER = logging.getLogger(__name__)
ACTIONS = frozenset({
    "view_inventory", "view_link_setup", "export_public_ca", "view_rotate",
    "view_rename", "view_delete", "view_saved_bundle", "fetch_download",
    "initialize", "issue", "rotate", "rename", "backup", "restore", "delete",
    "download_again", "link_start", "link_force", "link_keep", "link_revert",
    "view_trust_setup", "view_revoke", "revoke", "trust_start", "trust_keep", "trust_revert",
    "unknown",
})
OUTCOMES = frozenset({
    "success", "denied", "rejected", "error", "not_found", "unavailable",
})
ACTOR_ID = re.compile(r"[0-9a-f]{32}")
TARGET_SERIAL = re.compile(r"[1-9A-F][0-9A-F]{0,39}")


def _reference(value: str | None, pattern: re.Pattern[str], domain: bytes) -> str:
    if type(value) is not str or not pattern.fullmatch(value):
        return "-"
    digest = hashlib.sha256(b"client-certificates-ha:audit:" + domain + b":" + value.encode("ascii"))
    return digest.hexdigest()[:16]


def log_action(
    action: str,
    outcome: str,
    *,
    actor: str | None = None,
    target: str | None = None,
    http_status: int | None = None,
) -> None:
    """Log one semantic action with fixed fields, never user-supplied raw text."""
    # Do not pass request data or exceptions into logging, including on failure.
    LOGGER.info(
        "Audit action=%s outcome=%s actor=%s target=%s http_status=%s",
        action if type(action) is str and action in ACTIONS else "unknown",
        outcome if type(outcome) is str and outcome in OUTCOMES else "unknown",
        _reference(actor, ACTOR_ID, b"actor"),
        _reference(target, TARGET_SERIAL, b"certificate"),
        http_status if type(http_status) is int and 100 <= http_status <= 599 else "-",
    )
