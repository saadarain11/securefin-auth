"""Tamper-evident, append-only audit log (threat T6, data store D4).

How it protects the trail:
- **Append-only**: SQLite triggers (see ``app/models.py``) abort any UPDATE or DELETE.
- **Hash chain**: every row stores ``prev_hash`` (the previous row's ``row_hash``) and
  ``row_hash = SHA-256(prev_hash + canonical JSON of the row)``. Changing, removing or
  re-ordering one row breaks every hash after it, and ``flask verify-audit`` reports
  the first broken row. This is tamper *evidence*, not prevention (see DEC-16/LIM-14).
- **Log injection**: CR/LF, ANSI and control characters are stripped and every field
  is length-capped before it is stored.
- **No secrets**: callers must never pass passwords, tokens, MFA codes or decrypted
  personal data. As a second line of defence, ``details`` values whose key name looks
  secret are replaced with ``[REDACTED]``.

The row is written on its OWN short database connection, so (a) an event such as a
403 is saved even though the request is aborted, and (b) a caller's rollback cannot
erase it. Rule for callers: call ``audit_log`` AFTER ``db.session.commit()`` of the
change it describes.

ASVS v5.0.0-16.2.1, 16.2.5, 16.3.3, 16.4.1, 16.4.2.
"""

from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.logging_setup import sanitize_log_text
from app.models import AuditLog, utcnow
from app.request_context import get_client_ip, get_request_id

MAX_LEN = {"action": 64, "outcome": 16, "target_type": 32, "target_id": 64}
MAX_DETAIL_VALUE = 200
MAX_DETAIL_KEY = 40
MAX_DETAILS_JSON = 2000
REDACTED = "[REDACTED]"
# A details key containing any of these has its value replaced (defence in depth).
SECRET_KEY_PARTS = (
    "password", "passwd", "token", "secret", "code", "otp", "cookie", "session", "key",
)
GENESIS_HASH = ""

# One writer at a time reads the chain head and appends. A UNIQUE index on
# prev_hash catches a forked chain if two processes ever race (DEC-15).
_write_lock = threading.Lock()


def sanitize_field(value: Any, max_len: int) -> str:
    """Strip log-forging characters, then cap the length."""
    text = sanitize_log_text(str(value)).strip()
    return text[:max_len]


def _clean_details(details: dict[str, Any] | None) -> str | None:
    """Return canonical JSON for ``details`` with clean keys/values, or None."""
    if not details:
        return None
    clean: dict[str, Any] = {}
    for raw_key, raw_value in details.items():
        key = sanitize_field(raw_key, MAX_DETAIL_KEY)
        if not key:
            continue
        if any(part in key.lower() for part in SECRET_KEY_PARTS):
            clean[key] = REDACTED
        elif raw_value is None or isinstance(raw_value, (bool, int)):
            clean[key] = raw_value
        else:
            clean[key] = sanitize_field(raw_value, MAX_DETAIL_VALUE)
    text = _canonical_json(clean)
    if len(text) > MAX_DETAILS_JSON:
        text = _canonical_json({"_truncated": True})
    return text


def _canonical_json(data: Any) -> str:
    """Same input -> same bytes: sorted keys, no spaces, ASCII only."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _format_ts(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%S.%f")


def compute_row_hash(prev_hash: str, row: dict[str, Any]) -> str:
    """row_hash = SHA-256(prev_hash + canonical JSON of the row's content)."""
    content = {
        "timestamp": _format_ts(row["timestamp"]),
        "actor_id": row["actor_id"],
        "action": row["action"],
        "outcome": row["outcome"],
        "target_type": row["target_type"],
        "target_id": row["target_id"],
        "ip": row["ip"],
        "request_id": row["request_id"],
        "details": row["details"],
    }
    payload = prev_hash + _canonical_json(content)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def audit_log(
    action: str,
    outcome: str,
    actor_id: int | None = None,
    target_type: str | None = None,
    target_id: object | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Append one event. Raises if it cannot be written (callers decide how to fail)."""
    table = AuditLog.__table__
    row: dict[str, Any] = {
        "timestamp": utcnow(),
        "actor_id": actor_id,
        "action": sanitize_field(action, MAX_LEN["action"]),
        "outcome": sanitize_field(outcome, MAX_LEN["outcome"]),
        "target_type": (
            sanitize_field(target_type, MAX_LEN["target_type"]) if target_type else None
        ),
        "target_id": (
            sanitize_field(target_id, MAX_LEN["target_id"]) if target_id is not None else None
        ),
        "ip": sanitize_field(get_client_ip(), 45) or "-",
        "request_id": sanitize_field(get_request_id(), 32) or "-",
        "details": _clean_details(details),
    }

    for attempt in (1, 2):
        try:
            with _write_lock, db.engine.begin() as conn:
                prev = conn.execute(
                    db.select(table.c.row_hash).order_by(table.c.id.desc()).limit(1)
                ).scalar_one_or_none()
                prev_hash = prev if prev is not None else GENESIS_HASH
                row["prev_hash"] = prev_hash
                row["row_hash"] = compute_row_hash(prev_hash, row)
                conn.execute(table.insert().values(**row))
            return
        except IntegrityError:
            if attempt == 2:  # another writer took the same chain position twice
                raise


@dataclass(frozen=True)
class ChainResult:
    ok: bool
    checked: int
    head_hash: str
    first_bad_id: int | None = None
    reason: str = ""


def verify_chain() -> ChainResult:
    """Walk every row in id order and recompute the chain."""
    rows = db.session.execute(db.select(AuditLog).order_by(AuditLog.id)).scalars()
    expected_prev = GENESIS_HASH
    checked = 0
    for entry in rows:
        if entry.prev_hash != expected_prev:
            return ChainResult(
                False, checked, expected_prev, entry.id,
                "prev_hash does not match the previous row (row removed, inserted or re-ordered)",
            )
        content = {
            "timestamp": entry.timestamp,
            "actor_id": entry.actor_id,
            "action": entry.action,
            "outcome": entry.outcome,
            "target_type": entry.target_type,
            "target_id": entry.target_id,
            "ip": entry.ip,
            "request_id": entry.request_id,
            "details": entry.details,
        }
        if compute_row_hash(entry.prev_hash, content) != entry.row_hash:
            return ChainResult(
                False, checked, expected_prev, entry.id,
                "row_hash does not match the row content (row was modified)",
            )
        expected_prev = entry.row_hash
        checked += 1
    return ChainResult(True, checked, expected_prev)
