"""Password-reset tokens (threats T3, T9; ASVS v5.0.0-11.5.1, 6.3.8).

Rules kept in ONE place so they are easy to review:
- the token is ``secrets.token_urlsafe(32)``: 256 bits from the OS CSPRNG, 43 characters;
- only its SHA-256 hash is stored, so a copy of the database cannot be used to reset
  anyone's password (a 256-bit random value needs no salt or slow hash);
- it expires after 15 minutes and works once;
- creating a new token invalidates the user's older unused tokens;
- ``consume`` is ONE atomic UPDATE, so two parallel requests cannot both use a token.
"""

from __future__ import annotations

import hashlib
import re
import secrets
from datetime import timedelta

from sqlalchemy import func, update

from app.extensions import db
from app.models import PasswordResetToken, User, utcnow

TOKEN_LIFETIME = timedelta(minutes=15)
MAX_TOKENS_PER_ACCOUNT_PER_HOUR = 3
TOKEN_BYTES = 32
# token_urlsafe(32) is always 43 base64url characters.
TOKEN_SHAPE = re.compile(r"[A-Za-z0-9_-]{43}")


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("ascii", errors="replace")).hexdigest()


def looks_like_token(raw: object) -> bool:
    return isinstance(raw, str) and TOKEN_SHAPE.fullmatch(raw) is not None


def recent_token_count(user_id: int) -> int:
    since = utcnow() - timedelta(hours=1)
    return db.session.scalar(
        db.select(func.count(PasswordResetToken.id)).where(
            PasswordResetToken.user_id == user_id, PasswordResetToken.created_at >= since
        )
    )


def new_raw_token() -> str:
    return secrets.token_urlsafe(TOKEN_BYTES)


def issue_token(user: User, ip: str) -> str:
    """Invalidate older unused tokens, store a new one and return the RAW token.

    The caller must email the raw token and then forget it. Commits.
    """
    now = utcnow()
    db.session.execute(
        update(PasswordResetToken)
        .where(PasswordResetToken.user_id == user.id, PasswordResetToken.used_at.is_(None))
        .values(used_at=now)
    )
    raw = new_raw_token()
    db.session.add(
        PasswordResetToken(
            user_id=user.id,
            token_hash=hash_token(raw),
            expires_at=now + TOKEN_LIFETIME,
            request_ip=ip[:45],
        )
    )
    db.session.commit()
    return raw


def lookup_valid(raw: object) -> PasswordResetToken | None:
    """Return the token row if it exists, is unused and not expired. Else None."""
    if not looks_like_token(raw):
        return None
    row = db.session.execute(
        db.select(PasswordResetToken).filter_by(token_hash=hash_token(raw))
    ).scalar_one_or_none()
    if row is None or row.used_at is not None or row.expires_at <= utcnow():
        return None
    return row


def consume(row: PasswordResetToken) -> bool:
    """Mark the token used. True only for the single caller that wins the race.

    Does NOT commit: the caller commits it together with the password change.
    """
    now = utcnow()
    result = db.session.execute(
        update(PasswordResetToken)
        .where(
            PasswordResetToken.id == row.id,
            PasswordResetToken.used_at.is_(None),
            PasswordResetToken.expires_at > now,
        )
        .values(used_at=now)
    )
    return result.rowcount == 1
