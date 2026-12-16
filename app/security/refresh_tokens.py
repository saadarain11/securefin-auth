from datetime import timedelta
from hashlib import sha256
from secrets import token_hex, token_urlsafe
from sqlalchemy import update
from app.extensions import db
from app.models import RefreshToken, utcnow

REFRESH_LIFETIME = timedelta(days=7)


def hash_refresh_token(raw_token: str) -> str:
    return sha256(raw_token.encode("utf-8")).hexdigest()


def issue_refresh_token(user_id: int, family_id: str | None = None) -> str:
    """Stage a refresh token. The caller commits before sending it."""
    raw_token = token_urlsafe(32)
    db.session.add(
        RefreshToken(
            user_id=user_id,
            token_hash=hash_refresh_token(raw_token),
            family_id=family_id if family_id is not None else token_hex(16),
            expires_at=utcnow() + REFRESH_LIFETIME,
        )
    )
    return raw_token

def claim_refresh_token(raw_token: str) -> RefreshToken | None:
    """Mark an active token as used in the caller's transaction."""
    now = utcnow()
    return db.session.execute(
        update(RefreshToken)
        .where(
            RefreshToken.token_hash == hash_refresh_token(raw_token),
            RefreshToken.revoked_at.is_(None),
            RefreshToken.expires_at > now,
        )
        .values(revoked_at=now)
        .returning(RefreshToken)
    ).scalar_one_or_none()