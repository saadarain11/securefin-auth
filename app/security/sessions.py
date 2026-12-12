"""Session revocation (real implementation; Part A relies on it).

``revoke_all_sessions(user_id)``:
1. increments ``users.token_version`` - Part A puts this number in every access
   token and rejects tokens with an old number, so all access tokens die at once;
2. sets ``revoked_at`` on every refresh token of the user that is still active.

Used after a password reset (ASVS v5.0.0-7.4.3) and should be used when an admin
locks an account (v5.0.0-7.4.2).
"""

from __future__ import annotations

import logging

from sqlalchemy import update

from app.extensions import db
from app.models import RefreshToken, User, utcnow

log = logging.getLogger("app.security.sessions")


def revoke_all_sessions(user_id: int, *, commit: bool = True) -> int:
    """Revoke every session of ``user_id``. Returns how many refresh tokens were revoked.

    With ``commit=False`` the caller commits, so the revocation can be part of a
    bigger transaction (for example "change password AND revoke" as one unit).
    """
    user = db.session.get(User, user_id)
    if user is None:
        raise LookupError("user not found")

    user.token_version = (user.token_version or 0) + 1
    result = db.session.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=utcnow())
    )
    if commit:
        db.session.commit()
    log.info("sessions_revoked user_id=%s refresh_tokens=%s", user_id, result.rowcount)
    return result.rowcount
