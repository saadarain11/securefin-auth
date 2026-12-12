"""MFA verification - stub until Part A implements TOTP.

``verify_user_mfa(user, code)`` must return True only for a valid, unused code.

Until Part A exists it raises ``NotImplementedError``. Callers (for example the
password-reset flow) MUST treat that as a failure: **fail closed**. A user with
``mfa_enabled=True`` therefore cannot reset their password until real MFA exists,
which is safer than skipping the check.
"""

from __future__ import annotations

from app.models import User


def verify_user_mfa(user: User, code: str) -> bool:
    raise NotImplementedError("TOTP verification is implemented in Part A")
