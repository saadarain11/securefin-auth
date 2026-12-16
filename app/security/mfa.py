"""Verify and consume authenticator codes for enrolled users."""

import base64
import binascii
import hmac
import re
import secrets
from time import time

from sqlalchemy import or_, update

from app.extensions import db
from app.models import User
from app.security.crypto import DecryptionError, decrypt_field

def generate_totp_secret() -> str:
    """Create a fresh Base32 setup key for an authenticator app."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")

def _code_for_step(secret: bytes, step: int) -> str:
    digest = hmac.digest(secret, step.to_bytes(8, "big"), "sha1")
    offset = digest[-1] & 0x0F
    value = int.from_bytes(digest[offset:offset + 4], "big") & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"

def match_setup_code(setup_key: str, code: str) -> int | None:
    """Return the time step matched by the first authenticator code."""
    if re.fullmatch(r"[0-9]{6}", code) is None:
        return None

    secret = base64.b32decode(setup_key)
    current_step = int(time()) // 30
    for step in (current_step + 1, current_step, current_step - 1):
        if hmac.compare_digest(_code_for_step(secret, step), code):
            return step

    return None

def verify_user_mfa(user: User, code: str) -> bool:
    """Consume a valid code in the caller's database transaction."""
    encrypted = user.totp_secret_enc
    if not user.mfa_enabled or user.is_locked or not encrypted:
        return False
    if re.fullmatch(r"[0-9]{6}", code) is None:
        return False

    try:
        encoded = decrypt_field(
            encrypted, table="users", column="totp_secret_enc", row_id=user.id
        )
        padded = encoded + "=" * (-len(encoded) % 8)
        secret = base64.b32decode(padded)
    except (DecryptionError, ValueError, binascii.Error):
        return False
    if not secret:
        return False

    current_step = int(time()) // 30
    for step in (current_step + 1, current_step, current_step - 1):
        if hmac.compare_digest(_code_for_step(secret, step), code):
            result = db.session.execute(
                update(User)
                .where(
                    User.id == user.id,
                    User.mfa_enabled.is_(True),
                    User.is_locked.is_(False),
                    User.totp_secret_enc == encrypted,
                    or_(User.totp_last_step.is_(None), User.totp_last_step < step),
                )
                .values(totp_last_step=step)
            )
            return result.rowcount == 1

    return False