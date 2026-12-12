"""Masking of personal data for roles that may see only a limited view (T10).

Support staff see the phone number with everything but the last 4 digits hidden.
"""

from __future__ import annotations

VISIBLE_DIGITS = 4


def mask_phone(phone: str | None) -> str:
    if not phone:
        return "-"
    keep = phone[-VISIBLE_DIGITS:] if len(phone) > VISIBLE_DIGITS else ""
    return "*" * (len(phone) - len(keep)) + keep
