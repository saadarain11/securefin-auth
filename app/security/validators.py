"""Allow-list input validation (threat T5; ASVS v5.0.0-2.2.1, 2.2.2).

Rule: say what IS allowed, reject everything else. These checks run on the server,
whatever the browser did. They are pure functions so they are easy to test.

Documented input rules (ASVS v5.0.0-2.1.1):
| Field     | Rule                                                                  |
|-----------|-----------------------------------------------------------------------|
| email     | email-validator syntax check (no DNS lookup), max 254, lower-cased     |
| full name | unicode letters, space, apostrophe, hyphen, full stop; 2-80 characters |
| phone     | optional "+", then 8-15 ASCII digits; nothing else                    |
| password  | see app/security/password_policy.py                                   |
"""

from __future__ import annotations

import re
import unicodedata

from email_validator import EmailNotValidError, validate_email

EMAIL_MAX = 254
NAME_MIN, NAME_MAX = 2, 80
NAME_EXTRA_CHARS = frozenset(" '-.")
# fullmatch (not "$") so a trailing newline cannot slip through.
PHONE_RE = re.compile(r"\+?[0-9]{8,15}")


class InputError(ValueError):
    """The value is not acceptable. The message is safe to show to the user."""


def normalize_email(value: str) -> str:
    """Return the canonical, lower-cased address or raise InputError."""
    value = value.strip()
    if not value or len(value) > EMAIL_MAX:
        raise InputError("Enter a valid email address.")
    try:
        result = validate_email(value, check_deliverability=False)
    except EmailNotValidError:
        raise InputError("Enter a valid email address.") from None
    email = result.normalized.lower()
    if len(email) > EMAIL_MAX:
        raise InputError("Enter a valid email address.")
    return email


def normalize_full_name(value: str) -> str:
    value = unicodedata.normalize("NFC", value.strip())
    if not NAME_MIN <= len(value) <= NAME_MAX:
        raise InputError(f"Enter a name of {NAME_MIN} to {NAME_MAX} characters.")
    if not all(ch.isalpha() or ch in NAME_EXTRA_CHARS for ch in value):
        raise InputError("Use letters, spaces, apostrophes, hyphens and full stops only.")
    if not any(ch.isalpha() for ch in value):
        raise InputError("Use letters, spaces, apostrophes, hyphens and full stops only.")
    return value


def normalize_phone(value: str) -> str:
    value = value.strip()
    if not PHONE_RE.fullmatch(value):
        raise InputError("Enter 8 to 15 digits, with an optional leading +.")
    return value
