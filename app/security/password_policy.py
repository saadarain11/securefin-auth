"""Password policy (threats T1-support, T8; NIST SP 800-63B rev 4 style, DEC-02).

Rules, in the order they are reported:
- length 15 to 128 characters, counted in Unicode characters (ASVS v5.0.0-6.2.1, 6.2.9);
- NO composition rules: spaces, unicode and emoji are all fine (ASVS v5.0.0-6.2.5);
- not in the local list of the 10,000 most common passwords (ASVS v5.0.0-6.2.4);
- does not contain the user's e-mail local part (the bit before the "@");
- optional (HIBP_CHECK=1): not in the Have I Been Pwned breach corpus (ASVS v5.0.0-6.2.12).

The password is never trimmed or changed. Messages never include the password.
"""

from __future__ import annotations

import hashlib
import http.client
import logging
from functools import lru_cache
from pathlib import Path

MIN_LENGTH = 15
MAX_LENGTH = 128
# A very short local part (for example "a@x.com") would reject almost any password,
# so the "contains your e-mail name" rule only applies from this length.
MIN_LOCAL_PART_CHECK = 4
COMMON_PASSWORDS_FILE = Path(__file__).resolve().parents[2] / "data" / "common_passwords.txt"

HIBP_HOST = "api.pwnedpasswords.com"
HIBP_TIMEOUT_SECONDS = 3

log = logging.getLogger("app.passwords")


@lru_cache(maxsize=1)
def _common_passwords() -> frozenset[str]:
    """Load the list once. Compared case-insensitively. Fails closed if it is missing."""
    with COMMON_PASSWORDS_FILE.open(encoding="utf-8") as handle:
        words = {line.strip().casefold() for line in handle if line.strip()}
    if len(words) < 3000:  # ASVS 6.2.4 asks for at least the top 3,000
        raise RuntimeError("common password list is missing or too short")
    return frozenset(words)


def is_common_password(password: str) -> bool:
    return password.casefold() in _common_passwords()


def contains_email_name(password: str, email: str) -> bool:
    local_part = email.split("@", 1)[0].casefold()
    return len(local_part) >= MIN_LOCAL_PART_CHECK and local_part in password.casefold()


def is_breached(password: str) -> bool:
    """HIBP k-anonymity range query: only the first 5 characters of the SHA-1 leave
    this machine. If the service cannot be reached we log a warning and return False,
    so the local list is the fallback (DEC-17, LIM-13)."""
    digest = hashlib.sha1(  # noqa: S324 - HIBP's API is defined on SHA-1; not used for security
        password.encode("utf-8"), usedforsecurity=False
    ).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    try:
        conn = http.client.HTTPSConnection(HIBP_HOST, timeout=HIBP_TIMEOUT_SECONDS)
        try:
            conn.request("GET", f"/range/{prefix}", headers={"Add-Padding": "true"})
            response = conn.getresponse()
            if response.status != 200:
                raise OSError(f"HIBP returned status {response.status}")
            body = response.read().decode("ascii", errors="replace")
        finally:
            conn.close()
    except (OSError, http.client.HTTPException):
        log.warning("hibp_unreachable: breached-password check skipped, local list only")
        return False
    for line in body.splitlines():
        found_suffix, _, count = line.partition(":")
        if found_suffix.strip().upper() == suffix and count.strip() != "0":
            return True
    return False


def validate_password(password: str, email: str, *, check_hibp: bool = False) -> list[str]:
    """Return a list of problems (empty list = the password is acceptable)."""
    problems: list[str] = []
    if len(password) < MIN_LENGTH:
        problems.append(f"Use at least {MIN_LENGTH} characters. A short sentence works well.")
    if len(password) > MAX_LENGTH:
        problems.append(f"Use at most {MAX_LENGTH} characters.")
    if problems:
        return problems  # no point checking lists for a password that is the wrong length
    if is_common_password(password):
        problems.append("This password is too common. Choose something less guessable.")
    if contains_email_name(password, email):
        problems.append("The password must not contain the first part of your email address.")
    if not problems and check_hibp and is_breached(password):
        problems.append("This password appeared in a known data breach. Choose another one.")
    return problems
