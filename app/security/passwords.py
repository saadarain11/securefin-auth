"""Password hashing with Argon2id (threat T8; supports T1 for Part A's login).

We use argon2-cffi's ``PasswordHasher`` with its defaults, which follow the
RFC 9106 "low memory" recommendation (Argon2id, t=3, m=64 MiB, p=4, 16-byte salt,
32-byte hash). This is stronger than the OWASP Password Storage Cheat Sheet minimum
(m=19 MiB, t=2, p=1). See docs/DECISIONS.md.

Each hash embeds its own random salt and parameters, e.g.
``$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>``.

ASVS v5.0.0-11.4.2 (approved password hashing function with current parameters).

Interface for Part A (login):
    verify(stored_hash, password) -> bool
    needs_rehash(stored_hash) -> bool   # if True after a successful login,
                                        # store hash_password(password) again
"""

from __future__ import annotations

import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

_hasher = PasswordHasher()  # RFC 9106 low-memory defaults, type Argon2id

# Lazily built hash of a random value. Part A / password reset can call
# ``verify(dummy_hash(), password)`` when a user does not exist, so the response
# takes about as long as for a real user (reduces timing-based enumeration, T7).
_dummy_hash: str | None = None


def hash_password(password: str) -> str:
    """Return an Argon2id hash. The password is used exactly as typed (no trimming)."""
    return _hasher.hash(password)


def verify(stored_hash: str, password: str) -> bool:
    """Return True only if ``password`` matches. Never raises for bad input."""
    try:
        return _hasher.verify(stored_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(stored_hash: str) -> bool:
    """True if the hash was made with older/weaker parameters than the current ones."""
    try:
        return _hasher.check_needs_rehash(stored_hash)
    except InvalidHashError:
        return True


def dummy_hash() -> str:
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = _hasher.hash(secrets.token_urlsafe(32))
    return _dummy_hash


def current_parameters() -> dict:
    """Parameters in use, for docs and tests."""
    return {
        "type": _hasher.type.name,
        "time_cost": _hasher.time_cost,
        "memory_cost_kib": _hasher.memory_cost,
        "parallelism": _hasher.parallelism,
        "hash_len": _hasher.hash_len,
        "salt_len": _hasher.salt_len,
    }
