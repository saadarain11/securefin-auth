"""Argon2id password hashing (T8): ASVS v5.0.0-11.4.2, 6.2.8."""

from argon2 import PasswordHasher

from app.security import passwords

PASSWORD = "correct horse battery staple"


def test_hash_is_argon2id_with_expected_parameters():
    stored = passwords.hash_password(PASSWORD)
    assert stored.startswith("$argon2id$v=19$m=65536,t=3,p=4$")
    assert passwords.current_parameters() == {
        "type": "ID", "time_cost": 3, "memory_cost_kib": 65536, "parallelism": 4,
        "hash_len": 32, "salt_len": 16,
    }


def test_same_password_gets_a_unique_salt():
    assert passwords.hash_password(PASSWORD) != passwords.hash_password(PASSWORD)


def test_verify_accepts_only_the_exact_password():
    stored = passwords.hash_password(PASSWORD)
    assert passwords.verify(stored, PASSWORD) is True
    assert passwords.verify(stored, PASSWORD.upper()) is False      # no case folding
    assert passwords.verify(stored, PASSWORD + " ") is False        # no trimming
    assert passwords.verify(stored, PASSWORD[:-1]) is False         # no truncation


def test_unicode_and_spaces_are_allowed():
    value = "  pässwörd with spaces 密码 🔐  "
    assert passwords.verify(passwords.hash_password(value), value) is True


def test_verify_never_raises_on_bad_hash():
    assert passwords.verify("not-a-hash", PASSWORD) is False
    assert passwords.verify("", PASSWORD) is False


def test_needs_rehash_detects_weaker_parameters():
    assert passwords.needs_rehash(passwords.hash_password(PASSWORD)) is False
    weak = PasswordHasher(time_cost=1, memory_cost=8192, parallelism=1).hash(PASSWORD)
    assert passwords.needs_rehash(weak) is True
    assert passwords.needs_rehash("garbage") is True


def test_dummy_hash_is_a_valid_argon2id_hash_that_matches_nothing():
    dummy = passwords.dummy_hash()
    assert dummy.startswith("$argon2id$")
    assert passwords.verify(dummy, PASSWORD) is False
