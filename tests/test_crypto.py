"""AES-256-GCM field encryption (T8): ASVS v5.0.0-11.3.2, 11.3.3."""

import base64
import os

import pytest
from sqlalchemy import text

from app.extensions import db
from app.models import User
from app.security.crypto import DecryptionError, decrypt_field, encrypt_field
from tests.conftest import create_user

KEY = os.urandom(32)
WHERE = {"table": "users", "column": "phone", "row_id": 7}


def test_round_trip_including_unicode():
    for value in ["+60123456789", "Nur 'Aisyah' Binti-Ahmad", "张伟", ""]:
        assert decrypt_field(encrypt_field(value, key=KEY, **WHERE), key=KEY, **WHERE) == value


def test_random_nonce_means_same_input_gives_different_ciphertext():
    a = encrypt_field("+60123456789", key=KEY, **WHERE)
    b = encrypt_field("+60123456789", key=KEY, **WHERE)
    assert a != b
    assert base64.b64decode(a)[:12] != base64.b64decode(b)[:12]


@pytest.mark.parametrize("other", [
    {"table": "users", "column": "phone", "row_id": 8},       # copied to another row
    {"table": "users", "column": "full_name", "row_id": 7},   # copied to another column
    {"table": "admins", "column": "phone", "row_id": 7},      # copied to another table
])
def test_ciphertext_moved_elsewhere_fails_to_decrypt(other):
    stored = encrypt_field("+60123456789", key=KEY, **WHERE)
    with pytest.raises(DecryptionError):
        decrypt_field(stored, key=KEY, **other)


def test_tampered_ciphertext_is_rejected():
    raw = bytearray(base64.b64decode(encrypt_field("+60123456789", key=KEY, **WHERE)))
    raw[-1] ^= 0x01  # flip one bit of the authentication tag
    with pytest.raises(DecryptionError):
        decrypt_field(base64.b64encode(bytes(raw)).decode(), key=KEY, **WHERE)


def test_wrong_key_is_rejected():
    stored = encrypt_field("+60123456789", key=KEY, **WHERE)
    with pytest.raises(DecryptionError):
        decrypt_field(stored, key=os.urandom(32), **WHERE)


@pytest.mark.parametrize("garbage", ["", "@@not-base64@@", base64.b64encode(b"short").decode()])
def test_garbage_input_gives_generic_error(garbage):
    with pytest.raises(DecryptionError, match="could not decrypt value"):
        decrypt_field(garbage, key=KEY, **WHERE)


def test_key_must_be_32_bytes():
    with pytest.raises(ValueError):
        encrypt_field("x", key=os.urandom(16), **WHERE)


def test_personal_data_is_not_stored_in_plaintext(app):
    user_id = create_user(app, "plain@example.com")
    with app.app_context():
        row = db.session.execute(
            text("SELECT full_name_enc, phone_enc FROM users WHERE id = :id"), {"id": user_id}
        ).one()
        for raw_value in row:
            assert "Test Person" not in raw_value
            assert "60123456789" not in raw_value
        user = db.session.get(User, user_id)
        assert user.get_full_name() == "Test Person"
        assert user.get_phone() == "+60123456789"


def test_set_personal_data_requires_a_row_id(app):
    with app.app_context():
        with pytest.raises(RuntimeError):
            User(email="x@example.com", password_hash="x", role_id=1).set_personal_data("A", "1")
