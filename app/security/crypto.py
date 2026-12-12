"""Field-level encryption for personal data at rest (threat T8).

Algorithm: AES-256-GCM (authenticated encryption) from the ``cryptography`` library.
- A new random 96-bit nonce for every encryption (never reused with the same key).
- Stored format: base64( nonce || ciphertext_with_16_byte_tag ).
- AAD (additional authenticated data) = "table:column:row_id". The AAD is not
  stored, but it is checked on decryption, so a ciphertext copied into another
  row or column fails to decrypt instead of showing the wrong person's data.

ASVS v5.0.0-11.3.2 (approved cipher/mode), v5.0.0-11.3.3 (authenticated encryption),
v5.0.0-11.2.1 (industry-validated library).
"""

from __future__ import annotations

import base64
import binascii
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import current_app

NONCE_SIZE = 12  # 96 bits, the size recommended for GCM
TAG_SIZE = 16
KEY_SIZE = 32  # AES-256


class DecryptionError(Exception):
    """The value could not be decrypted (wrong key, wrong row/column, or tampered).

    The message is deliberately generic: we never say which check failed.
    """


def build_aad(table: str, column: str, row_id: int) -> bytes:
    if row_id is None:
        raise ValueError("row_id is required: flush the row first so it has an id")
    return f"{table}:{column}:{row_id}".encode("utf-8")


def _get_key(key: bytes | None) -> bytes:
    if key is None:
        key = current_app.config["DATA_ENCRYPTION_KEY"]
    if not isinstance(key, bytes) or len(key) != KEY_SIZE:
        raise ValueError("encryption key must be exactly 32 bytes")
    return key


def encrypt_field(
    plaintext: str, *, table: str, column: str, row_id: int, key: bytes | None = None
) -> str:
    nonce = os.urandom(NONCE_SIZE)
    aad = build_aad(table, column, row_id)
    ciphertext = AESGCM(_get_key(key)).encrypt(nonce, plaintext.encode("utf-8"), aad)
    return base64.b64encode(nonce + ciphertext).decode("ascii")


def decrypt_field(
    stored: str, *, table: str, column: str, row_id: int, key: bytes | None = None
) -> str:
    try:
        raw = base64.b64decode(stored, validate=True)
    except (binascii.Error, ValueError, TypeError):
        raise DecryptionError("could not decrypt value") from None
    if len(raw) < NONCE_SIZE + TAG_SIZE:
        raise DecryptionError("could not decrypt value")
    nonce, ciphertext = raw[:NONCE_SIZE], raw[NONCE_SIZE:]
    aad = build_aad(table, column, row_id)
    try:
        plaintext = AESGCM(_get_key(key)).decrypt(nonce, ciphertext, aad)
    except InvalidTag:
        raise DecryptionError("could not decrypt value") from None
    return plaintext.decode("utf-8")
