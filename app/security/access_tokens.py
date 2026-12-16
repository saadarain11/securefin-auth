from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.serialization import load_pem_private_key
from flask import current_app
import jwt
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

ISSUER = "securefin-auth"
AUDIENCE = "securefin-portal"
ACCESS_LIFETIME = timedelta(minutes=5)


def issue_access_token(
    user_id: int, token_version: int, private_key: RSAPrivateKey
) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {
            "sub": str(user_id),
            "iss": ISSUER,
            "aud": AUDIENCE,
            "iat": now,
            "exp": now + ACCESS_LIFETIME,
            "token_version": token_version,
        },
        private_key,
        algorithm="RS256",
    )


def verify_access_token(token: str, public_key: RSAPublicKey) -> tuple[int, int] | None:
    try:
        claims = jwt.decode(
            token,
            public_key,
            algorithms=["RS256"],
            issuer=ISSUER,
            audience=AUDIENCE,
            options={"require": ["sub", "iss", "aud", "iat", "exp", "token_version"]},
        )
        user_id = int(claims["sub"])
    except (jwt.InvalidTokenError, ValueError, TypeError):
        return None

    version = claims["token_version"]
    if user_id < 1 or type(version) is not int or version < 0:
        return None
    return user_id, version

def get_access_signing_key() -> RSAPrivateKey:
    """Load and cache the signing key for this Flask app."""
    key = current_app.extensions.get("access_signing_key")
    if key is None:
        path = Path(current_app.instance_path) / "access-token-private.pem"
        key = load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, RSAPrivateKey) or key.key_size < 2048:
            raise ValueError("Access-token signing requires an RSA key of at least 2048 bits.")
        current_app.extensions["access_signing_key"] = key
    return key