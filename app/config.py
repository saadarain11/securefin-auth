"""Load and validate settings from environment variables (threat T8).

Design principle: **fail-safe defaults / fail closed**. If a required secret is
missing, too short or malformed, ``load_settings`` raises ``ConfigError`` and the
app refuses to start. Error messages name the variable but NEVER include its value.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from typing import Mapping

ALLOWED_ENVS = ("development", "production")
# 32 random bytes encoded as base64url is 43 characters.
MIN_SECRET_KEY_LENGTH = 43
DATA_KEY_BYTES = 32  # AES-256
PLACEHOLDER_MARKER = "CHANGE_ME"


class ConfigError(RuntimeError):
    """Raised when the environment is unsafe or incomplete. The app must not start."""


@dataclass(frozen=True)
class Settings:
    app_env: str
    secret_key: str
    data_encryption_key: bytes
    database_url: str
    enable_dev_login: bool
    hibp_check: bool

    # Keep secrets out of reprs, tracebacks and debug output.
    def __repr__(self) -> str:  # pragma: no cover - trivial
        return (
            f"Settings(app_env={self.app_env!r}, database_url=<set>, "
            f"enable_dev_login={self.enable_dev_login}, hibp_check={self.hibp_check}, "
            "secret_key=<hidden>, data_encryption_key=<hidden>)"
        )


def _require(env: Mapping[str, str], name: str) -> str:
    value = env.get(name)
    if value is None or value.strip() == "":
        raise ConfigError(f"{name} is not set. Run scripts/gen_keys.py or edit .env.")
    return value.strip()


def _flag(env: Mapping[str, str], name: str) -> bool:
    value = _require(env, name)
    if value not in ("0", "1"):
        raise ConfigError(f"{name} must be 0 or 1.")
    return value == "1"


def _secret_key(env: Mapping[str, str]) -> str:
    value = _require(env, "SECRET_KEY")
    if PLACEHOLDER_MARKER in value:
        raise ConfigError("SECRET_KEY still has the placeholder value. Run scripts/gen_keys.py.")
    if len(value) < MIN_SECRET_KEY_LENGTH:
        raise ConfigError(
            f"SECRET_KEY is too short (need at least {MIN_SECRET_KEY_LENGTH} characters, "
            "i.e. 32 random bytes)."
        )
    return value


def _data_key(env: Mapping[str, str]) -> bytes:
    value = _require(env, "DATA_ENCRYPTION_KEY")
    if PLACEHOLDER_MARKER in value:
        raise ConfigError(
            "DATA_ENCRYPTION_KEY still has the placeholder value. Run scripts/gen_keys.py."
        )
    try:
        key = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise ConfigError("DATA_ENCRYPTION_KEY is not valid base64.") from None
    if len(key) != DATA_KEY_BYTES:
        raise ConfigError(
            f"DATA_ENCRYPTION_KEY must decode to exactly {DATA_KEY_BYTES} bytes (AES-256)."
        )
    return key


def load_settings(env: Mapping[str, str]) -> Settings:
    """Validate every required variable. Raise ConfigError on the first problem."""
    app_env = _require(env, "APP_ENV")
    if app_env not in ALLOWED_ENVS:
        raise ConfigError(f"APP_ENV must be one of: {', '.join(ALLOWED_ENVS)}.")

    settings = Settings(
        app_env=app_env,
        secret_key=_secret_key(env),
        data_encryption_key=_data_key(env),
        database_url=_require(env, "DATABASE_URL"),
        enable_dev_login=_flag(env, "ENABLE_DEV_LOGIN"),
        hibp_check=_flag(env, "HIBP_CHECK"),
    )

    # The dev login bypasses authentication, so it may never run outside development.
    if settings.enable_dev_login and settings.app_env != "development":
        raise ConfigError("ENABLE_DEV_LOGIN=1 is only allowed when APP_ENV=development.")

    return settings


def flask_config(settings: Settings) -> dict:
    """Translate validated settings into Flask config, plus fixed security settings."""
    return {
        "APP_ENV": settings.app_env,
        "SECRET_KEY": settings.secret_key,
        "DATA_ENCRYPTION_KEY": settings.data_encryption_key,
        "SQLALCHEMY_DATABASE_URI": settings.database_url,
        "SQLALCHEMY_TRACK_MODIFICATIONS": False,
        "ENABLE_DEV_LOGIN": settings.enable_dev_login,
        "HIBP_CHECK": settings.hibp_check,
        # Never run with the Werkzeug debugger (it allows remote code execution).
        "DEBUG": False,
        "PREFERRED_URL_SCHEME": "https",
        # Base of links we e-mail (reset links). Fixed, NEVER taken from the Host
        # header, so an attacker cannot poison the link (DEC-30).
        "PUBLIC_BASE_URL": "https://127.0.0.1:5000",
        # Host-header allow-list (DEF-009), checked by app/request_context.py: any other
        # Host gets the generic 400 page, so a forged Host never reaches a view. The port
        # is ignored. (Flask's own TRUSTED_HOSTS breaks url_for on the error page.)
        "ALLOWED_HOSTS": ("127.0.0.1", "localhost"),
        # Session cookie (T4-support): the __Host- prefix forces Secure, Path=/ and
        # no Domain attribute, so a sibling subdomain cannot overwrite it.
        "SESSION_COOKIE_NAME": "__Host-session",
        "SESSION_COOKIE_SECURE": True,
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Strict",
        "SESSION_COOKIE_PATH": "/",
        "SESSION_COOKIE_DOMAIN": None,
        "PERMANENT_SESSION_LIFETIME": 30 * 60,
        # Cap every request body (T9 / ASVS v5.0.0-2.4.1 support). Our forms are tiny.
        "MAX_CONTENT_LENGTH": 16 * 1024,
        "MAX_FORM_MEMORY_SIZE": 16 * 1024,
        # CSRF (Flask-WTF). SSL_STRICT also checks the Referer is same-origin on HTTPS.
        "WTF_CSRF_ENABLED": True,
        "WTF_CSRF_SSL_STRICT": True,
        "WTF_CSRF_TIME_LIMIT": 3600,
        # Rate limiting (Flask-Limiter). In-memory storage: see docs/DECISIONS.md.
        "RATELIMIT_STORAGE_URI": "memory://",
        "RATELIMIT_HEADERS_ENABLED": False,
    }
