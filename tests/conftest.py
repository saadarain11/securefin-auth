"""Shared test fixtures.

Every test app gets fresh random keys and its own temporary instance folder
(database, logs), so tests never touch the real .env, database or app.log.
"""

from __future__ import annotations

import base64
import os
import re
import secrets

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from app import create_app
from app.extensions import db
from app.logging_setup import close_logging
from app.models import Role, User, seed_roles
from app.security.passwords import hash_password

BASE_URL = "https://localhost"
CSRF_RE = re.compile(r'name="csrf_token"[^>]*value="([^"]+)"')


def make_env(**changes: str) -> dict[str, str]:
    env = {
        "APP_ENV": "development",
        "SECRET_KEY": secrets.token_urlsafe(48),
        "DATA_ENCRYPTION_KEY": base64.b64encode(os.urandom(32)).decode("ascii"),
        "DATABASE_URL": "sqlite:///test.db",
        "HIBP_CHECK": "0",
    }
    env.update(changes)
    return env


@pytest.fixture
def make_app(tmp_path):
    """Factory: make_app(env_changes={...}, overrides={...}) -> ready app with tables."""
    created = []

    def _make(env_changes: dict | None = None, overrides: dict | None = None, setup=None):
        cfg = {"TESTING": True, "RATELIMIT_ENABLED": False}
        cfg.update(overrides or {})
        instance = tmp_path / f"instance{len(created)}"
        app = create_app(make_env(**(env_changes or {})), overrides=cfg,
                         instance_path=str(instance))

        app.extensions["access_signing_key"] = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
        if setup is not None:
            setup(app)  # e.g. register test-only routes before the first request
        with app.app_context():
            db.create_all()
            seed_roles()
        created.append(app)
        return app

    yield _make

    for app in created:
        with app.app_context():
            db.session.remove()
            db.engine.dispose()
        close_logging(app)


@pytest.fixture
def app(make_app):
    return make_app()


@pytest.fixture
def dev_app(make_app):
    return make_app()


@pytest.fixture
def client(app):
    return app.test_client()


def create_user(app, email: str, role_name: str = "customer", *, locked: bool = False,
                password: str = "correct horse battery staple") -> int:
    with app.app_context():
        role = db.session.execute(db.select(Role).filter_by(name=role_name)).scalar_one()
        user = User(email=email, password_hash=hash_password(password), role=role,
                    is_locked=locked)
        db.session.add(user)
        db.session.flush()
        user.set_personal_data("Test Person", "+60123456789")
        db.session.commit()
        return user.id


def get_csrf(client, path: str) -> str:
    page = client.get(path)
    match = CSRF_RE.search(page.get_data(as_text=True))
    assert match, f"no CSRF token found on {path}"
    return match.group(1)


def post_form(client, path: str, data: dict, *, form_page: str | None = None):
    """POST like a real browser on our site: with a CSRF token and same-origin Referer."""
    token = get_csrf(client, form_page or path)
    return client.post(path, data={**data, "csrf_token": token},
                       headers={"Referer": f"{BASE_URL}{form_page or path}"})


def dev_login(client, user_id: int):
    response = post_form(client, "/dev/login-as", {"user_id": str(user_id)})
    assert response.status_code == 303
    return response

def password_login(client, user_id: int, *, password="correct horse battery staple"):
    """Submit the real login form for a user who signs in without MFA."""
    with client.application.app_context():
        user = db.session.get(User, user_id)
        assert user is not None
        email = user.email

    response = post_form(client, "/login", {"email": email, "password": password})
    assert response.status_code == 303
    assert response.headers["Location"] == "/"
    return response


def admin_login(client, user_id: int, *, password="correct horse battery staple"):
    from time import time
    from unittest.mock import patch

    from app.security.crypto import decrypt_field, encrypt_field
    from app.security.mfa import _code_for_step, generate_totp_secret

    with client.application.app_context():
        user = db.session.get(User, user_id)
        assert user is not None
        assert user.role.name == "admin"
        email = user.email
        field = {"table": "users", "column": "totp_secret_enc", "row_id": user_id}

        if user.mfa_enabled:
            setup_key = decrypt_field(user.totp_secret_enc, **field)
        else:
            setup_key = generate_totp_secret()
            user.totp_secret_enc = encrypt_field(setup_key, **field)
            user.mfa_enabled = True
            db.session.commit()

        step = max(int(time()) // 30, (user.totp_last_step or 0) + 1)

    response = post_form(client, "/login", {"email": email, "password": password})
    assert response.status_code == 303
    path = "/login/mfa/challenge"
    assert response.headers["Location"] == path

    code = _code_for_step(base64.b32decode(setup_key), step)
    with patch("app.security.mfa.time", return_value=step * 30):
        response = post_form(client, path, {"code": code})

    assert response.status_code == 303
    assert response.headers["Location"] == "/"
    return response