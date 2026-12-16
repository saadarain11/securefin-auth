import pytest

from tests.conftest import create_user, post_form, admin_login


@pytest.mark.parametrize("role", ["customer", "support", "admin"])
def test_first_sign_in_requires_mfa_enrollment(app, client, role):
    email = "first-login@example.com"
    password = "correct horse battery staple"
    create_user(app, email, role, password=password)

    response = post_form(client, "/login", {"email": email, "password": password})

    assert response.status_code == 303
    assert response.headers["Location"] == "/login/mfa/enroll"
    assert client.get_cookie("securefin_access") is None
    assert client.get_cookie("securefin_refresh", path="/login") is None

def test_rejected_mfa_releases_write_lock_before_auditing(app, client, monkeypatch):
    from sqlalchemy import update

    from app.extensions import db
    from app.models import AuditLog, User

    email = "mfa-audit@example.com"
    password = "correct horse battery staple"
    user_id = create_user(app, email, password=password)
    admin_login(app.test_client(), user_id, password=password)

    response = post_form(client, "/login", {"email": email, "password": password})
    assert response.headers["Location"] == "/login/mfa/challenge"

    def reject_after_update(user, code):
        result = db.session.execute(
            update(User).where(User.id == -1).values(totp_last_step=0)
        )
        assert result.rowcount == 0
        return False

    monkeypatch.setattr(
        "app.blueprints.login.routes.verify_user_mfa", reject_after_update
    )
    response = post_form(client, "/login/mfa/challenge", {"code": "123456"})

    assert response.status_code == 200
    assert b"Invalid authenticator code" in response.data
    assert client.get_cookie("securefin_access") is None
    with app.app_context():
        event = db.session.scalar(
            db.select(AuditLog).filter_by(
                action="mfa.challenge", outcome="rejected", target_id=str(user_id)
            )
        )
        assert event is not None

def test_mfa_cooldown_survives_restarting_sign_in(app, client, monkeypatch):
    from app.security import login_backoff

    monkeypatch.setattr(login_backoff, "_attempts", {})
    monkeypatch.setattr(login_backoff, "monotonic", lambda: 100.0)

    email = "mfa-cooldown@example.com"
    password = "correct horse battery staple"
    user_id = create_user(app, email, password=password)
    admin_login(app.test_client(), user_id, password=password)

    credentials = {"email": email, "password": password}
    challenge = "/login/mfa/challenge"
    response = post_form(client, "/login", credentials)
    assert response.headers["Location"] == challenge

    monkeypatch.setattr(
        "app.blueprints.login.routes.verify_user_mfa", lambda user, code: False
    )
    for _ in range(3):
        response = post_form(client, challenge, {"code": "123456"})
        assert b"Invalid authenticator code" in response.data

    new_client = app.test_client()
    response = post_form(new_client, "/login", credentials)
    assert response.status_code == 429

def test_logout_revokes_refresh_token_without_access_cookie(app, client):
    from app.extensions import db
    from app.models import RefreshToken
    from app.security.refresh_tokens import hash_refresh_token

    user_id = create_user(app, "logout-refresh@example.com")
    admin_login(client, user_id)
    refresh_cookie = client.get_cookie("securefin_refresh", path="/login")
    assert refresh_cookie is not None

    client.delete_cookie("securefin_access", path="/")
    response = post_form(client, "/login/logout", {}, form_page="/login")

    assert response.status_code == 303
    assert client.get_cookie("securefin_refresh", path="/login") is None

    with app.app_context():
        token = db.session.scalar(
            db.select(RefreshToken).filter_by(
                token_hash=hash_refresh_token(refresh_cookie.value)
            )
        )
        assert token is not None
        assert token.revoked_at is not None

def test_refresh_restores_access_and_rotates_cookie(app, client):
    from app.extensions import db
    from app.models import RefreshToken
    from app.security.refresh_tokens import hash_refresh_token

    user_id = create_user(app, "refresh-session@example.com")
    admin_login(client, user_id)
    old_cookie = client.get_cookie("securefin_refresh", path="/login")
    assert old_cookie is not None

    client.delete_cookie("securefin_access", path="/")
    page = client.get("/")
    assert b"Signed in as" not in page.data
    assert b"Refresh session" in page.data

    response = post_form(client, "/login/refresh", {}, form_page="/")
    assert response.status_code == 303
    assert response.headers["Location"] == "/"
    assert b"Signed in as" in client.get("/").data

    new_cookie = client.get_cookie("securefin_refresh", path="/login")
    assert new_cookie is not None
    assert new_cookie.value != old_cookie.value

    with app.app_context():
        old_token = db.session.scalar(
            db.select(RefreshToken).filter_by(
                token_hash=hash_refresh_token(old_cookie.value)
            )
        )
        assert old_token is not None
        assert old_token.revoked_at is not None

def test_expired_access_token_is_rejected(app, client, monkeypatch):
    from datetime import timedelta

    from app.security import access_tokens

    user_id = create_user(app, "expired-access@example.com")
    admin_login(client, user_id)
    assert b"Signed in as" in client.get("/").data

    monkeypatch.setattr(access_tokens, "ACCESS_LIFETIME", timedelta(seconds=-1))
    with app.app_context():
        expired_token = access_tokens.issue_access_token(
            user_id, 0, access_tokens.get_access_signing_key()
        )

    client.set_cookie("securefin_access", expired_token, path="/")
    assert b"Signed in as" not in client.get("/").data

def test_login_backoff_grows_and_expires(monkeypatch):
    from app.security import login_backoff

    email = "backoff-test@example.com"
    monkeypatch.setattr(login_backoff, "_attempts", {})
    monkeypatch.setattr(login_backoff, "monotonic", lambda: 100.0)

    for _ in range(2):
        login_backoff.record_failure(email)
        assert not login_backoff.is_cooling_down(email)

    login_backoff.record_failure(email)
    assert login_backoff.is_cooling_down(email)

    monkeypatch.setattr(login_backoff, "monotonic", lambda: 105.0)
    assert not login_backoff.is_cooling_down(email)
    login_backoff.record_failure(email)

    monkeypatch.setattr(login_backoff, "monotonic", lambda: 110.0)
    assert login_backoff.is_cooling_down(email)

    monkeypatch.setattr(login_backoff, "monotonic", lambda: 115.0)
    assert not login_backoff.is_cooling_down(email)

@pytest.mark.parametrize("offset", [-2, -1, 0, 1, 2])
def test_mfa_enrollment_code_clock_tolerance(monkeypatch, offset):
    import base64

    from app.security import mfa

    current_step = 100
    monkeypatch.setattr(mfa, "time", lambda: current_step * 30)
    setup_key = mfa.generate_totp_secret()
    secret = base64.b32decode(setup_key)
    code_step = current_step + offset
    code = mfa._code_for_step(secret, code_step)

    expected = code_step if abs(offset) <= 1 else None
    assert mfa.match_setup_code(setup_key, code) == expected

def test_access_token_signed_by_another_key_is_rejected():
    from cryptography.hazmat.primitives.asymmetric import rsa

    from app.security.access_tokens import issue_access_token, verify_access_token

    trusted_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    assert verify_access_token(
        issue_access_token(1, 0, trusted_key), trusted_key.public_key()
    ) == (1, 0)
    assert verify_access_token(
        issue_access_token(1, 0, other_key), trusted_key.public_key()
    ) is None

def test_access_token_verifier_allows_only_rs256(app, monkeypatch):
    from app.security import access_tokens

    real_decode = access_tokens.jwt.decode
    allowed_algorithms = []

    def capture_algorithms(*args, **kwargs):
        allowed_algorithms.append(kwargs["algorithms"])
        return real_decode(*args, **kwargs)

    monkeypatch.setattr(access_tokens.jwt, "decode", capture_algorithms)

    with app.app_context():
        key = access_tokens.get_access_signing_key()
        token = access_tokens.issue_access_token(1, 0, key)
        assert access_tokens.verify_access_token(token, key.public_key()) == (1, 0)

    assert allowed_algorithms == [["RS256"]]

def test_reused_totp_code_is_rejected_and_audited(app, client, monkeypatch):
    import base64

    from app.extensions import db
    from app.models import AuditLog, User
    from app.security import mfa
    from app.security.crypto import encrypt_field

    email = "mfa-reused@example.com"
    password = "correct horse battery staple"
    user_id = create_user(app, email, password=password)
    step = 100
    monkeypatch.setattr(mfa, "time", lambda: step * 30)

    setup_key = mfa.generate_totp_secret()
    code = mfa._code_for_step(base64.b32decode(setup_key), step)

    with app.app_context():
        user = db.session.get(User, user_id)
        user.totp_secret_enc = encrypt_field(
            setup_key, table="users", column="totp_secret_enc", row_id=user_id
        )
        user.mfa_enabled = True
        user.totp_last_step = step
        db.session.commit()

    response = post_form(client, "/login", {"email": email, "password": password})
    assert response.headers["Location"] == "/login/mfa/challenge"

    response = post_form(client, "/login/mfa/challenge", {"code": code})
    assert response.status_code == 200
    assert b"Invalid authenticator code" in response.data
    assert client.get_cookie("securefin_access") is None

    with app.app_context():
        event = db.session.scalar(
            db.select(AuditLog).filter_by(
                action="mfa.challenge", outcome="rejected", target_id=str(user_id)
            )
        )
        assert event is not None

def test_reused_refresh_token_revokes_replacement(app, client):
    from app.extensions import db
    from app.models import RefreshToken
    from app.security.refresh_tokens import hash_refresh_token

    user_id = create_user(app, "refresh-reuse@example.com")
    admin_login(client, user_id)
    original = client.get_cookie("securefin_refresh", path="/login")
    assert original is not None

    response = post_form(client, "/login/refresh", {}, form_page="/")
    assert response.status_code == 303
    replacement = client.get_cookie("securefin_refresh", path="/login")
    assert replacement is not None
    assert replacement.value != original.value

    second_client = app.test_client()
    second_client.set_cookie("securefin_refresh", original.value, path="/login")
    response = post_form(second_client, "/login/refresh", {}, form_page="/")
    assert response.status_code == 401

    with app.app_context():
        token = db.session.scalar(
            db.select(RefreshToken).filter_by(
                token_hash=hash_refresh_token(replacement.value)
            )
        )
        assert token is not None
        assert token.revoked_at is not None

def test_access_token_verifier_handles_algorithm_rejection(app, monkeypatch):
    from app.security import access_tokens

    def reject_algorithm(*args, **kwargs):
        raise access_tokens.jwt.InvalidAlgorithmError("Algorithm not allowed")

    monkeypatch.setattr(access_tokens.jwt, "decode", reject_algorithm)

    with app.app_context():
        key = access_tokens.get_access_signing_key()
        assert access_tokens.verify_access_token("unused", key.public_key()) is None