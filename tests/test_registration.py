"""Registration (Phase 3). Threats T5, T7, T8, T9.

ASVS v5.0.0-2.2.1, 2.4.1, 6.2.1, 6.2.4, 6.2.9, 6.3.8, 15.3.3, 1.2.1, 1.2.4, 16.3.3.
"""

from __future__ import annotations

import pytest
from sqlalchemy import func, text

from app.extensions import db
from app.models import AuditLog, User
from app.security.audit import verify_chain
from tests.conftest import BASE_URL, get_csrf, post_form

PASSWORD = "correct horse battery staple"
GOOD = {
    "email": "alice@example.com",
    "full_name": "Alice O'Neil-Tan",
    "phone": "+60123456789",
    "password": PASSWORD,
    "confirm_password": PASSWORD,
}
GENERIC = "If this email can be used, you'll receive a confirmation."


def register(client, **changes):
    data = {**GOOD, **changes}
    return post_form(client, "/register", data, form_page="/register")


def user_count(app) -> int:
    with app.app_context():
        return db.session.scalar(db.select(func.count(User.id)))


def audit_rows(app):
    with app.app_context():
        return db.session.execute(db.select(AuditLog).order_by(AuditLog.id)).scalars().all()


def outbox(app):
    folder = app.instance_path + "/mail_outbox"
    import os

    if not os.path.isdir(folder):
        return []
    return [open(os.path.join(folder, n), encoding="utf-8").read() for n in sorted(os.listdir(folder))]


# --- happy path ----------------------------------------------------------------


def test_register_page_loads_with_csrf_and_password_manager_friendly_fields(client):
    page = client.get("/register")
    html = page.get_data(as_text=True)
    assert page.status_code == 200
    assert 'name="csrf_token"' in html
    assert 'autocomplete="new-password"' in html
    assert "onpaste" not in html.lower()  # ASVS 6.2.7: paste is allowed
    assert page.headers["Cache-Control"] == "no-store"


def test_successful_registration_creates_a_customer_and_shows_generic_message(app, client):
    response = register(client)
    assert response.status_code == 303
    assert response.headers["Location"].endswith("/register/submitted")
    assert "receive a confirmation" in client.get("/register/submitted").get_data(as_text=True)
    with app.app_context():
        user = db.session.execute(db.select(User)).scalar_one()
        assert user.email == "alice@example.com"
        assert user.role.name == "customer"
        assert user.is_locked is False and user.mfa_enabled is False
        assert user.token_version == 0
        assert user.password_hash.startswith("$argon2id$")
        assert user.get_full_name() == "Alice O'Neil-Tan"
        assert user.get_phone() == "+60123456789"


def test_email_is_lowercased_and_trimmed(app, client):
    register(client, email="  Alice@Example.COM ")
    with app.app_context():
        assert db.session.execute(db.select(User)).scalar_one().email == "alice@example.com"


def test_name_and_phone_are_not_stored_in_plaintext(app, client):
    register(client)
    with app.app_context():
        row = db.session.execute(
            text("SELECT full_name_enc, phone_enc, password_hash FROM users WHERE email = :e"),
            {"e": "alice@example.com"},
        ).one()
    for stored in row:
        assert "Alice" not in stored and "60123456789" not in stored and PASSWORD not in stored


def test_unicode_name_and_long_passphrase_are_accepted(app, client):
    register(client, full_name="José Müller-Çelik", password="p" * 64 + " ünï", confirm_password="p" * 64 + " ünï")
    assert user_count(app) == 1


# --- mass assignment -------------------------------------------------------------


def test_role_admin_in_the_request_is_ignored(app, client):
    response = register(
        client, role="admin", role_id="3", is_admin="1", is_locked="1",
        mfa_enabled="1", token_version="99", id="1", permissions="users:read",
    )
    assert response.status_code == 303
    with app.app_context():
        user = db.session.execute(db.select(User)).scalar_one()
        assert user.role.name == "customer"
        assert user.is_locked is False
        assert user.mfa_enabled is False
        assert user.token_version == 0
        assert user.id == 1  # assigned by the database, not by the client


# --- no user enumeration -----------------------------------------------------------


def _comparable(response):
    headers = {k: v for k, v in response.headers if k.lower() not in ("date", "set-cookie", "x-request-id")}
    return response.status_code, headers


def test_duplicate_email_gets_an_identical_response(app):
    first, second = app.test_client(), app.test_client()
    new = register(first)
    dup = register(second)  # same address again, from a different browser
    a, b = _comparable(new), _comparable(dup)
    assert a == b, {k: (a[1].get(k), b[1].get(k)) for k in set(a[1]) | set(b[1]) if a[1].get(k) != b[1].get(k)}
    new_page = first.get(new.headers["Location"]).get_data(as_text=True)
    dup_page = second.get(dup.headers["Location"]).get_data(as_text=True)
    import re

    strip = lambda html: re.sub(r'value="[^"]*"', "", html)  # noqa: E731 - csrf tokens differ
    assert strip(new_page) == strip(dup_page)
    assert user_count(app) == 1


def test_duplicate_with_different_case_and_password_is_still_generic(app):
    register(app.test_client())
    other = register(app.test_client(), email="ALICE@example.com",
                     password="another long passphrase here", confirm_password="another long passphrase here")
    assert other.status_code == 303 and other.headers["Location"].endswith("/register/submitted")
    assert user_count(app) == 1


def test_existing_owner_is_notified_by_mock_email(app):
    register(app.test_client())
    register(app.test_client())
    mails = outbox(app)
    assert len(mails) == 2
    assert any("Welcome to SecureFin" in m for m in mails)
    assert any("already has an account" in m and "To: alice@example.com" in m for m in mails)
    assert not any(PASSWORD in m for m in mails)


def test_mail_log_line_has_no_recipient(app, client, caplog):
    with caplog.at_level("INFO", logger="app.mailer"):
        register(client)
    assert "email queued" in caplog.text
    assert "alice@example.com" not in caplog.text


# --- password policy through the form ------------------------------------------------


@pytest.mark.parametrize(
    "password",
    [
        "tiny-pw",
        "a" * 14,
        "x" * 129,
        "alice-is-my-password-1",       # contains the email local part
    ],
)
def test_weak_or_invalid_password_is_rejected(app, client, password):
    response = register(client, password=password, confirm_password=password)
    assert response.status_code == 200  # form shown again, not a redirect
    assert user_count(app) == 0
    assert password not in response.get_data(as_text=True)


def test_common_password_is_rejected(app, client):
    from app.security import password_policy as pp

    common = next(w for w in pp._common_passwords() if len(w) >= pp.MIN_LENGTH)
    response = register(client, password=common, confirm_password=common)
    assert "too common" in response.get_data(as_text=True)
    assert user_count(app) == 0


def test_mismatched_confirmation_is_rejected(app, client):
    response = register(client, confirm_password=PASSWORD + "x")
    assert "do not match" in response.get_data(as_text=True)
    assert user_count(app) == 0


def test_hibp_check_runs_only_when_enabled(make_app, monkeypatch):
    calls = []
    monkeypatch.setattr("app.security.password_policy.is_breached", lambda pw: calls.append(1) or True)
    off = make_app()
    register(off.test_client())
    assert calls == [] and user_count(off) == 1
    on = make_app({"HIBP_CHECK": "1"})
    response = register(on.test_client())
    assert calls == [1] and "data breach" in response.get_data(as_text=True)
    assert user_count(on) == 0


# --- field validation --------------------------------------------------------------


@pytest.mark.parametrize(
    "field,value",
    [
        ("email", "not-an-email"),
        ("email", "a" * 250 + "@example.com"),
        ("email", ""),
        ("full_name", "A"),
        ("full_name", "N" * 81),
        ("full_name", "Alice 123"),
        ("full_name", "<script>alert(1)</script>"),
        ("full_name", "  ... "),
        ("phone", "1234567"),
        ("phone", "1" * 16),
        ("phone", "+60 12 345 6789"),
        ("phone", "+60123\n45678"),
        ("phone", "０１２３４５６７８９"),   # full-width digits are not ASCII digits
        ("phone", "abc12345678"),
    ],
)
def test_allow_list_rejects_bad_fields(app, client, field, value):
    response = register(client, **{field: value})
    assert response.status_code == 200
    assert user_count(app) == 0


def test_script_in_a_field_is_never_echoed_unescaped(client):
    html = register(client, full_name="<script>alert(1)</script>").get_data(as_text=True)
    assert "<script>alert(1)" not in html
    assert "&lt;script&gt;" in html


def test_missing_fields_are_rejected(app, client):
    response = post_form(client, "/register", {"email": "alice@example.com"}, form_page="/register")
    assert response.status_code == 200
    assert user_count(app) == 0


# --- SQL injection -------------------------------------------------------------------

SQLI = ["' OR '1'='1", "'; DROP TABLE users;--", '" OR ""="', "1; SELECT * FROM users --", "') OR 1=1 --"]


@pytest.mark.parametrize("payload", SQLI)
@pytest.mark.parametrize("field", ["email", "full_name", "phone", "password"])
def test_sql_injection_strings_in_every_field_are_harmless(app, client, field, payload):
    changes = {field: payload}
    if field == "password":
        changes["password"] = changes["confirm_password"] = payload + " padding 15+"
    if field == "email":
        payload = payload + "@example.com"
        changes["email"] = payload
    register(client, **changes)

    with app.app_context():
        # the table still exists and holds at most the one row we tried to add
        users = db.session.execute(db.select(User)).scalars().all()
        assert len(users) <= 1
        if users and field == "email":
            assert users[0].email == payload.lower()  # stored as plain data
        # a second, normal registration still works => no damage
    assert register(app.test_client(), email="bob@example.com").status_code == 303
    assert user_count(app) >= 1


# --- over-long input / body cap ----------------------------------------------------------


def test_over_long_body_gets_generic_413(app, client):
    response = client.post("/register", data={"email": "a" * 20000},
                           headers={"Referer": f"{BASE_URL}/register"})
    assert response.status_code == 413
    html = response.get_data(as_text=True)
    assert "Request too large" in html and "Traceback" not in html
    assert user_count(app) == 0


# --- CSRF -------------------------------------------------------------------------------


def test_missing_csrf_token_is_rejected_and_audited(app, client):
    client.get("/register")
    response = client.post("/register", data=GOOD, headers={"Referer": f"{BASE_URL}/register"})
    assert response.status_code == 400
    assert "Bad request" in response.get_data(as_text=True)
    assert user_count(app) == 0
    assert any(r.action == "csrf.failed" for r in audit_rows(app))


def test_wrong_csrf_token_is_rejected(app, client):
    client.get("/register")
    response = client.post("/register", data={**GOOD, "csrf_token": "forged"},
                           headers={"Referer": f"{BASE_URL}/register"})
    assert response.status_code == 400
    assert user_count(app) == 0


def test_cross_site_referer_is_rejected(app, client):

    token = get_csrf(client, "/register")
    response = client.post("/register", data={**GOOD, "csrf_token": token},
                           headers={"Referer": "https://evil.example/"})
    assert response.status_code == 400
    assert user_count(app) == 0


def test_only_post_changes_state(client):
    assert client.put("/register").status_code == 405
    assert client.delete("/register").status_code == 405


# --- rate limit ----------------------------------------------------------------------------


def test_eleventh_registration_post_in_an_hour_gets_generic_429(make_app):
    app = make_app(overrides={"RATELIMIT_ENABLED": True})
    client = app.test_client()
    for _ in range(10):
        assert register(client, email="not-an-email").status_code == 200
    response = register(client, email="not-an-email")
    assert response.status_code == 429
    html = response.get_data(as_text=True)
    assert "Too many requests" in html and "limit" not in html.lower().replace("too many", "")
    assert any(r.action == "rate_limit.exceeded" for r in audit_rows(app))


def test_get_requests_do_not_use_the_registration_limit(make_app):
    app = make_app(overrides={"RATELIMIT_ENABLED": True})
    client = app.test_client()
    for _ in range(15):
        assert client.get("/register").status_code == 200


# --- audit ---------------------------------------------------------------------------------


def test_every_attempt_is_audited_without_secrets_or_personal_data(app):
    register(app.test_client())                                   # success
    register(app.test_client())                                   # duplicate
    register(app.test_client(), email="bob@example.com", password="tiny-pw", confirm_password="tiny-pw")  # rejected
    rows = [r for r in audit_rows(app) if r.action == "register"]
    assert [r.outcome for r in rows] == ["success", "duplicate", "rejected"]
    assert rows[0].target_type == "user" and rows[0].target_id == "1"
    assert rows[2].details == '{"fields":"password"}'
    dump = " ".join(str(v) for r in audit_rows(app) for v in (r.details, r.target_id, r.action))
    for secret in (PASSWORD, "tiny-pw", "Alice", "60123456789", "alice@example.com"):
        assert secret not in dump
    with app.app_context():
        assert verify_chain().ok


def test_audit_rows_carry_ip_and_request_id(app, client):
    register(client)
    row = [r for r in audit_rows(app) if r.action == "register"][0]
    assert row.ip == "127.0.0.1" and row.request_id not in ("", "-")


def test_register_endpoints_are_public_and_marked(app):
    from app.security.authz import access_marker

    for endpoint in ("register.register", "register.submitted"):
        assert access_marker(app.view_functions[endpoint]) == "public"
