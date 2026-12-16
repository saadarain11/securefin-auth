"""Password reset (Phase 5). Threats T3, T7, T9, T6, T8.

ASVS v5.0.0-6.3.8, 2.4.1, 11.5.1, 6.4.3, 6.3.7, 7.4.3.
"""

from __future__ import annotations

import os
import re
from datetime import timedelta

import pytest

from app.extensions import db
from app.models import AuditLog, PasswordResetToken, RefreshToken, User, utcnow
from app.security import reset_tokens
from app.security.passwords import hash_password, verify
from tests.conftest import BASE_URL, CSRF_RE, create_user, get_csrf, post_form

OLD_PASSWORD = "correct horse battery staple"
NEW_PASSWORD = "a brand new sentence for me"
LINK_RE = re.compile(r"https://127\.0\.0\.1:5000/reset/([A-Za-z0-9_-]{43})")
GENERIC = "If an account exists for that email address"


def request_reset(client, email="alice@example.com"):
    return post_form(client, "/reset/request", {"email": email}, form_page="/reset/request")


def outbox(app) -> list[str]:
    folder = app.instance_path + "/mail_outbox"
    if not os.path.isdir(folder):
        return []
    return [open(os.path.join(folder, n), encoding="utf-8").read() for n in sorted(os.listdir(folder))]


def tokens_in_outbox(app) -> list[str]:
    return [m.group(1) for body in outbox(app) for m in [LINK_RE.search(body)] if m]


def open_link(client, token):
    """Like a browser: open the e-mailed link, then press Continue (POST /reset/start)."""
    page = client.get(f"/reset/{token}")
    match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', page.get_data(as_text=True))
    return client.post("/reset/start", data={"csrf_token": match.group(1), "token": token},
                       headers={"Referer": f"{BASE_URL}/reset/{token}"})


def confirm(client, password=NEW_PASSWORD, confirm_pw=None, **extra):
    data = {"new_password": password, "confirm_password": confirm_pw or password, **extra}
    # The CSRF token comes from the request page (the confirm page has no form while
    # the link is invalid); the session is the same, so the token is valid.
    token = get_csrf(client, "/reset/request")
    return client.post("/reset/confirm", data={**data, "csrf_token": token},
                       headers={"Referer": f"{BASE_URL}/reset/confirm"})


def full_reset(app, client, email="alice@example.com"):
    request_reset(client, email)
    token = tokens_in_outbox(app)[-1]
    open_link(client, token)
    return token


@pytest.fixture
def alice(app):
    return create_user(app, "alice@example.com", password=OLD_PASSWORD)


def user_row(app, user_id):
    with app.app_context():
        u = db.session.get(User, user_id)
        return u.password_hash, u.token_version


def audit_rows(app):
    with app.app_context():
        return db.session.execute(db.select(AuditLog).order_by(AuditLog.id)).scalars().all()


# --- request page: no enumeration (T7) -----------------------------------------


def test_unknown_and_known_email_get_identical_responses(app, client, alice):
    known = request_reset(client, "alice@example.com")
    other = app.test_client()
    unknown = request_reset(other, "nobody@example.com")
    assert known.status_code == unknown.status_code == 303
    assert known.headers["Location"] == unknown.headers["Location"]
    page_a = client.get(known.headers["Location"]).get_data(as_text=True)
    page_b = other.get(unknown.headers["Location"]).get_data(as_text=True)
    assert CSRF_RE.sub("", page_a) == CSRF_RE.sub("", page_b)
    assert GENERIC in page_a


def test_only_the_known_account_gets_an_email(app, client, alice):
    request_reset(client, "nobody@example.com")
    assert outbox(app) == []
    request_reset(client, "alice@example.com")
    assert len(outbox(app)) == 1


def test_email_case_is_ignored(app, client, alice):
    request_reset(client, "  ALICE@Example.com ")
    assert len(tokens_in_outbox(app)) == 1


def test_malformed_email_shows_field_error_and_sends_nothing(app, client, alice):
    page = request_reset(client, "not-an-email")
    assert page.status_code == 200
    assert "valid email" in page.get_data(as_text=True)
    assert outbox(app) == []


def test_locked_account_gets_the_same_answer_but_no_mail(app, client):
    create_user(app, "locked@example.com", locked=True)
    response = request_reset(client, "locked@example.com")
    assert response.status_code == 303 and outbox(app) == []


@pytest.mark.parametrize("case", ["unknown", "known", "locked", "capped"])
def test_every_request_path_runs_the_count_query_exactly_once(app, client, monkeypatch, case):
    """DEF-007: same DB work on every path, so timing does not reveal the account state."""
    create_user(app, "alice@example.com", password=OLD_PASSWORD)
    create_user(app, "locked@example.com", locked=True)
    if case == "capped":
        for _ in range(reset_tokens.MAX_TOKENS_PER_ACCOUNT_PER_HOUR):
            request_reset(client)
    calls = []
    real = reset_tokens.recent_token_count
    monkeypatch.setattr(reset_tokens, "recent_token_count",
                        lambda uid: calls.append(uid) or real(uid))
    email = {"unknown": "nobody@example.com", "locked": "locked@example.com"}.get(
        case, "alice@example.com")
    assert request_reset(client, email).status_code == 303
    assert len(calls) == 1


# --- token storage ----------------------------------------------------------------


def test_token_is_256_bit_and_only_its_hash_is_stored(app, client, alice):
    request_reset(client)
    (token,) = tokens_in_outbox(app)
    assert len(token) == 43
    with app.app_context():
        row = db.session.execute(db.select(PasswordResetToken)).scalar_one()
        assert row.token_hash == reset_tokens.hash_token(token) and len(row.token_hash) == 64
        assert token not in row.token_hash
        assert timedelta(minutes=14) < row.expires_at - row.created_at <= timedelta(minutes=15)
        assert row.used_at is None


def test_new_request_invalidates_the_older_token(app, client, alice):
    request_reset(client)
    request_reset(client)
    first, second = tokens_in_outbox(app)  # file names within one second are unordered
    with app.app_context():
        rows = db.session.execute(
            db.select(PasswordResetToken).order_by(PasswordResetToken.id)
        ).scalars().all()
        older, newer = rows
        by_hash = {reset_tokens.hash_token(t): t for t in (first, second)}
        old, new = by_hash[older.token_hash], by_hash[newer.token_hash]
        assert reset_tokens.lookup_valid(old) is None
        assert reset_tokens.lookup_valid(new) is not None
    open_link(client, old)
    assert confirm(client).status_code == 400


def test_fourth_request_in_an_hour_is_generic_but_sends_no_email(app, client, alice):
    for _ in range(3):
        assert request_reset(client).status_code == 303
    assert len(outbox(app)) == 3
    fourth = request_reset(client)
    assert fourth.status_code == 303
    assert GENERIC in client.get(fourth.headers["Location"]).get_data(as_text=True)
    assert len(outbox(app)) == 3
    with app.app_context():
        assert db.session.scalar(db.select(db.func.count(PasswordResetToken.id))) == 3


def test_per_ip_limit_returns_429_on_the_sixth_request(make_app):
    app = make_app(overrides={"RATELIMIT_ENABLED": True})
    client = app.test_client()
    codes = [request_reset(client, f"u{i}@example.com").status_code for i in range(6)]
    assert codes == [303] * 5 + [429]


# --- link: token leaves the URL (DEC-12) ----------------------------------------


def test_link_shows_a_continue_page_and_does_not_validate_the_token(app, client, alice):
    page = client.get("/reset/" + "A" * 43)  # unknown token: same page as a real one
    html = page.get_data(as_text=True)
    assert page.status_code == 200 and "Continue" in html and 'name="csrf_token"' in html
    assert page.headers["Cache-Control"] == "no-store"


def test_start_moves_the_token_into_the_session_and_redirects(app, client, alice):
    request_reset(client)
    (token,) = tokens_in_outbox(app)
    response = open_link(client, token)
    assert response.status_code == 303
    assert response.headers["Location"].endswith("/reset/confirm")
    assert token not in response.headers["Location"]
    assert response.headers["Referrer-Policy"] == "no-referrer"
    page = client.get("/reset/confirm")
    assert page.status_code == 200 and "new-password" in page.get_data(as_text=True)
    assert page.headers["Referrer-Policy"] == "same-origin"  # form POST keeps working


def test_start_needs_csrf_and_a_well_formed_token(app, client, alice):
    request_reset(client)
    (token,) = tokens_in_outbox(app)
    assert client.post("/reset/start", data={"token": token}).status_code == 400
    csrf = get_csrf(client, "/reset/request")
    client.post("/reset/start", data={"csrf_token": csrf, "token": "short"},
                headers={"Referer": f"{BASE_URL}/reset/x"})
    assert client.get("/reset/confirm").status_code == 400


def test_confirm_without_a_token_is_a_generic_invalid_page(client):
    page = client.get("/reset/confirm")
    assert page.status_code == 400
    assert "cannot be used" in page.get_data(as_text=True)


# --- confirm: happy path ---------------------------------------------------------


def test_successful_reset_changes_password_revokes_sessions_and_notifies(app, client, alice):
    with app.app_context():
        db.session.add(RefreshToken(user_id=alice, token_hash="h" * 64, family_id="f",
                                    expires_at=utcnow() + timedelta(days=1)))
        db.session.commit()
    _, version_before = user_row(app, alice)
    full_reset(app, client)
    response = confirm(client)
    assert response.status_code == 303 and response.headers["Location"].endswith("/reset/done")
    new_hash, version_after = user_row(app, alice)
    assert verify(new_hash, NEW_PASSWORD) and not verify(new_hash, OLD_PASSWORD)
    assert new_hash.startswith("$argon2id$")
    assert version_after == version_before + 1
    with app.app_context():
        assert db.session.execute(db.select(RefreshToken)).scalar_one().revoked_at is not None
    assert any("password was changed" in body for body in outbox(app))
    (event,) = [r for r in audit_rows(app) if r.action == "password_reset.confirm"]
    assert event.outcome == "success" and event.target_id == str(alice)


def test_reset_signs_out_an_access_token_session(app, monkeypatch):
    from tests.conftest import admin_login

    uid = create_user(app, "alice@example.com", password=OLD_PASSWORD)
    victim = app.test_client()
    admin_login(victim, uid, password=OLD_PASSWORD)
    assert b"Signed in as" in victim.get("/").data

    monkeypatch.setattr(
        "app.blueprints.reset.routes.verify_user_mfa",
        lambda user, code: code == "000000",
    )
    reset_client = app.test_client()
    full_reset(app, reset_client)
    assert confirm(reset_client, mfa_code="000000").status_code == 303

    assert b"Signed in as" not in victim.get("/").data

# --- confirm: abuse cases ----------------------------------------------------------


def test_token_cannot_be_reused(app, client, alice):
    token = full_reset(app, client)
    assert confirm(client).status_code == 303
    other = app.test_client()
    open_link(other, token)
    assert confirm(other, "yet another long passphrase").status_code == 400
    assert verify(user_row(app, alice)[0], NEW_PASSWORD)


def test_expired_token_is_refused(app, client, alice):
    request_reset(client)
    (token,) = tokens_in_outbox(app)
    with app.app_context():
        row = db.session.execute(db.select(PasswordResetToken)).scalar_one()
        row.expires_at = utcnow() - timedelta(seconds=1)
        db.session.commit()
    open_link(client, token)
    assert client.get("/reset/confirm").status_code == 400
    assert confirm(client).status_code == 400
    assert verify(user_row(app, alice)[0], OLD_PASSWORD)


def test_token_expiring_between_page_and_post_is_refused(app, client, alice):
    full_reset(app, client)
    assert client.get("/reset/confirm").status_code == 200
    with app.app_context():
        row = db.session.execute(db.select(PasswordResetToken)).scalar_one()
        row.expires_at = utcnow() - timedelta(seconds=1)
        db.session.commit()
    assert confirm(client).status_code == 400
    assert verify(user_row(app, alice)[0], OLD_PASSWORD)


@pytest.mark.parametrize("mutate", [
    lambda t: t[:-1] + ("A" if t[-1] != "A" else "B"),  # one character changed
    lambda t: t[:-1],  # truncated
    lambda t: t + "A",  # too long
    lambda t: "A" * 43,  # well-formed but unknown
    lambda t: t.replace(t[0], "!", 1),  # illegal character
])
def test_tampered_token_is_refused(app, client, alice, mutate):
    request_reset(client)
    (token,) = tokens_in_outbox(app)
    other = app.test_client()
    open_link(other, mutate(token))
    assert other.get("/reset/confirm").status_code == 400
    assert confirm(other).status_code == 400
    assert verify(user_row(app, alice)[0], OLD_PASSWORD)


def test_consume_is_single_use(app, client, alice):
    request_reset(client)
    (token,) = tokens_in_outbox(app)
    with app.app_context():
        row = reset_tokens.lookup_valid(token)
        assert reset_tokens.consume(row) is True
        assert reset_tokens.consume(row) is False


@pytest.mark.parametrize("password, expected", [
    ("short", "at least 15"),
    ("films+pic+galeries", "too common"),
    (OLD_PASSWORD, "not used"),
    ("alice and a long sentence", "first part of your email"),
])
def test_bad_new_password_is_rejected_and_token_stays_usable(app, client, alice, password, expected):
    full_reset(app, client)
    page = confirm(client, password)
    assert page.status_code == 200 and expected in page.get_data(as_text=True)
    assert verify(user_row(app, alice)[0], OLD_PASSWORD)
    assert confirm(client).status_code == 303  # the same link still works


def test_mismatched_confirmation_is_rejected(app, client, alice):
    full_reset(app, client)
    page = confirm(client, NEW_PASSWORD, "something else entirely")
    assert "do not match" in page.get_data(as_text=True)


def test_confirm_post_needs_a_csrf_token(app, client, alice):
    full_reset(app, client)
    response = client.post("/reset/confirm", data={"new_password": NEW_PASSWORD,
                                                   "confirm_password": NEW_PASSWORD},
                           headers={"Referer": f"{BASE_URL}/reset/confirm"})
    assert response.status_code == 400
    assert verify(user_row(app, alice)[0], OLD_PASSWORD)


def test_request_post_needs_a_csrf_token(app, client, alice):
    response = client.post("/reset/request", data={"email": "alice@example.com"})
    assert response.status_code == 400 and outbox(app) == []


# --- MFA fails closed (6.4.3) -------------------------------------------------------


def test_mfa_user_cannot_reset_until_part_a(app, client):
    uid = create_user(app, "mfa@example.com", password=OLD_PASSWORD)
    with app.app_context():
        db.session.get(User, uid).mfa_enabled = True
        db.session.commit()
    full_reset(app, client, "mfa@example.com")
    assert "Authentication code" in client.get("/reset/confirm").get_data(as_text=True)
    before = user_row(app, uid)
    for code in ("123456", ""):
        response = confirm(client, mfa_code=code)
        assert response.status_code == 403
    assert user_row(app, uid) == before  # password and token_version untouched
    assert any(r.outcome == "mfa_refused" for r in audit_rows(app))


def test_mfa_user_with_a_working_verifier_can_reset(app, client, monkeypatch):
    uid = create_user(app, "mfa@example.com", password=OLD_PASSWORD)
    with app.app_context():
        db.session.get(User, uid).mfa_enabled = True
        db.session.commit()
    monkeypatch.setattr("app.blueprints.reset.routes.verify_user_mfa",
                        lambda user, code: code == "000000")
    full_reset(app, client, "mfa@example.com")
    assert confirm(client, mfa_code="111111").status_code == 403
    assert confirm(client, mfa_code="000000").status_code == 303


def test_mfa_verifier_crash_is_treated_as_failure(app, client, monkeypatch):
    uid = create_user(app, "mfa@example.com", password=OLD_PASSWORD)
    with app.app_context():
        db.session.get(User, uid).mfa_enabled = True
        db.session.commit()

    def boom(user, code):
        raise RuntimeError("boom")

    monkeypatch.setattr("app.blueprints.reset.routes.verify_user_mfa", boom)
    full_reset(app, client, "mfa@example.com")
    assert confirm(client, mfa_code="000000").status_code == 403


def test_non_mfa_user_is_not_asked_for_a_code(app, client, alice):
    full_reset(app, client)
    assert "Authentication code" not in client.get("/reset/confirm").get_data(as_text=True)


# --- the token is never logged (T6, T8) -----------------------------------------------


def test_token_never_reaches_logs_audit_or_the_mail_log_line(app, client, alice):
    request_reset(client)
    (token,) = tokens_in_outbox(app)
    open_link(client, token)
    client.get(f"/reset/{token}")  # the link page itself (path contains the token)
    confirm(client)
    app.logger.info("GET /reset/%s 303", token)  # what the access log would print
    for handler in app.logger.handlers:
        handler.flush()
    log_text = open(app.instance_path + "/logs/app.log", encoding="utf-8").read()
    assert token not in log_text
    assert "email queued kind=password_reset" in log_text
    rows = audit_rows(app)
    blob = " ".join(f"{r.action} {r.outcome} {r.details} {r.target_type}" for r in rows)
    assert token not in blob and reset_tokens.hash_token(token) not in blob
    assert NEW_PASSWORD not in blob and "alice@example.com" not in blob
    assert any(r.action == "password_reset.request" and r.outcome == "sent" for r in rows)


def test_audit_chain_stays_valid_after_a_reset(app, client, alice):
    from app.security.audit import verify_chain

    full_reset(app, client)
    confirm(client)
    with app.app_context():
        assert verify_chain().ok


def test_request_for_unknown_email_is_audited_without_the_address(app, client):
    request_reset(client, "ghost@example.com")
    (row,) = [r for r in audit_rows(app) if r.action == "password_reset.request"]
    assert row.outcome == "unknown_account" and "ghost" not in (row.details or "")


def test_reset_link_ignores_the_host_header(app, client, alice):
    client.post("/reset/request", data={"email": "alice@example.com",
                                        "csrf_token": get_csrf(client, "/reset/request")},
                headers={"Host": "evil.example", "Referer": "https://evil.example/reset/request"})
    for body in outbox(app):
        assert "evil.example" not in body
