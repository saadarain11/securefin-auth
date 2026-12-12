"""Audit log (T6): append-only, hash chain, tamper detection, injection, no secrets.

ASVS v5.0.0-16.2.1, 16.2.5, 16.4.1, 16.4.2.
"""

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.extensions import db
from app.models import AuditLog
from app.security.audit import REDACTED, audit_log, verify_chain

TOKEN = "Zx9-Q_kd83jfLwPq0vN2s7Tb5yHcRmA1eUoIgK4dXzE"  # shape of token_urlsafe(32)
PASSWORD = "My-Very-Secret-Passw0rd!!"


def _rows():
    return db.session.execute(db.select(AuditLog).order_by(AuditLog.id)).scalars().all()


def _make_events(n=3):
    for i in range(n):
        audit_log(f"test.event{i}", "success", actor_id=i + 1, target_type="user",
                  target_id=i, details={"note": f"event {i}"})


def _drop_triggers():
    """Simulate an attacker with DB-file access. Tests use this to forge tampering."""
    with db.engine.begin() as conn:
        conn.execute(text("DROP TRIGGER audit_log_no_update"))
        conn.execute(text("DROP TRIGGER audit_log_no_delete"))


# --- append-only -----------------------------------------------------------------


def test_update_is_refused_by_trigger(app):
    with app.app_context():
        _make_events(1)
        with pytest.raises(DBAPIError, match="append-only"):
            db.session.execute(text("UPDATE audit_log SET outcome = :o"), {"o": "forged"})
        db.session.rollback()
        assert _rows()[0].outcome == "success"


def test_delete_is_refused_by_trigger(app):
    with app.app_context():
        _make_events(2)
        with pytest.raises(DBAPIError, match="append-only"):
            db.session.execute(text("DELETE FROM audit_log"))
        db.session.rollback()
        assert len(_rows()) == 2


def test_orm_update_and_delete_are_refused(app):
    with app.app_context():
        _make_events(1)
        row = _rows()[0]
        row.action = "forged"
        with pytest.raises(DBAPIError, match="append-only"):
            db.session.commit()
        db.session.rollback()
        db.session.delete(db.session.get(AuditLog, row.id))
        with pytest.raises(DBAPIError, match="append-only"):
            db.session.commit()
        db.session.rollback()


# --- hash chain -------------------------------------------------------------------


def test_rows_are_chained_and_verify_ok(app):
    with app.app_context():
        _make_events(3)
        rows = _rows()
        assert rows[0].prev_hash == ""
        assert rows[1].prev_hash == rows[0].row_hash
        assert rows[2].prev_hash == rows[1].row_hash
        result = verify_chain()
        assert result.ok and result.checked == 3 and result.head_hash == rows[2].row_hash


def test_empty_log_verifies(app):
    with app.app_context():
        assert verify_chain().ok


def test_row_records_who_what_when_where(app):
    with app.app_context():
        audit_log("x.y", "denied", actor_id=7, target_type="endpoint", target_id="main.index")
        row = _rows()[0]
        assert (row.actor_id, row.action, row.outcome) == (7, "x.y", "denied")
        assert row.timestamp is not None
        assert row.ip == "-" and row.request_id == "-"  # no request: CLI context


def test_request_ip_and_id_are_recorded(app):
    with app.test_request_context("/", environ_base={"REMOTE_ADDR": "203.0.113.9"}):
        audit_log("x.y", "success")
        row = _rows()[0]
        assert row.ip == "203.0.113.9" and len(row.request_id) == 16


def test_modified_row_is_detected_and_named(app):
    with app.app_context():
        _make_events(4)
        target = _rows()[2]
        _drop_triggers()
        with db.engine.begin() as conn:
            conn.execute(text("UPDATE audit_log SET outcome = 'forged' WHERE id = :i"),
                         {"i": target.id})
        db.session.expire_all()
        result = verify_chain()
        assert not result.ok
        assert result.first_bad_id == target.id
        assert result.checked == 2
        assert "modified" in result.reason


def test_deleted_middle_row_is_detected(app):
    with app.app_context():
        _make_events(4)
        rows = _rows()
        _drop_triggers()
        with db.engine.begin() as conn:
            conn.execute(text("DELETE FROM audit_log WHERE id = :i"), {"i": rows[1].id})
        db.session.expire_all()
        result = verify_chain()
        assert not result.ok and result.first_bad_id == rows[2].id


def test_rewritten_prev_hash_is_detected(app):
    with app.app_context():
        _make_events(3)
        rows = _rows()
        _drop_triggers()
        with db.engine.begin() as conn:
            conn.execute(text("UPDATE audit_log SET prev_hash = :h WHERE id = :i"),
                         {"h": "0" * 64, "i": rows[1].id})
        db.session.expire_all()
        result = verify_chain()
        assert not result.ok and result.first_bad_id == rows[1].id


def test_cli_verify_audit_ok_and_broken(app):
    runner = app.test_cli_runner()
    with app.app_context():
        _make_events(3)
    ok = runner.invoke(args=["verify-audit"])
    assert ok.exit_code == 0 and "OK: 3 audit rows verified" in ok.output

    with app.app_context():
        target = _rows()[1]
        _drop_triggers()
        with db.engine.begin() as conn:
            conn.execute(text("UPDATE audit_log SET actor_id = 999 WHERE id = :i"),
                         {"i": target.id})
        bad_id = target.id
    broken = runner.invoke(args=["verify-audit"])
    assert broken.exit_code == 1
    assert f"BROKEN at audit row id {bad_id}" in broken.output


# --- log injection ------------------------------------------------------------------


def test_crlf_and_control_characters_are_neutralised(app):
    forged = "alice\r\n2026-01-01 admin login success\x1b[31m\x00"
    with app.app_context():
        audit_log(forged, "ok\r\nOK", target_type="t\nx", target_id=forged,
                  details={"note\r\n": forged, "other": forged})
        row = _rows()[0]
        for value in (row.action, row.outcome, row.target_type, row.target_id, row.details):
            assert "\r" not in value and "\n" not in value
            assert "\x1b" not in value and "\x00" not in value
        assert verify_chain().ok


def test_long_input_is_capped(app):
    with app.app_context():
        audit_log("a" * 500, "b" * 500, target_type="c" * 500, target_id="d" * 500,
                  details={"k": "e" * 5000})
        row = _rows()[0]
        assert len(row.action) == 64 and len(row.outcome) == 16
        assert len(row.target_type) == 32 and len(row.target_id) == 64
        assert len(row.details) < 400


def test_oversized_details_are_replaced_not_cut(app):
    with app.app_context():
        audit_log("x", "ok", details={f"k{i}": "v" * 190 for i in range(30)})
        assert _rows()[0].details == '{"_truncated":true}'


# --- no secrets ----------------------------------------------------------------------


def test_secret_looking_detail_keys_are_redacted(app):
    with app.app_context():
        audit_log("x", "ok", details={
            "password": PASSWORD, "new_password": PASSWORD, "reset_token": TOKEN,
            "mfa_code": "123456", "session_cookie": "abc", "api_key": "k", "reason": "fine",
        })
        row = _rows()[0]
        assert PASSWORD not in row.details and TOKEN not in row.details
        assert "123456" not in row.details
        assert row.details.count(REDACTED) == 6
        assert '"reason":"fine"' in row.details


def test_reset_token_in_a_logged_path_is_redacted(app):
    with app.app_context():
        audit_log("x", "ok", details={"path": f"/reset/{TOKEN}"})
        assert TOKEN not in _rows()[0].details
        assert "/reset/[REDACTED]" in _rows()[0].details


# --- wiring: deny-by-default 403s and dev login ---------------------------------------

from app.security.authz import public, require_permission  # noqa: E402
from tests.conftest import create_user, dev_login, post_form  # noqa: E402


def _routes(app):
    @app.get("/_test/forgotten")
    def forgotten():  # NO marker
        return "secret"

    @app.get("/_test/audit")
    @require_permission("audit:read")
    def needs_audit():
        return "ok"

    @app.get("/reset/<token>")
    @public
    def fake_reset(token):
        return "x"


@pytest.fixture
def wired_app(make_app):
    return make_app({"ENABLE_DEV_LOGIN": "1"}, setup=_routes)


def _events(app, action):
    with app.app_context():
        return [r for r in _rows() if r.action == action]


def test_unmarked_endpoint_denial_is_audited(wired_app):
    wired_app.test_client().get("/_test/forgotten")
    (row,) = _events(wired_app, "access.denied")
    assert row.outcome == "denied" and row.actor_id is None
    assert row.target_id == "forgotten"
    assert '"reason":"endpoint_not_marked"' in row.details
    assert row.ip != "-" and len(row.request_id) == 16


def test_401_and_403_denials_are_audited_with_actor(wired_app):
    anon = wired_app.test_client()
    anon.get("/_test/audit")
    customer_id = create_user(wired_app, "c@example.com", "customer")
    client = wired_app.test_client()
    dev_login(client, customer_id)
    client.get("/_test/audit?role=admin")
    rows = _events(wired_app, "access.denied")
    assert [r.actor_id for r in rows] == [None, customer_id]
    assert '"reason":"not_authenticated"' in rows[0].details
    assert '"reason":"missing_permission"' in rows[1].details
    assert '"permission":"audit:read"' in rows[1].details
    assert "role=admin" not in rows[1].details  # query strings are never stored
    with wired_app.app_context():
        assert verify_chain().ok


def test_reset_token_in_denied_path_never_reaches_audit_log(wired_app, monkeypatch):
    # /reset/<token> is public so it is not denied; force a denial by marking it
    # as needing a permission, then request it with a token-shaped path.
    wired_app.view_functions["fake_reset"]._authz_public = False
    wired_app.view_functions["fake_reset"]._authz_permission = "audit:read"
    wired_app.test_client().get(f"/reset/{TOKEN}")
    (row,) = _events(wired_app, "access.denied")
    assert TOKEN not in row.details and "/reset/[REDACTED]" in row.details


def test_denial_still_happens_if_the_audit_write_fails(wired_app, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("db down")

    monkeypatch.setattr("app.security.authz.audit_log", boom)
    assert wired_app.test_client().get("/_test/forgotten").status_code == 403


def test_dev_login_success_and_logout_are_audited(wired_app):
    user_id = create_user(wired_app, "c@example.com")
    client = wired_app.test_client()
    dev_login(client, user_id)
    post_form(client, "/dev/logout", {}, form_page="/")
    (login,) = _events(wired_app, "dev_login")
    (logout,) = _events(wired_app, "dev_logout")
    assert (login.outcome, login.actor_id, login.target_id) == ("success", user_id, str(user_id))
    assert (logout.outcome, logout.actor_id) == ("success", user_id)


def test_dev_login_of_locked_user_is_audited_as_refused(wired_app):
    locked_id = create_user(wired_app, "l@example.com", locked=True)
    client = wired_app.test_client()
    from tests.conftest import get_csrf
    token = get_csrf(client, "/dev/login-as")
    response = client.post("/dev/login-as", data={"user_id": str(locked_id), "csrf_token": token},
                           headers={"Referer": "https://localhost/dev/login-as"})
    # locked users are not offered to anyone; the form still posts the id
    assert response.status_code in (400, 403)
    rows = _events(wired_app, "dev_login")
    assert rows and all(r.outcome == "refused" for r in rows)
    assert '"reason":"unknown_or_locked"' in rows[0].details


def test_no_password_text_reaches_the_audit_table(wired_app):
    """Post a password to a protected URL and to a denied form: it must never be stored."""
    client = wired_app.test_client()
    client.post("/_test/audit", data={"password": PASSWORD, "token": TOKEN})
    client.get(f"/_test/audit?password={PASSWORD}&token={TOKEN}")
    with wired_app.app_context():
        dump = " ".join(
            " ".join(str(v) for v in (r.action, r.target_id, r.details, r.target_type))
            for r in _rows()
        )
        assert _rows(), "expected denial events to exist"
        assert PASSWORD not in dump and TOKEN not in dump
