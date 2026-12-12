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
