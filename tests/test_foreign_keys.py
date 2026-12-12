"""DEF-006: SQLite must enforce foreign keys (integrity of users.role_id and tokens)."""

from datetime import timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models import PasswordResetToken, RefreshToken, User, utcnow
from app.security.passwords import hash_password
from tests.conftest import create_user


def test_pragma_is_on_for_session_and_audit_connections(app):
    with app.app_context():
        assert db.session.execute(text("PRAGMA foreign_keys")).scalar() == 1
        with db.engine.connect() as conn:  # the audit log uses its own connection
            assert conn.execute(text("PRAGMA foreign_keys")).scalar() == 1


def test_user_with_unknown_role_is_rejected(app):
    with app.app_context():
        db.session.add(User(email="ghost@example.com", password_hash=hash_password("x" * 20),
                            role_id=9999))
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()


def test_token_for_unknown_user_is_rejected(app):
    with app.app_context():
        db.session.add(PasswordResetToken(user_id=9999, token_hash="a" * 64,
                                          expires_at=utcnow() + timedelta(minutes=15)))
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()


def test_deleting_a_user_cascades_to_their_tokens(app):
    user_id = create_user(app, "gone@example.com")
    with app.app_context():
        db.session.add(RefreshToken(user_id=user_id, token_hash="b" * 64, family_id="f",
                                    expires_at=utcnow()))
        db.session.commit()
        db.session.execute(text("DELETE FROM users WHERE id = :id"), {"id": user_id})
        db.session.commit()
        left = db.session.execute(
            text("SELECT COUNT(*) FROM refresh_tokens WHERE user_id = :id"), {"id": user_id}
        ).scalar()
        assert left == 0
