"""Interfaces Part A depends on: revoke_all_sessions, verify_user_mfa, get_current_user."""

from datetime import timedelta

import pytest

from app.extensions import db
from app.models import RefreshToken, User, utcnow
from app.security.identity import get_current_user
from app.security.mfa import verify_user_mfa
from app.security.sessions import revoke_all_sessions
from tests.conftest import create_user


def test_revoke_all_sessions_bumps_version_and_revokes_refresh_tokens(app):
    user_id = create_user(app, "r@example.com")
    other_id = create_user(app, "other@example.com")
    with app.app_context():
        later = utcnow() + timedelta(days=1)
        db.session.add_all([
            RefreshToken(user_id=user_id, token_hash="a" * 64, family_id="f1", expires_at=later),
            RefreshToken(user_id=user_id, token_hash="b" * 64, family_id="f1", expires_at=later),
            RefreshToken(user_id=other_id, token_hash="c" * 64, family_id="f2", expires_at=later),
        ])
        db.session.commit()

        assert revoke_all_sessions(user_id) == 2
        assert db.session.get(User, user_id).token_version == 1
        tokens = db.session.execute(db.select(RefreshToken)).scalars().all()
        revoked = {t.token_hash[0]: t.revoked_at is not None for t in tokens}
        assert revoked == {"a": True, "b": True, "c": False}  # other user untouched


def test_revoke_all_sessions_unknown_user(app):
    with app.app_context(), pytest.raises(LookupError):
        revoke_all_sessions(9999)


def test_mfa_stub_fails_closed(app):
    user_id = create_user(app, "m@example.com")
    with app.app_context():
        with pytest.raises(NotImplementedError):
            verify_user_mfa(db.session.get(User, user_id), "123456")


def test_no_user_is_signed_in_without_an_authentication_mechanism(app):
    with app.test_request_context("/"):
        app.preprocess_request()
        assert get_current_user() is None
