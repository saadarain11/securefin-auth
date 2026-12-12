"""Who is making this request? (interface for Part A)

NOW (Foundation): ``load_current_user`` reads a user id from the signed Flask
session, which is set ONLY by the temporary ``/dev/login-as`` page.

PART A replaces ``load_current_user`` with real authentication: verify the RS256
access token (fixed algorithm, expiry, issuer, audience), load the user, reject
locked users and reject a token whose ``token_version`` claim does not match
``users.token_version``. Everything else in the app only calls
``get_current_user()``, so nothing else has to change.
"""

from __future__ import annotations

from flask import Flask, current_app, g, session

from app.extensions import db
from app.models import User

DEV_SESSION_USER_KEY = "dev_user_id"
DEV_SESSION_VERSION_KEY = "dev_token_version"


def get_current_user() -> User | None:
    """Return the signed-in user for this request, or None."""
    return g.get("current_user")


def load_current_user() -> None:
    """before_request hook. Sets ``g.current_user`` (or None)."""
    g.current_user = None
    if not current_app.config.get("ENABLE_DEV_LOGIN"):
        return  # no authentication mechanism exists until Part A

    user_id = session.get(DEV_SESSION_USER_KEY)
    if user_id is None:
        return
    user = db.session.get(User, user_id) if isinstance(user_id, int) else None
    # Same rules Part A must apply: unknown, locked or revoked -> signed out.
    if (
        user is None
        or user.is_locked
        or session.get(DEV_SESSION_VERSION_KEY) != user.token_version
    ):
        session.clear()
        return
    g.current_user = user


def init_identity(app: Flask) -> None:
    app.before_request(load_current_user)

    @app.context_processor
    def _inject_identity() -> dict:
        return {
            "current_user": get_current_user(),
            "dev_login_enabled": bool(current_app.config.get("ENABLE_DEV_LOGIN")),
        }
