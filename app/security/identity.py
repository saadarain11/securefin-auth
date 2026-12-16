"""Identify the current user from a verified access-token cookie."""

from __future__ import annotations

from flask import Flask, g, request
from app.security.access_tokens import get_access_signing_key, verify_access_token
from app.extensions import db
from app.models import User


def get_current_user() -> User | None:
    """Return the signed-in user for this request, or None."""
    return g.get("current_user")


def load_current_user() -> None:
    """before_request hook. Sets ``g.current_user`` (or None)."""
    g.current_user = None

    token = request.cookies.get("securefin_access")
    if token:
        claims = verify_access_token(token, get_access_signing_key().public_key())
        if claims is None:
            return

        user_id, token_version = claims
        user = db.session.get(User, user_id)
        if (
            user is None
            or user.is_locked
            or user.token_version != token_version
            or (user.role.name == "admin" and not user.mfa_enabled)
        ):
            return

        g.current_user = user
        return
    

def init_identity(app: Flask) -> None:
    app.before_request(load_current_user)

    @app.context_processor
    def _inject_identity() -> dict:
        return {
            "current_user": get_current_user()
        }
