"""TEMPORARY dev-only login. DELETE THIS BLUEPRINT WHEN PART A LANDS.

Lets a tester "become" a seeded user so the RBAC/IDOR/admin pages can be tried
before real login exists. Safety rails:
- registered ONLY when APP_ENV=development AND ENABLE_DEV_LOGIN=1
  (config.py refuses ENABLE_DEV_LOGIN=1 in any other environment);
- every use is logged at WARNING;
- every page shows a red "DEV LOGIN ENABLED" banner;
- POST only, CSRF-protected; locked users cannot be selected.
It must be OFF during ZAP scans.
"""

from __future__ import annotations

import logging

from flask import Blueprint, abort, flash, redirect, render_template, session, url_for
from flask_wtf import FlaskForm
from wtforms import SelectField

from app.extensions import db
from app.models import User
from app.request_context import get_client_ip
from app.security.audit import audit_log
from app.security.authz import public
from app.security.identity import (
    DEV_SESSION_USER_KEY,
    DEV_SESSION_VERSION_KEY,
    get_current_user,
)

log = logging.getLogger("app.dev")

bp = Blueprint("dev", __name__, url_prefix="/dev")


class DevLoginForm(FlaskForm):
    user_id = SelectField("User", coerce=int)


class DevLogoutForm(FlaskForm):
    pass


def _user_choices() -> list[tuple[int, str]]:
    users = db.session.execute(db.select(User).order_by(User.id)).scalars().all()
    return [
        (u.id, f"{u.email} ({u.role.name}){' - LOCKED' if u.is_locked else ''}")
        for u in users
    ]


@bp.route("/login-as", methods=["GET", "POST"])
@public
def login_as():
    form = DevLoginForm()
    form.user_id.choices = _user_choices()

    if form.validate_on_submit():
        user = db.session.get(User, form.user_id.data)
        if user is None or user.is_locked:
            audit_log("dev_login", "refused", target_type="user",
                      target_id=form.user_id.data,
                      details={"reason": "unknown_or_locked"})
            abort(403)
        session.clear()  # new session content on every sign-in
        session[DEV_SESSION_USER_KEY] = user.id
        session[DEV_SESSION_VERSION_KEY] = user.token_version
        log.warning("DEV LOGIN used: now acting as user_id=%s ip=%s", user.id, get_client_ip())
        audit_log("dev_login", "success", actor_id=user.id, target_type="user",
                  target_id=user.id)
        flash("Signed in with the development login.", "warning")
        return redirect(url_for("main.index"), code=303)

    return render_template("dev/login_as.html", form=form)


@bp.post("/logout")
@public
def logout():
    form = DevLogoutForm()
    if not form.validate_on_submit():
        abort(400)
    user = get_current_user()
    session.clear()
    log.warning("DEV LOGIN sign-out ip=%s", get_client_ip())
    audit_log("dev_logout", "success", actor_id=user.id if user else None)
    return redirect(url_for("main.index"), code=303)
