"""Password reset (threats T3, T7, T9; ASVS v5.0.0-6.3.8, 2.4.1, 11.5.1, 6.4.3, 6.3.7, 7.4.3).

Flow:  /reset/request -> e-mail with link -> GET /reset/<token> (token moves into the
session, 303 to /reset/confirm) -> POST /reset/confirm (new password).

Design points a reviewer should look for:
- **No user enumeration (T7):** the request page gives the SAME redirect and page for a
  known, unknown or rate-capped account, and does the same work (token, hash, count).
- **Anti-automation (T9):** 5 requests per IP per hour, plus 3 tokens per account per hour.
- **Token out of the URL (DEC-12, DEC-31):** the link opens a "Continue" page, the button
  POSTs the token from our own site (so the SameSite=Strict cookie is sent), the token is
  stored in the signed session and the browser is redirected to /reset/confirm, so it
  never stays in the address bar for the next page, history or a Referer header.
- **Fail closed MFA:** a user with ``mfa_enabled`` cannot reset until real MFA exists.
- Nothing here ever logs or audits the token, the password or the e-mail address.
"""

from __future__ import annotations

import logging

from flask import Blueprint, current_app, g, redirect, render_template, request, session, url_for
from flask_wtf import FlaskForm
from wtforms import PasswordField, StringField
from wtforms.validators import DataRequired, EqualTo, Length, ValidationError

from app.extensions import db, limiter
from app.models import User
from app.request_context import get_client_ip
from app.security import reset_tokens
from app.security.audit import audit_log
from app.security.authz import public
from app.security.headers import NO_REFERRER_FLAG
from app.security.mfa import verify_user_mfa
from app.security.password_policy import MAX_LENGTH, validate_password
from app.security.passwords import hash_password, verify
from app.security.sessions import revoke_all_sessions
from app.security.validators import EMAIL_MAX, InputError, normalize_email
from app.services.mailer import send_mail

log = logging.getLogger("app.reset")

bp = Blueprint("reset", __name__)

SESSION_KEY = "pw_reset_token"
# Shown whether or not the account exists (T7).
GENERIC_RESULT = (
    "If an account exists for that email address, we have sent a password reset link. "
    "The link works for 15 minutes."
)


def _email_check(_form, field):
    try:
        field.data = normalize_email(field.data or "")
    except InputError as error:
        raise ValidationError(str(error)) from None


class RequestForm(FlaskForm):
    email = StringField(
        "Email", validators=[DataRequired(), Length(max=EMAIL_MAX), _email_check],
        render_kw={"maxlength": EMAIL_MAX, "autocomplete": "email"},
    )


def _audit(action: str, outcome: str, *, user_id: int | None = None, **details) -> None:
    audit_log(action, outcome, target_type="user" if user_id else None,
              target_id=user_id, details=details or None)


@bp.route("/reset/request", methods=["GET", "POST"])
@limiter.limit("5 per hour", methods=["POST"])
@public
def request_reset():
    form = RequestForm()
    if not form.is_submitted():
        return render_template("reset/request.html", form=form)
    if not form.validate():
        _audit("password_reset.request", "rejected")
        return render_template("reset/request.html", form=form)

    user = db.session.execute(
        db.select(User).filter_by(email=form.email.data)
    ).scalar_one_or_none()

    # Every path runs the count query exactly ONCE (an unknown address counts for id 0,
    # which never exists) and generates and hashes a token, so the work (and the
    # response) is about the same (DEF-007). Only a real, under-cap account gets mail.
    recent = reset_tokens.recent_token_count(user.id if user is not None else 0)
    if user is not None and not user.is_locked and (
        recent < reset_tokens.MAX_TOKENS_PER_ACCOUNT_PER_HOUR
    ):
        raw = reset_tokens.issue_token(user, get_client_ip())
        link = f"{current_app.config['PUBLIC_BASE_URL']}/reset/{raw}"
        send_mail(
            user.email, "Reset your SecureFin password",
            "Someone asked to reset the password for this account.\n"
            "Use this link within 15 minutes (it works once):\n\n"
            f"{link}\n\n"
            "If this was not you, ignore this message. Your password has not changed.\n",
            kind="password_reset",
        )
        del raw, link
        _audit("password_reset.request", "sent", user_id=user.id)
    else:
        dummy = reset_tokens.new_raw_token()
        reset_tokens.hash_token(dummy)
        if user is None:
            _audit("password_reset.request", "unknown_account")
        else:
            _audit("password_reset.request",
                   "locked_account" if user.is_locked else "capped", user_id=user.id)
    return redirect(url_for("reset.requested"), code=303)


@bp.get("/reset/requested")
@public
def requested():
    return render_template("reset/requested.html", message=GENERIC_RESULT)


@bp.get("/reset/<token>")
@limiter.limit("20 per hour")
@public
def token_entry(token: str):
    """Interstitial page for the e-mailed link (DEC-12, DEC-31).

    The link is a cross-site navigation, and the browser does not send our
    SameSite=Strict session cookie on it (or on a redirect that follows it). So this page
    only shows a "Continue" button. The button POSTs the token from OUR site to
    ``/reset/start``, where the cookie IS sent. The token is not checked here, so the
    page is not an oracle for valid tokens.
    """
    return render_template("reset/start.html", form=StartForm(), token=token)


class StartForm(FlaskForm):
    """Carries only the token (hidden). CSRF-protected like every other form."""


@bp.post("/reset/start")
@limiter.limit("20 per hour")
@public
def start():
    """Move the token from the request body into the session, then redirect."""
    form = StartForm()
    session.pop(SESSION_KEY, None)
    token = request.form.get("token", "")
    if form.validate() and reset_tokens.looks_like_token(token):
        session[SESSION_KEY] = token
    g.referrer_policy_no_referrer = True  # the next request carries no Referer
    return redirect(url_for("reset.confirm"), code=303)


class ConfirmForm(FlaskForm):
    new_password = PasswordField(
        "New password", validators=[DataRequired(), Length(max=MAX_LENGTH)],
        render_kw={"autocomplete": "new-password"},
    )
    confirm_password = PasswordField(
        "Confirm new password",
        validators=[DataRequired(), Length(max=MAX_LENGTH),
                    EqualTo("new_password", message="The two passwords do not match.")],
        render_kw={"autocomplete": "new-password"},
    )
    mfa_code = StringField(
        "Authentication code", validators=[Length(max=16)],
        render_kw={"autocomplete": "one-time-code", "inputmode": "numeric", "maxlength": 16},
    )


def _invalid_link():
    session.pop(SESSION_KEY, None)
    return render_template("reset/invalid.html"), 400


def _mfa_ok(user: User, code: str) -> bool:
    """Fail closed: any problem, including 'not implemented yet', counts as a failure."""
    try:
        return bool(verify_user_mfa(user, code))
    except NotImplementedError:
        log.warning("reset_mfa_unavailable: MFA is not implemented yet, reset refused")
        return False
    except Exception:  # noqa: BLE001 - never let an MFA fault open the door
        log.error("reset_mfa_error: treated as failure")
        return False


@bp.route("/reset/confirm", methods=["GET", "POST"])
@limiter.limit("10 per hour", methods=["POST"])
@public
def confirm():
    row = reset_tokens.lookup_valid(session.get(SESSION_KEY))
    user = db.session.get(User, row.user_id) if row else None
    if row is None or user is None or user.is_locked:
        if request_has_session_token():
            _audit("password_reset.confirm", "invalid_token")
        return _invalid_link()

    form = ConfirmForm()
    needs_mfa = bool(user.mfa_enabled)
    if not form.is_submitted():
        return render_template("reset/confirm.html", form=form, needs_mfa=needs_mfa)

    if form.validate():
        problems = validate_password(
            form.new_password.data, user.email, check_hibp=current_app.config["HIBP_CHECK"]
        )
        if not problems and verify(user.password_hash, form.new_password.data):
            problems = ["Choose a password you have not used for this account."]
        form.new_password.errors.extend(problems)
    if form.errors:
        _audit("password_reset.confirm", "rejected", user_id=user.id,
               fields=",".join(sorted(form.errors)))
        return render_template("reset/confirm.html", form=form, needs_mfa=needs_mfa)

    if needs_mfa and not _mfa_ok(user, form.mfa_code.data or ""):
        db.session.rollback()
        _audit("password_reset.confirm", "mfa_refused", user_id=user.id)
        form.mfa_code.errors.append("We could not verify your authentication code.")
        return render_template("reset/confirm.html", form=form, needs_mfa=needs_mfa), 403

    # One transaction: use the token, change the hash, end every session.
    new_hash = hash_password(form.new_password.data)
    if not reset_tokens.consume(row):  # lost a race, or the token just expired
        db.session.rollback()
        _audit("password_reset.confirm", "invalid_token", user_id=user.id)
        return _invalid_link()
    user.password_hash = new_hash
    revoke_all_sessions(user.id, commit=False)
    db.session.commit()

    session.pop(SESSION_KEY, None)
    send_mail(
        user.email, "Your SecureFin password was changed",
        "The password for your SecureFin account was just changed and all sessions were "
        "signed out. If this was not you, contact support immediately.\n",
        kind="password_changed",
    )
    _audit("password_reset.confirm", "success", user_id=user.id)
    return redirect(url_for("reset.done"), code=303)


def request_has_session_token() -> bool:
    return SESSION_KEY in session


@bp.get("/reset/done")
@public
def done():
    return render_template("reset/done.html")
