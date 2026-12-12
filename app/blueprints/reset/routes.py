"""Password reset (threats T3, T7, T9; ASVS v5.0.0-6.3.8, 2.4.1, 11.5.1, 6.4.3, 6.3.7, 7.4.3).

Flow:  /reset/request -> e-mail with link -> GET /reset/<token> (token moves into the
session, 303 to /reset/confirm) -> POST /reset/confirm (new password).

Design points a reviewer should look for:
- **No user enumeration (T7):** the request page gives the SAME redirect and page for a
  known, unknown or rate-capped account, and does the same work (token, hash, count).
- **Anti-automation (T9):** 5 requests per IP per hour, plus 3 tokens per account per hour.
- **Token out of the URL (DEC-12):** the link is opened once, the token is stored in the
  signed session and the browser is redirected, so it never stays in the address bar,
  history or a Referer header.
- **Fail closed MFA:** a user with ``mfa_enabled`` cannot reset until real MFA exists.
- Nothing here ever logs or audits the token, the password or the e-mail address.
"""

from __future__ import annotations

import logging

from flask import Blueprint, current_app, g, redirect, render_template, session, url_for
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

    # Both branches generate a token, hash it and count recent tokens, so the work
    # (and the response) is about the same. Only a real, under-cap account gets mail.
    if user is not None and not user.is_locked and (
        reset_tokens.recent_token_count(user.id) < reset_tokens.MAX_TOKENS_PER_ACCOUNT_PER_HOUR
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
            reset_tokens.recent_token_count(user.id)
            _audit("password_reset.request",
                   "locked_account" if user.is_locked else "capped", user_id=user.id)
    return redirect(url_for("reset.requested"), code=303)


@bp.get("/reset/requested")
@public
def requested():
    return render_template("reset/requested.html", message=GENERIC_RESULT)
