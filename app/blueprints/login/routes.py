from sqlalchemy import update
from time import time
from flask import Blueprint, abort, make_response, redirect, render_template, request, session, url_for
from app.security.login_backoff import clear_failures, is_cooling_down, record_failure
from flask_wtf import FlaskForm
from wtforms import PasswordField, StringField
from wtforms.validators import InputRequired, Length

from app.extensions import db, limiter
from app.models import RefreshToken, User, utcnow
from app.security.refresh_tokens import (
    REFRESH_LIFETIME,
    claim_refresh_token,
    hash_refresh_token,
    issue_refresh_token,
)
from app.security.identity import get_current_user
from app.security.sessions import revoke_all_sessions
from app.security.audit import audit_log
from app.security.authz import public
from app.security.password_policy import MAX_LENGTH
from app.security.passwords import dummy_hash, hash_password, needs_rehash, verify
from app.security.validators import EMAIL_MAX, InputError, normalize_email
from app.security.mfa import generate_totp_secret, match_setup_code, verify_user_mfa
from app.security.crypto import DecryptionError, decrypt_field, encrypt_field
from app.security.access_tokens import (
    ACCESS_LIFETIME,
    get_access_signing_key,
    issue_access_token,
)

bp = Blueprint("login", __name__)
INVALID_LOGIN = "Invalid email or password."


class LoginForm(FlaskForm):
    email = StringField("Email", validators=[InputRequired(), Length(max=EMAIL_MAX)])
    password = PasswordField(
        "Password", validators=[InputRequired(), Length(max=MAX_LENGTH)]
    )

class MfaCodeForm(FlaskForm):
    code = StringField(
        "Authenticator code",
        validators=[InputRequired(), Length(min=6, max=6)],
    )

def _start_login_session(user: User):
    user_id = user.id
    access_token = issue_access_token(
        user_id, user.token_version, get_access_signing_key()
    )
    refresh_token = issue_refresh_token(user_id)
    db.session.commit()
    clear_failures(user.email)

    session.clear()
    audit_log("login.success", "success", target_type="user", target_id=user_id)

    response = redirect(url_for("main.index"), code=303)
    for name, value, lifetime, path in (
        ("securefin_access", access_token, ACCESS_LIFETIME, "/"),
        ("securefin_refresh", refresh_token, REFRESH_LIFETIME, "/login"),
    ):
        response.set_cookie(
            name,
            value,
            max_age=int(lifetime.total_seconds()),
            secure=True,
            httponly=True,
            samesite="Strict",
            path=path,
        )

    response.headers["Cache-Control"] = "no-store"
    return response

@bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
@public
def sign_in():
    form = LoginForm()
    if not form.is_submitted():
        return render_template("login/index.html", form=form)
        
    session.pop("pending_mfa", None)

    if not form.validate():
        return render_template("login/index.html", form=form, error=INVALID_LOGIN)

    try:
        email = normalize_email(form.email.data)
    except InputError:
        return render_template("login/index.html", form=form, error=INVALID_LOGIN)

    if is_cooling_down(email):
        abort(429)

    user = db.session.execute(
        db.select(User).filter_by(email=email)
    ).scalar_one_or_none()

    stored_hash = user.password_hash if user is not None else dummy_hash()
    password_matches = verify(stored_hash, form.password.data)
    if user is None or not password_matches or user.is_locked:
        record_failure(email)
        audit_log(
            "login.failure",
            "rejected",
            target_type="user" if user is not None else None,
            target_id=user.id if user is not None else None,
        )
        return render_template("login/index.html", form=form, error=INVALID_LOGIN)



    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(form.password.data)
        db.session.commit()

    pending = {
        "user_id": user.id,
        "token_version": user.token_version,
        "expires_at": int(time()) + 300,
    }
    if not user.mfa_enabled:
        pending["setup_key_enc"] = encrypt_field(
            generate_totp_secret(),
            table="users",
            column="totp_secret_enc",
            row_id=user.id,
        )
    session["pending_mfa"] = pending

    if user.mfa_enabled:
        return redirect(url_for("login.mfa_challenge"), code=303)

    return redirect(url_for("login.enroll_mfa"), code=303) 

def _get_pending_mfa_user() -> User:
    pending = session.get("pending_mfa")
    if pending is None or time() >= pending["expires_at"]:
        session.pop("pending_mfa", None)
        abort(401)

    user = db.session.get(User, pending["user_id"])
    if (
        user is None
        or user.is_locked
        or user.token_version != pending["token_version"]
    ):
        session.pop("pending_mfa", None)
        abort(401)

    return user

@bp.route("/login/mfa/enroll", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
@public
def enroll_mfa():
    user = _get_pending_mfa_user()
    if user.mfa_enabled:
        abort(403)

    encrypted = session["pending_mfa"].get("setup_key_enc")
    if not encrypted:
        abort(401)

    try:
        setup_key = decrypt_field(
            encrypted,
            table="users",
            column="totp_secret_enc",
            row_id=user.id,
        )
    except DecryptionError:
        session.pop("pending_mfa", None)
        abort(401)

    form = MfaCodeForm()
    error = None

    if form.is_submitted():
        if is_cooling_down(user.email):
            abort(429)
        step = match_setup_code(setup_key, form.code.data) if form.validate() else None
        if step is None:
            record_failure(user.email)
            audit_log("mfa.enroll", "rejected")
            error = "Invalid authenticator code. Try the current code."
        else:
            result = db.session.execute(
                update(User)
                .where(
                    User.id == user.id,
                    User.mfa_enabled.is_(False),
                    User.is_locked.is_(False),
                    User.token_version == session["pending_mfa"]["token_version"],
                )
                .values(
                    totp_secret_enc=encrypted,
                    totp_last_step=step,
                    mfa_enabled=True,
                )
            )
            if result.rowcount != 1:
                db.session.rollback()
                session.pop("pending_mfa", None)
                abort(409)

            db.session.commit()
            session.pop("pending_mfa", None)
            audit_log("mfa.enroll", "success", target_type="user", target_id=user.id)
            return render_template(
                "login/index.html", form=LoginForm(), message="Authenticator set up."
            )

    response = make_response(
        render_template(
            "login/mfa_enroll.html",
            form=form,
            setup_key=setup_key,
            error=error,
        )
    )
    response.headers["Cache-Control"] = "no-store"
    return response

@bp.route("/login/mfa/challenge", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
@public
def mfa_challenge():
    user = _get_pending_mfa_user()
    if not user.mfa_enabled:
        abort(403)

    form = MfaCodeForm()
    error = None

    if form.is_submitted():
        if is_cooling_down(user.email):
            abort(429)

        if form.validate() and verify_user_mfa(user, form.code.data):
            response = _start_login_session(user)
            audit_log("mfa.challenge", "success", target_type="user", target_id=user.id)
            return response

        

        db.session.rollback()
        record_failure(user.email)
        audit_log("mfa.challenge", "rejected", target_type="user", target_id=user.id)
        error = "Invalid authenticator code. Try the current code."

    return render_template("login/mfa_challenge.html", form=form, error=error)

@bp.post("/login/refresh")
@limiter.limit("10 per minute")
@public
def refresh():
    raw_token = request.cookies.get("securefin_refresh")
    if not raw_token:
        abort(401)

    claimed = claim_refresh_token(raw_token)
    if claimed is None:
        previous = db.session.scalar(
            db.select(RefreshToken).filter_by(token_hash=hash_refresh_token(raw_token))
        )
        if (
            previous is not None
            and previous.revoked_at is not None
            and previous.expires_at > utcnow()
        ):
            user_id = previous.user_id
            revoke_all_sessions(user_id)
            audit_log("token.reuse_detected", "denied", target_type="user", target_id=user_id)
        else:
            db.session.rollback()
        abort(401)

    user = db.session.get(User, claimed.user_id)
    if user is None or user.is_locked or not user.mfa_enabled:
        db.session.rollback()
        abort(401)

    user_id = user.id
    access_token = issue_access_token(
        user_id, user.token_version, get_access_signing_key()
    )
    refresh_token = issue_refresh_token(user_id, family_id=claimed.family_id)
    db.session.commit()
    audit_log("token.refresh", "success", target_type="user", target_id=user_id)

    response = redirect(url_for("main.index"), code=303)
    response.headers["Cache-Control"] = "no-store"
    for name, value, lifetime, path in (
        ("securefin_access", access_token, ACCESS_LIFETIME, "/"),
        ("securefin_refresh", refresh_token, REFRESH_LIFETIME, "/login"),
    ):
        response.set_cookie(
            name,
            value,
            max_age=int(lifetime.total_seconds()),
            secure=True,
            httponly=True,
            samesite="Strict",
            path=path,
        )
    return response

@bp.post("/login/logout")
@public
def logout():
    user = get_current_user()
    if user is not None:
        revoke_all_sessions(user.id)

    else:
        raw_token = request.cookies.get("securefin_refresh")
        if raw_token:
            claimed = claim_refresh_token(raw_token)
            if claimed is not None:
                revoke_all_sessions(claimed.user_id)
            else:
                db.session.rollback()

    session.clear()
    response = redirect(url_for("main.index"), code=303)
    response.delete_cookie("securefin_access", path="/")
    response.delete_cookie("securefin_refresh", path="/login")
    response.headers["Cache-Control"] = "no-store"
    return response