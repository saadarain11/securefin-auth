"""Self-registration (threats T5, T7, T8; ASVS v5.0.0-2.2.1, 6.3.8, 15.3.3, 2.4.1).

Design points a reviewer should look for:
- **Allow-list validation** on every field (app/security/validators.py).
- **Mass assignment (T5):** the form class declares the ONLY fields we read. The new
  user is built field by field and the role is the constant ``DEFAULT_ROLE``. A
  ``role=admin`` (or ``is_locked``, ``mfa_enabled`` ...) in the request is never read.
- **No user enumeration (T7):** a new and an existing address do the same work (one
  Argon2 hash, one mock e-mail, one audit row) and answer with the same 303 redirect
  to the same page. Only input that is invalid *by itself* gets an error message.
- **Anti-automation (T9):** 10 POSTs per IP per hour.
- Every attempt writes one audit row (never the password).
"""

from __future__ import annotations

import logging

from flask import Blueprint, current_app, redirect, render_template, url_for
from flask_wtf import FlaskForm
from sqlalchemy.exc import IntegrityError
from wtforms import PasswordField, StringField
from wtforms.validators import DataRequired, EqualTo, Length, ValidationError

from app.extensions import db, limiter
from app.models import DEFAULT_ROLE, Role, User
from app.security.audit import audit_log
from app.security.authz import public
from app.security.password_policy import MAX_LENGTH, validate_password
from app.security.passwords import hash_password
from app.security.validators import (
    EMAIL_MAX,
    NAME_MAX,
    InputError,
    normalize_email,
    normalize_full_name,
    normalize_phone,
)
from app.services.mailer import send_mail

log = logging.getLogger("app.registration")

bp = Blueprint("register", __name__)

# Shown for BOTH a new and an already-registered address (T7).
GENERIC_RESULT = "If this email can be used, you'll receive a confirmation."


def _allow_list(normalizer):
    def check(_form, field):
        try:
            field.data = normalizer(field.data or "")
        except InputError as error:
            raise ValidationError(str(error)) from None

    return check


class RegistrationForm(FlaskForm):
    """The only fields registration reads. Anything else in the request is ignored."""

    email = StringField(
        "Email", validators=[DataRequired(), Length(max=EMAIL_MAX), _allow_list(normalize_email)],
        render_kw={"maxlength": EMAIL_MAX, "autocomplete": "email"},
    )
    full_name = StringField(
        "Full name",
        validators=[DataRequired(), Length(max=NAME_MAX), _allow_list(normalize_full_name)],
        render_kw={"maxlength": NAME_MAX, "autocomplete": "name"},
    )
    phone = StringField(
        "Phone", validators=[DataRequired(), Length(max=16), _allow_list(normalize_phone)],
        render_kw={"maxlength": 16, "autocomplete": "tel", "inputmode": "tel"},
    )
    # PasswordField never trims. Paste and password managers stay allowed (ASVS 6.2.7).
    password = PasswordField(
        "Password", validators=[DataRequired(), Length(max=MAX_LENGTH)],
        render_kw={"autocomplete": "new-password"},
    )
    confirm_password = PasswordField(
        "Confirm password",
        validators=[DataRequired(), Length(max=MAX_LENGTH),
                    EqualTo("password", message="The two passwords do not match.")],
        render_kw={"autocomplete": "new-password"},
    )


def _audit(outcome: str, *, user_id: int | None = None, **details) -> None:
    audit_log("register", outcome, target_type="user" if user_id else None,
              target_id=user_id, details=details or None)


def _create_user(form: RegistrationForm) -> User | None:
    """Insert a customer. Returns None if the address is already registered."""
    role = db.session.execute(db.select(Role).filter_by(name=DEFAULT_ROLE)).scalar_one()
    user = User(
        email=form.email.data,
        password_hash=hash_password(form.password.data),
        role=role,  # ALWAYS the default role (mass-assignment protection)
    )
    try:
        db.session.add(user)
        db.session.flush()  # the row id is the AAD for field encryption
        user.set_personal_data(form.full_name.data, form.phone.data)
        db.session.commit()
    except IntegrityError:  # two requests raced, or the address already exists
        db.session.rollback()
        return None
    return user


@bp.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per hour", methods=["POST"])
@public
def register():
    form = RegistrationForm()
    if not form.is_submitted():
        return render_template("register/form.html", form=form)

    if form.validate():
        problems = validate_password(
            form.password.data, form.email.data,
            check_hibp=current_app.config["HIBP_CHECK"],
        )
        if problems:
            form.password.errors.extend(problems)

    if form.errors:
        _audit("rejected", fields=",".join(sorted(form.errors)))
        return render_template("register/form.html", form=form)

    existing = db.session.execute(
        db.select(User).filter_by(email=form.email.data)
    ).scalar_one_or_none()
    new_user = None
    if existing is None:
        new_user = _create_user(form)
        if new_user is None:  # lost a race: treat as already registered
            existing = db.session.execute(
                db.select(User).filter_by(email=form.email.data)
            ).scalar_one_or_none()
    else:
        hash_password(form.password.data)  # same Argon2 cost as the new-user path

    if new_user is not None:
        send_mail(
            new_user.email, "Welcome to SecureFin",
            "Thank you for registering with SecureFin. Your account has been created.\n",
            kind="registration",
        )
        _audit("success", user_id=new_user.id)
    else:
        send_mail(
            form.email.data, "SecureFin registration attempt",
            "Someone tried to register with this email address, but it already has an "
            "account. If this was you, use the password reset page. If not, ignore this "
            "message.\n",
            kind="registration_duplicate",
        )
        _audit("duplicate", user_id=existing.id if existing else None,
               reason="email_exists")
    return redirect(url_for("register.submitted"), code=303)


@bp.get("/register/submitted")
@public
def submitted():
    return render_template("register/submitted.html", message=GENERIC_RESULT)
