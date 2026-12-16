"""Flask CLI commands.

    flask init-db     create tables and seed the three roles + permissions
    flask seed-demo   (development only) one demo user per role, random passwords
                      written to instance/demo_credentials.txt - never printed

    flask verify-audit  walk the audit-log hash chain; exit code 1 if it is broken

    flask create-admin  the ONLY way to create an admin (never through the web)
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

import click
from flask import Flask, current_app
from flask.cli import with_appcontext

from app.extensions import db
from app.models import Role, User, seed_roles
from sqlalchemy.exc import IntegrityError

from app.security.audit import audit_log, verify_chain
from app.security.password_policy import validate_password
from app.security.passwords import hash_password
from app.security.validators import (
    InputError,
    normalize_email,
    normalize_full_name,
    normalize_phone,
)

DEMO_USERS = [
    # (email, role, full name, phone)
    ("customer1@example.com", "customer", "Aisyah Rahman", "+60123456781"),
    ("customer2@example.com", "customer", "Daniel Lim", "+60123456782"),
    ("support1@example.com", "support", "Priya Nair", "+60123456783"),
    ("admin1@example.com", "admin", "Hafiz Ismail", "+60123456784"),
]
CREDENTIALS_FILE = "demo_credentials.txt"


@click.command("init-db")
@with_appcontext
def init_db_command() -> None:
    """Create all tables and seed roles/permissions (safe to re-run)."""
    db.create_all()
    with db.engine.begin() as connection:
        columns = {
            row[1]
            for row in connection.exec_driver_sql("PRAGMA table_info(users)")
        }
        if "totp_secret_enc" not in columns:
            connection.exec_driver_sql(
                "ALTER TABLE users ADD COLUMN totp_secret_enc TEXT"
            )
        if "totp_last_step" not in columns:
            connection.exec_driver_sql(
                "ALTER TABLE users ADD COLUMN totp_last_step INTEGER"
            )

    seed_roles()
    click.echo("Database ready: tables created, roles and permissions seeded.")


@click.command("seed-demo")
@with_appcontext
def seed_demo_command() -> None:
    """Create demo users (development only). Passwords go to a file, not the console."""
    if current_app.config["APP_ENV"] != "development":
        raise click.ClickException("seed-demo is only allowed when APP_ENV=development.")

    db.create_all()
    seed_roles()

    emails = [email for email, *_ in DEMO_USERS]
    existing = db.session.execute(
        db.select(User.id).where(User.email.in_(emails))
    ).first()
    if existing is not None:
        raise click.ClickException(
            "Demo users already exist. Delete instance/securefin.db (and the "
            "credentials file) to start again."
        )

    lines = [
        "SecureFin demo credentials - DEVELOPMENT ONLY. Keep private; never commit.",
        "Passwords are random and only stored here and (hashed) in the database.",
        "",
    ]
    for email, role_name, full_name, phone in DEMO_USERS:
        role = db.session.execute(db.select(Role).filter_by(name=role_name)).scalar_one()
        password = secrets.token_urlsafe(18)  # 24 characters, ~144 bits
        user = User(email=email, password_hash=hash_password(password), role=role)
        db.session.add(user)
        db.session.flush()  # get user.id for the encryption AAD
        user.set_personal_data(full_name, phone)
        lines.append(f"{role_name:<9} {email}  {password}")
    db.session.commit()

    path = Path(current_app.instance_path) / CREDENTIALS_FILE
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")

    click.echo(f"Created {len(DEMO_USERS)} demo users. Credentials written to instance/"
               f"{CREDENTIALS_FILE} (not shown here).")


@click.command("verify-audit")
@with_appcontext
def verify_audit_command() -> None:
    """Check the audit-log hash chain. Prints no row contents."""
    result = verify_chain()
    if result.ok:
        click.echo(f"OK: {result.checked} audit rows verified. "
                   f"Head hash: {result.head_hash[:12] or '(empty log)'}")
        return
    click.echo(f"BROKEN at audit row id {result.first_bad_id}: {result.reason}. "
               f"{result.checked} earlier rows were intact.", err=True)
    raise SystemExit(1)


def _validated(normalizer, value: str) -> str:
    try:
        return normalizer(value)
    except InputError as error:
        raise click.ClickException(str(error)) from None


@click.command("create-admin")
@click.option("--email", prompt=True)
@click.option("--full-name", prompt=True)
@click.option("--phone", prompt=True)
@click.password_option(confirmation_prompt=True, help="Typed hidden; never echoed or logged.")
@with_appcontext
def create_admin_command(email: str, full_name: str, phone: str, password: str) -> None:
    """Create an admin account. Same validation and password policy as registration."""
    email = _validated(normalize_email, email)
    full_name = _validated(normalize_full_name, full_name)
    phone = _validated(normalize_phone, phone)
    problems = validate_password(password, email, check_hibp=current_app.config["HIBP_CHECK"])
    if problems:
        raise click.ClickException(" ".join(problems))

    seed_roles()
    role = db.session.execute(db.select(Role).filter_by(name="admin")).scalar_one()
    user = User(email=email, password_hash=hash_password(password), role=role)
    try:
        db.session.add(user)
        db.session.flush()  # row id is the encryption AAD
        user.set_personal_data(full_name, phone)
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        raise click.ClickException("That email address is already registered.") from None

    audit_log("admin.create", "success", target_type="user", target_id=user.id,
              details={"via": "cli"})
    click.echo(f"Admin created (user id {user.id}).")


def register_cli(app: Flask) -> None:
    app.cli.add_command(init_db_command)
    app.cli.add_command(seed_demo_command)
    app.cli.add_command(verify_audit_command)
    app.cli.add_command(create_admin_command)
