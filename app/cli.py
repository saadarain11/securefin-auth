"""Flask CLI commands.

    flask init-db     create tables and seed the three roles + permissions
    flask seed-demo   (development only) one demo user per role, random passwords
                      written to instance/demo_credentials.txt - never printed

    flask verify-audit  walk the audit-log hash chain; exit code 1 if it is broken

A later phase adds: flask create-admin.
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
from app.security.audit import verify_chain
from app.security.passwords import hash_password

DEMO_USERS = [
    # (email, role, full name, phone)
    ("customer1@demo.securefin.test", "customer", "Aisyah Rahman", "+60123456781"),
    ("customer2@demo.securefin.test", "customer", "Daniel Lim", "+60123456782"),
    ("support1@demo.securefin.test", "support", "Priya Nair", "+60123456783"),
    ("admin1@demo.securefin.test", "admin", "Hafiz Ismail", "+60123456784"),
]
CREDENTIALS_FILE = "demo_credentials.txt"


@click.command("init-db")
@with_appcontext
def init_db_command() -> None:
    """Create all tables and seed roles/permissions (safe to re-run)."""
    db.create_all()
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


def register_cli(app: Flask) -> None:
    app.cli.add_command(init_db_command)
    app.cli.add_command(seed_demo_command)
    app.cli.add_command(verify_audit_command)
