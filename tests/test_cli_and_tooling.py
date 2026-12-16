"""CLI commands, TLS context, key generation script."""

import ssl
from pathlib import Path

from app.extensions import db
from app.models import ROLE_PERMISSIONS, Role, User
from app.security import passwords
from app.tls import build_ssl_context
from scripts import gen_keys


def test_init_db_seeds_least_privilege_roles(app):
    result = app.test_cli_runner().invoke(args=["init-db"])
    assert result.exit_code == 0
    with app.app_context():
        roles = {r.name: {p.name for p in r.permissions}
                 for r in db.session.execute(db.select(Role)).scalars()}
    assert roles == {
        "customer": {"profile:read_own", "profile:update_own"},
        "support": {"customer:read_limited"},
        "admin": {"users:read", "users:lock", "roles:assign", "audit:read"},
    }
    assert set(roles) == set(ROLE_PERMISSIONS)


def test_seed_demo_writes_passwords_to_file_only(app):
    result = app.test_cli_runner().invoke(args=["seed-demo"])
    assert result.exit_code == 0, result.output
    cred_file = Path(app.instance_path) / "demo_credentials.txt"
    lines = [l.split() for l in cred_file.read_text().splitlines() if "@example.com" in l]
    assert len(lines) == 4
    with app.app_context():
        for role, email, password in lines:
            assert password not in result.output  # never printed
            assert len(password) >= 15
            user = db.session.execute(db.select(User).filter_by(email=email)).scalar_one()
            assert user.role.name == role
            assert passwords.verify(user.password_hash, password)
    # running it twice is refused instead of silently changing passwords
    assert app.test_cli_runner().invoke(args=["seed-demo"]).exit_code != 0


def test_every_seeded_account_passes_the_email_validator(app):
    """DEF-011: seeded emails must be accepted by the same validator the web forms use."""
    from app.cli import DEMO_USERS
    from app.security.validators import normalize_email

    for email, *_ in DEMO_USERS:
        assert normalize_email(email) == email  # raises InputError if rejected

    assert app.test_cli_runner().invoke(args=["seed-demo"]).exit_code == 0
    with app.app_context():
        stored = db.session.execute(db.select(User.email)).scalars().all()
    assert len(stored) == len(DEMO_USERS)
    for email in stored:
        assert normalize_email(email) == email


def test_seed_demo_refused_in_production(make_app):
    app = make_app({"APP_ENV": "production"})
    result = app.test_cli_runner().invoke(args=["seed-demo"])
    assert result.exit_code != 0
    assert "only allowed when APP_ENV=development" in result.output


def test_tls_context_requires_tls_1_3(tmp_path):
    context, source = build_ssl_context(cert_dir=tmp_path)  # no certs -> adhoc
    assert context.minimum_version == ssl.TLSVersion.TLSv1_3
    assert "adhoc" in source


def test_gen_keys_creates_env_once_and_never_prints_keys(tmp_path, monkeypatch, capsys):
    target = tmp_path / ".env"
    monkeypatch.setattr(gen_keys, "ENV_PATH", target)
    signing_key = tmp_path / "instance" / "access-token-private.pem"
    monkeypatch.setattr(gen_keys, "SIGNING_KEY_PATH", signing_key)

    assert gen_keys.main([]) == 0
    first_key = signing_key.read_bytes()
    assert first_key.startswith(b"-----BEGIN PRIVATE KEY-----")
    first = target.read_text()
    printed = capsys.readouterr().out
    values = dict(line.split("=", 1) for line in first.splitlines()
                  if "=" in line and not line.startswith("#"))
    assert values["SECRET_KEY"] not in printed
    assert values["DATA_ENCRYPTION_KEY"] not in printed
    assert "ENABLE_DEV_LOGIN" not in values

    # the generated file passes the app's own validation
    from app.config import load_settings
    load_settings(values)

    # second run must not overwrite
    assert gen_keys.main([]) == 0
    assert target.read_text() == first
    assert signing_key.read_bytes() == first_key

def test_launcher_refuses_missing_or_invalid_signing_key(tmp_path, monkeypatch, capsys):
    from flask import Flask

    import run

    app = Flask(__name__, instance_path=str(tmp_path))
    monkeypatch.setattr(run, "create_app", lambda: app)

    def unexpected_start(*args, **kwargs):
        raise AssertionError("The server must not start without a valid signing key")

    monkeypatch.setattr(app, "run", unexpected_start)

    assert run.main() == 1
    assert "access-token signing key" in capsys.readouterr().err

    (tmp_path / "access-token-private.pem").write_bytes(b"invalid PEM")
    assert run.main() == 1
    assert "access-token signing key" in capsys.readouterr().err