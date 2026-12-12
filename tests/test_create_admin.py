"""flask create-admin: the only way to get an admin (T10)."""

from app.extensions import db
from app.models import AuditLog, User

GOOD = ["--email", "boss@example.com", "--full-name", "Boss Person", "--phone", "+60123456700"]
PASSWORD = "a long passphrase with spaces 2026"


def _run(app, args, password=PASSWORD):
    return app.test_cli_runner().invoke(args=["create-admin", *args],
                                        input=f"{password}\n{password}\n")


def test_create_admin_makes_an_admin_with_encrypted_data(app):
    result = _run(app, GOOD)
    assert result.exit_code == 0, result.output
    assert PASSWORD not in result.output
    with app.app_context():
        user = db.session.execute(db.select(User).filter_by(email="boss@example.com")).scalar_one()
        assert user.role.name == "admin"
        assert user.get_full_name() == "Boss Person"
        assert "Boss" not in user.full_name_enc
        assert PASSWORD not in user.password_hash
        row = db.session.execute(db.select(AuditLog).filter_by(action="admin.create")).scalar_one()
        assert row.target_id == str(user.id) and PASSWORD not in (row.details or "")


def test_create_admin_applies_password_policy(app):
    result = _run(app, GOOD, password="short")
    assert result.exit_code != 0
    with app.app_context():
        assert db.session.execute(db.select(User)).first() is None


def test_create_admin_rejects_bad_input_and_duplicates(app):
    assert _run(app, ["--email", "nope", "--full-name", "Boss Person", "--phone", "+60123456700"]).exit_code != 0
    assert _run(app, GOOD).exit_code == 0
    assert _run(app, GOOD).exit_code != 0


def test_web_registration_cannot_create_an_admin(app):
    """There is no web route that creates admins: registration always gives 'customer'."""
    from tests.conftest import post_form
    client = app.test_client()
    post_form(client, "/register", {
        "email": "x@example.com", "full_name": "Eve Hacker", "phone": "+60123456789",
        "password": PASSWORD, "confirm_password": PASSWORD, "role": "admin"})
    with app.app_context():
        assert db.session.execute(db.select(User)).scalar_one().role.name == "customer"
