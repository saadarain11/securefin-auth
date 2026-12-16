"""Ownership checks on /account/<id> (T10, IDOR): ASVS v5.0.0-8.2.2, 8.2.1."""

import pytest

from app.extensions import db
from app.models import AuditLog, User
from app.security.masking import mask_phone
from tests.conftest import admin_login, create_user, password_login


@pytest.fixture
def world(make_app):
    app = make_app()
    ids = {
        "a": create_user(app, "alice@example.com", "customer"),
        "b": create_user(app, "bob@example.com", "customer"),
        "support": create_user(app, "sam@example.com", "support"),
        "admin": create_user(app, "root@example.com", "admin"),
    }
    return app, ids


def _as(app, user_id):
    with app.app_context():
        user = db.session.get(User, user_id)
        assert user is not None
        login = admin_login if user.role.name == "admin" else password_login

    client = app.test_client()
    login(client, user_id)
    return client


def _audit_rows(app, action):
    with app.app_context():
        return db.session.execute(db.select(AuditLog).filter_by(action=action)).scalars().all()


def test_customer_sees_own_account(world):
    app, ids = world
    page = _as(app, ids["a"]).get(f"/account/{ids['a']}")
    assert page.status_code == 200
    body = page.get_data(as_text=True)
    assert "alice@example.com" in body and "+60123456789" in body


def test_idor_customer_cannot_read_another_customer(world):
    """Customer A changes the id in the URL to customer B's id."""
    app, ids = world
    page = _as(app, ids["a"]).get(f"/account/{ids['b']}")
    assert page.status_code == 403
    assert "bob@example.com" not in page.get_data(as_text=True)
    rows = _audit_rows(app, "access.denied")
    assert any(r.actor_id == ids["a"] and "not_owner" in (r.details or "") for r in rows)


def test_unknown_id_looks_the_same_as_forbidden_id(world):
    app, ids = world
    client = _as(app, ids["a"])
    forbidden = client.get(f"/account/{ids['b']}")
    missing = client.get("/account/99999")
    assert forbidden.status_code == missing.status_code == 403


def test_support_sees_masked_phone_of_a_customer(world):
    app, ids = world
    page = _as(app, ids["support"]).get(f"/account/{ids['a']}")
    body = page.get_data(as_text=True)
    assert page.status_code == 200
    assert "alice@example.com" in body
    assert "+60123456789" not in body
    assert "*******6789" in body
    assert any(r.actor_id == ids["support"] for r in _audit_rows(app, "account.view"))


def test_support_cannot_read_staff_accounts(world):
    app, ids = world
    client = _as(app, ids["support"])
    assert client.get(f"/account/{ids['admin']}").status_code == 403
    assert client.get(f"/account/{ids['support']}").status_code == 403


def test_admin_has_no_account_page_access(world):
    app, ids = world
    client = _as(app, ids["admin"])
    assert client.get(f"/account/{ids['a']}").status_code == 403
    assert client.get(f"/account/{ids['admin']}").status_code == 403


def test_anonymous_gets_401(world):
    app, ids = world
    assert app.test_client().get(f"/account/{ids['a']}").status_code == 401


def test_locked_user_cannot_read_own_account(make_app):
    app = make_app({"ENABLE_DEV_LOGIN": "1"})
    uid = create_user(app, "l@example.com", "customer")
    client = _as(app, uid)
    with app.app_context():
        from app.models import User
        db.session.get(User, uid).is_locked = True
        db.session.commit()
    assert client.get(f"/account/{uid}").status_code in (401, 403)


def test_non_numeric_id_is_404(world):
    app, ids = world
    assert _as(app, ids["a"]).get("/account/abc").status_code == 404


def test_account_page_is_not_cacheable(world):
    app, ids = world
    page = _as(app, ids["a"]).get(f"/account/{ids['a']}")
    assert page.headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize("phone,expected", [
    ("+60123456789", "********6789"), ("12345678", "****5678"), ("123", "***"), (None, "-"),
])
def test_mask_phone(phone, expected):
    assert mask_phone(phone) == expected
