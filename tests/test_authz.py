"""Deny by default + permission checks (T10): ASVS v5.0.0-8.2.1, 8.3.1."""

import pytest

from app.extensions import db
from app.models import Role, User
from app.security.authz import access_marker, public, require_permission
from tests.conftest import admin_login, create_user, password_login


def _routes(app):
    @app.get("/_test/forgotten")
    def forgotten():  # NO marker: must be denied
        return "secret"

    @app.get("/_test/audit")
    @require_permission("audit:read")
    def needs_audit():
        return "audit ok"

    @app.get("/_test/open")
    @public
    def open_page():
        return "open"


@pytest.fixture
def authz_app(make_app):
    return make_app({"ENABLE_DEV_LOGIN": "1"}, setup=_routes)


def test_every_real_endpoint_is_marked(make_app):
    """Walk the url_map of a fully configured app (dev login ON, so every
    blueprint is registered) and require a marker on each endpoint."""
    app = make_app({"ENABLE_DEV_LOGIN": "1"})
    unmarked = [
        rule.endpoint
        for rule in app.url_map.iter_rules()
        if rule.endpoint != "static"
        and access_marker(app.view_functions[rule.endpoint]) is None
    ]
    assert unmarked == []


def test_unmarked_endpoint_is_denied_even_for_admin(authz_app):
    admin_id = create_user(authz_app, "admin@example.com", "admin")
    client = authz_app.test_client()
    assert client.get("/_test/forgotten").status_code == 403
    admin_login(client, admin_id)
    response = client.get("/_test/forgotten")
    assert response.status_code == 403
    assert "secret" not in response.get_data(as_text=True)


def test_public_endpoint_is_open(authz_app):
    assert authz_app.test_client().get("/_test/open").status_code == 200


def test_anonymous_user_gets_401_on_protected_page(authz_app):
    assert authz_app.test_client().get("/_test/audit").status_code == 401


def test_user_without_permission_gets_403(authz_app):
    customer_id = create_user(authz_app, "cust@example.com", "customer")
    client = authz_app.test_client()
    password_login(client, customer_id)
    assert client.get("/_test/audit").status_code == 403


def test_user_with_permission_gets_in(authz_app):
    admin_id = create_user(authz_app, "admin@example.com", "admin")
    client = authz_app.test_client()
    admin_login(client, admin_id)
    assert client.get("/_test/audit").get_data(as_text=True) == "audit ok"


def test_permission_comes_from_the_database_on_every_request(authz_app):
    """Changing the role in D3 takes effect on the very next request."""
    admin_id = create_user(authz_app, "admin@example.com", "admin")
    client = authz_app.test_client()
    admin_login(client, admin_id)
    assert client.get("/_test/audit").status_code == 200
    with authz_app.app_context():
        user = db.session.get(User, admin_id)
        user.role = db.session.execute(db.select(Role).filter_by(name="customer")).scalar_one()
        db.session.commit()
    assert client.get("/_test/audit").status_code == 403


def test_client_cannot_grant_itself_a_permission(authz_app):
    customer_id = create_user(authz_app, "cust@example.com", "customer")
    client = authz_app.test_client()
    password_login(client, customer_id)
    response = client.get(
        "/_test/audit?role=admin&permission=audit:read",
        headers={"X-Role": "admin", "X-Permissions": "audit:read"},
    )
    assert response.status_code == 403


def test_denials_are_logged(authz_app, caplog):
    caplog.set_level("WARNING", logger="app.security.authz")
    authz_app.test_client().get("/_test/forgotten")
    assert "access_denied status=403 reason=endpoint_not_marked" in caplog.text


def test_permission_name_must_be_resource_action():
    with pytest.raises(ValueError):
        require_permission("admin")


EXPECTED_PUBLIC = {
    "main.index", "register.register", "register.submitted", "login.sign_in", "login.enroll_mfa", "login.mfa_challenge", "login.refresh", "login.logout",
    "reset.request_reset", "reset.requested", "reset.token_entry", "reset.start", "reset.confirm", "reset.done",
}
EXPECTED_PROTECTED = {
    "account.view_account": "any:profile:read_own|customer:read_limited",
    "admin.users": "perm:users:read",
    "admin.lock_user": "perm:users:lock",
    "admin.unlock_user": "perm:users:lock",
    "admin.change_role": "perm:roles:assign",
    "admin.audit": "perm:audit:read",
}


def test_public_endpoints_are_exactly_the_expected_list(make_app):
    """A new @public page must be a conscious decision: it has to be added here."""
    app = make_app()
    markers = {r.endpoint: access_marker(app.view_functions[r.endpoint])
               for r in app.url_map.iter_rules() if r.endpoint != "static"}
    assert {e for e, m in markers.items() if m == "public"} == EXPECTED_PUBLIC
    assert {e: m for e, m in markers.items() if m != "public"} == EXPECTED_PROTECTED


def test_state_changing_routes_accept_post_only(make_app):
    app = make_app({"ENABLE_DEV_LOGIN": "1"})
    for rule in app.url_map.iter_rules():
        if rule.endpoint.startswith("admin.") and rule.endpoint not in ("admin.users", "admin.audit"):
            assert rule.methods - {"OPTIONS"} == {"POST"}, rule.endpoint
