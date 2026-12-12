"""Temporary dev login: only when explicitly enabled, logged, CSRF-protected."""

import pytest

from app.extensions import db
from app.models import User
from app.security.identity import DEV_SESSION_USER_KEY, DEV_SESSION_VERSION_KEY
from app.security.sessions import revoke_all_sessions
from tests.conftest import create_user, dev_login, get_csrf, post_form


def test_dev_login_route_does_not_exist_when_disabled(client):
    assert client.get("/dev/login-as").status_code == 404
    assert "DEV LOGIN ENABLED" not in client.get("/").get_data(as_text=True)


# --- ENABLE_DEV_LOGIN=0 removes the dev login completely (Phase 6, step 5) ----------


def test_disabled_app_has_no_dev_endpoint_at_all(app):
    assert app.config["ENABLE_DEV_LOGIN"] is False
    assert "dev" not in app.blueprints
    dev_rules = [r.rule for r in app.url_map.iter_rules()
                 if r.endpoint.startswith("dev.") or r.rule.startswith("/dev")]
    assert dev_rules == []


@pytest.mark.parametrize("path", ["/dev/login-as", "/dev/logout"])
def test_disabled_dev_urls_are_404_for_get_and_post(app, path):
    user_id = create_user(app, "c1@example.com")
    client = app.test_client()
    token = get_csrf(client, "/register")  # a real CSRF token, so only the route decides
    assert client.get(path).status_code == 404
    response = client.post(path, data={"user_id": str(user_id), "csrf_token": token},
                           headers={"Referer": "https://localhost/register"})
    assert response.status_code == 404


def test_disabled_ignores_a_forged_dev_session_cookie(app):
    """Even a cookie signed with the REAL secret key cannot sign anyone in."""
    user_id = create_user(app, "admin@example.com", "admin")
    with app.app_context():
        serializer = app.session_interface.get_signing_serializer(app)
        forged = serializer.dumps({DEV_SESSION_USER_KEY: user_id, DEV_SESSION_VERSION_KEY: 0})
    client = app.test_client()
    client.set_cookie(app.config["SESSION_COOKIE_NAME"], forged)
    home = client.get("/").get_data(as_text=True)
    assert "Signed in as" not in home
    assert client.get(f"/account/{user_id}").status_code == 401
    assert client.get("/admin/users").status_code == 401


def test_control_the_same_forged_cookie_works_only_when_enabled(dev_app):
    """Control for the test above: the cookie is valid, so only the flag stops it."""
    user_id = create_user(dev_app, "admin@example.com", "admin")
    with dev_app.app_context():
        serializer = dev_app.session_interface.get_signing_serializer(dev_app)
        forged = serializer.dumps({DEV_SESSION_USER_KEY: user_id, DEV_SESSION_VERSION_KEY: 0})
    client = dev_app.test_client()
    client.set_cookie(dev_app.config["SESSION_COOKIE_NAME"], forged)
    assert client.get("/admin/users").status_code == 200


def test_disabled_shows_no_banner_and_no_dev_link(client):
    body = client.get("/").get_data(as_text=True)
    assert "DEV LOGIN ENABLED" not in body and "/dev/" not in body


def test_banner_is_shown_on_every_page_when_enabled(dev_app):
    client = dev_app.test_client()
    assert "DEV LOGIN ENABLED" in client.get("/").get_data(as_text=True)
    assert "DEV LOGIN ENABLED" in client.get("/missing").get_data(as_text=True)


def test_login_as_signs_in_and_is_logged(dev_app, caplog):
    user_id = create_user(dev_app, "c1@example.com")
    client = dev_app.test_client()
    caplog.set_level("WARNING", logger="app.dev")
    dev_login(client, user_id)
    assert "Signed in as c1@example.com" in client.get("/").get_data(as_text=True)
    assert f"DEV LOGIN used: now acting as user_id={user_id}" in caplog.text


def test_post_without_csrf_token_is_rejected(dev_app):
    user_id = create_user(dev_app, "c1@example.com")
    client = dev_app.test_client()
    response = client.post("/dev/login-as", data={"user_id": str(user_id)},
                           headers={"Referer": "https://localhost/dev/login-as"})
    assert response.status_code == 400


def test_cross_site_referer_is_rejected(dev_app):
    user_id = create_user(dev_app, "c1@example.com")
    client = dev_app.test_client()
    token = get_csrf(client, "/dev/login-as")
    response = client.post("/dev/login-as", data={"user_id": str(user_id), "csrf_token": token},
                           headers={"Referer": "https://evil.example/attack"})
    assert response.status_code == 400


def test_locked_user_cannot_be_selected(dev_app):
    user_id = create_user(dev_app, "locked@example.com", locked=True)
    client = dev_app.test_client()
    response = post_form(client, "/dev/login-as", {"user_id": str(user_id)})
    assert response.status_code == 403


def test_locking_a_signed_in_user_ends_their_session(dev_app):
    user_id = create_user(dev_app, "c1@example.com")
    client = dev_app.test_client()
    dev_login(client, user_id)
    with dev_app.app_context():
        db.session.get(User, user_id).is_locked = True
        db.session.commit()
    assert "Signed in as" not in client.get("/").get_data(as_text=True)


def test_revoke_all_sessions_signs_the_user_out(dev_app):
    user_id = create_user(dev_app, "c1@example.com")
    client = dev_app.test_client()
    dev_login(client, user_id)
    with dev_app.app_context():
        revoke_all_sessions(user_id)
    assert "Signed in as" not in client.get("/").get_data(as_text=True)


def test_logout(dev_app):
    user_id = create_user(dev_app, "c1@example.com")
    client = dev_app.test_client()
    dev_login(client, user_id)
    response = post_form(client, "/dev/logout", {}, form_page="/")
    assert response.status_code == 303
    assert "Signed in as" not in client.get("/").get_data(as_text=True)
