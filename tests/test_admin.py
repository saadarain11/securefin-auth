"""Admin pages: forced browsing, separation of duties, tampering, CSRF (T10)."""

import json

import pytest

from app.blueprints.admin.routes import _would_remove_last_admin
from app.extensions import db
from app.models import AuditLog, RefreshToken, User, utcnow
from tests.conftest import (
    BASE_URL, admin_login, create_user, get_csrf, password_login, post_form,
)


@pytest.fixture
def world(make_app):
    app = make_app()
    ids = {
        "cust": create_user(app, "alice@example.com", "customer"),
        "cust2": create_user(app, "bob@example.com", "customer"),
        "support": create_user(app, "sam@example.com", "support"),
        "admin": create_user(app, "root@example.com", "admin"),
        "admin2": create_user(app, "root2@example.com", "admin"),
    }
    return app, ids


def _as(app, uid):
    with app.app_context():
        user = db.session.get(User, uid)
        assert user is not None
        login = admin_login if user.role.name == "admin" else password_login

    client = app.test_client()
    login(client, uid)
    return client


def _user(app, uid):
    with app.app_context():
        u = db.session.get(User, uid)
        return u.role.name, u.is_locked, u.token_version


def _audit(app, action):
    with app.app_context():
        return [
            (r, json.loads(r.details) if r.details else None)
            for r in db.session.execute(db.select(AuditLog).filter_by(action=action)).scalars()
        ]


ADMIN_GETS = ["/admin/users", "/admin/audit", "/admin/users?page=2"]
ADMIN_POSTS = ["/admin/users/{id}/lock", "/admin/users/{id}/unlock", "/admin/users/{id}/role"]


# --- forced browsing -------------------------------------------------------------

@pytest.mark.parametrize("who", ["cust", "support"])
@pytest.mark.parametrize("path", ADMIN_GETS)
def test_forced_browsing_to_admin_urls_is_403(world, who, path):
    app, ids = world
    assert _as(app, ids[who]).get(path).status_code == 403


@pytest.mark.parametrize("path", ADMIN_GETS)
def test_anonymous_admin_urls_are_401(world, path):
    app, _ = world
    assert app.test_client().get(path).status_code == 401


def test_customer_cannot_post_admin_actions_even_with_valid_csrf(world):
    app, ids = world
    client = _as(app, ids["cust"])
    token = get_csrf(client, "/")  # any page with a form token for this session
    for path in ADMIN_POSTS:
        r = client.post(path.format(id=ids["cust"]),
                        data={"csrf_token": token, "role": "admin"},
                        headers={"Referer": f"{BASE_URL}/"})
        assert r.status_code == 403, path
    assert _user(app, ids["cust"])[0] == "customer"


def test_admin_lists_users_and_denied_events_are_audited(world):
    app, ids = world
    _as(app, ids["cust"]).get("/admin/users")
    assert any(r.actor_id == ids["cust"] for r, _ in _audit(app, "access.denied"))
    page = _as(app, ids["admin"]).get("/admin/users")
    body = page.get_data(as_text=True)
    assert page.status_code == 200 and "alice@example.com" in body
    assert "Test Person" not in body and "+6012" not in body  # no personal data


# --- separation of duties ---------------------------------------------------------

def test_admin_cannot_change_own_role(world):
    app, ids = world
    client = _as(app, ids["admin"])
    r = post_form(client, f"/admin/users/{ids['admin']}/role", {"role": "customer"},
                  form_page="/admin/users")
    assert r.status_code == 403
    assert _user(app, ids["admin"])[0] == "admin"
    assert any("self_role_change_refused" in (r.details or "")
               for r, _ in _audit(app, "access.denied"))


def test_admin_cannot_lock_self(world):
    app, ids = world
    client = _as(app, ids["admin"])
    r = post_form(client, f"/admin/users/{ids['admin']}/lock", {}, form_page="/admin/users")
    assert r.status_code == 403
    assert _user(app, ids["admin"])[1] is False


def test_admin_can_change_role_and_audit_has_before_and_after(world):
    app, ids = world
    client = _as(app, ids["admin"])
    r = post_form(client, f"/admin/users/{ids['cust']}/role", {"role": "support"},
                  form_page="/admin/users")
    assert r.status_code == 303
    assert _user(app, ids["cust"])[0] == "support"
    (row, details), = _audit(app, "user.role_change")
    assert row.actor_id == ids["admin"] and row.target_id == str(ids["cust"])
    assert details == {"field": "role", "before": "customer", "after": "support"}


def test_new_role_applies_on_next_request(world):
    app, ids = world
    cust = _as(app, ids["cust"])
    assert cust.get(f"/account/{ids['cust2']}").status_code == 403
    post_form(_as(app, ids["admin"]), f"/admin/users/{ids['cust']}/role",
              {"role": "support"}, form_page="/admin/users")
    # DB lookup, no cached role: as support, alice may now see bob's limited view.
    assert cust.get(f"/account/{ids['cust2']}").status_code == 200


def test_admin_role_cannot_be_granted_through_the_web(world):
    """DEF-004: only `flask create-admin` may make an admin (DEC-28)."""
    app, ids = world
    admin = _as(app, ids["admin"])
    r = post_form(admin, f"/admin/users/{ids['cust']}/role", {"role": "admin"},
                  form_page="/admin/users")
    assert r.status_code == 400
    assert _user(app, ids["cust"])[0] == "customer"
    (row, details), = _audit(app, "user.role_change")
    assert row.outcome == "rejected" and row.actor_id == ids["admin"]
    assert details == {"reason": "role_not_web_assignable", "requested": "admin"}


def test_role_dropdown_never_offers_admin(world):
    app, ids = world
    body = _as(app, ids["admin"]).get("/admin/users").get_data(as_text=True)
    assert 'value="admin"' not in body
    assert 'value="support"' in body and 'value="customer"' in body


def test_admin_can_still_be_demoted_through_the_web(world):
    app, ids = world
    r = post_form(_as(app, ids["admin"]), f"/admin/users/{ids['admin2']}/role",
                  {"role": "support"}, form_page="/admin/users")
    assert r.status_code == 303
    assert _user(app, ids["admin2"])[0] == "support"


def test_lock_revokes_sessions_and_is_audited(world):
    app, ids = world
    victim = _as(app, ids["cust"])
    with app.app_context():
        db.session.add(RefreshToken(user_id=ids["cust"], token_hash="x" * 64,
                                    family_id="f", expires_at=utcnow()))
        db.session.commit()
    version_before = _user(app, ids["cust"])[2]
    r = post_form(_as(app, ids["admin"]), f"/admin/users/{ids['cust']}/lock", {},
                  form_page="/admin/users")
    assert r.status_code == 303
    _, locked, version = _user(app, ids["cust"])
    assert locked and version == version_before + 1
    with app.app_context():
        tokens = db.session.scalars(
            db.select(RefreshToken).where(RefreshToken.user_id == ids["cust"])
        ).all()
        assert tokens
        assert all(token.revoked_at is not None for token in tokens)
    assert victim.get(f"/account/{ids['cust']}").status_code in (401, 403)
    (_, details), = _audit(app, "user.lock")
    assert details == {"field": "is_locked", "before": False, "after": True}


def test_unlock(world):
    app, ids = world
    admin = _as(app, ids["admin"])
    post_form(admin, f"/admin/users/{ids['cust']}/lock", {}, form_page="/admin/users")
    post_form(admin, f"/admin/users/{ids['cust']}/unlock", {}, form_page="/admin/users")
    assert _user(app, ids["cust"])[1] is False
    assert len(_audit(app, "user.unlock")) == 1


def test_last_active_admin_is_protected(world):
    app, ids = world
    with app.app_context():
        assert _would_remove_last_admin(db.session.get(User, ids["admin"])) is False
        db.session.get(User, ids["admin2"]).is_locked = True
        db.session.commit()
        assert _would_remove_last_admin(db.session.get(User, ids["admin"])) is True
        assert _would_remove_last_admin(db.session.get(User, ids["cust"])) is False


# --- tampering --------------------------------------------------------------------

@pytest.mark.parametrize("bad", ["superuser", "ADMIN", "admin ", "", "1", "admin;DROP TABLE users"])
def test_role_value_outside_allow_list_is_rejected(world, bad):
    app, ids = world
    r = post_form(_as(app, ids["admin"]), f"/admin/users/{ids['cust']}/role",
                  {"role": bad}, form_page="/admin/users")
    assert r.status_code == 400
    assert _user(app, ids["cust"])[0] == "customer"


def test_extra_form_fields_are_ignored(world):
    app, ids = world
    post_form(_as(app, ids["admin"]), f"/admin/users/{ids['cust']}/role",
              {"role": "support", "is_locked": "1", "permission": "audit:read", "id": "1"},
              form_page="/admin/users")
    assert _user(app, ids["cust"])[:2] == ("support", False)


def test_customer_role_tampering_via_form_fields_does_nothing(world):
    """A customer adds role=admin to any form they can reach."""
    app, ids = world
    client = _as(app, ids["cust"])
    post_form(client, "/dev/logout", {"role": "admin"}, form_page="/")
    assert _user(app, ids["cust"])[0] == "customer"
    client2 = _as(app, ids["cust"])
    assert client2.get("/admin/users?role=admin").status_code == 403
    assert client2.get("/admin/users", headers={"X-Role": "admin"}).status_code == 403


def test_unknown_target_user_is_404(world):
    app, ids = world
    r = post_form(_as(app, ids["admin"]), "/admin/users/99999/lock", {}, form_page="/admin/users")
    assert r.status_code == 404


# --- HTTP method and CSRF ---------------------------------------------------------

@pytest.mark.parametrize("path", ADMIN_POSTS)
def test_get_on_state_changing_route_is_405_and_changes_nothing(world, path):
    app, ids = world
    client = _as(app, ids["admin"])
    assert client.get(path.format(id=ids["cust"])).status_code == 405
    assert _user(app, ids["cust"]) == ("customer", False, 0)


@pytest.mark.parametrize("path", ADMIN_POSTS)
def test_post_without_csrf_token_is_400(world, path):
    app, ids = world
    client = _as(app, ids["admin"])
    r = client.post(path.format(id=ids["cust"]), data={"role": "support"},
                    headers={"Referer": f"{BASE_URL}/admin/users"})
    assert r.status_code == 400
    assert _user(app, ids["cust"]) == ("customer", False, 0)


# --- audit viewer -----------------------------------------------------------------

def test_audit_viewer_paginates_and_clamps_page_numbers(world):
    app, ids = world
    admin = _as(app, ids["admin"])
    for _ in range(30):
        app.test_client().get("/admin/users")  # 401 -> audit rows
    first = admin.get("/admin/audit").get_data(as_text=True)
    assert "Next" in first
    for q in ["page=2", "page=0", "page=-5", "page=abc", "page=99999999999999999999", "page=100000"]:
        assert admin.get(f"/admin/audit?{q}").status_code == 200, q
    assert "Page 2 of" in admin.get("/admin/audit?page=2").get_data(as_text=True)


def test_audit_viewer_escapes_html_in_details(world):
    app, ids = world
    from app.security.audit import audit_log
    with app.test_request_context():
        audit_log("test.xss", "success", details={"x": "<script>alert(1)</script>"})
    body = _as(app, ids["admin"]).get("/admin/audit").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in body
    assert "&lt;script&gt;" in body or "\\u003cscript" in body


def test_admin_pages_are_not_cacheable(world):
    app, ids = world
    r = _as(app, ids["admin"]).get("/admin/audit")
    assert r.headers["Cache-Control"] == "no-store"
