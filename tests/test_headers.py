"""Security headers and cookie flags: ASVS v5.0.0-3.3.x, 3.4.x, 14.3.2."""

import pytest

from tests.conftest import create_user, password_login

EXPECTED = {
    "Content-Security-Policy": (
        "default-src 'self'; frame-ancestors 'none'; form-action 'self'; "
        "base-uri 'self'; object-src 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Cross-Origin-Opener-Policy": "same-origin",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
}


@pytest.mark.parametrize("path", ["/", "/does-not-exist"])
def test_security_headers_on_pages_and_error_pages(client, path):
    response = client.get(path)
    for name, value in EXPECTED.items():
        assert response.headers.get(name) == value, name
    assert "camera=()" in response.headers["Permissions-Policy"]
    assert response.headers["X-Request-ID"]


def test_server_header_hides_framework_and_version():
    """DEF-002 regression: the real server must not advertise Werkzeug/Python."""
    import run
    from app.server import HardenedRequestHandler

    handler = HardenedRequestHandler.__new__(HardenedRequestHandler)  # no socket needed
    assert handler.version_string() == "SecureFin"
    assert "request_handler=HardenedRequestHandler" in open(run.__file__).read()


def test_app_does_not_add_a_second_server_header(client):
    assert "Server" not in client.get("/").headers


def test_static_files_may_be_cached_but_keep_security_headers(client):
    response = client.get("/static/css/style.css")
    assert response.status_code == 200
    assert response.headers.get("Cache-Control") != "no-store"
    assert response.headers["X-Content-Type-Options"] == "nosniff"


def test_session_cookie_flags(app):
    user_id = create_user(app, "cookie@example.com")
    response = password_login(app.test_client(), user_id)
    cookies = response.headers.getlist("Set-Cookie")

    for name, path in (
        ("securefin_access", "/"),
        ("securefin_refresh", "/login/refresh"),
    ):
        cookie = next(value for value in cookies if value.startswith(f"{name}="))
        attributes = [part.strip() for part in cookie.split(";")[1:]]
        for flag in ("Secure", "HttpOnly", "SameSite=Strict", f"Path={path}"):
            assert flag in attributes
        assert "Domain=" not in cookie


# --- Host header allow-list (DEF-009) ------------------------------------------------

@pytest.mark.parametrize("host", ["127.0.0.1:5000", "localhost", "localhost:5000"])
def test_our_own_host_names_are_served(client, host):
    assert client.get("/", headers={"Host": host}).status_code == 200


@pytest.mark.parametrize("host", ["evil.example", "127.0.0.1.evil.example", "securefin.test"])
def test_forged_host_header_gets_the_generic_400_page(client, host):
    response = client.get("/register", headers={"Host": host})
    assert response.status_code == 400
    body = response.get_data(as_text=True)
    assert "Bad request" in body and "Werkzeug" not in body and "Traceback" not in body
    assert response.headers.get("Content-Security-Policy") == EXPECTED["Content-Security-Policy"]
