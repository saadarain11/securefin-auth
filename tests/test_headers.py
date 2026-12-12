"""Security headers and cookie flags: ASVS v5.0.0-3.3.x, 3.4.x, 14.3.2."""

import pytest

from tests.conftest import create_user, dev_login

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


def test_session_cookie_flags(dev_app):
    user_id = create_user(dev_app, "cookie@example.com")
    client = dev_app.test_client()
    response = dev_login(client, user_id)
    cookie = response.headers["Set-Cookie"]
    assert cookie.startswith("__Host-session=")
    for flag in ("Secure", "HttpOnly", "SameSite=Strict", "Path=/"):
        assert flag in cookie
    assert "Domain=" not in cookie  # required by the __Host- prefix
