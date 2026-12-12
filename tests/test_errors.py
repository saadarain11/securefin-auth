"""Generic error handling (T7): ASVS v5.0.0-16.5.1, 16.5.3, 16.5.4."""

import re

import pytest

from app.security.authz import public

LEAK_MARKERS = ("Traceback", "Werkzeug", "werkzeug", "File \"", "sqlalchemy",
                "ZeroDivisionError", "Flask")


def _add_test_routes(app):
    @app.get("/_test/boom")
    @public
    def boom():
        return 1 / 0  # unexpected bug

    @app.post("/_test/echo")
    @public
    def echo():
        from flask import request
        return str(len(request.form))


@pytest.fixture
def err_app(make_app):
    # PROPAGATE_EXCEPTIONS False = behave like production, not like a test.
    return make_app(overrides={"PROPAGATE_EXCEPTIONS": False}, setup=_add_test_routes)


def _assert_generic(response, code):
    body = response.get_data(as_text=True)
    assert response.status_code == code
    for marker in LEAK_MARKERS:
        assert marker not in body, marker
    match = re.search(r"Reference: <code>([0-9a-f]{16})</code>", body)
    assert match, "reference ID missing"
    assert match.group(1) == response.headers["X-Request-ID"]
    return match.group(1)


def _log_text(app):
    from pathlib import Path
    return (Path(app.instance_path) / "logs" / "app.log").read_text(encoding="utf-8")


def test_500_is_generic_and_full_detail_is_logged_under_same_reference(err_app):
    response = err_app.test_client().get("/_test/boom")
    ref = _assert_generic(response, 500)
    log = _log_text(err_app)
    assert f"[{ref}]" in log
    assert "ZeroDivisionError" in log  # the detail is server-side only


def test_404_page(err_app):
    _assert_generic(err_app.test_client().get("/nothing-here"), 404)


def test_405_page_keeps_allow_header(err_app):
    response = err_app.test_client().post("/")
    _assert_generic(response, 405)
    assert "GET" in response.headers["Allow"]


def test_413_for_oversized_body(err_app):
    response = err_app.test_client().post("/_test/echo", data={"x": "a" * 20_000})
    _assert_generic(response, 413)


def test_400_for_missing_csrf_token_shows_no_reason(err_app):
    response = err_app.test_client().post(
        "/_test/echo", data={"x": "1"}, headers={"Referer": "https://localhost/"}
    )
    _assert_generic(response, 400)
    assert "CSRF" not in response.get_data(as_text=True)
    assert "CSRF token is missing" in _log_text(err_app)  # reason logged, not shown


def test_429_page_is_generic(make_app):
    from app.extensions import limiter

    def routes(app):
        @app.get("/_test/limited")
        @public
        @limiter.limit("1 per minute")
        def limited():
            return "ok"

    app = make_app(overrides={"RATELIMIT_ENABLED": True}, setup=routes)
    client = app.test_client()
    assert client.get("/_test/limited").status_code == 200
    _assert_generic(client.get("/_test/limited"), 429)
