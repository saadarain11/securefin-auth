"""Generic error pages (threat T7; ASVS v5.0.0-16.5.1, 16.5.3, 16.5.4).

The user sees only a short title, a plain message and a reference ID. The full
detail (exception type, stack trace, reason) is written to the app log under the
SAME reference ID, so support can look it up. No stack traces, framework names,
SQL or secrets ever reach the browser.
"""

from __future__ import annotations

import logging

from flask import Flask, render_template, request
from flask_wtf.csrf import CSRFError
from werkzeug.exceptions import HTTPException

from app.extensions import db
from app.request_context import get_client_ip, get_request_id

log = logging.getLogger("app.errors")

# code -> (title, message shown to the user)
ERROR_TEXT: dict[int, tuple[str, str]] = {
    400: ("Bad request", "The request could not be processed. Please go back and try again."),
    401: ("Sign-in required", "You need to sign in to view this page."),
    403: ("Access denied", "You do not have permission to view this page."),
    404: ("Page not found", "The page you asked for does not exist."),
    405: ("Method not allowed", "This page does not accept that type of request."),
    413: ("Request too large", "The data you sent is too large."),
    429: ("Too many requests", "Too many attempts. Please wait a while and try again."),
    500: ("Something went wrong", "An unexpected error occurred. Please try again later."),
}
FALLBACK_CODE = 500


def _render(code: int):
    title, message = ERROR_TEXT.get(code, ERROR_TEXT[FALLBACK_CODE])
    html = render_template(
        "errors/error.html", code=code, title=title, message=message, ref=get_request_id()
    )
    return html, code


def _audit_security_event(code: int, error: HTTPException) -> None:
    """Record rate-limit hits and failed CSRF checks (ASVS v5.0.0-16.3.3: attempts to
    bypass anti-automation and request-forgery controls). Never blocks the response."""
    from app.security.audit import audit_log

    try:
        if isinstance(error, CSRFError):
            audit_log("csrf.failed", "denied", details={"path": request.path})
        else:
            audit_log("rate_limit.exceeded", "denied", details={"path": request.path})
    except Exception:  # noqa: BLE001 - an audit outage must not turn a 429/400 into a 500
        log.error("audit write failed for http %s event", code)


def handle_http_error(error: HTTPException):
    code = error.code or FALLBACK_CODE
    if code not in ERROR_TEXT:
        code = 400 if 400 <= code < 500 else FALLBACK_CODE
    # Security-control failures are WARNINGs (ASVS v5.0.0-16.3.3): auth/authz
    # denials, rate limiting and failed CSRF checks (possible forgery attempts).
    is_security_event = code in (401, 403, 429) or isinstance(error, CSRFError)
    level = logging.WARNING if is_security_event else logging.INFO
    # error.description can hold the internal reason (e.g. "CSRF token missing").
    # It goes to the log only, never to the page.
    log.log(
        level,
        "http_error code=%s method=%s path=%s ip=%s reason=%s",
        code,
        request.method,
        request.path,
        get_client_ip(),
        error.description,
    )
    if code == 429 or isinstance(error, CSRFError):
        _audit_security_event(code, error)
    response, status = _render(code)
    if code == 405 and getattr(error, "valid_methods", None):
        return response, status, {"Allow": ", ".join(error.valid_methods)}
    return response, status


def handle_unexpected_error(error: Exception):
    """Last-resort handler: anything not handled elsewhere becomes a generic 500."""
    try:
        db.session.rollback()  # fail safely: never commit a half-finished change
    except Exception:  # noqa: BLE001 - the original error matters more
        log.warning("rollback after unexpected error also failed")
    log.error(
        "unhandled_exception method=%s path=%s ip=%s",
        request.method,
        request.path,
        get_client_ip(),
        exc_info=error,
    )
    return _render(500)


def init_error_handlers(app: Flask) -> None:
    app.register_error_handler(HTTPException, handle_http_error)
    app.register_error_handler(Exception, handle_unexpected_error)
