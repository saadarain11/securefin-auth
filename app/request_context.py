"""Per-request helpers: a random request ID and the client IP address.

The request ID ties together the app log, the audit log and the reference number
shown on error pages, so a support person can find the full details server-side.
"""

from __future__ import annotations

import secrets

from flask import Flask, g, has_request_context, request

REQUEST_ID_HEADER = "X-Request-ID"


def get_request_id() -> str:
    """Return the current request's ID, or "-" outside a request."""
    if not has_request_context():
        return "-"
    if "request_id" not in g:
        g.request_id = secrets.token_hex(8)
    return g.request_id


def get_client_ip() -> str:
    """Return the client IP.

    We deliberately use the TCP peer address and IGNORE X-Forwarded-For, because
    that header is set by the client and can be spoofed. If the app is ever put
    behind a trusted reverse proxy, use werkzeug's ProxyFix with an explicit
    number of trusted hops instead.
    """
    if not has_request_context():
        return "-"
    return request.remote_addr or "-"


def init_request_context(app: Flask) -> None:
    @app.before_request
    def _assign_request_id() -> None:
        get_request_id()

    @app.after_request
    def _expose_request_id(response):
        response.headers[REQUEST_ID_HEADER] = get_request_id()
        return response
