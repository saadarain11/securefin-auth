"""HTTP security headers, written by hand so every value is visible in the code.

Added to EVERY response (including error pages) by an after_request hook.

| Header | Why | ASVS v5.0.0 |
|---|---|---|
| Content-Security-Policy | only our own scripts/styles; no framing, no plugins | 3.4.3, 3.4.6 |
| X-Content-Type-Options: nosniff | stop MIME sniffing | 3.4.4 |
| Referrer-Policy: same-origin | never send our URLs to other sites (see note) | 3.4.5 |
| Strict-Transport-Security | browser must use HTTPS for 1 year | 3.4.1 |
| Permissions-Policy | turn off powerful browser features we don't use | - |
| Cross-Origin-Opener-Policy | isolate our window from other origins | 3.4.8 |
| X-Frame-Options: DENY | clickjacking defence for old browsers | - |
| Cache-Control: no-store | don't cache pages with personal data | 14.3.2 |

Note on Referrer-Policy: the project requirements asked for ``no-referrer``. With ``no-referrer`` the
browser sends no Referer on our own form posts, and Flask-WTF's HTTPS CSRF check
(WTF_CSRF_SSL_STRICT) then rejects every form. ``same-origin`` still sends nothing to
other sites but keeps that extra CSRF check. See docs/DECISIONS.md and DEFECTS.md.
"""

from __future__ import annotations

from flask import Flask, g, request

CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "frame-ancestors 'none'; "
    "form-action 'self'; "
    "base-uri 'self'; "
    "object-src 'none'"
)
PERMISSIONS_POLICY = (
    "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), "
    "microphone=(), payment=(), usb=()"
)
HSTS_ONE_YEAR = "max-age=31536000; includeSubDomains"

SECURITY_HEADERS = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Strict-Transport-Security": HSTS_ONE_YEAR,
    "Permissions-Policy": PERMISSIONS_POLICY,
    "Cross-Origin-Opener-Policy": "same-origin",
    "X-Frame-Options": "DENY",
}

# The "Server" header is NOT set here: the web server writes it before the app's
# headers. app/server.py hides the Werkzeug/Python version instead (DEF-002).


# A view may TIGHTEN the policy to ``no-referrer`` (never loosen it). Used by the
# reset-token redirect so the follow-up request carries no Referer at all.
NO_REFERRER_FLAG = "referrer_policy_no_referrer"


def apply_security_headers(response):
    for name, value in SECURITY_HEADERS.items():
        response.headers[name] = value
    if g.get(NO_REFERRER_FLAG):
        response.headers["Referrer-Policy"] = "no-referrer"

    # Every dynamic page in this module is auth, account or admin related, so
    # none of them may be stored by the browser or a proxy. Static CSS may be cached.
    if request.endpoint != "static":
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
    return response


def init_security_headers(app: Flask) -> None:
    app.after_request(apply_security_headers)
