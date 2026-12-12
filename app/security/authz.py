"""Authorisation: deny by default + RBAC permission checks (threat T10).

Design principles:
- **Fail-safe defaults / deny by default**: an endpoint with NO marker is refused
  with 403. A developer who forgets to protect a new page gets a locked page, not
  an open one.
- **Complete mediation**: ONE ``before_request`` hook checks EVERY request, so
  there is a single place to review, test and audit.
- **Server-side source of truth**: permissions are read from the database (D3) on
  every request - never from a form field, cookie value or token claim.

Usage on a view::

    @bp.get("/")
    @public
    def index(): ...

    @bp.get("/admin/users")
    @require_permission("users:read")
    def list_users(): ...

The decorators only *mark* the view; ``enforce_access_policy`` does the checking.
ASVS v5.0.0-8.2.1 (function-level access), v5.0.0-8.3.1 (enforced at a trusted layer).
"""

from __future__ import annotations

import logging
from typing import Callable

from flask import Flask, abort, current_app, request

from app.extensions import db
from app.models import Permission, Role, User, role_permissions
from app.request_context import get_client_ip
from app.security.audit import audit_log
from app.security.identity import get_current_user

log = logging.getLogger("app.security.authz")

PUBLIC_ATTR = "_authz_public"
PERMISSION_ATTR = "_authz_permission"
ANY_PERMISSION_ATTR = "_authz_any_permission"
# Endpoints that are not our views: Flask's static file handler only.
EXEMPT_ENDPOINTS = frozenset({"static"})


def public(view: Callable) -> Callable:
    """Mark a view as open to everyone (no sign-in needed)."""
    setattr(view, PUBLIC_ATTR, True)
    return view


def require_permission(permission: str) -> Callable[[Callable], Callable]:
    """Mark a view as needing a signed-in, unlocked user with ``permission``."""
    if not permission or ":" not in permission:
        raise ValueError("permission must look like 'resource:action'")

    def decorator(view: Callable) -> Callable:
        setattr(view, PERMISSION_ATTR, permission)
        return view

    return decorator


def require_any_permission(*permissions: str) -> Callable[[Callable], Callable]:
    """Mark a view as open to a signed-in, unlocked user holding AT LEAST ONE of
    ``permissions``. The view must then do its own finer check (for example
    ownership) and call ``deny()`` when that fails."""
    if len(permissions) < 2 or any(":" not in p for p in permissions):
        raise ValueError("give two or more permissions like 'resource:action'")

    def decorator(view: Callable) -> Callable:
        setattr(view, ANY_PERMISSION_ATTR, tuple(permissions))
        return view

    return decorator


def access_marker(view: Callable | None) -> str | None:
    """Return "public", "perm:<name>" or None. Used by the url_map test."""
    if view is None:
        return None
    if getattr(view, PUBLIC_ATTR, False):
        return "public"
    permission = getattr(view, PERMISSION_ATTR, None)
    if permission:
        return f"perm:{permission}"
    any_of = getattr(view, ANY_PERMISSION_ATTR, None)
    if any_of:
        return "any:" + "|".join(any_of)
    return None


def user_has_permission(user: User, permission: str) -> bool:
    """Ask the DATABASE whether the user's current role grants ``permission``."""
    stmt = (
        db.select(Permission.id)
        .join(role_permissions, role_permissions.c.permission_id == Permission.id)
        .join(Role, Role.id == role_permissions.c.role_id)
        .join(User, User.role_id == Role.id)
        .where(User.id == user.id, Permission.name == permission)
        .limit(1)
    )
    return db.session.execute(stmt).first() is not None


def deny(status: int, reason: str, permission: str | None = None) -> None:
    """Log, audit and abort. Views call this for their own checks (ownership)."""
    user = get_current_user()
    log.warning(
        "access_denied status=%s reason=%s endpoint=%s method=%s path=%s user_id=%s "
        "permission=%s ip=%s",
        status,
        reason,
        request.endpoint,
        request.method,
        request.path,
        user.id if user else None,
        permission,
        get_client_ip(),
    )
    try:
        audit_log(
            "access.denied",
            "denied",
            actor_id=user.id if user else None,
            target_type="endpoint",
            target_id=request.endpoint,
            details={
                "reason": reason,
                "status": status,
                "method": request.method,
                "path": request.path,  # no query string; /reset/<token> is redacted
                "permission": permission,
            },
        )
    except Exception:  # an audit failure must never turn a denial into access
        log.exception("audit_log write failed for access_denied reason=%s", reason)
    abort(status)


def enforce_access_policy() -> None:
    """before_request hook: runs for EVERY request."""
    endpoint = request.endpoint
    if endpoint is None:
        return  # no route matched: Flask will answer 404/405 itself
    if endpoint in EXEMPT_ENDPOINTS:
        return

    view = current_app.view_functions.get(endpoint)
    marker = access_marker(view)
    if marker is None:
        deny(403, "endpoint_not_marked")  # deny by default
    if marker == "public":
        return

    if marker.startswith("any:"):
        permissions = marker.removeprefix("any:").split("|")
    else:
        permissions = [marker.removeprefix("perm:")]
    label = " or ".join(permissions)
    user = get_current_user()
    if user is None:
        deny(401, "not_authenticated", label)
    if user.is_locked:
        deny(403, "account_locked", label)
    if not any(user_has_permission(user, p) for p in permissions):
        deny(403, "missing_permission", label)


def can(permission: str) -> bool:
    """True if the current user holds ``permission`` (read from the DB).
    Templates use this to HIDE links; hiding is cosmetic, the server still checks."""
    user = get_current_user()
    return user is not None and not user.is_locked and user_has_permission(user, permission)


def init_authz(app: Flask) -> None:
    app.before_request(enforce_access_policy)
    app.context_processor(lambda: {"can": can})
