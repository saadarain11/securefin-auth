"""Account page with an ownership check (threat T10, IDOR).

``/account/<user_id>`` takes an id from the URL, so the client controls it. The
permission marker alone is NOT enough ("can this role see accounts?"): the view
must also answer "is THIS account allowed to be seen by THIS user?".

- customer (``profile:read_own``): only when ``current_user.id == user_id``.
- support (``customer:read_limited``): customer accounts only, phone masked.
- admin: has neither permission; admins use the admin pages -> 403.
- everything else, and every unknown id: the SAME 403, so ids cannot be probed.

ASVS v5.0.0-8.2.2 (data-specific access, IDOR), 8.2.1, 8.3.1.
"""

from __future__ import annotations

from flask import Blueprint, render_template

from app.extensions import db
from app.models import User
from app.security.audit import audit_log
from app.security.authz import deny, require_any_permission, user_has_permission
from app.security.identity import get_current_user
from app.security.masking import mask_phone

bp = Blueprint("account", __name__)


@bp.get("/account/<int:user_id>")
@require_any_permission("profile:read_own", "customer:read_limited")
def view_account(user_id: int):
    viewer = get_current_user()

    if user_has_permission(viewer, "profile:read_own") and viewer.id == user_id:
        audit_log("account.view", "success", actor_id=viewer.id,
                  target_type="user", target_id=user_id, details={"view": "own"})
        return render_template(
            "account/view.html", account=viewer, view="own",
            full_name=viewer.get_full_name(), phone=viewer.get_phone(),
        )

    if user_has_permission(viewer, "customer:read_limited"):
        target = db.session.get(User, user_id)
        if target is not None and target.role.name == "customer":
            audit_log("account.view", "success", actor_id=viewer.id,
                      target_type="user", target_id=user_id, details={"view": "limited"})
            return render_template(
                "account/view.html", account=target, view="limited",
                full_name=target.get_full_name(), phone=mask_phone(target.get_phone()),
            )

    # Not yours / not a customer / does not exist: one answer for all three.
    deny(403, "not_owner", "profile:read_own or customer:read_limited")
