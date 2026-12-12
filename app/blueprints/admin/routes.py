"""Admin pages (threat T10; ASVS v5.0.0-8.2.1, 8.3.1, 8.2.2, 16.3.3).

Every route has its own ``@require_permission``. State changes are POST only and
CSRF-protected (Flask-WTF). Rules that the SERVER enforces, whatever the form says:

- **Separation of duties:** an admin cannot lock themselves or change their own role.
- **No lock-out:** the last unlocked admin cannot be locked or demoted.
- **Role allow-list:** the new role must be one of the roles in the database; the
  role/permission itself is never taken from the client.
- Every change writes an audit event with the before and after values.
- Locking also revokes the user's sessions (``revoke_all_sessions``).
"""

from __future__ import annotations

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_wtf import FlaskForm
from wtforms import SelectField
from wtforms.validators import DataRequired

from app.extensions import db
from app.models import AuditLog, Role, User
from app.security.audit import audit_log
from app.security.authz import deny, require_permission
from app.security.identity import get_current_user
from app.security.sessions import revoke_all_sessions

bp = Blueprint("admin", __name__, url_prefix="/admin")

USERS_PER_PAGE = 20
AUDIT_PER_PAGE = 25
MAX_PAGE = 100_000


class ActionForm(FlaskForm):
    """Empty form: only carries the CSRF token (lock / unlock)."""


class RoleForm(FlaskForm):
    role = SelectField("Role", validators=[DataRequired()])


def _page_number() -> int:
    """Validated page number: junk, negative or huge values fall back to sane ones."""
    page = request.args.get("page", default=1, type=int)
    return min(max(page, 1), MAX_PAGE)


def _active_admin_count() -> int:
    return db.session.scalar(
        db.select(db.func.count(User.id)).join(Role).where(
            Role.name == "admin", User.is_locked.is_(False)
        )
    )


def _target_or_404(user_id: int) -> User:
    target = db.session.get(User, user_id)
    if target is None:
        abort(404)
    return target


def _refuse_self(actor: User, target: User, action: str) -> None:
    if actor.id == target.id:  # separation of duties
        deny(403, f"self_{action}_refused", "admin")


def _would_remove_last_admin(target: User) -> bool:
    return (
        target.role.name == "admin"
        and not target.is_locked
        and _active_admin_count() <= 1
    )


@bp.get("/users")
@require_permission("users:read")
def users():
    page = db.paginate(
        db.select(User).order_by(User.id), page=_page_number(),
        per_page=USERS_PER_PAGE, max_per_page=USERS_PER_PAGE, error_out=False,
    )
    roles = db.session.execute(db.select(Role).order_by(Role.id)).scalars().all()
    return render_template(
        "admin/users.html", page=page, roles=roles, form=ActionForm(),
        me=get_current_user(),
    )


def _set_locked(user_id: int, locked: bool):
    actor = get_current_user()
    form = ActionForm()
    if not form.validate_on_submit():
        abort(400)
    target = _target_or_404(user_id)
    action = "user.lock" if locked else "user.unlock"
    if locked:
        _refuse_self(actor, target, "lock")
        if _would_remove_last_admin(target):
            deny(403, "last_admin_protected", "users:lock")

    before = target.is_locked
    if before != locked:
        target.is_locked = locked
        if locked:  # sign the user out everywhere at once
            revoke_all_sessions(target.id, commit=False)
        db.session.commit()
    audit_log(action, "success", actor_id=actor.id, target_type="user",
              target_id=target.id,
              details={"before": {"is_locked": before}, "after": {"is_locked": locked}})
    flash("User locked." if locked else "User unlocked.", "info")
    return redirect(url_for("admin.users"), code=303)


@bp.post("/users/<int:user_id>/lock")
@require_permission("users:lock")
def lock_user(user_id: int):
    return _set_locked(user_id, True)


@bp.post("/users/<int:user_id>/unlock")
@require_permission("users:lock")
def unlock_user(user_id: int):
    return _set_locked(user_id, False)


@bp.post("/users/<int:user_id>/role")
@require_permission("roles:assign")
def change_role(user_id: int):
    actor = get_current_user()
    roles = {r.name: r for r in db.session.execute(db.select(Role)).scalars()}
    form = RoleForm()
    form.role.choices = sorted(roles)  # allow-list = roles that exist in the DB
    if not form.validate_on_submit():
        audit_log("user.role_change", "rejected", actor_id=actor.id,
                  target_type="user", target_id=user_id,
                  details={"reason": "invalid_form"})
        abort(400)
    target = _target_or_404(user_id)
    _refuse_self(actor, target, "role_change")

    new_role = roles[form.role.data]
    old_name = target.role.name
    if new_role.name == old_name:
        flash("The role was not changed.", "info")
        return redirect(url_for("admin.users"), code=303)
    if old_name == "admin" and _would_remove_last_admin(target):
        deny(403, "last_admin_protected", "roles:assign")

    target.role = new_role
    db.session.commit()
    audit_log("user.role_change", "success", actor_id=actor.id, target_type="user",
              target_id=target.id,
              details={"before": {"role": old_name}, "after": {"role": new_role.name}})
    flash("Role updated.", "info")
    return redirect(url_for("admin.users"), code=303)


@bp.get("/audit")
@require_permission("audit:read")
def audit():
    page = db.paginate(
        db.select(AuditLog).order_by(AuditLog.id.desc()), page=_page_number(),
        per_page=AUDIT_PER_PAGE, max_per_page=AUDIT_PER_PAGE, error_out=False,
    )
    return render_template("admin/audit.html", page=page)
