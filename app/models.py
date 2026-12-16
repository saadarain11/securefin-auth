"""Database models for the data stores in the report's Level-1 DFD.

D1 User Credentials -> User
D2 Session / Tokens -> RefreshToken (used by Part A), PasswordResetToken
D3 Roles & Permissions -> Role, Permission, role_permissions
D4 Audit Log -> AuditLog (append-only triggers + hash chain, see app/security/audit.py)

Rules (threat T5): only ORM queries. If raw SQL is ever needed, use
``sqlalchemy.text()`` with bound parameters - never f-strings, % or +.

All timestamps are stored as naive UTC datetimes (see ``utcnow``).
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    DDL,
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Table,
    Text,
    event,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.extensions import db
from app.security.crypto import decrypt_field, encrypt_field


def utcnow() -> datetime:
    """Current time in UTC, without tzinfo (SQLite does not store time zones)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


# --- D3: roles and permissions -------------------------------------------------

role_permissions = Table(
    "role_permissions",
    db.metadata,
    Column("role_id", ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True),
    Column("permission_id", ForeignKey("permissions.id", ondelete="CASCADE"), primary_key=True),
)


class Role(db.Model):
    __tablename__ = "roles"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(String(200), nullable=False, default="")

    permissions: Mapped[list["Permission"]] = relationship(
        secondary=role_permissions, lazy="selectin"
    )

    def __repr__(self) -> str:
        return f"<Role {self.name}>"


class Permission(db.Model):
    __tablename__ = "permissions"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(String(200), nullable=False, default="")

    def __repr__(self) -> str:
        return f"<Permission {self.name}>"


# Least privilege: each role gets only what it needs (report section 3.3.4).
ROLE_PERMISSIONS: dict[str, dict] = {
    "customer": {
        "description": "Bank customer: own profile only",
        "permissions": {
            "profile:read_own": "Read own profile",
            "profile:update_own": "Update own profile",
        },
    },
    "support": {
        "description": "Support staff: limited customer view",
        "permissions": {
            "customer:read_limited": "Read customer profile with sensitive fields masked",
        },
    },
    "admin": {
        "description": "Administrator: user and role management",
        "permissions": {
            "users:read": "List users",
            "users:lock": "Lock or unlock a user",
            "roles:assign": "Change a user's role",
            "audit:read": "Read the audit log",
        },
    },
}
DEFAULT_ROLE = "customer"
# Roles an admin may GIVE through the web pages. "admin" is deliberately missing:
# admins are created only with `flask create-admin` (DEC-28, DEF-004).
WEB_ASSIGNABLE_ROLES = ("customer", "support")


def seed_roles() -> None:
    """Create the three roles and their permissions. Safe to run more than once."""
    for role_name, spec in ROLE_PERMISSIONS.items():
        role = db.session.execute(
            db.select(Role).filter_by(name=role_name)
        ).scalar_one_or_none()
        if role is None:
            role = Role(name=role_name, description=spec["description"])
            db.session.add(role)
        for perm_name, perm_desc in spec["permissions"].items():
            perm = db.session.execute(
                db.select(Permission).filter_by(name=perm_name)
            ).scalar_one_or_none()
            if perm is None:
                perm = Permission(name=perm_name, description=perm_desc)
                db.session.add(perm)
            if perm not in role.permissions:
                role.permissions.append(perm)
    db.session.commit()


# --- D1: users -------------------------------------------------------------------


class User(db.Model):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    # Plaintext because it is the login identifier; always stored lower-cased.
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    # Encrypted with AES-256-GCM (app.security.crypto). They are nullable only
    # because the AAD needs the row id, which exists after the first flush.
    full_name_enc: Mapped[str | None] = mapped_column(Text)
    phone_enc: Mapped[str | None] = mapped_column(Text)
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.id"), nullable=False)
    is_locked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    totp_secret_enc: Mapped[str | None] = mapped_column(Text)
    totp_last_step: Mapped[int | None] = mapped_column(Integer)
    # Bumped by revoke_all_sessions(); Part A puts it in access tokens.
    token_version: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, onupdate=utcnow
    )

    role: Mapped[Role] = relationship(lazy="joined")

    # --- personal data helpers (encrypt on write, decrypt on read) ---

    def set_personal_data(self, full_name: str, phone: str) -> None:
        if self.id is None:
            raise RuntimeError("flush the user first so the row id can be used as AAD")
        self.full_name_enc = encrypt_field(
            full_name, table="users", column="full_name", row_id=self.id
        )
        self.phone_enc = encrypt_field(phone, table="users", column="phone", row_id=self.id)

    def get_full_name(self) -> str | None:
        if self.full_name_enc is None:
            return None
        return decrypt_field(
            self.full_name_enc, table="users", column="full_name", row_id=self.id
        )

    def get_phone(self) -> str | None:
        if self.phone_enc is None:
            return None
        return decrypt_field(self.phone_enc, table="users", column="phone", row_id=self.id)

    def __repr__(self) -> str:  # never include personal data or hashes
        return f"<User id={self.id}>"


# --- D2: tokens ------------------------------------------------------------------


class PasswordResetToken(db.Model):
    __tablename__ = "password_reset_tokens"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    # SHA-256 hex of the token. The token itself is never stored.
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    request_ip: Mapped[str] = mapped_column(String(45), nullable=False, default="-")


class RefreshToken(db.Model):
    """Table only. Part A issues, rotates and checks refresh tokens."""

    __tablename__ = "refresh_tokens"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    family_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


# --- D4: audit log -----------------------------------------------------------------


class AuditLog(db.Model):
    """Security audit trail (T6). Rows are written only by ``audit_log()`` in
    app/security/audit.py. SQLite triggers (below) abort UPDATE and DELETE, and
    ``prev_hash``/``row_hash`` form a hash chain. actor_id is a plain integer (no
    foreign key) so log rows never depend on, or disappear with, user rows."""

    __tablename__ = "audit_log"
    # A second row can never claim the same predecessor: a forked chain fails loudly.
    __table_args__ = (Index("ux_audit_log_prev_hash", "prev_hash", unique=True),)

    id: Mapped[int] = mapped_column(primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    actor_id: Mapped[int | None] = mapped_column(Integer)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)
    target_type: Mapped[str | None] = mapped_column(String(32))
    target_id: Mapped[str | None] = mapped_column(String(64))
    ip: Mapped[str] = mapped_column(String(45), nullable=False, default="-")
    request_id: Mapped[str] = mapped_column(String(32), nullable=False, default="-")
    details: Mapped[str | None] = mapped_column(Text)  # canonical JSON
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    row_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")


# Append-only (ASVS v5.0.0-16.4.2): created together with the table, so every
# db.create_all() (init-db, seed-demo, tests) installs them.
_APPEND_ONLY_TRIGGERS = (
    "CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log "
    "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log "
    "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END",
)
for _ddl in _APPEND_ONLY_TRIGGERS:  # fixed literal SQL, no user input
    event.listen(
        AuditLog.__table__, "after_create", DDL(_ddl).execute_if(dialect="sqlite")
    )
