"""Mock mailer (DEV ONLY, LIM-08). Writes messages to ``instance/mail_outbox/*.txt``.

A real deployment would hand the message to a transactional e-mail provider over TLS.
Rules kept here: the log line never contains the recipient, the body, a link or a
token (ASVS v5.0.0-16.2.5), and the file name is random so it does not reveal the
address. ``instance/`` is gitignored.
"""

from __future__ import annotations

import logging
import secrets
from pathlib import Path

from flask import current_app

from app.models import utcnow
from app.security.audit import sanitize_field

log = logging.getLogger("app.mailer")


def outbox_dir() -> Path:
    path = Path(current_app.instance_path) / "mail_outbox"
    path.mkdir(parents=True, exist_ok=True)
    return path


def send_mail(to: str, subject: str, body: str, *, kind: str) -> None:
    """Queue one message. ``kind`` is a short label such as ``registration``."""
    header = (
        f"To: {sanitize_field(to, 254)}\n"
        f"Subject: {sanitize_field(subject, 120)}\n"
        f"Date: {utcnow().isoformat()}Z\n\n"
    )
    name = f"{utcnow().strftime('%Y%m%dT%H%M%S')}-{secrets.token_hex(8)}.txt"
    (outbox_dir() / name).write_text(header + body, encoding="utf-8")
    log.info("email queued kind=%s", sanitize_field(kind, 32))
