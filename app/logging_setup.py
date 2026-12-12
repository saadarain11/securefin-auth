"""Application logging (separate from the audit log).

- Writes to ``instance/logs/app.log`` (rotating) and to the console.
- Timestamps are UTC (ASVS v5.0.0-16.2.2).
- Every line carries the request ID.
- **Log injection defence** (ASVS v5.0.0-16.4.1): CR/LF, ANSI escapes and other
  control characters are removed, and very long messages are cut.
- **Secret redaction**: password-reset tokens in URLs (``/reset/<token>``) are
  replaced with ``[REDACTED]`` before anything is written. This also covers the
  Werkzeug access log, which would otherwise print the full request path.
"""

from __future__ import annotations

import logging
import re
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path

from flask import Flask
from flask.logging import default_handler

from app.request_context import get_request_id

MAX_MESSAGE_LENGTH = 2000
LOG_FORMAT = "%(asctime)s.%(msecs)03dZ %(levelname)s [%(request_id)s] %(name)s: %(message)s"
DATE_FORMAT = "%Y-%m-%dT%H:%M:%S"

_ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f  ]")
# Reset tokens are secrets.token_urlsafe(32) -> 43 characters. Match long
# base64url segments only, so /reset/confirm and /reset/request stay readable.
_RESET_TOKEN_IN_PATH = re.compile(r"(/reset/)[A-Za-z0-9_\-]{20,}")

# Marker so repeated create_app() calls (tests) don't stack duplicate handlers.
_OWN_HANDLER_FLAG = "_securefin_handler"


def sanitize_log_text(text: str) -> str:
    """Remove log-forging characters and secrets from a log message."""
    text = _ANSI_ESCAPE.sub("", text)
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    text = _CONTROL_CHARS.sub("", text)
    text = _RESET_TOKEN_IN_PATH.sub(r"\1[REDACTED]", text)
    if len(text) > MAX_MESSAGE_LENGTH:
        text = text[:MAX_MESSAGE_LENGTH] + "...[truncated]"
    return text


class SanitizingFilter(logging.Filter):
    """Format the message once, clean it, and add the request ID."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # a bad format string must not crash logging
            message = str(record.msg)
        record.msg = sanitize_log_text(message)
        record.args = None
        record.request_id = get_request_id()
        return True


def _make_formatter() -> logging.Formatter:
    formatter = logging.Formatter(LOG_FORMAT, DATE_FORMAT)
    formatter.converter = time.gmtime  # UTC timestamps
    return formatter


def _remove_own_handlers(logger: logging.Logger) -> None:
    for handler in list(logger.handlers):
        if getattr(handler, _OWN_HANDLER_FLAG, False):
            logger.removeHandler(handler)
            handler.close()


def _own(handler: logging.Handler) -> logging.Handler:
    setattr(handler, _OWN_HANDLER_FLAG, True)
    handler.addFilter(SanitizingFilter())
    handler.setFormatter(_make_formatter())
    return handler


def setup_logging(app: Flask) -> None:
    log_dir = Path(app.config.get("LOG_DIR") or Path(app.instance_path) / "logs")
    log_dir.mkdir(parents=True, exist_ok=True)

    file_handler = _own(
        RotatingFileHandler(
            log_dir / "app.log", maxBytes=1_000_000, backupCount=5, encoding="utf-8"
        )
    )
    console_handler = _own(logging.StreamHandler())

    app_logger = app.logger  # named "app"; modules use getLogger("app.<module>")
    _remove_own_handlers(app_logger)
    app_logger.removeHandler(default_handler)  # ours replaces Flask's stderr handler
    app_logger.setLevel(logging.INFO)
    app_logger.addHandler(file_handler)
    app_logger.addHandler(console_handler)

    # Werkzeug's request log ("GET /path 200") goes through the same filters.
    werkzeug_logger = logging.getLogger("werkzeug")
    _remove_own_handlers(werkzeug_logger)
    werkzeug_logger.setLevel(logging.INFO)
    werkzeug_logger.addHandler(file_handler)
    werkzeug_logger.addHandler(console_handler)
    werkzeug_logger.propagate = False


def close_logging(app: Flask) -> None:
    """Release log files (used by tests on Windows, where open files can't be deleted)."""
    _remove_own_handlers(app.logger)
    _remove_own_handlers(logging.getLogger("werkzeug"))
