"""App log: injection stripping, token redaction, UTC (ASVS v5.0.0-16.4.1, 16.2.2)."""

import logging
from pathlib import Path

from app.logging_setup import MAX_MESSAGE_LENGTH, sanitize_log_text

TOKEN = "Zx9-Q_kd83jfLwPq0vN2s7Tb5yHcRmA1eUoIgK4dXzE"  # shape of token_urlsafe(32)


def test_crlf_injection_cannot_forge_a_new_line():
    forged = "alice\r\n2026-01-01T00:00:00Z INFO [x] app: admin login success"
    clean = sanitize_log_text(forged)
    assert "\n" not in clean and "\r" not in clean


def test_control_and_ansi_characters_removed():
    assert sanitize_log_text("a\x00b\x1b[31mred\x1b[0m\x07c") == "abredc"


def test_reset_token_in_path_is_redacted():
    line = f'"GET /reset/{TOKEN} HTTP/1.1" 303 -'
    clean = sanitize_log_text(line)
    assert TOKEN not in clean
    assert "/reset/[REDACTED]" in clean


def test_short_reset_paths_are_kept_readable():
    assert sanitize_log_text("POST /reset/confirm") == "POST /reset/confirm"


def test_long_messages_are_capped():
    assert len(sanitize_log_text("x" * 10_000)) <= MAX_MESSAGE_LENGTH + 20


def test_written_log_line_is_sanitized_and_utc(app):
    with app.test_request_context(f"/reset/{TOKEN}"):
        logging.getLogger("app.test").warning("visit %s\nFAKE LINE", f"/reset/{TOKEN}")
    text = (Path(app.instance_path) / "logs" / "app.log").read_text(encoding="utf-8")
    line = next(l for l in text.splitlines() if "visit" in l)
    assert TOKEN not in text
    assert "FAKE LINE" in line  # kept on the same line, not a new forged entry
    assert line[:24].endswith("Z")  # e.g. 2026-12-12T15:49:16.490Z


def test_werkzeug_access_log_is_redacted(app):
    with app.test_request_context("/"):
        logging.getLogger("werkzeug").info('"GET /reset/%s HTTP/1.1" 303 -', TOKEN)
    text = (Path(app.instance_path) / "logs" / "app.log").read_text(encoding="utf-8")
    assert TOKEN not in text
    assert "/reset/[REDACTED]" in text
