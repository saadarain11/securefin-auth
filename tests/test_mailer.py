"""Mock mailer: ASVS v5.0.0-16.2.5 (no secrets in logs)."""

import os

from app.services.mailer import send_mail


def test_mail_file_is_written_with_random_name_and_clean_headers(app):
    with app.app_context():
        send_mail("bob@example.com\r\nBcc: evil@x.com", "Hi\r\nX: y", "body", kind="test")
        folder = os.path.join(app.instance_path, "mail_outbox")
    names = os.listdir(folder)
    assert len(names) == 1 and "bob" not in names[0]
    content = open(os.path.join(folder, names[0]), encoding="utf-8").read()
    assert "\nBcc:" not in content and "\nX: y" not in content
    assert content.rstrip().endswith("body")
