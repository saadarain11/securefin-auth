"""Allow-list validators (T5): ASVS v5.0.0-2.2.1, 2.2.2."""

import pytest

from app.security.validators import InputError, normalize_email, normalize_full_name, normalize_phone


def test_email_is_normalised():
    assert normalize_email("  Bob@Example.COM ") == "bob@example.com"


@pytest.mark.parametrize("bad", ["", "bob", "bob@", "@x.com", "a b@x.com", "bob@x.com\r\nBcc: e@x.com", "a" * 255 + "@x.com"])
def test_bad_emails(bad):
    with pytest.raises(InputError):
        normalize_email(bad)


@pytest.mark.parametrize("good", ["Anne-Marie O'Brien Jr.", "李小龍", "Zoë Ångström"])
def test_good_names(good):
    assert normalize_full_name(good) == good


@pytest.mark.parametrize("bad", ["", "A", "x" * 81, "Bob1", "Bob;DROP", "<b>Bob</b>", "Bob\nSmith", "...", "😀😀"])
def test_bad_names(bad):
    with pytest.raises(InputError):
        normalize_full_name(bad)


@pytest.mark.parametrize("good", ["+60123456789", "0123456789", "12345678", "+123456789012345"])
def test_good_phones(good):
    assert normalize_phone(good) == good


@pytest.mark.parametrize("bad", ["", "1234567", "1234567890123456", "++6012345678", "+60-123-4567", "6012345678a", "60123\n456789", "٠١٢٣٤٥٦٧٨٩"])
def test_bad_phones(bad):
    with pytest.raises(InputError):
        normalize_phone(bad)
