"""Password policy: ASVS v5.0.0-6.2.1, 6.2.4, 6.2.5, 6.2.9, 6.2.12 (threats T1, T8)."""

from app.security import password_policy as pp

EMAIL = "alice.example@securefin.test"


def test_too_short_and_too_long_are_rejected():
    assert pp.validate_password("a" * 14, EMAIL)
    assert pp.validate_password("a" * 129, EMAIL)


def test_exactly_15_and_128_characters_are_allowed():
    assert pp.validate_password("x7Qm2vLp9RtKw4n", EMAIL) == []
    assert pp.validate_password("Zq" * 64, EMAIL) == []


def test_64_plus_characters_are_allowed():
    assert pp.validate_password("correct horse battery staple " * 3, EMAIL) == []


def test_no_composition_rules_spaces_unicode_emoji_ok():
    assert pp.validate_password("lowercase only but long enough", EMAIL) == []
    assert pp.validate_password("密码很长很长很长很长很长很长很长很长", EMAIL) == []
    assert pp.validate_password("🔐🔑🔐🔑🔐🔑🔐🔑🔐🔑🔐🔑🔐🔑🔐🔑", EMAIL) == []


def test_common_password_list_is_loaded_and_case_insensitive():
    assert len(pp._common_passwords()) >= 3000
    assert pp.is_common_password("PassWord")
    assert pp.is_common_password("123456")
    assert not pp.is_common_password("x7Qm2vLp9RtKw4n")


def test_common_password_at_policy_length_is_rejected():
    long_common = [w for w in pp._common_passwords() if len(w) >= pp.MIN_LENGTH]
    assert long_common, "list should contain at least one entry that meets the length rule"
    assert pp.validate_password(long_common[0].upper(), EMAIL)


def test_password_containing_email_local_part_is_rejected():
    assert pp.validate_password("my-ALICE.example-secret-1", EMAIL)
    assert pp.validate_password("my-other-long-secret-1", EMAIL) == []


def test_tiny_local_part_does_not_block_everything():
    assert pp.validate_password("some long unrelated phrase", "a@securefin.test") == []


def test_messages_never_echo_the_password():
    secret = "password" * 3
    assert all(secret not in message for message in pp.validate_password(secret, EMAIL))


class _FakeResponse:
    def __init__(self, status, body):
        self.status, self._body = status, body

    def read(self):
        return self._body.encode()


def _fake_conn(monkeypatch, response=None, error=None):
    seen = {}

    class Conn:
        def __init__(self, host, timeout=None):
            seen["host"] = host

        def request(self, method, path, headers=None):
            seen["path"] = path
            if error:
                raise error

        def getresponse(self):
            return response

        def close(self):
            pass

    monkeypatch.setattr(pp.http.client, "HTTPSConnection", Conn)
    return seen


def test_hibp_sends_only_five_hash_characters_and_detects_a_hit(monkeypatch):
    import hashlib

    password = "hibp-test-password-xyz"
    digest = hashlib.sha1(password.encode(), usedforsecurity=False).hexdigest().upper()
    seen = _fake_conn(monkeypatch, _FakeResponse(200, f"AAAAA:1\r\n{digest[5:]}:42\r\n"))
    assert pp.is_breached(password) is True
    assert seen["path"] == f"/range/{digest[:5]}"
    assert digest[5:] not in seen["path"]
    assert password not in seen["path"]


def test_hibp_padding_entry_with_zero_count_is_not_a_hit(monkeypatch):
    import hashlib

    password = "hibp-test-password-abc"
    digest = hashlib.sha1(password.encode(), usedforsecurity=False).hexdigest().upper()
    _fake_conn(monkeypatch, _FakeResponse(200, f"{digest[5:]}:0\r\n"))
    assert pp.is_breached(password) is False


def test_hibp_unreachable_falls_back_to_local_list_with_warning(monkeypatch, caplog):
    _fake_conn(monkeypatch, error=OSError("offline"))
    with caplog.at_level("WARNING", logger="app.passwords"):
        assert pp.validate_password("x7Qm2vLp9RtKw4n", EMAIL, check_hibp=True) == []
    assert "hibp_unreachable" in caplog.text


def test_hibp_is_only_called_when_enabled(monkeypatch):
    def boom(*_a, **_k):
        raise AssertionError("HIBP must not be called when disabled")

    monkeypatch.setattr(pp, "is_breached", boom)
    assert pp.validate_password("x7Qm2vLp9RtKw4n", EMAIL, check_hibp=False) == []
