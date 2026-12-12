"""Fail-closed configuration (T8)."""

import base64
import os

import pytest

from app import create_app
from app.config import ConfigError, load_settings
from tests.conftest import make_env


def test_valid_settings_load():
    settings = load_settings(make_env())
    assert settings.app_env == "development"
    assert len(settings.data_encryption_key) == 32
    assert settings.enable_dev_login is False


@pytest.mark.parametrize("name", [
    "APP_ENV", "SECRET_KEY", "DATA_ENCRYPTION_KEY", "DATABASE_URL",
    "ENABLE_DEV_LOGIN", "HIBP_CHECK",
])
def test_missing_variable_refuses_to_start(name):
    env = make_env()
    del env[name]
    with pytest.raises(ConfigError, match=name):
        load_settings(env)


def test_blank_variable_is_treated_as_missing():
    with pytest.raises(ConfigError, match="SECRET_KEY"):
        load_settings(make_env(SECRET_KEY="   "))


def test_short_secret_key_refused():
    with pytest.raises(ConfigError, match="too short"):
        load_settings(make_env(SECRET_KEY="a" * 42))


def test_placeholder_secret_key_refused():
    with pytest.raises(ConfigError, match="placeholder"):
        load_settings(make_env(SECRET_KEY="CHANGE_ME_run_scripts_gen_keys_py" + "x" * 20))


@pytest.mark.parametrize("bad_key", [
    "not base64 at all!!",
    base64.b64encode(os.urandom(16)).decode(),   # AES-128 length: wrong size
    base64.b64encode(os.urandom(33)).decode(),
    "CHANGE_ME_run_scripts_gen_keys_py",
])
def test_bad_data_encryption_key_refused(bad_key):
    with pytest.raises(ConfigError, match="DATA_ENCRYPTION_KEY"):
        load_settings(make_env(DATA_ENCRYPTION_KEY=bad_key))


def test_unknown_app_env_refused():
    with pytest.raises(ConfigError, match="APP_ENV"):
        load_settings(make_env(APP_ENV="staging"))


@pytest.mark.parametrize("value", ["yes", "true", "2", "on"])
def test_flags_must_be_0_or_1(value):
    with pytest.raises(ConfigError, match="ENABLE_DEV_LOGIN"):
        load_settings(make_env(ENABLE_DEV_LOGIN=value))


def test_dev_login_refused_in_production():
    with pytest.raises(ConfigError, match="only allowed when APP_ENV=development"):
        load_settings(make_env(APP_ENV="production", ENABLE_DEV_LOGIN="1"))


def test_error_message_never_contains_the_secret_value():
    secret = "S3cretValueThatMustNotLeak"
    with pytest.raises(ConfigError) as info:
        load_settings(make_env(SECRET_KEY=secret))
    assert secret not in str(info.value)


def test_create_app_refuses_bad_config(tmp_path):
    with pytest.raises(ConfigError):
        create_app(make_env(SECRET_KEY="short"), instance_path=str(tmp_path))


def test_debug_can_never_be_switched_on(make_app):
    app = make_app(overrides={"DEBUG": True})
    assert app.debug is False


def test_secure_cookie_and_body_limit_settings(app):
    assert app.config["SESSION_COOKIE_NAME"].startswith("__Host-")
    assert app.config["SESSION_COOKIE_SECURE"] is True
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Strict"
    assert app.config["MAX_CONTENT_LENGTH"] == 16 * 1024
