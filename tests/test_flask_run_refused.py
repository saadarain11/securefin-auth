"""DEF-005: `flask run` (which can switch on the Werkzeug debugger) is refused."""

import pytest
from click.testing import CliRunner
from flask.cli import FlaskGroup

from app import create_app
from app.config import ConfigError
from app.logging_setup import close_logging
from tests.conftest import make_env


@pytest.fixture
def cli(tmp_path, monkeypatch):
    """A real `flask` command group that loads our factory, like `flask --app app`."""
    def _never_serve(*args, **kwargs):  # if the guard ever fails, do not block the test run
        raise AssertionError("run_simple was reached: flask run was NOT refused")

    monkeypatch.setattr("flask.cli.run_simple", _never_serve)
    monkeypatch.delenv("FLASK_DEBUG", raising=False)
    apps = []

    def factory():
        app = create_app(make_env(), instance_path=str(tmp_path / "inst"))
        apps.append(app)
        return app

    yield FlaskGroup(create_app=factory, load_dotenv=False)
    for app in apps:
        close_logging(app)


@pytest.mark.parametrize("args", [
    ["run"],
    ["run", "--debugger"],
    ["--debug", "run"],
    ["run", "--host", "0.0.0.0"],
])
def test_flask_run_is_refused(cli, args, monkeypatch):
    monkeypatch.delenv("FLASK_DEBUG", raising=False)
    result = CliRunner().invoke(cli, args)
    assert result.exit_code != 0
    assert isinstance(result.exception, ConfigError)
    assert "python run.py" in str(result.exception)


def test_other_cli_commands_still_work(cli):
    result = CliRunner().invoke(cli, ["init-db"])
    assert result.exit_code == 0, result.output
    assert "Database ready" in result.output


def test_create_app_outside_the_cli_is_unaffected(app):
    assert app.config["DEBUG"] is False
