"""SecureFin User Authentication & Authorisation module - application factory."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Mapping

import click
from dotenv import load_dotenv
from flask import Flask

from app.config import ConfigError, flask_config, load_settings


def _refuse_flask_run() -> None:
    """Fail closed if the app is being loaded by the ``flask run`` command (DEF-005).

    ``flask run --debug`` / ``--debugger`` wraps the app in the Werkzeug debugger
    (remote code execution) from OUTSIDE the app, so ``DEBUG=False`` cannot stop it.
    ``flask run`` also serves plain HTTP and accepts ``--host 0.0.0.0``. The only
    supported way to serve the app is ``python run.py`` (HTTPS, 127.0.0.1, no
    debugger). Other CLI commands (init-db, create-admin, ...) are not affected.
    """
    ctx = click.get_current_context(silent=True)
    while ctx is not None:
        if ctx.command is not None and ctx.command.name == "run":
            raise ConfigError(
                "'flask run' is disabled (it can enable the Werkzeug debugger and "
                "serves plain HTTP). Start the app with: python run.py"
            )
        ctx = ctx.parent


def create_app(
    environ: Mapping[str, str] | None = None,
    overrides: dict | None = None,
    instance_path: str | None = None,
) -> Flask:
    """Build the app.

    environ:  settings to validate. ``None`` means: load ``.env`` and use os.environ.
    overrides: extra Flask config (tests use this, e.g. to turn off rate limits).
    Raises ``app.config.ConfigError`` if any setting is unsafe (fail closed).
    """
    _refuse_flask_run()
    if environ is None:
        load_dotenv()  # never overrides variables that are already set
        environ = os.environ
    settings = load_settings(environ)  # raises ConfigError -> app does not start

    app = Flask(__name__, instance_path=instance_path, instance_relative_config=True)
    app.config.update(flask_config(settings))
    if overrides:
        app.config.update(overrides)
    app.config["DEBUG"] = False  # never allow the debugger, whatever the overrides say
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)

    from app.logging_setup import setup_logging

    setup_logging(app)

    from app.extensions import csrf, db, limiter

    db.init_app(app)
    limiter.init_app(app)

    # before_request hooks run in registration order:
    # 1. request ID  2. CSRF check  3. who is the user  4. are they allowed
    from app.errors import init_error_handlers
    from app.request_context import init_request_context
    from app.security.authz import init_authz
    from app.security.headers import init_security_headers
    from app.security.identity import init_identity

    init_request_context(app)
    csrf.init_app(app)
    init_identity(app)
    init_authz(app)
    init_security_headers(app)
    init_error_handlers(app)

    from app.blueprints.main.routes import bp as main_bp

    app.register_blueprint(main_bp)

    from app.blueprints.register.routes import bp as register_bp

    app.register_blueprint(register_bp)

    from app.blueprints.reset.routes import bp as reset_bp

    app.register_blueprint(reset_bp)

    from app.blueprints.account.routes import bp as account_bp

    app.register_blueprint(account_bp)

    from app.blueprints.admin.routes import bp as admin_bp

    app.register_blueprint(admin_bp)

    if settings.enable_dev_login:  # config already guarantees APP_ENV=development
        from app.blueprints.dev.routes import bp as dev_bp

        app.register_blueprint(dev_bp)
        app.logger.warning("DEV LOGIN ENABLED: /dev/login-as bypasses authentication")

    from app.cli import register_cli

    register_cli(app)
    return app
