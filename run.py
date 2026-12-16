"""Start the SecureFin prototype over HTTPS on https://127.0.0.1:5000

    python run.py

- Binds to 127.0.0.1 only (never 0.0.0.0), so other machines cannot connect.
- debug=False and use_debugger=False always: the Werkzeug debugger allows
  remote code execution.
- TLS 1.3 minimum; mkcert certificate if present, otherwise adhoc (see app/tls.py).
- Refuses to start if .env is missing or invalid (fail closed).
"""

from __future__ import annotations

import sys

from app import create_app
from app.config import ConfigError
from app.security.access_tokens import get_access_signing_key
from app.server import HardenedRequestHandler
from app.tls import build_ssl_context

HOST = "127.0.0.1"
PORT = 5000


def main() -> int:
    try:
        app = create_app()
    except ConfigError as exc:
        print(f"Refusing to start: {exc}", file=sys.stderr)
        return 1
        
    try:
        with app.app_context():
            get_access_signing_key()
    except (OSError, ValueError, TypeError):
        print(
            "Refusing to start: missing, unreadable, or invalid access-token signing key "
            "at instance/access-token-private.pem. "
            "For a missing key, run python scripts/gen_keys.py.",
            file=sys.stderr,
        )
        return 1

    ssl_context, source = build_ssl_context()
    app.logger.info("Starting HTTPS on https://%s:%s using %s", HOST, PORT, source)
    app.run(
        host=HOST,
        port=PORT,
        ssl_context=ssl_context,
        debug=False,
        use_debugger=False,
        use_reloader=False,
        request_handler=HardenedRequestHandler,  # hides "Werkzeug/x Python/y"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
