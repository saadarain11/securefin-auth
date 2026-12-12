"""TLS context for the local HTTPS server (report Table 3.1: TLS 1.3).

- If ``certs/cert.pem`` and ``certs/key.pem`` exist (made with mkcert), use them:
  the browser trusts them and shows no warning.
- Otherwise create a throw-away self-signed certificate ("adhoc"); the browser
  will warn, but traffic is still encrypted.
- Either way the minimum protocol is TLS 1.3 (ASVS v5.0.0-12.1.1).
"""

from __future__ import annotations

import ssl
from pathlib import Path

from werkzeug.serving import generate_adhoc_ssl_context

CERT_DIR = Path(__file__).resolve().parent.parent / "certs"


def build_ssl_context(cert_dir: Path = CERT_DIR) -> tuple[ssl.SSLContext, str]:
    """Return (context, description of where the certificate came from)."""
    cert_file = cert_dir / "cert.pem"
    key_file = cert_dir / "key.pem"

    if cert_file.is_file() and key_file.is_file():
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
        source = "mkcert certificate from certs/"
    else:
        context = generate_adhoc_ssl_context()
        source = "adhoc self-signed certificate (browser will warn)"

    context.minimum_version = ssl.TLSVersion.TLSv1_3
    return context, source
