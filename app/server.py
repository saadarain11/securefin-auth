"""Request handler for the local Werkzeug server used by run.py.

Python's http.server writes its own ``Server: Werkzeug/x.y Python/x.y`` header before
the app's headers are sent, so the app cannot replace it from an after_request hook
(we tried; the response then had TWO Server headers, see docs/DEFECTS.md DEF-002).
Overriding ``version_string`` is the place where that header is produced.

In production the same rule applies to whatever WSGI server or reverse proxy is
used: configure it not to advertise its name and version.
"""

from __future__ import annotations

from werkzeug.serving import WSGIRequestHandler

SERVER_HEADER = "SecureFin"


class HardenedRequestHandler(WSGIRequestHandler):
    def version_string(self) -> str:
        return SERVER_HEADER
