# Defect log

Every real finding from tests, Bandit, pip-audit, ZAP or manual checks goes here
(feeds report section Q4.3). Severity: Low / Medium / High / Critical.

| ID | Found by | Finding | Severity | Root cause | Fix | Commit |
|---|---|---|---|---|---|---|
| DEF-001 | Manual smoke test (Phase 1, before first commit of `headers.py`) | With `Referrer-Policy: no-referrer` (as first specified), **every** HTML form POST over HTTPS was rejected with 400 "The referrer header is missing". The app would have been unusable, and the only quick "fix" would be turning off a CSRF defence. | Medium (availability; would tempt weakening CSRF) | Flask-WTF's `WTF_CSRF_SSL_STRICT` checks that the Referer is same-origin on HTTPS requests. `no-referrer` tells the browser to never send a Referer, not even to our own site. | Use `Referrer-Policy: same-origin`: our own pages still send a Referer, so the extra CSRF check stays on, and other sites never get one. ASVS v5.0.0-3.4.5 is still met. Recorded as decision DEC-07. | `dd1b28e` (headers written with `same-origin` from the start) |
| DEF-002 | Manual check with `curl -I` against `python run.py` (Phase 1) | The live HTTPS server sent **two** `Server` headers: `Werkzeug/3.1.9 Python/3.12.10` and ours. This leaks framework and version (ZAP "Server Leaks Version Information"). The Flask test client could not catch it because it never runs the real server. | Low (information disclosure, T7) | Python's `http.server` writes `Server:` inside `send_response()`, before the app's headers. An `after_request` hook only adds a second header. | A custom `HardenedRequestHandler` (`app/server.py`) overrides `version_string()`. `run.py` passes it to `app.run(request_handler=...)`. The app no longer sets `Server` itself. Regression tests in `tests/test_headers.py`. | `6fbcc3c` |
| DEF-003 | Test (`tests/test_admin.py::test_lock_revokes_sessions_and_is_audited`, Phase 4) | The admin audit events stored `before`/`after` as the Python text `"{'is_locked': False}"` instead of real values, so the audit trail was hard to read and compare. | Low (audit quality, T6) | I passed nested dicts to `audit_log`, which only keeps flat values and turns anything else into a string. | Use flat details `{"field", "before", "after"}`; the test now checks the exact values. Recorded as DEC-27. | `5706e9a` |
| DEF-004 | Manual code review (Phase 6, `app/blueprints/admin/routes.py::change_role`) | The admin "change role" form accepted `role=admin`, so any admin could turn any customer into an admin through the web. This broke the rule that admins are created ONLY with `flask create-admin` (CLAUDE.md 4.7, DEC-28). An existing test even relied on it. | High (privilege escalation path, T10) | The role allow-list was "every role in the database", which includes `admin`. | Allow-list is now `WEB_ASSIGNABLE_ROLES = ("customer", "support")`. `role=admin` gets 400 and an audit row `user.role_change rejected reason=role_not_web_assignable`. The dropdown no longer offers admin. Demoting an admin is still allowed (last-admin guard). Tests: `test_admin_role_cannot_be_granted_through_the_web`, `test_role_dropdown_never_offers_admin`, `test_admin_can_still_be_demoted_through_the_web`. | (F1 commit) |
| DEF-005 | Manual code review (Phase 6), confirmed by reading `flask/cli.py` `run_command` and by test | `run.py` never enables the debugger, but `flask --app app run --debug` (or `--debugger`) wraps the app in the Werkzeug interactive debugger, which allows remote code execution. `flask run` also serves plain HTTP and accepts `--host 0.0.0.0`. | High (RCE if someone starts the app the "usual Flask way") | `run_simple(use_debugger=...)` is called by the Flask CLI outside the app, so our `DEBUG=False` setting cannot stop it. | `create_app` raises `ConfigError` (fail closed) when it is loaded by the `run` command, telling the user to use `python run.py`. Other CLI commands still work. Tests: `tests/test_flask_run_refused.py` (4 `flask run` variants refused; they fail without the fix). | (F2 commit) |

## Tool runs

| Date (UTC) | Phase | Tool | Result |
|---|---|---|---|
| 2026-12-12 | 1 Foundation | `pytest -q` | 91 passed |
| 2026-12-12 | 1 Foundation | `bandit -r app run.py scripts` (all severities) | No issues identified (1,104 LOC scanned) |
| 2026-12-12 | 1 Foundation | `pip-audit -r requirements.txt` | No known vulnerabilities found |
| 2026-12-13 | 2 Audit log | `pytest -q` | 114 passed |
| 2026-12-13 | 2 Audit log | `bandit -r app run.py scripts -ll` | No medium/high issues |
| 2026-12-13 | 2 Audit log | `pip-audit -r requirements.txt` | No known vulnerabilities found |
| 2026-12-13 | 4 RBAC | `pytest -q` | 279 passed |
| 2026-12-13 | 4 RBAC | `bandit -r app -ll` | No medium/high issues |
| 2026-12-13 | 4 RBAC | `pip-audit -r requirements.txt` | No known vulnerabilities found |
