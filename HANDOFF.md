# Hand-off notes for Part A (login, TOTP MFA, tokens, login throttling)

## Part A review update

Part A now requires TOTP enrollment for every user before issuing session tokens. Password and MFA failures share a per-account cooldown. Setup generates the RSA signing key, and `python run.py` checks it before starting HTTPS. Users can renew access with **Refresh session** in the header, and sign-out revokes refresh tokens even after access expires.

The login regression tests are in `tests/test_login.py`. Signing-key setup and startup tests are in `tests/test_cli_and_tooling.py`.

## How to run

Follow the [README](README.md), sections 3 to 9 (one source of truth). Short version:

```powershell
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python scripts/gen_keys.py
flask --app app init-db
flask --app app seed-demo                        # passwords -> instance/demo_credentials.txt
python run.py                                    # https://127.0.0.1:5000  (never `flask run`)
pytest -q
```

## Interfaces you use or replace

| Function | File | Behaviour now | What Part A does |
|---|---|---|---|
| `get_current_user()` | `app/security/identity.py` | returns `g.current_user` or None | unchanged; everything else calls this |
| `load_current_user()` (before_request) | same | **dev only:** reads the user id from the signed Flask session set by `/dev/login-as`, and signs out locked users or users whose `token_version` changed | **replace** with RS256 access-token verification: fixed algorithm (never trust the token's `alg`), check `exp`, `iss`, `aud`, then load the user from the DB, reject `is_locked`, and reject when the token's `token_version` claim != `users.token_version` |
| `revoke_all_sessions(user_id, commit=True)` | `app/security/sessions.py` | **real:** `token_version += 1`, sets `revoked_at` on all active refresh tokens | call it on logout-everywhere and on refresh-token reuse detection |
| `verify_user_mfa(user, code) -> bool` | `app/security/mfa.py` | raises `NotImplementedError` (callers treat it as failure) | implement TOTP: single use, ±1 step drift, rate limited (ASVS 6.5.1, 6.5.5, 6.6.3) |
| `passwords.verify(hash, pw)` / `needs_rehash(hash)` / `dummy_hash()` | `app/security/passwords.py` | done | login: on unknown email call `verify(dummy_hash(), pw)` so timing matches (T7); on success, if `needs_rehash`, store a fresh hash |
| `@public`, `@require_permission("x:y")` | `app/security/authz.py` | done; unmarked endpoints get 403 | mark the login/MFA/refresh endpoints `@public`. `tests/test_authz.py::test_every_real_endpoint_is_marked` fails if you forget |
| `users.is_locked` | `app/models.py` | set by admins on `/admin/users` (locking also calls `revoke_all_sessions`) | login must refuse locked users with the SAME generic message as a wrong password |
| `users.mfa_enabled` | `app/models.py` | default False | set True after TOTP enrolment. **Admins must be forced to enrol** (report T10) |
| `RefreshToken` table | `app/models.py` | table only | store SHA-256 of each refresh token, rotate on use, revoke the whole `family_id` on reuse |
| `limiter` | `app/extensions.py` | Flask-Limiter, in-memory | add per-IP and per-account limits with growing delays to login (T1, T9) |
| `audit_log(action, outcome, actor_id=None, target_type=None, target_id=None, details=None)` | `app/security/audit.py` | **done** (append-only, hash chain, `flask verify-audit`) | log every login success/failure, MFA result and token event. Suggested names: `login.success`, `login.failure`, `mfa.failure`, `token.refresh`, `token.reuse_detected`. Call it after `db.session.commit()`. Never pass the password, code or token (secret-named `details` keys are redacted as a safety net) |

## Added in Phase 4 (RBAC)

- `@require_any_permission(a, b)` in `authz.py` (used by `/account/<id>`); `deny(status, reason)` is the public
  helper for finer checks inside a view; `can("perm")` hides links in templates (cosmetic only).
- Admin pages `/admin/users`, `/admin/audit`; `flask create-admin` (the only way to create an admin: the web role form refuses `admin`, DEF-004).
- Phase 6 hardening: `flask run` is refused (use `python run.py`, DEC-33); SQLite foreign keys are ON (DEC-34); only `Host: 127.0.0.1`/`localhost` is served (DEC-35); every runtime dependency is pinned (DEC-36). If Part A adds packages, pin them AND their dependencies, or `tests/test_requirements.py` fails.
- Part A: when you add login, **admins must be forced to enrol MFA** and a locked user must be refused with the
  same generic message as a wrong password. `tests/test_authz.py::test_public_endpoints_are_exactly_the_expected_list`
  lists every `@public` endpoint: add your login/MFA/refresh endpoints there (and remove the `dev.*` ones).

## Added in Phase 5 (password reset)

- Endpoints (all `@public`): `/reset/request`, `/reset/requested`, `/reset/<token>` (Continue page), `/reset/start` (POST), `/reset/confirm`, `/reset/done`.
  Token rules live in `app/security/reset_tokens.py`; the flow in `app/blueprints/reset/routes.py`.
- **Part A must implement `verify_user_mfa(user, code) -> bool`.** The reset page asks MFA users for a code and calls it. Until then it raises
  `NotImplementedError`, which the reset treats as a failed check, so MFA users cannot reset (LIM-17). Remove the test
  `tests/test_password_reset.py::test_mfa_user_cannot_reset_until_part_a` assumption when it becomes real.
- After a reset, `revoke_all_sessions()` has bumped `token_version` and revoked refresh tokens: your token check must reject old tokens.
- The `/reset/<token>` page is a Continue button on purpose (SameSite=Strict, DEC-31). Do not turn it back into a redirect and do not relax the cookie.
- Add a "sign in" link on `/reset/done` when the login page exists.

## Part A checklist (suggested order)

1. Read `README.md`, `docs/DECISIONS.md` (LIM-01, LIM-04, LIM-12, LIM-16) and this file. Run `pytest -q` first: it must be green before you start.
2. Branch `feat/login` (then `feat/mfa`, `feat/tokens`): small commits, same rules as Part B (the project requirements, sections 6 and 7).
3. **Login page** (`@public`): same generic message for unknown email, wrong password and locked user; use `verify(dummy_hash(), pw)` for unknown emails; refuse `is_locked`; rehash when `needs_rehash`.
4. **Throttling** with `limiter`: per IP and per account, growing delays (T1, T9). Audit `login.failure` and 429s.
5. **TOTP**: implement `verify_user_mfa(user, code)`; enrolment page; set `mfa_enabled`; force admins to enrol; the reset flow already calls it.
6. **RS256 access tokens + rotating refresh tokens**: replace `load_current_user()`; fixed algorithm; check `exp`, `iss`, `aud`, `token_version`; store only SHA-256 of refresh tokens; revoke the family on reuse.
7. **Delete the dev login** (list below), then update `tests/test_authz.py::test_public_endpoints_are_exactly_the_expected_list` and `tests/test_part_a_interfaces.py`.
8. Add ASVS rows to `docs/ASVS_MAPPING.md` (only with a real function and a passing test), new DEC/LIM rows, defects to `docs/DEFECTS.md`.
9. Before each PR: `pytest -q`, `bandit -r app -ll`, `pip-audit -r requirements.txt`. Pin any new package AND its dependencies (`tests/test_requirements.py`).
10. Q4 (Bandit, ZAP, abuse cases) runs against the finished app with `ENABLE_DEV_LOGIN=0`.

## Must delete when Part A lands

- `app/blueprints/dev/` and `app/templates/dev/`
- the dev-login block in `app/__init__.py` (`if settings.enable_dev_login: ...`)
- the dev-session code in `app/security/identity.py` (`DEV_SESSION_*`)
- the banner and sign-out form in `app/templates/base.html`
- the `ENABLE_DEV_LOGIN` setting in `app/config.py`, `.env.example` and `scripts/gen_keys.py`
- `tests/test_dev_login.py` and the `dev_login` helper in `tests/conftest.py` (replace with real login)

## Rules that must stay true

- Never enable the Werkzeug debugger; never bind to 0.0.0.0.
- Only ORM queries (or `text()` with bound parameters).
- Never log passwords, MFA codes, tokens or decrypted personal data. `app/logging_setup.py`
  strips CR/LF and redacts `/reset/<token>`. Add redaction for anything new.
- Keep `pytest -q` green and `bandit -r app -ll` clean.
