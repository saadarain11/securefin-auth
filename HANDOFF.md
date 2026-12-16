# Hand-off notes (Part A, final state)

Part A covers login, TOTP MFA, tokens and login throttling (threats T1, T2, T4 and T9). It was built by Yee Hoe Yin on top of the Foundation and Part B interfaces and merged in PR #11. The temporary dev login is gone. This file now describes how the finished parts fit together, so anyone working on the code later knows where things are.

## How to run

The [README](README.md) has the full steps (sections 3 to 9). Short version:

```powershell
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python scripts/gen_keys.py                       # creates .env and the signing key once, never prints keys
flask --app app init-db
flask --app app seed-demo                        # passwords -> instance/demo_credentials.txt
python run.py                                    # https://127.0.0.1:5000  (never `flask run`)
pytest -q
```

`python run.py` refuses to start if `instance/access-token-private.pem` is missing or invalid. Run `python scripts/gen_keys.py` to create it.

## How login works now

1. `/login` checks the email and password. Unknown email, wrong password and locked user all get the same message ("Invalid email or password."). Unknown emails still run `verify(dummy_hash(), pw)` so the timing is similar.
2. If the user has not set up MFA yet, they go to `/login/mfa/enroll` and add the setup key to an authenticator app. Every role has to do this. No tokens are issued until MFA is set up. After setup, the user signs in again.
3. Users with MFA go to `/login/mfa/challenge` and enter the current 6-digit code.
4. After that the app sets two cookies: `securefin_access` (RS256 access token, 5 minutes) and `securefin_refresh` (refresh token, 7 days, path `/login`).
5. "Refresh session" in the header posts to `/login/refresh`. It gives a new access token and a new refresh token. Using an old refresh token again revokes all of the user's sessions.
6. "Sign out" posts to `/login/logout`. It calls `revoke_all_sessions()`, also when the access token has already expired.

## Interfaces

| Function | File | What it does now |
|---|---|---|
| `get_current_user()` | `app/security/identity.py` | Returns `g.current_user` or None. Everything else calls this. |
| `load_current_user()` (before_request) | same | Verifies the RS256 access token (fixed algorithm, checks `exp`, `iss`, `aud`), loads the user from the DB and rejects locked users, users without MFA and tokens whose `token_version` does not match. |
| `issue_access_token()` / `verify_access_token()` | `app/security/access_tokens.py` | Create and check the RS256 access token. The key is loaded from `instance/access-token-private.pem`. |
| `issue_refresh_token()` / `claim_refresh_token()` | `app/security/refresh_tokens.py` | Store only the SHA-256 of each refresh token and mark it used when it is claimed. |
| `revoke_all_sessions(user_id, commit=True)` | `app/security/sessions.py` | `token_version += 1` and sets `revoked_at` on all active refresh tokens. Used by logout, lock, password reset and refresh-token reuse. |
| `verify_user_mfa(user, code) -> bool` | `app/security/mfa.py` | Real TOTP check: ±1 time step, each code works only once (`users.totp_last_step`). The secret is stored encrypted in `users.totp_secret_enc`. |
| `is_cooling_down()` / `record_failure()` / `clear_failures()` | `app/security/login_backoff.py` | Per-account delays. Password and MFA failures share the same counter. |
| `passwords.verify()` / `needs_rehash()` / `dummy_hash()` | `app/security/passwords.py` | Used by login. Old hashes are re-hashed after a correct password. |
| `@public`, `@require_permission("x:y")` | `app/security/authz.py` | Unmarked endpoints get 403. `tests/test_authz.py::test_every_real_endpoint_is_marked` checks this. |
| `audit_log(...)` | `app/security/audit.py` | Append-only, hash chain, `flask verify-audit`. Part A logs `login.success`, `login.failure`, `mfa.enroll`, `mfa.challenge`, `token.refresh` and `token.reuse_detected`. |

## Limits

- `/login`: 10 POSTs per minute per IP.
- `/login/mfa/enroll` and `/login/mfa/challenge`: 5 POSTs per minute per IP.
- `/login/refresh`: 10 per minute per IP.
- Per account: from the 3rd failure the account waits 5 seconds, then 10, 20, 40 and at most 60. The counter is cleared 15 minutes after the last failure, or after a full successful login.

## Other notes from Part B

- `@require_any_permission(a, b)` is used by `/account/<id>`. `deny(status, reason)` is the helper for finer checks inside a view. `can("perm")` only hides links in templates.
- Admin accounts are created only with `flask create-admin`. The web role form refuses `admin` (DEF-004).
- `flask run` is refused (DEC-33), SQLite foreign keys are on (DEC-34), only `Host: 127.0.0.1` and `localhost` are served (DEC-35), and every runtime package is pinned (DEC-36). If you add a package, pin it and its dependencies, or `tests/test_requirements.py` fails.
- All `@public` endpoints are listed in `tests/test_authz.py::test_public_endpoints_are_exactly_the_expected_list`. A new public page has to be added there on purpose.
- The `/reset/<token>` page is a Continue button on purpose (SameSite=Strict, DEC-31). Do not turn it back into a redirect and do not relax the cookie.
- Users with MFA must enter a code to reset their password. The test `tests/test_password_reset.py::test_mfa_user_cannot_reset_until_part_a` still has its old name, but it now checks that a user with no stored secret is refused.

## Tests

- Login, MFA and token tests: `tests/test_login.py`
- Signing key setup and startup check: `tests/test_cli_and_tooling.py`
- Interfaces: `tests/test_part_a_interfaces.py`

## Known open items

These are written down as limitations in `docs/DECISIONS.md`:

- LIM-18: before a user's first login, anyone who knows their password can set up MFA for them.
- LIM-19: the per-account delays are kept in memory and reset when the app restarts.
- LIM-20: the "Refresh session" button also shows to visitors who are not signed in. Clicking it gives a 401 page.
- LIM-21: logout is not written to the audit log.
- `/reset/done` says "You can now sign in" but has no link to `/login` yet.

## Rules that must stay true

- Never enable the Werkzeug debugger. Never bind to 0.0.0.0.
- Only ORM queries (or `text()` with bound parameters).
- Never log passwords, MFA codes, tokens or decrypted personal data. `app/logging_setup.py` strips CR/LF and redacts `/reset/<token>`. Add redaction for anything new.
- Keep `pytest -q` green and `bandit -r app -ll` clean.
