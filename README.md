# SecureFin Auth Module (group 13)

This is the secure coding part (Q3) of the Secured Software Systems group assignment.
SecureFin Sdn. Bhd. is a made-up fintech portal, and our group chose the User Authentication
and Authorisation module. The repository is a small Flask web app with server-rendered HTML
pages. We built it to match the threat model (T1-T10) and the design in our group report.

Q3 contributors:

| Part | Member | Student ID |
|---|---|---|
| Foundation + Part B (registration, audit log, RBAC, password reset, hardening) | Saad Muhammad | 0381969 |
| Part A (login, TOTP MFA, RS256 tokens, login throttling) | Yee Hoe Yin | 0382264 |

> Status: the app has password sign-in, TOTP MFA for all users, login throttling, RS256 access tokens and rotating refresh tokens. The temporary dev-login route has been removed.

## Contents

1. [Features](#1-features)
2. [Threat coverage](#2-threat-coverage)
3. [Setup on Windows (PowerShell)](#3-setup-on-windows-powershell)
4. [Configuration (`.env`)](#4-configuration-env)
5. [Key generation and storage](#5-key-generation-and-storage)
6. [TLS (HTTPS)](#6-tls-https)
7. [Running the app](#7-running-the-app)
8. [Demo users, admin and audit commands](#8-demo-users-admin-and-audit-commands)
9. [Tests and security checks](#9-tests-and-security-checks)
10. [Project structure](#10-project-structure)
11. [Known limitations](#11-known-limitations)
12. [Exporting the Git log and the code zip](#12-exporting-the-git-log-and-the-code-zip)
13. [Documents in `docs/`](#13-documents-in-docs)

---

## 1. Features

| Area | What it does |
|---|---|
| Registration | `/register`: email, full name, phone, password, confirm. CSRF token, server-side allow-list checks, length limits, 10 per IP per hour. New users are always `customer` (extra fields like `role` are ignored). An existing email gets the same answer as a new one, so you cannot tell which emails have accounts. |
| Login and MFA | `/login` checks the password, then every user sets up a TOTP authenticator app on their first login and enters a 6-digit code on later logins. The same message is shown for unknown email, wrong password and locked account. 10 login POSTs per IP per minute, and growing per-account delays (5 s up to 60 s) after repeated password or MFA failures. |
| Tokens | After login the app sets an RS256 access token (5 minutes) and a refresh token (7 days, stored only as a SHA-256 hash). "Refresh session" gives new tokens. Using an old refresh token again signs the user out everywhere. |
| Passwords | Argon2id hashes. 15 to 128 characters, any characters, no composition rules. Passwords from the SecLists top 10,000 list and passwords containing the email name are refused. Optional Have I Been Pwned check (`HIBP_CHECK=1`, k-anonymity: only 5 hash characters leave the machine). |
| Personal data | Full name and phone are stored encrypted with AES-256-GCM (random nonce, AAD = `table:column:row_id`). |
| Roles (RBAC) | `customer`, `support`, `admin`. Permissions are loaded from the database on every request. Any route without `@public` or `@require_permission` is denied (403): deny by default. |
| Ownership (IDOR) | `/account/<id>`: a customer only sees their own profile. Support only sees customers, with the phone masked. Everything else is 403 plus an audit event. |
| Admin pages | `/admin/users` (list, lock/unlock, change role between customer and support) and `/admin/audit` (paginated). POST only, CSRF protected. An admin cannot lock themselves or change their own role. Admins are created only with `flask create-admin`. |
| Audit log | Append-only table (SQLite triggers refuse UPDATE and DELETE) with a SHA-256 hash chain. `flask verify-audit` finds the first changed row. Log injection is stripped, and secrets are never logged. |
| Password reset | `/reset/request` always shows the same message. 256-bit random token, only its SHA-256 hash is stored, valid 15 minutes, single use. Limits: 5 per IP per hour and 3 per account per hour. Users with MFA must enter a code. Success signs out all sessions and sends a (mock) notice. |
| Web security | Session cookie `__Host-session`, token cookies `securefin_access` and `securefin_refresh`, all with `Secure`, `HttpOnly`, `SameSite=Strict`. CSRF on every form. CSP, HSTS, nosniff, Permissions-Policy, `Cache-Control: no-store`. Generic error pages with a reference ID. Host header allow-list. TLS 1.3 only. |
| Fail closed | The app refuses to start if a required secret or the signing key is missing or invalid, or if it is started with `flask run`. |

## 2. Threat coverage

The threat IDs come from the group report (Table 2.3).

| ID | Threat | What this repository does |
|---|---|---|
| T1 | Credential stuffing | Password policy, Argon2id, login throttling and TOTP for every user. |
| T2 | MFA bypass | TOTP for every user, including admins. Each code works only once. |
| T3 | Account takeover through reset | Hashed 256-bit single-use 15-minute token, limits, MFA code for MFA users (fails closed), sessions revoked, notice sent. |
| T4 | Session token tampering | TLS 1.3, RS256 access tokens (algorithm fixed, `exp`, `iss`, `aud` checked) and rotating refresh tokens. |
| T5 | SQL injection | ORM only, allow-list validation, output encoding, mass-assignment protection. |
| T6 | Administrator repudiation | Append-only, hash-chained audit log. Admin changes store before and after values. |
| T7 | User enumeration | Registration, password reset and sign-in give the same answer whether the account exists or not. |
| T8 | Stolen credential database | Argon2id, AES-256-GCM, secrets only in environment variables and `instance/`. |
| T9 | Login and OTP flooding | Rate limits on sign-in, MFA codes, registration and password reset, plus per-account delays. |
| T10 | Broken access control | Deny by default, permissions loaded from the DB, ownership checks, separation of duties. |

55 OWASP ASVS 5.0.0 requirements are mapped to code and tests in
[docs/ASVS_MAPPING.md](docs/ASVS_MAPPING.md).

---

## 3. Setup on Windows (PowerShell)

You need Python 3.12 (installed with the `py` launcher) and Git. Every command below is for
Windows PowerShell. Run them from the project folder (the one that has `run.py` in it).

Step 1. Get the code

```powershell
git clone <repository-url> securefin-auth
cd securefin-auth
```

(If you got the code as a zip, unzip it and `cd` into the folder instead.)

Step 2. Create and activate a virtual environment

```powershell
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
```

If PowerShell says scripts are disabled, run this once for your user, then activate again:

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

Step 3. Install the pinned dependencies

```powershell
python -m pip install -r requirements.txt
```

Step 4. Create your `.env` and the signing key

```powershell
python scripts/gen_keys.py
```

Run this after installing the dependencies and before starting the server. It creates `.env`
and `instance/access-token-private.pem` if they are missing, keeps files that already exist,
and never prints key values. `python run.py` refuses to start if the signing key is missing,
unreadable or invalid.

Step 5. Create the database

```powershell
flask --app app init-db
```

This creates `instance/securefin.db` and the three roles with their permissions.
It is safe to run again.

Step 6. (Optional) Create demo users

```powershell
flask --app app seed-demo
```

See [section 8](#8-demo-users-admin-and-audit-commands).

Step 7. Start the app

```powershell
python run.py
```

Open https://127.0.0.1:5000 in your browser. Stop the server with `Ctrl+C`.

> Only use `python run.py`. `flask run` is refused on purpose, because it could start the
> Werkzeug debugger or listen on all network cards (DEC-33, DEF-005).
> The other `flask --app app ...` commands are fine.

## 4. Configuration (`.env`)

All settings are environment variables loaded from `.env` (python-dotenv). The file is in
`.gitignore`. `.env.example` shows the format with placeholder values only. The app refuses
to start if any of these is missing or invalid.

| Variable | Required value | Meaning |
|---|---|---|
| `APP_ENV` | `development` or `production` | Environment name. Use `development` for local setup and demo accounts. |
| `SECRET_KEY` | at least 43 characters (32 random bytes, base64url) | Signs the session cookie and CSRF tokens. The `CHANGE_ME` placeholder is refused. |
| `DATA_ENCRYPTION_KEY` | base64 of exactly 32 bytes | AES-256-GCM key for full name and phone. |
| `DATABASE_URL` | e.g. `sqlite:///securefin.db` | A relative SQLite path is created inside `instance/`. |
| `HIBP_CHECK` | `0` or `1` | `1` also checks new passwords against Have I Been Pwned (k-anonymity). If the service cannot be reached, a warning is logged and the local list is used. |

Some settings are fixed on purpose and cannot be changed (see `app/config.py`): HTTPS on
`127.0.0.1:5000` only, `debug=False`, 16 KB request-body limit, 5-minute access tokens and
7-day refresh tokens, allowed Host headers `127.0.0.1` and `localhost`.

## 5. Key generation and storage

- `scripts/gen_keys.py` uses Python's `secrets` module (the operating system's random number
  generator). It writes `SECRET_KEY` (64 random bytes) and `DATA_ENCRYPTION_KEY` (32 random
  bytes, base64) into `.env` and never prints them. It never overwrites an existing `.env`.
- The same script creates the RSA private key that signs access tokens,
  `instance/access-token-private.pem`. It never overwrites an existing key. Keep it private
  and out of Git.
- Never commit `.env`, paste it into chat or print it. `.env`, `instance/`, `certs/` and
  `*.db` are in `.gitignore`.
- Back up `DATA_ENCRYPTION_KEY` together with the database. If the key is lost, every
  encrypted name and phone number is unreadable. If `SECRET_KEY` changes, existing sessions
  and CSRF tokens just stop working.
- In production the keys would be kept in a secrets manager or KMS (Azure Key Vault, AWS KMS
  or HashiCorp Vault) with access control, rotation and encrypted backups. In this prototype
  `.env` takes its place (limitation LIM-05, ASVS 13.3.1 not met).

## 6. TLS (HTTPS)

`run.py` only serves HTTPS, on `127.0.0.1:5000`, never on `0.0.0.0`. The minimum protocol
is TLS 1.3 (decision DEC-03). Which certificate is used:

| Case | When | Browser |
|---|---|---|
| mkcert certificate | `certs/cert.pem` and `certs/key.pem` exist | Trusted, no warning |
| adhoc self-signed | those files do not exist | Warning page: choose *Advanced*, then *Proceed to 127.0.0.1* |

To use mkcert (one time; [mkcert](https://github.com/FiloSottile/mkcert) must be installed,
for example with `winget install FiloSottile.mkcert`):

```powershell
mkcert -install
New-Item -ItemType Directory -Force certs
mkcert -cert-file certs/cert.pem -key-file certs/key.pem 127.0.0.1 localhost
```

The start-up line in the console says which certificate is used. `certs/` is gitignored, so
never commit a private key. In production TLS would end at a proxy or load balancer with a
certificate from a public CA (LIM-06).

## 7. Running the app

```powershell
python run.py
```

Pages to try (all start at `https://127.0.0.1:5000`):

| URL | What |
|---|---|
| `/` | Home page |
| `/register` | Registration |
| `/login` | Sign in with email and password. Every user sets up TOTP on their first sign-in and enters an authenticator code on later sign-ins. |
| `/reset/request` | Forgot password. The "e-mail" is a text file in `instance/mail_outbox/` |
| `/account/<id>` | Profile (ownership rules apply) |
| `/admin/users`, `/admin/audit` | Admin pages (admin role only) |

Logs: `instance/logs/app.log` (rotating application log). The audit log is a database
table, separate from this file.

To start again from zero, stop the server and delete `instance/securefin.db`,
`instance/demo_credentials.txt` and `instance/mail_outbox/`, then repeat steps 5 and 6.

---

## 8. Demo users, admin and audit commands

Run all commands with the virtual environment active.

| Command | What it does |
|---|---|
| `flask --app app seed-demo` | Creates 4 demo users (2 customers, 1 support, 1 admin) with random 24-character passwords. Development only. The passwords go to `instance/demo_credentials.txt` and are never printed. Refuses to run twice. |
| `flask --app app create-admin` | The only way to create an admin. Asks for email, full name, phone and a hidden password (typed twice). Same checks and password policy as registration. Writes an `admin.create` audit row. |
| `flask --app app verify-audit` | Walks the audit-log hash chain. Prints `OK: N audit rows verified. Head hash: ...` or the first broken row (exit code 1). |
| `flask --app app init-db` | Creates tables and seeds roles and permissions (safe to run again). |

After `flask --app app seed-demo`, open `https://127.0.0.1:5000/login` and sign in with a demo
account from `instance/demo_credentials.txt`. On the first sign-in, add the setup key to an
authenticator app (for example Google Authenticator or Microsoft Authenticator) and enter the
code. Then sign in again with the password and a new code. If your access runs out after 5
minutes, click "Refresh session" in the header.

Manual checks in the browser:

1. Register a user at `/register`. Register the same email again: you get the same message.
2. Sign in as `customer1`, open your own `/account/<id>`, then change the id in the address bar: 403.
3. Sign in as `support1`: a customer account opens with the phone masked, and `/admin/users` gives 403.
4. Sign in as `admin1`: lock a user, change a role, then open `/admin/audit` to see the rows.
5. Open `/reset/request`, enter a demo email, then open the newest file in `instance/mail_outbox/`
   and follow the link. Choose a new password of 15 or more characters, and enter your
   authenticator code if you have set up MFA.
6. Run `flask --app app verify-audit`.

## 9. Tests and security checks

```powershell
pytest -q                                   # 353 tests, about one minute
bandit -r app -ll                           # SAST: no medium or high issues expected
pip-audit -r requirements.txt               # known-vulnerability scan of pinned packages
```

The tests include abuse cases: SQL injection strings, mass assignment (`role=admin`), IDOR,
forced browsing, expired and reused reset tokens, reused TOTP codes, forged and expired access
tokens, reused refresh tokens, deny by default (every route is checked), audit tampering,
plaintext never stored, CSRF failures and oversized bodies. Saved results from the hardening
phase are in `docs/evidence/`. Findings are in `docs/DEFECTS.md`.

## 10. Project structure

```text
run.py                  start the HTTPS server (python run.py)
app/
  __init__.py           app factory (create_app), refuses `flask run`
  config.py             loads and validates .env (fail closed)
  models.py             SQLAlchemy models, audit triggers, role seeding
  cli.py                init-db, seed-demo, create-admin, verify-audit
  errors.py             generic 400/403/404/405/413/429/500 pages with reference IDs
  tls.py                TLS 1.3 context (mkcert or adhoc)
  server.py             request handler that hides Werkzeug/Python versions
  security/
    authz.py            @public, @require_permission, deny by default
    audit.py            append-only audit log with hash chain
    crypto.py           AES-256-GCM field encryption
    passwords.py        Argon2id hash / verify / needs_rehash
    password_policy.py  length, common-password list, optional HIBP
    reset_tokens.py     256-bit token, SHA-256 at rest, single use
    headers.py          security headers (written by hand)
    validators.py       allow-list validation of input
    identity.py, sessions.py, mfa.py         request identity, session revocation, TOTP
    access_tokens.py, refresh_tokens.py    RS256 access tokens and refresh-token rotation
    login_backoff.py                       per-account sign-in backoff
  blueprints/                             main, register, reset, account, admin, login
  services/mailer.py    mock e-mail (writes files)
  templates/, static/   Jinja2 pages (autoescape on) and one CSS file
data/common_passwords.txt   SecLists top 10,000 (MIT licence)
scripts/gen_keys.py     creates .env and the access-token signing key
tests/                  pytest suite
docs/                   ASVS_MAPPING, DECISIONS, DEFECTS, evidence/
HANDOFF.md              final notes on the Part A login, MFA and token code
```

## 11. Known limitations

This is a prototype. Every gap between the report and the code is listed, with what
production would do, in the "Mocks and limitations" table in
[docs/DECISIONS.md](docs/DECISIONS.md). The main ones:

- Mock e-mail: messages are text files in `instance/mail_outbox/`. No real provider.
- Keys are in `.env` and `instance/`, not in a secrets manager (LIM-05).
- SQLite and the Werkzeug development server (LIM-03, LIM-10). Rate-limit counters and the
  per-account login delays are in memory and reset on restart (LIM-04, LIM-19).
- The audit log is in the same database, so it shows tampering but cannot prevent it
  (LIM-02, LIM-14). Logout is not audited yet (LIM-21).
- MFA is set up at the first login, so someone who knows the password before then could set
  it up first (LIM-18).
- The access token is only renewed with the "Refresh session" button (no JavaScript), and the
  token cookies have no `__Host-` / `__Secure-` prefix (LIM-20, LIM-22).
- No WAF, CAPTCHA or SIEM, no publicly trusted certificate, and HSTS has no effect on an IP address.

## 12. Exporting the Git log and the code zip

Run these from the project folder on the `main` branch, after all pull requests are merged.
Both files are written one folder above the project so they are not mixed with the code.

```powershell
git log --stat --date=iso > ..\gitlog.txt
git archive --format=zip --output=..\ITS68504_A2_GroupNo_Code.zip main
```

`git archive` only packs committed files, so `.env`, `instance/`, `certs/`, `_context/`,
`.venv/` and the local-only notes can never be inside. Replace `GroupNo` with your group number.
Check the zip before you submit it:

```powershell
tar -tf ..\ITS68504_A2_GroupNo_Code.zip | Select-String "^(\.env$|instance/|certs/|_context/|\.venv/)"
```

This must print nothing (`.env.example` is expected and is not matched).

## 13. Documents in `docs/`

| File | Content |
|---|---|
| [docs/ASVS_MAPPING.md](docs/ASVS_MAPPING.md) | ASVS 5.0.0 requirement, code, test and threat for each row |
| [docs/DECISIONS.md](docs/DECISIONS.md) | Design decisions (DEC-xx), mocks and limitations (LIM-xx), threat index |
| [docs/DEFECTS.md](docs/DEFECTS.md) | Defects found by tests, tools and review, and the tool runs (used for Q4.3) |
| [docs/evidence/](docs/evidence/) | Saved Bandit, pip-audit and pytest output |
| [HANDOFF.md](HANDOFF.md) | How the Part A login, MFA and token code fits together |

Credits. Common-password list: SecLists `10k-most-common.txt` by Daniel Miessler et al.
(MIT licence), https://github.com/danielmiessler/SecLists. Standard: OWASP Application
Security Verification Standard 5.0.0.
