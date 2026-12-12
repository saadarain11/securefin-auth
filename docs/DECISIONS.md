# Design decisions, mocks and limitations

The report (Q1/Q2) describes a production design. This prototype implements as much
of it as is realistic and records every gap here instead of hiding it.
"G" numbers refer to the gap analysis done before coding.

## Decisions

| ID | Decision | Why | Report / ASVS link |
|---|---|---|---|
| DEC-01 | **ASVS 5.0.0** IDs, quoted as `v5.0.0-X.Y.Z`, taken from the official CSV. | Current version of the standard. | Q3.2 |
| DEC-02 | Password length **15-128**, any characters, no composition rules. | NIST SP 800-63B rev 4 requires at least 15 when the password is the only factor. Until Part A adds MFA, it is. ASVS 6.2.1 "strongly recommends" 15. | T1, T8; ASVS 6.2.1, 6.2.5, 6.2.9 |
| DEC-03 | **TLS 1.3 minimum** for the local HTTPS server (`app/tls.py`). | Matches report Table 3.1. A forced TLS 1.2 client is refused (checked with curl). | ASVS 12.1.1 |
| DEC-04 | **Argon2id** with argon2-cffi defaults (RFC 9106 low-memory profile): t=3, m=64 MiB, p=4, 16-byte salt, 32-byte hash. | Stronger than the OWASP Password Storage Cheat Sheet minimum for Argon2id (m=19 MiB, t=2, p=1). `needs_rehash()` lets Part A upgrade old hashes on login. | T8; ASVS 11.4.2 |
| DEC-05 | **AES-256-GCM** per field, random 96-bit nonce, AAD = `table:column:row_id`. | Authenticated encryption detects tampering. The AAD stops a ciphertext being copied to another row or column. Email stays plaintext because it is the login identifier. | T8; ASVS 11.3.2, 11.3.3 |
| DEC-06 | **Deny by default** in one `before_request` hook. `@public` / `@require_permission` only *mark* views. | One place to review and test (complete mediation). A forgotten marker gives 403, not an open page (fail-safe default). | T10; ASVS 8.2.1, 8.3.1 |
| DEC-07 | `Referrer-Policy: same-origin` instead of `no-referrer`. | `no-referrer` breaks Flask-WTF's HTTPS Referer check on every form (DEF-001). `same-origin` still leaks nothing to other sites. **Decided by Saad (2026-12-13): keep `same-origin`**, because the alternative (`no-referrer` plus turning off the Referer check) removes a CSRF defence layer. | ASVS 3.4.5 |
| DEC-08 | Session cookie named `__Host-session`, `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, no `Domain`. | The `__Host-` prefix makes the browser refuse the cookie unless it is Secure, host-only and Path=/. | T4-support; ASVS 3.3.1, 3.3.2, 3.3.4 |
| DEC-09 | Client IP = TCP peer address. `X-Forwarded-For` is ignored. | The header is client-controlled and can be spoofed to dodge rate limits or fake audit IPs. Behind a real proxy, use `ProxyFix` with a fixed hop count. | T6, T9 |
| DEC-10 | Phase order: Foundation → Audit log → Registration → RBAC → Reset → Hardening → Docs. | Registration needs `audit_log()` and the authz markers to exist first. | - |
| DEC-11 | `CLAUDE.md` and `.claude/` are kept out of the repository (`.git/info/exclude`). | Saad's choice. | - |
| DEC-12 | Reset token in the URL: `GET /reset/<token>` moves the token into the session and redirects to `/reset/confirm`. A log filter redacts `/reset/<token>` (already in place: `app/logging_setup.py`). | Keeps the token out of logs, history and Referer. Phase 5 must test it with a link opened from another site (SameSite=Strict). | T3; ASVS 14.2.1 (partial) |
| DEC-13 | `Cache-Control: no-store` on every dynamic page, not only auth/account/admin. | Every page of this module is auth-related. Simpler and safer. Static CSS may be cached. | ASVS 14.3.2 |
| DEC-14 | The local server hides `Werkzeug/x Python/y` (`app/server.py`). | Version disclosure (DEF-002). | T7 |
| DEC-15 | `audit_log()` writes on its **own DB connection**, under a process lock, and a UNIQUE index on `prev_hash` guards the chain. Callers log AFTER `db.session.commit()`. If the write fails, `audit_log` raises; the deny-by-default hook catches it, logs an ERROR and still returns 401/403. | A denied request aborts without committing, so a normal session write would be lost; a caller's rollback must not erase evidence. Failing closed for denials means an audit outage can never grant access. | T6; ASVS 16.3.3, 16.4.2 |
| DEC-16 | Audit `details` values are redacted by **key name** (`password`, `token`, `secret`, `code`, `otp`, `cookie`, `session`, `key`), and request query strings are never logged. | Second line of defence if a developer passes a secret by mistake. Callers must still never pass secrets. | T6, T8; ASVS 16.2.5 |

## Mocks and limitations

| ID | Report promises | Prototype does | Production would do |
|---|---|---|---|
| LIM-01 (G1/G6) | MFA on every login, admins with MFA, MFA before a password reset | `mfa_enabled` defaults to False. `verify_user_mfa()` raises `NotImplementedError`, treated as failure (fail closed). | Part A adds TOTP. Admin sign-in without MFA must be refused. |
| LIM-02 (G2) | Audit log "kept off the application server" | Same SQLite file. Append-only triggers + hash chain (Phase 2) give tamper *evidence*, not separation. ASVS 16.4.3 not met. | Ship logs to a SIEM / WORM storage. |
| LIM-03 (G3) | Least-privilege DB account, private network segment | SQLite has no DB users. The DB file is in gitignored `instance/`. | PostgreSQL with a restricted application role, on a private subnet. |
| LIM-04 (G4) | API gateway throttling, WAF, CAPTCHA, alerts on spikes | In-app Flask-Limiter with **in-memory** storage (counters reset on restart; per process). Every 429 is logged at WARNING. No WAF or CAPTCHA. | Gateway/WAF rate limits, shared Redis storage, CAPTCHA after repeated failures, SIEM alerts. |
| LIM-05 (G5) | Keys in a secrets manager, encrypted backups | Keys in `.env` (gitignored, created by `scripts/gen_keys.py`, validated at start-up). No backups. ASVS 13.3.1 not met. | Azure Key Vault / AWS KMS / HashiCorp Vault, key rotation, encrypted backups. |
| LIM-06 (G7) | TLS 1.3 at the edge with a trusted certificate | Werkzeug dev server with mkcert (locally trusted) or adhoc self-signed cert. ASVS 12.2.2 not met. | TLS terminated by a proxy/load balancer with a public CA certificate. |
| LIM-07 (G8) | SMS fallback, passkeys, new-device emails, step-up checks | Not built (Part A / out of scope). | Part A + later work. |
| LIM-08 (G9) | Real OTP/email provider | Mock mailer writes `.txt` files to `instance/mail_outbox/` (Phase 5). | Transactional email provider over TLS. |
| LIM-09 (G10) | Periodic role review | Admin user list shows each user's role (Phase 4). Review is a manual process. | Scheduled access reviews. |
| LIM-10 | Production web server | Werkzeug development server (`run.py`), debugger always off, bound to 127.0.0.1. | Gunicorn/uWSGI behind a reverse proxy. |
| LIM-11 (G14) | HSTS | Header is sent (1 year), but browsers ignore HSTS on IP addresses like 127.0.0.1. | HSTS on the real domain, plus preload. |
| LIM-12 | Session revocation | Until Part A, the only session is the dev-login Flask cookie (client-side, signed). It is checked against `users.token_version` on every request, so `revoke_all_sessions()` and locking still sign the user out. A copied cookie stays valid until then. ASVS 7.4.1 is only partly met. | Part A's short-lived RS256 access tokens + server-side refresh tokens. |
| LIM-13 | Breached-password check | Local top-10k list always (Phase 3). HIBP k-anonymity only when `HIBP_CHECK=1`; if HIBP is unreachable we log a warning and rely on the local list. | HIBP or an internal breached-password service always on. |
| LIM-14 | Tamper-proof audit trail | Triggers + hash chain give tamper **evidence**. Anyone who can edit the SQLite file can drop the triggers and rewrite the whole chain; deleting the newest rows is also undetectable without an outside copy of the head hash (`flask verify-audit` prints it). The write lock is per process (dev server), the unique `prev_hash` index catches a race between processes. | Ship events to a separate WORM store/SIEM, sign or anchor the head hash externally, PostgreSQL with INSERT-only role. |
