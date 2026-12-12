# SecureFin Auth Module

Secure coding part (Q3) of ITS68504 Secured Software Systems, Assessment 2.
SecureFin Sdn. Bhd. is a fictional fintech portal. This repository is its
**User Authentication & Authorisation module**: a small Flask web app with server-rendered
HTML pages, built to match the threat model (T1-T10) and design in our group report.

> **Status:** the Foundation and Part B are finished (registration, audit log, RBAC,
> password reset, hardening). **Part A** (login, TOTP MFA, RS256 tokens, login throttling)
> is built later by a teammate; see [HANDOFF.md](HANDOFF.md). Until then, a temporary
> **dev login** page lets you sign in as a demo user so the protected pages can be tried.
> It is OFF by default and cannot be turned on outside `APP_ENV=development`.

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
| Registration | `/register`: email, full name, phone, password, confirm. CSRF token, server-side allow-list validation, length limits, 10 per IP per hour. New users are always `customer` (mass assignment is ignored). An existing email gets the **same** answer as a new one (no user enumeration). |
| Passwords | Argon2id hashes. Minimum 15, maximum 128 characters, any characters, no composition rules. Rejects the SecLists top 10,000 list and passwords containing the email name. Optional Have I Been Pwned check (`HIBP_CHECK=1`, k-anonymity: only 5 hash characters leave the machine). |
| Personal data | Full name and phone are stored encrypted with AES-256-GCM (random nonce, AAD = `table:column:row_id`). |
| Roles (RBAC) | `customer`, `support`, `admin`. Permissions are loaded from the database on **every** request. Any route without `@public` or `@require_permission` is denied (403): deny by default. |
| Ownership (IDOR) | `/account/<id>`: a customer sees only their own profile; support sees customers only, with the phone masked; everything else is 403 + audit event. |
| Admin pages | `/admin/users` (list, lock/unlock, change role between customer and support) and `/admin/audit` (paginated). POST only, CSRF protected. An admin cannot lock themselves or change their own role. Admins are created **only** with `flask create-admin`. |
| Audit log | Append-only table (SQLite triggers refuse UPDATE and DELETE) with a SHA-256 hash chain. `flask verify-audit` finds the first tampered row. Log injection is stripped; secrets are never logged. |
| Password reset | `/reset/request` always shows the same message. 256-bit random token, only its SHA-256 hash is stored, valid 15 minutes, single use. Limits: 5 per IP per hour and 3 per account per hour. Success revokes all sessions and sends a (mock) notice. |
| Web security | Cookie `__Host-session` with `Secure`, `HttpOnly`, `SameSite=Strict`; CSRF on every form; CSP, HSTS, nosniff, Permissions-Policy, `Cache-Control: no-store`; generic error pages with a reference ID; Host header allow-list; TLS 1.3 only. |
| Fail closed | The app refuses to start if a secret is missing, too short or invalid, if `ENABLE_DEV_LOGIN=1` outside development, or if started with `flask run`. |

## 2. Threat coverage

Threat IDs come from the group report (Table 2.3).

| ID | Threat | Status in this repository |
|---|---|---|
| T1 | Credential stuffing | Partly: password policy and Argon2id done. Login throttling and MFA are **Part A**. |
| T2 | MFA bypass | **Part A** (TOTP). `verify_user_mfa()` exists and fails closed. |
| T3 | Account takeover through reset | Done: hashed 256-bit single-use 15-minute token, limits, MFA required for MFA users (fails closed), sessions revoked, notice sent. |
| T4 | Session token tampering | Partly: strict cookie and TLS 1.3 done. RS256 tokens are **Part A**. |
| T5 | SQL injection | Done: ORM only, allow-list validation, output encoding, mass-assignment protection. |
| T6 | Administrator repudiation | Done: append-only, hash-chained audit log; admin changes store before/after values. |
| T7 | User enumeration | Done for registration and reset (same response, same work). Login part is **Part A**. |
| T8 | Stolen credential database | Done: Argon2id, AES-256-GCM, secrets only in environment variables. |
| T9 | Login and OTP flooding | Registration and reset limits done. Login/OTP limits are **Part A**. |
| T10 | Broken access control | Done: deny by default, DB-loaded permissions, ownership checks, separation of duties. |

At least 50 OWASP ASVS 5.0.0 requirements are mapped to code and tests in
[docs/ASVS_MAPPING.md](docs/ASVS_MAPPING.md).
