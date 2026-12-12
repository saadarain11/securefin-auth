# OWASP ASVS 5.0.0 mapping

IDs are copied from the official CSV
(`OWASP_Application_Security_Verification_Standard_5.0.0_en.csv`, tag v5.0.0).
Requirement text is a short paraphrase. "Phase" says when the row became true.
Threat IDs (T1-T10) come from the group report, Table 2.3.

## Met

| ASVS ID | Level | Requirement (paraphrase) | Where (file:function) | Test | Threat | Phase |
|---|---|---|---|---|---|---|
| v5.0.0-1.2.4 | L1 | Database queries use parameterised queries / an ORM | `app/models.py` (ORM only); `app/security/authz.py:user_has_permission` | `tests/test_crypto.py::test_personal_data_is_not_stored_in_plaintext` (bound `text()` params); `tests/test_registration.py::test_sql_injection_strings_in_every_field_are_harmless` | T5 | 1, 3 |
| v5.0.0-1.2.1 | L1 | Output encoding fits the context (HTML) | Jinja2 autoescape; no `|safe` / `Markup` anywhere | `tests/test_registration.py::test_script_in_a_field_is_never_echoed_unescaped` | T5 | 1, 3 |
| v5.0.0-3.3.1 | L1 | Cookies have `Secure` and the `__Host-`/`__Secure-` prefix | `app/config.py:flask_config` | `tests/test_headers.py::test_session_cookie_flags` | T4 | 1 |
| v5.0.0-3.3.2 | L2 | Cookie `SameSite` set for its purpose | `app/config.py:flask_config` (Strict) | `tests/test_headers.py::test_session_cookie_flags` | T4 | 1 |
| v5.0.0-3.3.4 | L2 | Session cookie is `HttpOnly` | `app/config.py:flask_config` | `tests/test_headers.py::test_session_cookie_flags` | T4 | 1 |
| v5.0.0-3.4.1 | L1 | HSTS header, max-age at least 1 year | `app/security/headers.py` | `tests/test_headers.py::test_security_headers_on_pages_and_error_pages` | T4 | 1 |
| v5.0.0-3.4.3 | L2 | Content-Security-Policy header | `app/security/headers.py` | same | T5 | 1 |
| v5.0.0-3.4.4 | L2 | `X-Content-Type-Options: nosniff` on all responses | `app/security/headers.py` | same + static file test | - | 1 |
| v5.0.0-3.4.5 | L2 | Referrer policy stops leaks to third parties | `app/security/headers.py` (`same-origin`, see DEC-07) | same | T3 | 1 |
| v5.0.0-3.4.6 | L2 | CSP `frame-ancestors` on every response | `app/security/headers.py` | same | - | 1 |
| v5.0.0-3.4.8 | L3 | `Cross-Origin-Opener-Policy: same-origin` | `app/security/headers.py` | same | - | 1 |
| v5.0.0-3.5.1 | L1 | Cross-origin requests to sensitive functions are validated | Flask-WTF CSRF token + Referer check (`app/config.py`) | `tests/test_dev_login.py::test_post_without_csrf_token_is_rejected`, `::test_cross_site_referer_is_rejected` | T10 | 1 |
| v5.0.0-8.2.1 | L1 | Function-level access only with explicit permission | `app/security/authz.py:enforce_access_policy` | `tests/test_authz.py::test_every_real_endpoint_is_marked`, `::test_unmarked_endpoint_is_denied_even_for_admin`, `::test_user_without_permission_gets_403` | T10 | 1 |
| v5.0.0-8.3.1 | L1 | Authorisation enforced on a trusted server layer | `app/security/authz.py:user_has_permission` (DB lookup per request) | `tests/test_authz.py::test_permission_comes_from_the_database_on_every_request`, `::test_client_cannot_grant_itself_a_permission` | T10 | 1 |
| v5.0.0-11.2.1 | L2 | Industry-validated crypto implementations | `cryptography` (AESGCM), `argon2-cffi` | `tests/test_crypto.py`, `tests/test_passwords.py` | T8 | 1 |
| v5.0.0-11.3.2 | L1 | Only approved ciphers and modes (AES-GCM) | `app/security/crypto.py:encrypt_field` | `tests/test_crypto.py::test_round_trip_including_unicode` | T8 | 1 |
| v5.0.0-11.3.3 | L2 | Encrypted data protected against modification (authenticated encryption) | `app/security/crypto.py:decrypt_field` | `tests/test_crypto.py::test_tampered_ciphertext_is_rejected`, `::test_ciphertext_moved_elsewhere_fails_to_decrypt` | T8 | 1 |
| v5.0.0-11.4.2 | L2 | Passwords stored with an approved, tuned password hashing function | `app/security/passwords.py:hash_password` | `tests/test_passwords.py::test_hash_is_argon2id_with_expected_parameters` | T8 | 1 |
| v5.0.0-6.2.8 | L1 | Password verified exactly as received (no truncation or case change) | `app/security/passwords.py:verify` | `tests/test_passwords.py::test_verify_accepts_only_the_exact_password` | T1 | 1 |
| v5.0.0-12.1.1 | L1 | Only recent TLS versions enabled | `app/tls.py:build_ssl_context` (TLS 1.3 minimum) | `tests/test_cli_and_tooling.py::test_tls_context_requires_tls_1_3` + curl check | T4 | 1 |
| v5.0.0-13.4.2 | L2 | Debug modes disabled | `app/__init__.py:create_app`, `run.py` (`debug=False`, `use_debugger=False`) | `tests/test_config.py::test_debug_can_never_be_switched_on` | T7 | 1 |
| v5.0.0-14.3.2 | L2 | `Cache-Control: no-store` for sensitive data | `app/security/headers.py:apply_security_headers` | `tests/test_headers.py::test_security_headers_on_pages_and_error_pages` | T7 | 1 |
| v5.0.0-16.2.2 | L2 | Log timestamps in UTC | `app/logging_setup.py:_make_formatter` | `tests/test_logging.py::test_written_log_line_is_sanitized_and_utc` | T6 | 1 |
| v5.0.0-16.3.2 | L2 | Failed authorisation attempts are logged | `app/security/authz.py:deny` (app log + audit log, event `access.denied`) | `tests/test_authz.py::test_denials_are_logged`, `tests/test_audit.py::test_401_and_403_denials_are_audited_with_actor` | T6, T10 | 1, 2 |
| v5.0.0-16.4.1 | L2 | Logging encodes data to stop log injection | `app/logging_setup.py:sanitize_log_text`; `app/security/audit.py:sanitize_field` (audit rows) | `tests/test_logging.py::test_crlf_injection_cannot_forge_a_new_line`, `tests/test_audit.py::test_crlf_and_control_characters_are_neutralised` | T6 | 1, 2 |
| v5.0.0-16.5.1 | L2 | Generic error message; no stack traces, queries or secrets | `app/errors.py` | `tests/test_errors.py` (all) | T7 | 1 |
| v5.0.0-16.5.3 | L2 | Fails securely on exceptions (no fail-open) | `app/errors.py:handle_unexpected_error` (rollback); `app/security/mfa.py` (stub raises) | `tests/test_errors.py::test_500_is_generic_and_full_detail_is_logged_under_same_reference`, `tests/test_part_a_interfaces.py::test_mfa_stub_fails_closed` | T3, T7 | 1 |
| v5.0.0-16.5.4 | L3 | A last-resort handler catches all unhandled exceptions | `app/errors.py:init_error_handlers` (`Exception` handler) | `tests/test_errors.py::test_500_is_generic_and_full_detail_is_logged_under_same_reference` | T7 | 1 |
| v5.0.0-16.2.1 | L2 | Each log entry has when / where / who / what | `app/security/audit.py:audit_log` (UTC time, IP, request ID, actor, action, target) | `tests/test_audit.py::test_row_records_who_what_when_where`, `::test_request_ip_and_id_are_recorded` | T6 | 2 |
| v5.0.0-16.2.5 | L2 | Credentials and secrets are never logged | `app/security/audit.py:_clean_details` (secret-named keys redacted), log filter for `/reset/<token>` | `tests/test_audit.py::test_secret_looking_detail_keys_are_redacted`, `::test_no_password_text_reaches_the_audit_table` | T6, T8 | 2 |
| v5.0.0-16.3.3 | L2 | Security events and bypass attempts are logged | `app/security/authz.py:deny`, `app/blueprints/dev/routes.py` (dev login/logout/refused); `app/blueprints/register/routes.py:_audit` (`register` events); `app/errors.py:_audit_security_event` (`rate_limit.exceeded`, `csrf.failed`) | `tests/test_audit.py::test_unmarked_endpoint_denial_is_audited`, `::test_dev_login_success_and_logout_are_audited` | T6, T9, T10 | 2, 3 |
| v5.0.0-16.4.2 | L2 | Logs cannot be modified | SQLite append-only triggers (`app/models.py`) + SHA-256 hash chain, `flask verify-audit` (`app/cli.py`). *Partly:* "protected from unauthorized access" arrives with the admin audit page (`audit:read`, Phase 4) | `tests/test_audit.py::test_update_is_refused_by_trigger`, `::test_delete_is_refused_by_trigger`, `::test_modified_row_is_detected_and_named`, `::test_deleted_middle_row_is_detected` | T6 | 2 |
| v5.0.0-2.1.1 | L1 | Input validation rules are documented | `app/security/validators.py` (rule table in the module docstring), DEC-17, DEC-22 | `tests/test_validators.py` | T5 | 3 |
| v5.0.0-2.2.1 | L1 | Input validated against an allow-list of patterns and ranges | `app/security/validators.py`, `app/blueprints/register/routes.py:RegistrationForm` | `tests/test_registration.py::test_allow_list_rejects_bad_fields`, `tests/test_validators.py` | T5 | 3 |
| v5.0.0-2.2.2 | L1 | Validation enforced on the server | same (server-side form validation; `maxlength` in HTML is only a hint) | `tests/test_registration.py::test_allow_list_rejects_bad_fields` (posts straight to the server) | T5 | 3 |
| v5.0.0-2.4.1 | L2 | Anti-automation on costly functions | `app/blueprints/register/routes.py:register` (`10 per hour` per IP) | `tests/test_registration.py::test_eleventh_registration_post_in_an_hour_gets_generic_429` | T9 | 3 |
| v5.0.0-6.2.1 | L1 | Password at least 8 (15 recommended) characters | `app/security/password_policy.py:validate_password` (15) | `tests/test_password_policy.py::test_too_short_and_too_long_are_rejected`, `tests/test_registration.py::test_weak_or_invalid_password_is_rejected` | T1 | 3 |
| v5.0.0-6.2.7 | L1 | Paste, browser helpers and password managers are allowed | `app/templates/register/form.html`, `RegistrationForm` (`autocomplete="new-password"`, no `onpaste`) | `tests/test_registration.py::test_register_page_loads_with_csrf_and_password_manager_friendly_fields` | T1 | 3 |
| v5.0.0-6.2.4 | L1 | Passwords checked against at least the top 3,000 common passwords | `app/security/password_policy.py:is_common_password` + `data/common_passwords.txt` (10k) | `tests/test_password_policy.py::test_common_password_list_is_loaded_and_case_insensitive`, `tests/test_registration.py::test_common_password_is_rejected` | T1 | 3 |
| v5.0.0-6.2.5 | L1 | Any password composition allowed | `app/security/password_policy.py` (length and lists only) | `tests/test_password_policy.py::test_no_composition_rules_spaces_unicode_emoji_ok` | T1 | 3 |
| v5.0.0-6.2.9 | L2 | Passwords of at least 64 characters allowed (max 128) | `app/security/password_policy.py` | `tests/test_password_policy.py::test_64_plus_characters_are_allowed`, `tests/test_registration.py::test_unicode_name_and_long_passphrase_are_accepted` | T1 | 3 |
| v5.0.0-6.3.8 | L3 | Registration does not reveal whether an account exists | `app/blueprints/register/routes.py:register` (same redirect, page and work), DEC-18 | `tests/test_registration.py::test_duplicate_email_gets_an_identical_response`, `::test_duplicate_with_different_case_and_password_is_still_generic` | T7 | 3 |
| v5.0.0-15.3.3 | L2 | Mass-assignment protection (allowed fields per action) | `app/blueprints/register/routes.py:RegistrationForm`, `_create_user` (constant role), DEC-19 | `tests/test_registration.py::test_role_admin_in_the_request_is_ignored` | T5 | 3 |
| v5.0.0-6.3.8 | L3 | Forgot-password page does not reveal whether an account exists (same redirect and page; same work) | `app/blueprints/reset/routes.py:request_reset`, DEC-29, LIM-17 | `tests/test_password_reset.py::test_unknown_and_known_email_get_identical_responses`, `::test_locked_account_gets_the_same_answer_but_no_mail`, `::test_fourth_request_in_an_hour_is_generic_but_sends_no_email` | T7 | 5 |
| v5.0.0-2.4.1 | L2 | Anti-automation on the reset flow (5 requests/IP/hour, 3 tokens/account/hour, limits on link and confirm) | `app/blueprints/reset/routes.py` (`@limiter.limit`), `app/security/reset_tokens.py:recent_token_count` | `tests/test_password_reset.py::test_per_ip_limit_returns_429_on_the_sixth_request`, `::test_fourth_request_in_an_hour_is_generic_but_sends_no_email` | T9 | 5 |
| v5.0.0-11.5.1 | L2 | Reset token from a CSPRNG with at least 128 bits (we use 256) | `app/security/reset_tokens.py:new_raw_token` (`secrets.token_urlsafe(32)`) | `tests/test_password_reset.py::test_token_is_256_bit_and_only_its_hash_is_stored` | T3 | 5 |
| v5.0.0-6.4.3 | L2 | Reset process does not bypass MFA (fails closed until Part A) | `app/blueprints/reset/routes.py:_mfa_ok`, `confirm` | `tests/test_password_reset.py::test_mfa_user_cannot_reset_until_part_a`, `::test_mfa_verifier_crash_is_treated_as_failure`, `::test_mfa_user_with_a_working_verifier_can_reset` | T3 | 5 |
| v5.0.0-6.3.7 | L3 | User is notified after a credential reset (mock e-mail) | `app/blueprints/reset/routes.py:confirm` (`send_mail` kind `password_changed`) | `tests/test_password_reset.py::test_successful_reset_changes_password_revokes_sessions_and_notifies` | T3 | 5 |
| v5.0.0-7.4.3 | L2 | All sessions are ended after a password reset | `app/blueprints/reset/routes.py:confirm` (`revoke_all_sessions(commit=False)`) | `tests/test_password_reset.py::test_successful_reset_changes_password_revokes_sessions_and_notifies`, `::test_reset_signs_out_a_dev_login_session` | T3 | 5 |
| v5.0.0-6.4.2 | L1 | No password hints or secret questions (met by not having the feature) | `app/blueprints/reset/` (e-mail link only) | n/a (feature absent) | T3 | 5 |

| v5.0.0-8.2.2 | L1 | Data-specific access only for users with explicit permission to that item (IDOR/BOLA) | `app/blueprints/account/routes.py:view_account` (ownership check, same 403 for unknown ids) | `tests/test_account.py::test_idor_customer_cannot_read_another_customer`, `::test_unknown_id_looks_the_same_as_forbidden_id`, `::test_support_cannot_read_staff_accounts` | T10 | 4 |
| v5.0.0-7.4.2 | L1 | All sessions end when an account is disabled | `app/blueprints/admin/routes.py:_set_locked` (calls `revoke_all_sessions`) | `tests/test_admin.py::test_lock_revokes_sessions_and_is_audited` | T10 | 4 |
| v5.0.0-8.2.1 | L1 | Admin functions need explicit permission; roles/duties separated (admin cannot change own role or lock self; role from DB allow-list) | `app/blueprints/admin/routes.py` (`@require_permission` on every route, `_refuse_self`, `RoleForm`) | `tests/test_admin.py::test_forced_browsing_to_admin_urls_is_403`, `::test_admin_cannot_change_own_role`, `::test_role_value_outside_allow_list_is_rejected`, `tests/test_authz.py::test_public_endpoints_are_exactly_the_expected_list` | T10 | 4 |
| v5.0.0-8.2.1 | L1 | The admin role cannot be granted through the web; only the `flask create-admin` CLI can (DEF-004) | `app/blueprints/admin/routes.py:change_role` (`WEB_ASSIGNABLE_ROLES`) | `tests/test_admin.py::test_admin_role_cannot_be_granted_through_the_web`, `::test_role_dropdown_never_offers_admin` | T10 | 6 |
| v5.0.0-13.4.2 | L2 | Debug mode cannot be switched on from outside the app: `flask run` (with `--debug`/`--debugger`) is refused (DEF-005) | `app/__init__.py:_refuse_flask_run` | `tests/test_flask_run_refused.py::test_flask_run_is_refused` | T7 | 6 |
| v5.0.0-6.3.8 | L3 | Forgot-password does the same DB count work for unknown, known, locked and capped accounts (DEF-007) | `app/blueprints/reset/routes.py:request_reset` | `tests/test_password_reset.py::test_every_request_path_runs_the_count_query_exactly_once` | T7 | 6 |

## Not met / partly met (see docs/DECISIONS.md)

| ASVS ID | Why | Ref |
|---|---|---|
| v5.0.0-13.3.1 | No secrets manager; keys in `.env` | LIM-05 |
| v5.0.0-12.2.2 | No publicly trusted certificate | LIM-06 |
| v5.0.0-16.4.3 | Logs not shipped to a separate system | LIM-02 |
| v5.0.0-7.4.1 | Dev-login session is a client-side cookie (token_version check only) | LIM-12 |
| v5.0.0-6.2.12 | Breached-password check only when `HIBP_CHECK=1` (code and tests exist) | LIM-13, DEC-17 |
| v5.0.0-15.1.2 | Every runtime dependency is pinned (an inventory), but there is no formal SBOM or repository policy | DEC-36 |
| v5.0.0-14.2.1 | Reset token is in the e-mailed URL (mitigated by DEC-12) | DEC-12 |
