# TrustVault Security Threat Model (`THREATS.md`)

This threat model analyzes TrustVault against all mandatory security guarantees (**G1–G5**) and documents both implemented mitigations and honest residual risks.

---

## 1. Insecure Direct Object Reference (IDOR)
- **Threat description:** An authenticated user enumerates or guesses document UUIDs or permission IDs to view, download, or inspect another user's private document.
- **How an attacker could exploit it:** Sending direct HTTP `GET /documents/{uuid}`, `/documents/{uuid}/view`, or `/documents/{uuid}/download` requests with guessed or intercepted UUIDs.
- **Impact:** Unauthorized disclosure of confidential documents and metadata.
- **Prevention mechanism:**
  - Non-sequential UUIDv4 identifiers for `users.id`, `documents.id`, and `document_permissions.id`.
  - Every document endpoint calls `authorize_document_access()` (`app/services/authorization.py`), verifying server-side `user.id` ownership or an active, non-revoked `DocumentPermission` row in the database.
  - Unauthorized attempts are logged as `ACCESS_DENIED` and return HTTP 403/404 without leaking filenames or owners.
- **Corresponding automated test:** `tests/test_permissions.py::test_g1_no_unauthorised_access_or_idor`
- **Test result:** **PASSED** (`21 passed` suite run).

## 2. Broken Access Control (RBAC & Owner-Only Bypass)
- **Threat description:** An ordinary `USER` accesses administrative endpoints (`/admin/*`, `/admin-dashboard`), or a shared recipient performs owner-only actions (sharing, revoking, deleting).
- **How an attacker could exploit it:** Calling `POST /documents/{id}/share`, `DELETE /documents/{id}`, or `GET /admin/audit` directly via `curl` or modified API payloads.
- **Impact:** Privilege escalation, unauthorized data destruction, and exposure of global audit trails.
- **Prevention mechanism:**
  - `require_admin` dependency (`app/middleware/security.py`) enforces `user.role == "ADMIN"` on all `/admin/*` endpoints and `/admin-dashboard`.
  - `authorize_document_access(..., required_action="MANAGE")` strictly requires `document.owner_id == user.id` (or `ADMIN`), verified solely from the server-side session user ID.
- **Corresponding automated test:**
  - `tests/test_auth.py::test_admin_endpoints_reject_ordinary_user_and_allow_admin`
  - `tests/test_permissions.py::test_g4_owner_only_operations_blocked_for_shared_recipient`
- **Test result:** **PASSED**.

## 3. Session Hijacking
- **Threat description:** An attacker steals a session identifier via XSS, network sniffing, or session fixation.
- **How an attacker could exploit it:** Reading `document.cookie`, intercepting unencrypted HTTP traffic, or replaying expired tokens.
- **Impact:** Full account takeover for the lifetime of the session.
- **Prevention mechanism:**
  - 256-bit cryptographically random session tokens (`secrets.token_urlsafe(32)`).
  - Only the SHA-256 hash (`session_token_hash`) is stored in `sessions`, preventing token recovery from read-only DB leaks.
  - Cookies use `HttpOnly=True`, `SameSite=Lax`, and `Secure=True` in production (`COOKIE_SECURE=true`).
  - Fresh session rotation on every login and server-side deletion on logout or expiration (`expires_at`).
- **Corresponding automated test:**
  - `tests/test_auth.py::test_unauthenticated_access_fails_and_logout_invalidates_session`
  - `tests/test_auth.py::test_expired_session_is_rejected`
- **Test result:** **PASSED**.

## 4. Password Attacks (Brute Force & Offline Cracking)
- **Threat description:** Automated credential stuffing, brute-force password guessing, or offline cracking of leaked password digests.
- **How an attacker could exploit it:** High-rate `POST /auth/login` requests or cracking stolen database hashes.
- **Impact:** Unauthorized login to victim accounts.
- **Prevention mechanism:**
  - Passwords hashed with **Argon2id** (`argon2-cffi`, memory-hard `memory_cost=65536`, `time_cost=2`, `parallelism=2`).
  - Minimum password complexity enforced in `RegisterRequest` (10+ characters, upper, lower, digit).
  - `LoginRateLimiter` enforces sliding-window lockouts (`LOGIN_MAX_ATTEMPTS=5` within `LOGIN_WINDOW_MINUTES=15`), returning HTTP 429 with `Retry-After` and logging `LOGIN_FAILURE`.
- **Corresponding automated test:**
  - `tests/test_auth.py::test_register_hashes_password_with_argon2id_and_rejects_duplicates`
  - `tests/test_auth.py::test_brute_force_login_protection_locks_after_max_attempts`
- **Test result:** **PASSED**.

## 5. Cross-Site Request Forgery (CSRF)
- **Threat description:** A malicious third-party website tricks an authenticated user's browser into submitting a state-changing request (upload, share, revoke, delete, logout).
- **How an attacker could exploit it:** Hosting an auto-submitting form or `fetch` call targeting `/documents/{id}/share` while the victim holds a valid `tv_session` cookie.
- **Impact:** Unintended document sharing, deletion, or session logout.
- **Prevention mechanism:**
  - `SameSite=Lax` session cookie prevents cross-origin POST/DELETE cookies in modern browsers.
  - Session-bound CSRF token (`tv_csrf` cookie + SHA-256 `csrf_token_hash` stored on `UserSession`) must be echoed in the `X-CSRF-Token` header and verified in `require_csrf` on all state-changing authenticated routes.
- **Corresponding automated test:** `tests/test_auth.py::test_csrf_protection_blocks_missing_or_invalid_token`
- **Test result:** **PASSED**.

## 6. Cross-Site Scripting (XSS)
- **Threat description:** Injection of executable JavaScript through filenames, usernames, emails, audit metadata, or uploaded files.
- **How an attacker could exploit it:** Uploading an `.html` or `.svg` file with `<script>` tags and opening `/view`, or registering a username containing `<img onerror=...>`.
- **Impact:** Arbitrary script execution in victim browsers, CSRF token theft, and unauthorized API calls.
- **Prevention mechanism:**
  - Frontend JavaScript (`app/static/js/app.js`, `pages.js`) strictly uses `textContent` and `createElement`—never `innerHTML` with user-supplied data.
  - Strict `Content-Security-Policy` omits `'unsafe-inline'` for `script-src` and sets `object-src 'none'`.
  - Uploaded files exclude active web types (`.html`, `.htm`, `.svg`, `.js`), and `/documents/{id}/view` sets `X-Content-Type-Options: nosniff` and `Content-Security-Policy: ... sandbox`.
- **Corresponding automated test:**
  - `tests/test_documents.py::test_path_traversal_and_invalid_file_uploads_are_blocked`
  - `tests/test_security.py::test_security_headers_and_health_endpoint`
- **Test result:** **PASSED**.

## 7. Path Traversal
- **Threat description:** Manipulating filenames or storage keys with `../` or `..\` sequences to read or overwrite arbitrary server files.
- **How an attacker could exploit it:** Uploading a file named `../../app/main.py` or `..\..\.env`.
- **Impact:** Arbitrary file read/write or remote code execution.
- **Prevention mechanism:**
  - `sanitize_original_filename` strips directory separators (`/` and `\`) and unsafe characters.
  - Physical disk names use random unguessable keys (`{uuid4().hex}.bin`) inside `PRIVATE_STORAGE_DIR` (validated at startup to sit outside `app/static`).
  - `resolve_storage_path` rejects separators/`..` and verifies `target.is_relative_to(storage_root)`.
- **Corresponding automated test:** `tests/test_documents.py::test_path_traversal_and_invalid_file_uploads_are_blocked`
- **Test result:** **PASSED**.

## 8. Malicious File Upload & Public Exposure
- **Threat description:** Uploading executables, polyglots, oversized payloads, or accessing private files directly via static URLs.
- **How an attacker could exploit it:** Renaming an executable to `.pdf`, uploading huge payloads to exhaust disk space, or requesting `/static/<filename>`.
- **Impact:** DoS, stored XSS, malware distribution, or unauthenticated file reads.
- **Prevention mechanism:**
  - Size cap enforced (`MAX_FILE_SIZE_BYTES`, default 10 MB).
  - Extension allowlist paired with magic-byte / UTF-8 / JSON structural validation (`validate_file_type_and_signature`).
  - Private storage directory is never mounted as static files; `/static/<storage_key>` returns 404.
- **Corresponding automated test:**
  - `tests/test_documents.py::test_private_upload_stores_outside_static_and_hides_storage_key`
  - `tests/test_documents.py::test_path_traversal_and_invalid_file_uploads_are_blocked`
- **Test result:** **PASSED**.

## 9. Permission Escalation (VIEW → DOWNLOAD / Self-Upgrade)
- **Threat description:** A `VIEW`-only recipient downloads the original file or upgrades their own `permission_level` to `DOWNLOAD` or `OWNER`.
- **How an attacker could exploit it:** Directly calling `GET /documents/{id}/download` or `POST /documents/{id}/share` with their own email and `DOWNLOAD`.
- **Impact:** Unauthorized exfiltration of original files and bypass of read-only restrictions.
- **Prevention mechanism:**
  - `authorize_document_access(..., required_action="DOWNLOAD")` explicitly rejects `VIEW` permissions with HTTP 403 and logs `ACCESS_DENIED`.
  - Sharing endpoints require `MANAGE` (`OWNER` or `ADMIN`), and database constraint `ck_perm_no_self_share` prevents self-sharing.
- **Corresponding automated test:** `tests/test_permissions.py::test_g3_view_vs_download_permission_enforcement`
- **Test result:** **PASSED**.

## 10. Revocation Bypass (Stale Cache / Reusable Links)
- **Threat description:** A revoked recipient continues accessing a document via cached authorization state, old URLs, or pre-signed links.
- **How an attacker could exploit it:** Replaying the exact `/view` or `/download` URL immediately after the owner clicks Revoke.
- **Impact:** Continued unauthorized access after explicit revocation (violates G2).
- **Prevention mechanism:**
  - Zero permission caching and zero bearer/pre-signed bypass links.
  - Every request evaluates `DocumentPermission.is_active == True AND revoked_at IS NULL` directly in PostgreSQL.
  - Revocation sets `is_active = False` and `revoked_at = UTC now` inside an atomic transaction alongside `DOCUMENT_REVOKE`.
- **Corresponding automated test:** `tests/test_revocation.py::test_g2_immediate_revocation_takes_effect_on_next_request`
- **Test result:** **PASSED**.

## 11. Audit Log Tampering
- **Threat description:** An attacker or compromised application layer alters, deletes, or reorders audit records to hide unauthorized activity.
- **How an attacker could exploit it:** Calling nonexistent mutation APIs, executing ORM updates/deletes, or modifying rows in SQL.
- **Impact:** Loss of forensic non-repudiation and compliance integrity.
- **Prevention mechanism:**
  - Append-only design: no update/delete audit endpoints exist; SQLAlchemy `before_update` and `before_delete` listeners raise `PermissionError`; PostgreSQL Alembic migration installs `trg_audit_logs_immutable` trigger blocking `UPDATE`/`DELETE`.
  - Each record stores `previous_hash` and `current_hash = SHA-256(canonical_json)` linking sequentially from `GENESIS_HASH`.
  - `verify_audit_chain` checks sequence continuity, `previous_hash` linkage, and digest recomputation.
  - Documents use soft deletion (`is_deleted=True`) while erasing disk bytes so `audit_logs.document_id` foreign keys never cascade or mutate historical rows.
- **Corresponding automated test:**
  - `tests/test_audit.py::test_g5_orm_prevents_application_level_audit_mutation`
  - `tests/test_audit.py::test_g5_tamper_detection_catches_modification_and_deletion`
- **Test result:** **PASSED**.

## 12. Database Compromise (Rogue DBA / Tail Truncation)
- **Threat description:** An attacker with superuser/DBA access to PostgreSQL drops triggers, rewrites the entire `audit_logs` table, or truncates trailing rows.
- **How an attacker could exploit it:** Executing `DISABLE TRIGGER` or `TRUNCATE audit_logs` and recomputing hashes from row 1 with `psql`.
- **Impact:** Complete undetected rewrite of internal audit history if no external anchor exists.
- **Prevention mechanism & Honest Residual Risk:**
  - **Honest limitation:** A hash chain stored solely inside the same mutable database cannot by itself stop a superuser/DBA who controls the database engine and can disable triggers and rewrite every row from genesis.
  - **Mitigation implemented:** `verify_audit_chain` computes an HMAC-SHA256 checkpoint (`AUDIT_HMAC_KEY`, stored outside the database in environment secrets) over `(total_records, head_hash)`. In production, administrators should stream audit records/checkpoints periodically to an external append-only WORM sink (e.g., AWS S3 Object Lock, Google Cloud Storage Bucket Lock, or off-host syslog) and restrict the application DB role to `SELECT, INSERT` on `audit_logs`.
- **Corresponding automated test:** `tests/test_audit.py::test_g5_audit_records_all_events_and_validates_chain`
- **Test result:** **PASSED**.

## 13. Concurrent Access and Revocation / Transaction Failures
- **Threat description:** Race conditions between concurrent revocation and document reads, or partial commits leaving orphaned files/unlogged actions on DB failure.
- **How an attacker could exploit it:** Firing simultaneous `/view` requests while the owner revokes access, or triggering DB errors mid-request to fork the audit hash chain.
- **Impact:** Stale access window, broken hash chains, or unrecorded security actions.
- **Prevention mechanism:**
  - Hash chain appends serialize via `_AUDIT_CHAIN_LOCK` (in-process) and `pg_advisory_xact_lock(735701)` (PostgreSQL cross-worker).
  - Revocations use row locking (`SELECT ... FOR UPDATE` on PostgreSQL).
  - Critical operations commit business mutations and audit logs in a single transaction; failed commits roll back DB state and clean up newly written files.
- **Corresponding automated test:**
  - `tests/test_revocation.py::test_concurrent_revocation_and_access_leaves_valid_audit_chain`
  - `tests/test_audit.py::test_database_transaction_failure_rolls_back_business_state`
- **Test result:** **PASSED**.

---

## Residual Risks Summary
1. **In-memory brute-force limiter:** `LoginRateLimiter` is process-local. Multi-worker deployments should back rate limiting with Redis or an API gateway.
2. **Client-side VIEW capture:** Browser-level screen capture or inspecting rendered pixels cannot be technically prevented on untrusted client devices; `VIEW` enforcement guarantees the original file download endpoint is strictly blocked on the server.
3. **Host/DBA compromise:** Full OS root or PostgreSQL superuser compromise requires external WORM log shipping and disk encryption at rest.
