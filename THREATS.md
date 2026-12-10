# DocuSafe Security Threat Model (`THREATS.md`)

This threat model analyzes **DocuSafe – Secure Document Sharing & Management System** (`https://trustvault-1-88wt.onrender.com/`) against all five security guarantees (**G1–G5**) using verified server-side controls, actual source functions, automated test mappings, and explicit residual limitations.

---

## 1. Insecure Direct Object Reference (IDOR)
- **Attacker's objective:** Inspect metadata, view, or download confidential documents owned by another user.
- **Attack method:** Calling `GET /documents/{document_id}`, `GET /documents/{document_id}/view`, or `GET /documents/{document_id}/download` with another user's `document_id`.
- **Actual server-side protection:** Every document endpoint authenticates the caller via `get_current_user` and executes `authorize_document_access()` against PostgreSQL, confirming `document.owner_id == user.id` or an active, non-revoked `DocumentPermission`. Denied attempts write an `ACCESS_DENIED` audit log and return HTTP `403`. In `/audit/my-activity`, `serialize_audit_entries()` masks restricted filenames as `"[Restricted Document]"`.
- **Relevant source file/function:** `app/services/authorization.py` (`authorize_document_access`), `app/routers/documents.py` (`get_document_details`, `view_document`, `download_document`), `app/routers/audit.py` (`serialize_audit_entries`).
- **Test that verifies the protection:** `tests/test_permissions.py::test_g1_no_unauthorised_access_or_idor`, `tests/test_permissions.py::test_g1_denied_audit_does_not_leak_private_filename`.
- **Remaining limitations:** Once an authorized user legitimately reads content, DocuSafe cannot prevent external screenshots or copying outside the server.

## 2. Guessing or Changing Document IDs
- **Attacker's objective:** Discover valid documents by incrementing integers or substituting UUIDs in URLs.
- **Attack method:** Iterating sequential numbers or random UUIDs against `/documents/{document_id}*`.
- **Actual server-side protection:** Document primary keys use random non-sequential `UUIDv4` (`uuid.uuid4`), typed `uuid.UUID` path validation rejects non-UUID strings with `422`, and missing/soft-deleted documents log `ACCESS_DENIED` (`reason="document_not_found"`) and return `404` without confirming whether another user owns an ID.
- **Relevant source file/function:** `app/models/document.py` (`Document.id`), `app/services/authorization.py` (`authorize_document_access`).
- **Test that verifies the protection:** `tests/test_permissions.py::test_g1_no_unauthorised_access_or_idor`, `tests/test_documents.py::test_document_deletion_removes_file_and_returns_404_afterward`.
- **Remaining limitations:** Timing differences between `404` (missing) and `403` (unauthorized) responses can distinguish an invalid UUID from an existing private UUID known to an attacker.

## 3. Unauthorized Direct Document URL Access
- **Attacker's objective:** Read uploaded documents anonymously by opening direct file URLs or document URLs without logging in.
- **Attack method:** Sending unauthenticated `GET /documents/{id}/view`, `GET /documents/{id}/download`, or `GET /static/<filename>` requests.
- **Actual server-side protection:** All `/documents/*` endpoints depend on `get_current_user` / `require_csrf` (returning `401` and logging `ACCESS_DENIED` with `reason="unauthenticated"`). Private files are stored outside `app/static/` under random keys (`{uuid4().hex}.bin`).
- **Relevant source file/function:** `app/middleware/security.py` (`get_current_session_and_user`), `app/main.py` (`create_app` static mount), `app/services/storage_service.py` (`save_private_file`).
- **Test that verifies the protection:** `tests/test_documents.py::test_private_upload_stores_outside_static_and_hides_storage_key`, `tests/test_documents.py::test_oversized_upload_non_uuid_storage_key_and_unauth_audit_logging`.
- **Remaining limitations:** Security depends on keeping `PRIVATE_STORAGE_DIR` outside web-served directories at deployment time (`Settings.private_storage_path` enforces this at startup).

## 4. Unauthorized API Access
- **Attacker's objective:** Call protected REST API endpoints (`/documents/*`, `/audit/*`, `/admin/*`, `/users/search`) without valid session authentication or required role.
- **Attack method:** Direct HTTP requests via `curl`, scripts, or browser tools omitting session cookies or using an ordinary `USER` session against `/admin/*`.
- **Actual server-side protection:** Protected API routes require `get_current_user`, `get_current_session_and_user`, or `require_admin` dependencies, backed by server-side session lookup (`UserSession` hashed with SHA-256) and DB role enforcement (`user.role == "ADMIN"`).
- **Relevant source file/function:** `app/middleware/security.py` (`get_current_session_and_user`, `get_current_user`, `require_admin`).
- **Test that verifies the protection:** `tests/test_auth.py::test_unauthenticated_access_fails_and_logout_invalidates_session`, `tests/test_auth.py::test_admin_endpoints_reject_ordinary_user_and_allow_admin`.
- **Remaining limitations:** API rate limiting only covers `/auth/login`; general API DoS throttling relies on edge/reverse-proxy limits in production.

## 5. Session Theft or Session Misuse
- **Attacker's objective:** Steal, predict, or replay a victim's session token after XSS, DB read leak, logout, or expiration.
- **Attack method:** Accessing `document.cookie` via XSS, sniffing HTTP traffic, or replaying a captured `tv_session` cookie after logout or expiry.
- **Actual server-side protection:** Sessions use 256-bit random tokens (`secrets.token_urlsafe(32)`) stored only as SHA-256 digests (`session_token_hash`), transmitted in `HttpOnly`, `SameSite=Lax`, `Secure=True` (enforced in production) cookies with HSTS on HTTPS. `get_valid_session()` deletes expired rows (`expires_at <= now`), and `logout_session()` deletes the DB session row immediately. Strict CSP omits `'unsafe-inline'` in `script-src` and frontend JS avoids `innerHTML`.
- **Relevant source file/function:** `app/services/authentication.py` (`create_server_session`, `set_auth_cookies`, `get_valid_session`, `logout_session`), `app/middleware/security.py` (`SecurityHeadersMiddleware`).
- **Test that verifies the protection:** `tests/test_auth.py::test_unauthenticated_access_fails_and_logout_invalidates_session`, `tests/test_auth.py::test_expired_session_is_rejected`, `tests/test_security.py::test_security_headers_and_health_endpoint`, `tests/test_security.py::test_render_production_hardening_and_redaction`.
- **Remaining limitations:** An attacker with full device malware or compromised TLS proxy access can hijack an active session cookie until TTL expiry (default 60 minutes) or logout.

## 6. CSRF Attacks
- **Attacker's objective:** Trick an authenticated user's browser into uploading, sharing, updating permissions, revoking, deleting documents, or logging out.
- **Attack method:** Submitting a cross-origin form or `fetch` request while the victim's `tv_session` cookie is present.
- **Actual server-side protection:** Session cookies use `SameSite=Lax`, and every state-changing authenticated endpoint requires `require_csrf`, validating `X-CSRF-Token` against `session_row.csrf_token_hash` via `secrets.compare_digest()`. Missing/invalid tokens log `ACCESS_DENIED` (`reason="csrf_validation_failed"`) and return `403`.
- **Relevant source file/function:** `app/middleware/security.py` (`require_csrf`), `app/static/js/app.js` (`apiFetch`).
- **Test that verifies the protection:** `tests/test_auth.py::test_csrf_protection_blocks_missing_or_invalid_token`, `tests/test_auth.py::test_unauthenticated_access_fails_and_logout_invalidates_session`.
- **Remaining limitations:** CSRF defense relies on modern browser enforcement of `HttpOnly` + same-origin isolation; an XSS vulnerability on the same origin would bypass CSRF guarantees.

## 7. VIEW Users Attempting to Download Documents
- **Attacker's objective:** Download the original file bytes despite holding only `VIEW` permission.
- **Attack method:** Inspecting page source/network traffic and calling `GET /documents/{document_id}/download` directly (even though the UI hides the Download button).
- **Actual server-side protection:** `download_document` invokes `get_document_for_download()` -> `authorize_document_access(..., required_action="DOWNLOAD")`, which verifies `permission.permission_level == "DOWNLOAD"`. A `VIEW` recipient receives HTTP `403` and triggers an `ACCESS_DENIED` (`reason="view_only_cannot_download"`) audit entry. `/documents/{id}/view` returns inline sandboxed headers (`X-Content-Type-Options: nosniff`, `Cache-Control: no-store...`, sandbox CSP).
- **Relevant source file/function:** `app/services/authorization.py` (`authorize_document_access`), `app/services/document_service.py` (`get_document_for_download`), `app/routers/documents.py` (`download_document`, `view_document`).
- **Test that verifies the protection:** `tests/test_permissions.py::test_g3_view_vs_download_permission_enforcement`, `tests/test_postgres_integration.py::test_postgres_end_to_end_security_guarantees_g1_to_g5`.
- **Remaining limitations:** Because `/view` streams inline readable bytes/images/PDFs to the browser so the user can view them, a user with client-side developer tools or screen capture can still copy content displayed on their screen; only the dedicated original download policy is server-enforced.

## 8. DOWNLOAD Permission Enforcement
- **Attacker's objective:** Obtain download privileges without owner approval or retain download capability after a downgrade to `VIEW`.
- **Attack method:** Requesting `/documents/{id}/download` directly or downgrading/manipulating client state after an owner modifies permission via `PATCH`.
- **Actual server-side protection:** `authorize_document_access` queries the live `document_permissions` row on every `/download` call. When an owner switches `DOWNLOAD` -> `VIEW` via `PATCH /documents/{id}/permissions/{permission_id}`, subsequent `/download` calls are immediately denied (`403`), while authorized `DOWNLOAD` calls serve `Content-Disposition: attachment` and log `DOCUMENT_DOWNLOAD`.
- **Relevant source file/function:** `app/services/authorization.py` (`authorize_document_access`), `app/services/sharing_service.py` (`update_permission_level`), `app/routers/documents.py` (`download_document`).
- **Test that verifies the protection:** `tests/test_permissions.py::test_g3_view_vs_download_permission_enforcement`, `tests/test_permissions.py::test_g3_owner_can_modify_permission_and_recipient_cannot_escalate`.
- **Remaining limitations:** Files successfully downloaded while `DOWNLOAD` was active remain on the recipient's local disk after downgrade or revocation.

## 9. Revoked Users Reusing Old Share Links
- **Attacker's objective:** Continue accessing a previously shared document after the owner revokes permission.
- **Attack method:** Replaying bookmarked `/documents/{id}`, `/documents/{id}/view`, or `/documents/{id}/download` URLs immediately after revocation.
- **Actual server-side protection:** DocuSafe issues zero pre-signed or bearer share tokens and maintains zero authorization cache. `revoke_permission()` updates `is_active=False` and `revoked_at=UTC now` inside the same database transaction as `DOCUMENT_REVOKE`. Every future server request re-queries PostgreSQL (`is_active == True AND revoked_at IS NULL`) and immediately returns HTTP `403`.
- **Relevant source file/function:** `app/services/sharing_service.py` (`revoke_permission`), `app/services/authorization.py` (`authorize_document_access`).
- **Test that verifies the protection:** `tests/test_revocation.py::test_g2_immediate_revocation_takes_effect_on_next_request`, `tests/test_postgres_integration.py::test_postgres_end_to_end_security_guarantees_g1_to_g5`.
- **Remaining limitations:** Revocation blocks all subsequent **server-mediated** access; copies already downloaded or saved locally by a recipient prior to revocation cannot be remotely erased.

## 10. Unauthorized Sharing or Revocation
- **Attacker's objective:** Share another user's document with an accomplice, inspect recipients, change permissions, revoke legitimate shares, view audit trails, or delete someone else's document.
- **Attack method:** A shared recipient or unrelated user calling `POST /documents/{id}/share`, `GET /documents/{id}/permissions`, `PATCH/DELETE /documents/{id}/permissions/{perm_id}`, `GET /documents/{id}/audit`, or `DELETE /documents/{id}`.
- **Actual server-side protection:** All management operations call `authorize_document_access(..., required_action="MANAGE")`, which allows **only** `document.owner_id == user.id` or `user.role == "ADMIN"`—never shared `VIEW` or `DOWNLOAD` recipients. Unauthorized attempts log `ACCESS_DENIED` (`reason="owner_only_operation"`) and return HTTP `403`.
- **Relevant source file/function:** `app/services/authorization.py` (`authorize_document_access`), `app/services/sharing_service.py`, `app/services/document_service.py` (`delete_document`), `app/routers/sharing.py`, `app/routers/audit.py`.
- **Test that verifies the protection:** `tests/test_permissions.py::test_g4_owner_only_operations_blocked_for_shared_recipient`.
- **Remaining limitations:** An `ADMIN` account has deliberate management/audit visibility as defined by the system role model; compromise of an `ADMIN` credential affects administrative oversight.

## 11. User Tampering with Owner IDs, Document IDs or Request Bodies
- **Attacker's objective:** Overwrite ownership, inject `role="ADMIN"`, or self-grant `OWNER` permission via manipulated JSON payloads.
- **Attack method:** Sending extra JSON fields such as `{"role": "ADMIN"}` during `/auth/register`, `{"owner_id": "<victim-uuid>"}` or `{"permission_level": "OWNER"}` during `/share`, or passing mismatched `{document_id}` / `{permission_id}` pairs in URLs.
- **Actual server-side protection:** All Pydantic request schemas (`RegisterRequest`, `LoginRequest`, `ShareDocumentRequest`, `PermissionUpdateRequest`) set `model_config = ConfigDict(extra="forbid")` and `Literal["VIEW", "DOWNLOAD"]` enums (returning `422`), `actor` and `owner_id` come solely from the server-side session and DB `Document` row, `DocumentPermission` enforces `ck_perm_no_self_share`, and `revoke_permission` / `update_permission_level` filter both `permission_id` AND `document_id`.
- **Relevant source file/function:** `app/schemas/auth.py`, `app/schemas/sharing.py`, `app/models/permission.py`, `app/services/sharing_service.py`.
- **Test that verifies the protection:** `tests/test_permissions.py::test_g4_request_body_manipulation_rejected`, `tests/test_permissions.py::test_g3_owner_can_modify_permission_and_recipient_cannot_escalate`.
- **Remaining limitations:** None known at schema/API binding level; relies on PostgreSQL constraints and strict Pydantic validation remaining enabled.

## 12. Private Storage Directory Exposure & Path Traversal
- **Attacker's objective:** Escape `PRIVATE_STORAGE_DIR` to read `.env`/source files, serve uploaded files directly through `/static`, or upload active XSS payloads (`.html`, `.svg`).
- **Attack method:** Uploading filenames like `../../etc/passwd.txt` or `.html`/`.svg`/disguised executables, calling `resolve_storage_path("../outside.bin")`, or requesting `/static/<storage_key>`.
- **Actual server-side protection:** `Settings.private_storage_path` raises `ValueError` if `PRIVATE_STORAGE_DIR` lies inside `app/static`. `sanitize_original_filename()` strips path separators and unsafe characters, `validate_file_type_and_signature()` enforces an allowlist + magic-byte / UTF-8 / JSON checks + `MAX_FILE_SIZE_BYTES`, `save_private_file()` writes to `{uuid4().hex}.bin`, `resolve_storage_path()` enforces regex + `is_relative_to(storage_root)`, and `DocumentResponse` omits `storage_key`.
- **Relevant source file/function:** `app/config.py` (`Settings.private_storage_path`), `app/services/storage_service.py` (`sanitize_original_filename`, `validate_file_type_and_signature`, `resolve_storage_path`, `save_private_file`), `app/schemas/document.py` (`DocumentResponse`).
- **Test that verifies the protection:** `tests/test_documents.py::test_private_upload_stores_outside_static_and_hides_storage_key`, `tests/test_documents.py::test_path_traversal_and_invalid_file_uploads_are_blocked`, `tests/test_documents.py::test_oversized_upload_non_uuid_storage_key_and_unauth_audit_logging`.
- **Remaining limitations:** On ephemeral container filesystems (e.g., Render Free tier without a Persistent Disk), local files under `./private_storage` do not survive container redeploys/restarts unless backed by a Render Disk or private object storage.

## 13. Audit-Log Modification, Deletion, Insertion or Reordering
- **Attacker's objective:** Edit, erase, reorder, truncate, or forge rows in `audit_logs` to conceal malicious access or document deletion.
- **Attack method:** Issuing ORM `update`/`delete` calls, SQL `UPDATE`/`DELETE` statements, forged `INSERT` rows, sequence reordering, or trailing row deletion.
- **Actual server-side protection:** No API endpoints allow updating or deleting audit logs. SQLAlchemy listeners (`before_update`, `before_delete`, `do_orm_execute`) block ORM mutations with `PermissionError`. PostgreSQL migration installs `trg_audit_logs_immutable` blocking SQL `UPDATE` and `DELETE`. Each row binds `previous_hash` + UTC timestamp + canonical metadata via SHA-256 (`current_hash`). `verify_audit_chain()` checks `1..N` ID continuity (catching deletions/reorderings), `previous_hash` links, and hash recomputation; `verify_audit_checkpoint()` validates an HMAC-SHA256 checkpoint (`AUDIT_HMAC_KEY`) to detect tail truncation. Documents soft-delete so `audit_logs.document_id` (`ON DELETE RESTRICT`) never mutates history.
- **Relevant source file/function:** `app/models/audit.py` (`AuditLog` listeners), `app/services/audit_service.py` (`record_audit`, `verify_audit_chain`, `verify_audit_checkpoint`), `migrations/versions/20261207_0001_initial_schema.py` (`trg_audit_logs_immutable`).
- **Test that verifies the protection:** `tests/test_audit.py::test_g5_orm_prevents_application_level_audit_mutation`, `tests/test_audit.py::test_g5_tamper_detection_catches_modification_and_deletion`, `tests/test_audit.py::test_g5_exact_once_reordering_forged_insert_and_tail_truncation`, `tests/test_postgres_integration.py::test_postgres_audit_trigger_blocks_mutation_and_detects_tampering`.
- **Remaining limitations:** **An internal hash chain alone cannot defeat a compromised privileged database administrator/superuser** who disables triggers, truncates `audit_logs`, and recomputes the entire chain from genesis. External anchoring of `checkpoint_hmac` or streaming audit events to external WORM storage is required to detect full-database rewrites.

## 14. Concurrent Requests and Race Conditions During Revocation
- **Attacker's objective:** Access a document during a revocation race window, create duplicate active shares, or fork/corrupt the audit hash chain under concurrent load.
- **Attack method:** Firing simultaneous `/view` requests while the owner calls `DELETE /permissions/{perm_id}`, racing duplicate shares/registrations, or causing DB transaction failures mid-operation.
- **Actual server-side protection:** `authorize_document_access` and `revoke_permission` use `SELECT ... FOR UPDATE` row locking on PostgreSQL. Partial unique index `uq_active_document_recipient` prevents duplicate active grants (handling `IntegrityError` cleanly as `409`). Hash-chain writes serialize under `_AUDIT_CHAIN_SEMAPHORE` + PostgreSQL `pg_advisory_xact_lock(735701)`. Upload/share rollbacks revert DB state and delete orphaned files (`delete_private_file`).
- **Relevant source file/function:** `app/services/authorization.py`, `app/services/sharing_service.py`, `app/services/document_service.py`, `app/services/audit_service.py`.
- **Test that verifies the protection:** `tests/test_revocation.py::test_concurrent_revocation_and_access_leaves_valid_audit_chain`, `tests/test_audit.py::test_database_transaction_failure_rolls_back_business_state`, `tests/test_postgres_integration.py::test_postgres_end_to_end_security_guarantees_g1_to_g5`, `tests/test_postgres_integration.py::test_postgres_transaction_rollback_on_audit_failure`.
- **Remaining limitations:** SQLite in isolated `ENVIRONMENT=test` runs does not implement `SELECT ... FOR UPDATE` or `pg_advisory_xact_lock`, though PostgreSQL integration tests exercise full row/advisory locking directly.

## 15. Authentication Bypass and Privilege Escalation
- **Attacker's objective:** Bypass Argon2id login checks, brute-force weak credentials, exploit malformed hashes/exceptions, or escalate an ordinary user to `ADMIN`.
- **Attack method:** Brute-forcing passwords, submitting malformed email/body payloads or `role="ADMIN"` on registration, exploiting non-Argon2/corrupted DB entries or error messages, or invoking `/admin/*`.
- **Actual server-side protection:** `RegisterRequest` enforces strong passwords (10+ chars, upper/lower/digit) and `extra="forbid"`, always assigning `role="USER"`. Passwords use Argon2id (`memory_cost=65536`, `time_cost=2`, `parallelism=2`). `LoginRateLimiter` blocks after 5 failed attempts in 15 minutes (`429` + `Retry-After`). `verify_password()` catches only `(VerifyMismatchError, InvalidHashError)` (`401`) without masking internal `HashingError` (`500`). Production errors return sanitized responses without tracebacks or DB credentials (`redact_database_url()`), and `require_admin` blocks non-admins (`403` + `ACCESS_DENIED`).
- **Relevant source file/function:** `app/services/authentication.py` (`LoginRateLimiter`, `register_user`, `authenticate_user`, `verify_password`), `app/middleware/security.py` (`require_admin`), `app/main.py` (`unhandled_exception_handler`).
- **Test that verifies the protection:** `tests/test_auth.py::test_register_hashes_password_with_argon2id_and_rejects_duplicates`, `tests/test_auth.py::test_brute_force_login_protection_locks_after_max_attempts`, `tests/test_auth.py::test_admin_endpoints_reject_ordinary_user_and_allow_admin`, `tests/test_auth.py::test_login_validation_malformed_hash_and_db_failure_do_not_leak`, `tests/test_permissions.py::test_g4_request_body_manipulation_rejected`.
- **Remaining limitations:** `LoginRateLimiter` tracks failures per worker memory; horizontal scaling across multiple workers/dynos should back login throttling with Redis or an external WAF/gateway.
