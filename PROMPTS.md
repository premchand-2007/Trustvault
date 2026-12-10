# DocuSafe AI Development Log (`PROMPTS.md`)

This log documents genuine prompts, generated outputs, defects and security risks identified during review, concrete corrections made, verification tests, and actual Git commit references across DocuSafe's development (originally initialized as TrustVault; live deployment: `https://trustvault-1-88wt.onrender.com/`).

---

### Entry 1 — Project Architecture, Soft-Deletion & Audit Foreign Key Integrity
- **Date:** 2026-12-07
- **What I asked the AI/tool to do:** Design DocuSafe's modular FastAPI + PostgreSQL + Alembic schema (`users`, `sessions`, `documents`, `document_permissions`, `audit_logs`) and private storage layout outside static files.
- **What the AI/tool produced:** Initial SQLAlchemy models (`app/models/`) and Alembic migration (`migrations/versions/20261207_0001_initial_schema.py`) linking documents, permissions, sessions, and audit logs.
- **What was incorrect, incomplete, or risky:**
  1. Naming an ORM column attribute `metadata` on `AuditLog` collides with SQLAlchemy's reserved `Base.metadata`.
  2. Hard-deleting a `Document` row with `ON DELETE CASCADE` or `ON DELETE SET NULL` on `audit_logs.document_id` would erase or mutate historical audit rows and break the SHA-256 hash chain.
- **What I changed or did instead:**
  - Mapped the SQLAlchemy Python attribute `event_metadata` to the database column `"metadata"` (`app/models/audit.py`).
  - Implemented soft deletion (`is_deleted=True`, `deleted_at=UTC now`) on `documents` paired with physical file removal (`delete_private_file`) and automatic revocation of active shares in `app/services/document_service.py`, keeping `audit_logs.document_id` FK (`ON DELETE RESTRICT`) intact without mutating audit digests.
- **Relevant test or verification:** `tests/test_documents.py::test_document_deletion_removes_file_and_returns_404_afterward` and `tests/test_audit.py::test_g5_audit_records_all_events_and_validates_chain` (both passed).
- **Actual Git commit link:** https://github.com/premchand-2007/Trustvault/commit/300af96e2e6eddc64748b556e1b5779ddbe8529b

---

### Entry 2 — Audit Trail Integrity, Hash-Chain Concurrency & Tamper Detection (G5)
- **Date:** 2026-12-07
- **What I asked the AI/tool to do:** Implement a complete, append-only, tamper-evident audit trail (`app/services/audit_service.py`) with SHA-256 hash chaining and PostgreSQL immutability enforcement.
- **What the AI/tool produced:** A service that queries the latest `AuditLog` row, computes `SHA-256` over event data plus `previous_hash`, and appends the next entry inside SQLAlchemy sessions.
- **What was incorrect, incomplete, or risky:**
  1. Concurrent requests reading the same `previous_hash` simultaneously could fork or fail unique constraints on `current_hash`.
  2. SQLite returns naive `datetime` objects in tests while PostgreSQL returns timezone-aware UTC `datetime` objects, causing digest mismatches across dialects.
  3. Raising `HTTPException(401/403/404)` immediately after calling `record_audit()` caused FastAPI's `get_db()` dependency to roll back `ACCESS_DENIED` and `LOGIN_FAILURE` records.
  4. Application-only protections could be bypassed by direct SQL mutations unless backed by database triggers and tamper-detection checks.
- **What I changed or did instead:**
  - Serialized chain appends with an in-process lock (`_AUDIT_CHAIN_SEMAPHORE = threading.BoundedSemaphore(1)` released on top-level `after_transaction_end`) combined with PostgreSQL transactional advisory locking (`SELECT pg_advisory_xact_lock(735701)`).
  - Normalized timestamps to UTC ISO-8601 (`%Y-%m-%dT%H:%M:%S.%fZ`) via `_normalize_timestamp()`.
  - Added `record_audit_and_commit()` for security denials (`ACCESS_DENIED`, `LOGIN_FAILURE`) while keeping business state changes atomic with `record_audit()`.
  - Installed SQLAlchemy `before_update`, `before_delete`, and `do_orm_execute` listeners (`app/models/audit.py`) plus the PostgreSQL `trg_audit_logs_immutable` trigger (`migrations/versions/20261207_0001_initial_schema.py`) and HMAC checkpoint helpers (`verify_audit_checkpoint`).
- **Relevant test or verification:** `tests/test_audit.py::test_g5_orm_prevents_application_level_audit_mutation`, `tests/test_audit.py::test_g5_tamper_detection_catches_modification_and_deletion`, `tests/test_audit.py::test_database_transaction_failure_rolls_back_business_state`, `tests/test_revocation.py::test_concurrent_revocation_and_access_leaves_valid_audit_chain`, and `tests/test_postgres_integration.py::test_postgres_audit_trigger_blocks_mutation_and_detects_tampering` (all passed).
- **Actual Git commit link:** https://github.com/premchand-2007/Trustvault/commit/300af96e2e6eddc64748b556e1b5779ddbe8529b

---

### Entry 3 — Content Security Policy Enforcement & Test Email Validation Fix
- **Date:** 2026-12-07
- **What I asked the AI/tool to do:** Add HTTP security headers (`SecurityHeadersMiddleware` in `app/middleware/security.py`), CSRF validation, and run the initial Pytest suite.
- **What the AI/tool produced:** Strict `Content-Security-Policy` headers omitting `'unsafe-inline'` in `script-src`, Bootstrap 5 Jinja2 templates, and an initial admin helper using `admin@trustvault.local`.
- **What was incorrect, incomplete, or risky:**
  1. Any inline `<script>` inside HTML templates or `innerHTML` usage with filenames/usernames would violate CSP or introduce XSS risk.
  2. During initial Pytest execution (`18 passed, 2 failed`), `POST /auth/login` failed with HTTP `422` because `email-validator` rejects special-use `.local` test domains.
- **What I changed or did instead:**
  - Kept all JavaScript in external static modules (`app/static/js/app.js` and `app/static/js/pages.js`), used `textContent` and `createElement` instead of `innerHTML`, and preserved strict CSP (`script-src 'self' https://cdn.jsdelivr.net`; `object-src 'none'`).
  - Updated `create_admin_and_login` (`tests/conftest.py`) and `.env.example` to `admin@example.com`, and added `path_separator = os` to `alembic.ini`.
- **Relevant test or verification:** `tests/test_security.py::test_security_headers_and_health_endpoint` and `tests/test_security.py::test_all_html_pages_render_and_enforce_auth` (`21 passed` in initial suite run).
- **Actual Git commit link:** https://github.com/premchand-2007/Trustvault/commit/300af96e2e6eddc64748b556e1b5779ddbe8529b

---

### Entry 4 — Authorization & Access-Control Security Hardening (G1–G4 + G5 Redaction)
- **Date:** 2026-12-08
- **What I asked the AI/tool to do:** Perform a complete security audit of guarantees G1–G5 (`authorize_document_access`, document sharing/revocation, request schemas, audit visibility, and tail-truncation detection) and fix every verified gap.
- **What the AI/tool produced:** Audit of routes, services, schemas, and tests covering IDOR, permission levels (`VIEW` vs `DOWNLOAD`), owner-only sharing/revocation/deletion, and audit queries.
- **What was incorrect, incomplete, or risky:**
  1. Unauthorized `ACCESS_DENIED` audit serialization could expose confidential filenames of another user's private document if returned inside a user's own `/audit/my-activity` feed or metadata.
  2. Extra fields in JSON request bodies or client attempts to submit `"owner_id"` or `"permission_level": "OWNER"` needed strict rejection via schema validation (`extra="forbid"`), and owners lacked a dedicated `PATCH /documents/{id}/permissions/{permission_id}` flow to modify `VIEW` <-> `DOWNLOAD` without allowing recipients to self-escalate.
  3. Trailing audit deletion (tail truncation) needed explicit detection alongside middle-row deletion and forged row insertion.
- **What I changed or did instead:**
  - Updated `serialize_audit_entries()` (`app/routers/audit.py`) to inspect `viewer_user` ownership/active grants, redact restricted filenames to `"[Restricted Document]"`, and strip `metadata["filename"]` for unauthorized viewers.
  - Enforced `ConfigDict(extra="forbid")` on `RegisterRequest`, `LoginRequest`, `ShareDocumentRequest`, and `PermissionUpdateRequest` (`app/schemas/auth.py`, `app/schemas/sharing.py`).
  - Added `update_permission_level()` (`app/services/sharing_service.py`) gated strictly behind `authorize_document_access(..., required_action="MANAGE")` and CSRF verification.
  - Added regression coverage for filename redaction, self-escalation blocking, request-body tampering, exact-once audit counting, forged inserts, and HMAC tail-truncation checks.
- **Relevant test or verification:** `tests/test_permissions.py::test_g1_denied_audit_does_not_leak_private_filename`, `tests/test_permissions.py::test_g3_owner_can_modify_permission_and_recipient_cannot_escalate`, `tests/test_permissions.py::test_g4_request_body_manipulation_rejected`, and `tests/test_audit.py::test_g5_exact_once_reordering_forged_insert_and_tail_truncation` (all passed).
- **Actual Git commit link:** https://github.com/premchand-2007/Trustvault/commit/f919ca4607f8b18eee22dd744e5f5a69f3c7846d

---

### Entry 5 — Dark-Emerald Responsive UI, Mobile Table Cards & Authenticated Footer Removal
- **Date:** 2026-12-08
- **What I asked the AI/tool to do:** Redesign DocuSafe's authenticated UI (`Dashboard`, `My Documents`, `Shared With Me`, `Upload`, `Manage Sharing`, `Manage Access`, `Audit Logs`, `Profile`, `Admin Dashboard`) in a consistent dark-green/emerald/gold theme, convert mobile tables into cards, remove the footer after login, and fix narrow mobile action buttons/headers.
- **What the AI/tool produced:** Updated `app/static/css/trustvault.css`, `app/static/js/pages.js`, `app/templates/base.html`, and authenticated templates with sticky desktop sidebar, compact `#tvMobileNav` offcanvas drawer, stacked `.tv-table` cards under `<= 768px`, and SVG telemetry bars on the dashboard.
- **What was incorrect, incomplete, or risky:**
  - Initially `.tv-action-bar` inside `.tv-welcome-banner` and `.tv-page-intro` lacked `width: 100%` on mobile (`<= 600px`), causing buttons to shrink to intrinsic text width with empty space on the right, and Bootstrap utility classes `w-md-auto` / `w-sm-auto` were ineffective.
- **What I changed or did instead:**
  - Set `width: 100%` on `.tv-action-bar` and `padding: 16px` on `.tv-content` at `<= 600px`, stacked `.tv-topbar` cleanly into two non-overlapping rows on phones, replaced invalid Bootstrap classes in `manage_access.html` and `profile.html` with `d-grid d-md-flex` / `d-grid d-sm-inline-block`, and removed footer rendering from all authenticated pages.
- **Relevant test or verification:** Headless Chrome CDP checks verified zero horizontal overflow across 15 viewports (`320px` through `1920px`), `tests/test_security.py::test_all_html_pages_render_and_enforce_auth` confirmed no `.tv-footer` renders after login (`30 passed`).
- **Actual Git commit link:** https://github.com/premchand-2007/Trustvault/commit/2b5be100c9c1c5d75315ee8180285695115e312d

---

### Entry 6 — Strict `401` vs `500` Login Error Separation & Safe Stage Diagnostics
- **Date:** 2026-12-09
- **What I asked the AI/tool to do:** Diagnose production login errors on Render, log every authentication stage safely on the server without leaking credentials, and distinguish invalid credentials (`401`) from genuine server failures (`500`).
- **What the AI/tool produced:** `try/except` error handling in `app/routers/auth.py` and `verify_password()` / `authenticate_user()` in `app/services/authentication.py`.
- **What was incorrect, incomplete, or risky:**
  - An initial hardening edit (`888aeb7`) caught the base `Argon2Error` exception in `verify_password()`, which risked converting internal Argon2 runtime/memory errors (`HashingError`) into HTTP `401 Invalid email or password` instead of surfacing them as HTTP `500` with a diagnostic traceback.
- **What I changed or did instead:**
  - Narrowed `verify_password()` to catch only `(VerifyMismatchError, InvalidHashError)` for `False` (`401`), letting internal `HashingError` / `SQLAlchemyError` failures roll back safely, log full server-side tracebacks (zero passwords, tokens, or DB URIs), and return sanitized HTTP `500` responses.
  - Added stage-by-stage logging (`rate_limit`, `user_lookup`, `password_verify`, `session_create`, `audit_commit_ok`) and a Render startup warning if `ENVIRONMENT` is still `"development"`.
- **Relevant test or verification:** `tests/test_auth.py::test_login_validation_malformed_hash_and_db_failure_do_not_leak` (verified `422`, `401`, `200` + `/dashboard`, `500` on `HashingError`, and `500` on sanitized DB error; `32 passed`).
- **Actual Git commit link:** https://github.com/premchand-2007/Trustvault/commit/b2d925dbbab5cfecdeb02ee1c56bf76bd999545d

---

### Entry 7 — Preventing Silent `localhost:5432` Fallback During Render Builds & Alembic Migrations
- **Date:** 2026-12-09
- **What I asked the AI/tool to do:** Investigate why `pip install -r requirements.txt && alembic upgrade head` failed on Render with `connection to server at "127.0.0.1", port 5432 failed` and align Alembic and FastAPI database configuration.
- **What the AI/tool produced:** Inspection of `app/config.py`, `app/database.py`, `migrations/env.py`, and `alembic.ini`.
- **What was incorrect, incomplete, or risky:**
  - Because `Settings.ENVIRONMENT` defaulted to `"development"` and `DATABASE_URL` defaulted to `"postgresql+psycopg://postgres:postgres@localhost:5432/trustvault"`, running `alembic upgrade head` on Render when `ENVIRONMENT` or `DATABASE_URL` was omitted silently fell back to `localhost:5432`. Additionally, `Settings` still checked `.env` even in `production`/`RENDER`.
- **What I changed or did instead:**
  - Updated `get_settings()` in `app/config.py` to skip `.env` (`_env_file=None`) in `production`/`RENDER` and reject missing, SQLite, or `localhost`/`127.0.0.1`/`::1` `DATABASE_URL` values immediately when `RENDER` is set (`ENVIRONMENT != "test"`).
  - Updated `migrations/env.py` to call `get_settings.cache_clear()`, normalize `postgres://` / `postgresql://` / `postgresql+psycopg2://` / `postgresql+psycopg3://` via the exact same `Settings` resolver, log redacted hosts via `redact_database_url()`, and wrap `SQLAlchemyError` with clear diagnostics.
- **Relevant test or verification:** `alembic upgrade head` against local PostgreSQL `trustvault_test` and `tests/test_security.py::test_render_production_hardening_and_redaction` (`32 passed`).
- **Actual Git commit link:** https://github.com/premchand-2007/Trustvault/commit/46f55f172e30d6b09a5fac861fa6881adc6aa8bc
