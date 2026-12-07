# TrustVault AI Development Log (`PROMPTS.md`)

This log documents the real architecture, implementation decisions, defects discovered, and fixes verified during the build of TrustVault.

---

### Entry 1 — Project Architecture & Database Design
- **Date:** 2026-12-07
- **Prompt used:** Designed TrustVault modular layout (`app/models`, `app/schemas`, `app/routers`, `app/services`, `app/middleware`, `migrations`, `tests`, `private_storage`).
- **AI-generated suggestion:** Initial schema with `users`, `sessions`, `documents`, `document_permissions`, and `audit_logs` using foreign keys across tables.
- **Mistake or security weakness discovered:** Naming the ORM attribute `metadata` on `AuditLog` collides with SQLAlchemy's reserved `Base.metadata`. Additionally, hard-deleting a `Document` row with `ON DELETE CASCADE` or `ON DELETE SET NULL` on `audit_logs.document_id` would either erase audit history or mutate historical rows and break the SHA-256 hash chain.
- **How the suggestion was corrected:**
  - Mapped the SQLAlchemy attribute `event_metadata` to database column `"metadata"` in `app/models/audit.py`.
  - Implemented soft deletion (`is_deleted`, `deleted_at`) on `documents` paired with physical file erasure (`delete_private_file`) and automatic revocation of active shares, keeping `audit_logs.document_id` FK (`ON DELETE RESTRICT`) intact without mutating historical audit hashes.
- **How the correction was tested:** Verified via `tests/test_documents.py::test_document_deletion_removes_file_and_returns_404_afterward` and `tests/test_audit.py::test_g5_audit_records_all_events_and_validates_chain` (both passed).

---

### Entry 2 — Hash Chain Concurrency & Cross-Dialect Timestamps
- **Date:** 2026-12-07
- **Prompt used:** Implement `app/services/audit_service.py` with SHA-256 hash chaining and `verify_audit_chain`.
- **AI-generated suggestion:** Read the latest `AuditLog` hash, compute `SHA-256`, and insert the new entry.
- **Mistake or security weakness discovered:**
  1. Concurrent requests reading the same `previous_hash` simultaneously could fork the hash chain.
  2. SQLite returns naive `datetime` objects while PostgreSQL returns timezone-aware UTC `datetime` objects, which would cause `compute_entry_hash` verification mismatches across dialects.
  3. Raising `HTTPException(403)` after calling `record_audit` without committing would cause `get_db()` to roll back `ACCESS_DENIED` and `LOGIN_FAILURE` logs.
- **How the suggestion was corrected:**
  - Serialized chain appends with `_AUDIT_CHAIN_LOCK` (`threading.RLock`) and `pg_advisory_xact_lock(735701)` on PostgreSQL.
  - Added `_normalize_timestamp` normalizing all timestamps to UTC microsecond ISO-8601 (`%Y-%m-%dT%H:%M:%S.%fZ`).
  - Added `record_audit_and_commit` specifically for `ACCESS_DENIED` and `LOGIN_FAILURE` before raising HTTP errors, while keeping state-changing mutations atomic with `record_audit`.
- **How the correction was tested:** Verified via `tests/test_revocation.py::test_concurrent_revocation_and_access_leaves_valid_audit_chain` and `tests/test_audit.py::test_database_transaction_failure_rolls_back_business_state` (both passed).

---

### Entry 3 — Content Security Policy vs. Inline Scripts
- **Date:** 2026-12-07
- **Prompt used:** Build security headers middleware (`app/middleware/security.py`) and Jinja2 frontend pages (`app/templates/`).
- **AI-generated suggestion:** Enforce strict CSP without `'unsafe-inline'` in `script-src`, paired with page controllers.
- **Mistake or security weakness discovered:** Any inline `<script>` inside HTML templates would be blocked by `script-src 'self' https://cdn.jsdelivr.net`, or relaxing CSP to `'unsafe-inline'` would weaken XSS protection.
- **How the suggestion was corrected:** Moved all frontend behavior into external static modules (`app/static/js/app.js` and `app/static/js/pages.js`), kept `'unsafe-inline'` strictly out of `script-src`, and avoided `innerHTML` everywhere in favor of `textContent`.
- **How the correction was tested:** Verified via `tests/test_security.py::test_security_headers_and_health_endpoint` and `tests/test_security.py::test_all_html_pages_render_and_enforce_auth` (both passed).

---

### Entry 4 — Email Validation Rejection on `.local` Test Domain
- **Date:** 2026-12-07
- **Prompt used:** Run full Pytest suite (`pytest -v`) across authentication, documents, permissions, revocation, and audit tests.
- **AI-generated suggestion:** Used `admin@trustvault.local` in `create_admin_and_login` helper in `tests/conftest.py`.
- **Mistake or security weakness discovered:** During the initial Pytest run (`18 passed, 2 failed`), `POST /auth/login` returned HTTP `422 Unprocessable Entity` because `email-validator` rejects special-use `.local` domains.
- **How the suggestion was corrected:** Updated `create_admin_and_login` in `tests/conftest.py` and the example in `.env.example` to `admin@example.com`, and added `path_separator = os` in `alembic.ini` to resolve Alembic's config deprecation warning.
- **How the correction was tested:** Re-ran the full Pytest suite (`python -m pytest -v`) and observed all **21 passed** tests.
