# DocuSafe – Secure Document Sharing & Management System

**Your Documents. Your Control. Your Security.**

DocuSafe is a full-stack, security-first document sharing and management platform built with **FastAPI**, **PostgreSQL**, **SQLAlchemy**, **Alembic**, **Argon2id**, and **Bootstrap 5**. Every file operation is protected by server-side authentication, session-bound CSRF validation, database-backed authorization, private storage isolation, and an append-only SHA-256 hash-chained audit trail.

## Live Demo

- **Production Application (Render):** [https://trustvault-1-88wt.onrender.com/](https://trustvault-1-88wt.onrender.com/)
- **Health Check:** [https://trustvault-1-88wt.onrender.com/health](https://trustvault-1-88wt.onrender.com/health)
- **API Documentation (Swagger):** [https://trustvault-1-88wt.onrender.com/docs](https://trustvault-1-88wt.onrender.com/docs)
- **GitHub Repository:** [https://github.com/premchand-2007/Trustvault](https://github.com/premchand-2007/Trustvault)

---

## Core Features

- **Zero-Trust Document Storage:** Uploaded files pass extension allowlist, size limit, filename sanitization, and magic-signature checks, then persist outside public static roots under unguessable UUID `.bin` keys.
- **Controlled Recipient Sharing:** Files remain private by default. Document owners search registered recipients by email and grant per-user `VIEW` or `DOWNLOAD` permissions.
- **Strict Permission Separation:** `VIEW` recipients read inside a sandboxed inline viewer while server routes reject direct downloads (`HTTP 403`). `DOWNLOAD` recipients may both preview and download originals.
- **Immediate Revocation:** Revoking access updates PostgreSQL immediately with row locking and zero permission caching, blocking the recipient's very next server request.
- **Tamper-Evident Audit Trail:** Security-sensitive actions and denied access attempts append atomically to a SHA-256 hash chain guarded by SQLAlchemy listeners, PostgreSQL triggers, and HMAC checkpoints.
- **Responsive Emerald Security UI:** Consistent dark-emerald interface across desktop sidebars and mobile navigation drawers with client-side XSS-safe DOM rendering.

---

## Technology Stack

- **Backend:** Python, FastAPI, Uvicorn, Pydantic v2, Jinja2
- **Database & Migrations:** PostgreSQL 16, SQLAlchemy 2, Alembic, Psycopg 3
- **Security:** Argon2id password hashing (`argon2-cffi`), SHA-256 server-side session tokens (`HttpOnly`, `SameSite=Lax`, production `Secure`), session-bound CSRF tokens, strict CSP headers
- **Frontend:** HTML5, Bootstrap 5.3, Lucide Icons, custom responsive CSS & vanilla JavaScript
- **Testing:** Pytest (`32` automated security, integration, and deployment tests)

---

## Security Architecture (G1–G5)

| Guarantee | Implementation Summary |
|---|---|
| **G1 – No unauthorised access** | Every document endpoint calls `authorize_document_access` on the backend. Files live in `private_storage/` under random UUID `.bin` keys outside `app/static/` and are never exposed via public URLs. |
| **G2 – Immediate revocation** | Revoking a share updates `document_permissions` (`is_active = false`, `revoked_at = UTC`) in PostgreSQL immediately. Zero permission caching or reusable bearer links exist; every request re-queries the database. |
| **G3 – Permission enforcement** | `VIEW` users can open inline previews (`/documents/{id}/view` with `nosniff` + sandbox CSP), while `GET /documents/{id}/download` strictly rejects `VIEW`-only users with HTTP 403 and logs `ACCESS_DENIED`. |
| **G4 – Owner-only operations** | Sharing, listing permissions, revoking, viewing document audit history, and deleting documents require `document.owner_id == current_user.id` (or `ADMIN`), verified from the server-side session—never from client-supplied IDs. |
| **G5 – Tamper-evident audit trail** | Security events (`USER_REGISTER`, `LOGIN_SUCCESS`, `LOGIN_FAILURE`, `LOGOUT`, `DOCUMENT_UPLOAD`, `DOCUMENT_VIEW`, `DOCUMENT_DOWNLOAD`, `DOCUMENT_SHARE`, `DOCUMENT_REVOKE`, `DOCUMENT_DELETE`, `ACCESS_DENIED`) are appended atomically with SHA-256 hash chaining (`previous_hash` -> `current_hash`), protected by SQLAlchemy ORM listeners and PostgreSQL triggers, and verified via `/admin/audit/verify`. |

---

## Project Structure

```text
trustvault/
├── app/
│   ├── main.py                  # FastAPI app factory, /health, static mount
│   ├── config.py                # Environment settings & storage path guard
│   ├── database.py              # SQLAlchemy engine & transactional get_db
│   ├── models/                  # users, sessions, documents, document_permissions, audit_logs
│   ├── schemas/                 # Pydantic v2 request/response validation
│   ├── routers/                 # auth, documents, sharing, audit, admin, HTML pages
│   ├── services/                # authentication, authorization, storage, sharing, audit
│   ├── middleware/              # SecurityHeadersMiddleware, CSRF & RBAC dependencies
│   ├── templates/               # Bootstrap 5 HTML5 pages, partial footer & base layout
│   └── static/                  # Public CSS, XSS-safe JS & SVG/WebP UI assets (zero private files)
├── migrations/                  # Alembic migrations (+ PostgreSQL immutability trigger)
├── tests/                       # 32 Pytest security, PostgreSQL & deployment tests (G1–G5)
├── private_storage/             # Private document bytes outside web root
├── scripts/create_admin.py      # Safe CLI bootstrap for initial ADMIN user
├── THREATS.md                   # Threat model, test mapping & residual risks
├── PROMPTS.md                   # AI engineering & defect resolution log
├── render.yaml                  # Render Blueprint (Web Service + PostgreSQL + Disk)
├── Procfile                     # Process start & release migration commands
├── requirements.txt             # Pinned Python dependencies
└── .env.example                 # Environment variable template
```

---

## Installation & Run Instructions (PostgreSQL + Virtual Environment)

### 1. Create Virtual Environment & Install Dependencies
```powershell
cd trustvault
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
```

### 2. Configure Environment Variables
Copy `.env.example` to `.env` and set strong secrets and your PostgreSQL connection string:
```powershell
Copy-Item .env.example .env
```
Generate random keys:
```powershell
.\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))"
```

### 3. Safe PostgreSQL Migration Procedure
DocuSafe enforces PostgreSQL in both `development` and `production` (`SQLite` is restricted to `ENVIRONMENT=test`).

1. Ensure PostgreSQL is running and create the target database (default configured DB name: `trustvault`).
2. Set `DATABASE_URL` in `.env` (for example `postgresql+psycopg://postgres:YOUR_PASSWORD@localhost:5432/trustvault`).
3. Verify Alembic resolves `PostgresqlImpl` and inspect the SQL before applying:
   ```powershell
   .\.venv\Scripts\alembic.exe upgrade head --sql
   ```
4. Back up an existing database before upgrading (`pg_dump` in PostgreSQL):
   ```powershell
   pg_dump -Fc -f docusafe_pre_migration.dump "$env:DATABASE_URL"
   ```
5. Apply migrations online inside a transaction:
   ```powershell
   .\.venv\Scripts\alembic.exe upgrade head
   ```
6. Verify current migration head and live connectivity:
   ```powershell
   .\.venv\Scripts\alembic.exe current
   .\.venv\Scripts\python.exe -c "from app.database import verify_database_connection; print(verify_database_connection())"
   ```

### 4. (Optional) Bootstrap an Administrator Account
```powershell
$env:ADMIN_EMAIL="admin@company.com"
$env:ADMIN_PASSWORD="StrongAdminPassword123!"
.\.venv\Scripts\python.exe scripts\create_admin.py
```

### 5. Start the Application
```powershell
.\.venv\Scripts\uvicorn.exe app.main:app --reload --host 127.0.0.1 --port 8000
```
Open:
- Web UI: `http://127.0.0.1:8000`
- Swagger API Docs: `http://127.0.0.1:8000/docs`
- Health Check: `http://127.0.0.1:8000/health`

---

## Running Automated Security Tests

The Pytest suite tests G1–G5, CSRF, brute-force protection, expired sessions, path traversal, malicious uploads, concurrent revocation, transaction rollbacks, Alembic migrations, PostgreSQL 16 integration (`trustvault_test`), Render production configuration guards, and all HTML routes:

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

---

## Deployment Guide (Render)

Live production URL: **[https://trustvault-1-88wt.onrender.com/](https://trustvault-1-88wt.onrender.com/)**

1. Push this repository to GitHub (keep the repository **private** until the submission deadline, then switch to public as required).
2. In Render, provision a managed **PostgreSQL** database and connect a Web Service (or Blueprint via `render.yaml`) using:
   - **Build Command:** `pip install -r requirements.txt && alembic upgrade head`
   - **Start Command:** `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
   - **Health Check Path:** `/health`
3. Configure these **Environment Variables** in Render (available at both Build and Runtime):
   - `APP_NAME=DocuSafe`
   - `ENVIRONMENT=production`
   - `DATABASE_URL` = your Render PostgreSQL **Internal Database URL**
   - `SECRET_KEY` = random 64+ char secret
   - `AUDIT_HMAC_KEY` = separate random 64+ char secret
   - `COOKIE_SECURE=true`
   - `COOKIE_SAMESITE=lax`
   - `DEBUG=false`
   - `PRIVATE_STORAGE_DIR=/var/data/trustvault_private` *(with a Render Persistent Disk mounted at `/var/data/trustvault_private`)* or `./private_storage` *(if running on a plan without a persistent disk)*.
4. Verify `GET https://trustvault-1-88wt.onrender.com/health` returns `{"status":"ok","service":"DocuSafe","database":"postgresql"}`.
5. To bootstrap an initial `ADMIN` account without relying on Render Shell, run `python scripts/create_admin.py` once locally against the PostgreSQL External Database URL with `ADMIN_EMAIL` and `ADMIN_PASSWORD` set in your local environment.
