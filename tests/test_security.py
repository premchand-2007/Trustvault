"""Security headers, health endpoint, PostgreSQL enforcement, and Alembic migration tests."""

from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from pydantic import ValidationError

from app.config import Settings, get_settings
from app.database import build_engine, redact_database_url, verify_database_connection
from tests.conftest import register_and_login


def test_security_headers_and_health_endpoint(make_client):
    assert Settings(_env_file=None, ENVIRONMENT="test", DATABASE_URL="sqlite:///test.db").APP_NAME == "DocuSafe"
    c = make_client()
    health = c.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["service"] == get_settings().APP_NAME
    assert health.json()["database"] == "sqlite"
    assert health.headers["x-content-type-options"] == "nosniff"
    assert health.headers["x-frame-options"] == "DENY"
    assert "content-security-policy" in health.headers

    auth = register_and_login(c, username="alice", email="alice@example.com")
    up = c.post(
        "/documents/upload",
        headers=auth["headers"],
        files={"file": ("safe.txt", b"Hello", "text/plain")},
    )
    doc_id = up.json()["id"]

    view = c.get(f"/documents/{doc_id}/view")
    assert view.status_code == 200
    assert "no-store" in view.headers["cache-control"]
    assert "sandbox" in view.headers["content-security-policy"]
    assert view.headers["x-content-type-options"] == "nosniff"


def test_alembic_migrations_upgrade_and_downgrade(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "alembic_test.db"
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file.as_posix()}")
    get_settings.cache_clear()

    alembic_cfg = Config(str(Path(__file__).resolve().parent.parent / "alembic.ini"))
    command.upgrade(alembic_cfg, "head")
    command.downgrade(alembic_cfg, "base")
    command.upgrade(alembic_cfg, "head")


def test_production_and_development_refuse_sqlite_and_require_postgres(monkeypatch):
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            ENVIRONMENT="production",
            DATABASE_URL="sqlite:///./prod.db",
            SECRET_KEY="strong-prod-secret-key-not-default",
            AUDIT_HMAC_KEY="strong-prod-hmac-key-not-default",
        )

    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            ENVIRONMENT="development",
            DATABASE_URL="sqlite:///./dev.db",
        )

    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            ENVIRONMENT="production",
            DATABASE_URL="postgresql+psycopg://postgres:pass@localhost:5432/trustvault",
            SECRET_KEY="dev-insecure-change-me-in-production-trustvault-key",
            AUDIT_HMAC_KEY="strong-prod-hmac-key-not-default",
        )

    prod_settings = Settings(
        _env_file=None,
        ENVIRONMENT="production",
        DATABASE_URL="postgres://user:pass@db.example.com:5432/trustvault",
        SECRET_KEY="strong-prod-secret-key-not-default",
        AUDIT_HMAC_KEY="strong-prod-hmac-key-not-default",
    )
    assert prod_settings.DATABASE_URL == "postgresql+psycopg://user:pass@db.example.com:5432/trustvault"

    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@localhost:5432/trustvault")
    monkeypatch.setenv("SECRET_KEY", "strong-prod-secret-key-not-default")
    monkeypatch.setenv("AUDIT_HMAC_KEY", "strong-prod-hmac-key-not-default")
    get_settings.cache_clear()
    pg_engine = build_engine()
    assert pg_engine.dialect.name == "postgresql"
    assert pg_engine.driver == "psycopg"
    pg_engine.dispose()


def test_all_html_pages_render_and_enforce_auth(make_client):
    c = make_client()
    for public_path in ("/", "/login", "/register"):
        r = c.get(public_path)
        assert r.status_code == 200
        assert 'class="tv-logo-text">Docu<span class="tv-logo-accent">Safe</span>' in r.text
        assert "TrustVault" not in r.text
        assert "TRUSTVAULT" not in r.text
        assert 'class="tv-footer"' in r.text

    protected_paths = (
        "/dashboard",
        "/my-documents",
        "/upload",
        "/shared-with-me",
        "/share",
        "/manage-access",
        "/audit-logs",
        "/profile",
        "/admin-dashboard",
    )
    for path in protected_paths:
        r = c.get(path, follow_redirects=False)
        assert r.status_code == 302
        assert r.headers["location"] == "/login"

    register_and_login(c, username="ui_user", email="ui_user@example.com")
    for path in protected_paths[:-1]:
        r = c.get(path)
        assert r.status_code == 200
        assert 'class="tv-logo-text">Docu<span class="tv-logo-accent">Safe</span>' in r.text
        assert "TrustVault" not in r.text
        assert "TRUSTVAULT" not in r.text
        assert 'class="tv-footer"' not in r.text

    assert c.get("/admin-dashboard").status_code == 403


def test_render_production_hardening_and_redaction(make_client, monkeypatch):
    # Production must refuse default localhost DATABASE_URL when DATABASE_URL is omitted.
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("COOKIE_SECURE", raising=False)
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            ENVIRONMENT="production",
            SECRET_KEY="strong-prod-secret-key-not-default",
            AUDIT_HMAC_KEY="strong-prod-hmac-key-not-default",
        )

    # Production auto-enables COOKIE_SECURE and forces DEBUG=False.
    prod = Settings(
        _env_file=None,
        ENVIRONMENT="production",
        DEBUG=True,
        DATABASE_URL="postgres://trustvault_user:TopSecretPass!@dpg-123-a:5432/trustvault_db",
        SECRET_KEY="strong-prod-secret-key-not-default",
        AUDIT_HMAC_KEY="strong-prod-hmac-key-not-default",
    )
    assert prod.COOKIE_SECURE is True
    assert prod.DEBUG is False
    assert redact_database_url(prod.DATABASE_URL) == "postgresql+psycopg://***@dpg-123-a:5432/trustvault_db"
    assert "TopSecretPass!" not in redact_database_url(prod.DATABASE_URL)

    # Bad DB engine raises redacted RuntimeError without exposing password.
    bad_engine = build_engine("postgresql+psycopg://baduser:VerySecretPW@127.0.0.1:1/nonexistent?connect_timeout=2")
    with pytest.raises(RuntimeError) as exc_info:
        verify_database_connection(bad_engine)
    assert "VerySecretPW" not in str(exc_info.value)
    bad_engine.dispose()

    # Reverse proxy HTTPS header triggers HSTS.
    c = make_client()
    r = c.get("/health", headers={"X-Forwarded-Proto": "https"})
    assert r.status_code == 200
    assert "strict-transport-security" in r.headers

    # Render mode forbids missing DATABASE_URL and localhost/127.0.0.1 DATABASE_URL.
    monkeypatch.setenv("RENDER", "true")
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    get_settings.cache_clear()
    with pytest.raises(ValidationError):
        get_settings()

    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@localhost:5432/trustvault")
    get_settings.cache_clear()
    with pytest.raises(ValidationError):
        get_settings()

    monkeypatch.setenv("DATABASE_URL", "postgres://user:pass@dpg-internal-a:5432/trustvault")
    get_settings.cache_clear()
    assert get_settings().DATABASE_URL == "postgresql+psycopg://user:pass@dpg-internal-a:5432/trustvault"
    monkeypatch.delenv("RENDER", raising=False)
    get_settings.cache_clear()
