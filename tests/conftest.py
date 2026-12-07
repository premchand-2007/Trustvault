"""Shared Pytest fixtures for isolated TrustVault security tests."""

import os
from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from app.config import get_settings
from app.database import Base, build_engine, get_db
from app.main import create_app
from app.models.user import User
from app.services.authentication import hash_password, login_rate_limiter


@pytest.fixture()
def test_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    """Configure isolated temporary SQLite DB and private_storage for each test."""
    db_path = tmp_path / "trustvault_test.db"
    storage_dir = tmp_path / "private_storage"
    storage_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_path.as_posix()}")
    monkeypatch.setenv("PRIVATE_STORAGE_DIR", str(storage_dir))
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("SECRET_KEY", "test-secret-key-for-pytest-only-32bytes")
    monkeypatch.setenv("AUDIT_HMAC_KEY", "test-audit-hmac-key-for-pytest-only")
    monkeypatch.setenv("LOGIN_MAX_ATTEMPTS", "5")
    monkeypatch.setenv("LOGIN_WINDOW_MINUTES", "15")

    get_settings.cache_clear()
    login_rate_limiter.clear_all()
    return {"db_path": db_path, "storage_dir": storage_dir}


@pytest.fixture()
def db_session_factory(test_env: dict[str, Path]) -> Generator[sessionmaker[Session], None, None]:
    """Create schema on isolated test database and expose session factory."""
    engine = build_engine(f"sqlite:///{test_env['db_path'].as_posix()}")
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(
        bind=engine, autocommit=False, autoflush=False, expire_on_commit=False
    )
    try:
        yield TestingSessionLocal
    finally:
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture()
def app_instance(db_session_factory: sessionmaker[Session]):
    """Build FastAPI app wired to the isolated test DB session."""
    application = create_app()

    def _override_get_db() -> Generator[Session, None, None]:
        db = db_session_factory()
        try:
            yield db
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    application.dependency_overrides[get_db] = _override_get_db
    return application


@pytest.fixture()
def make_client(app_instance):
    """Factory creating separate cookie-jar TestClients for distinct actors."""
    clients: list[TestClient] = []

    def _create() -> TestClient:
        c = TestClient(app_instance)
        clients.append(c)
        return c

    yield _create
    for c in clients:
        c.close()


@pytest.fixture()
def client(make_client) -> TestClient:
    return make_client()


def register_and_login(
    client: TestClient,
    *,
    username: str,
    email: str,
    password: str = "StrongPass123!",
) -> dict:
    """Helper to register a user and establish an authenticated cookie session."""
    reg = client.post(
        "/auth/register",
        json={
            "username": username,
            "email": email,
            "password": password,
            "confirm_password": password,
        },
    )
    assert reg.status_code == 201, reg.text
    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200, login.text
    data = login.json()
    return {
        "user": data["user"],
        "csrf": data["csrf_token"],
        "headers": {"X-CSRF-Token": data["csrf_token"]},
    }


def create_admin_and_login(
    db_session_factory: sessionmaker[Session],
    client: TestClient,
    *,
    username: str = "sec_admin",
    email: str = "admin@example.com",
    password: str = "AdminStrongPass123!",
) -> dict:
    """Create an ADMIN user directly in DB and log in via /auth/login."""
    with db_session_factory() as db:
        admin = User(
            username=username,
            email=email,
            password_hash=hash_password(password),
            role="ADMIN",
            is_active=True,
        )
        db.add(admin)
        db.commit()

    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200, login.text
    data = login.json()
    return {
        "user": data["user"],
        "csrf": data["csrf_token"],
        "headers": {"X-CSRF-Token": data["csrf_token"]},
    }
