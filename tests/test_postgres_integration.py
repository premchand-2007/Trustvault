"""Real PostgreSQL 16 integration tests running against the isolated trustvault_test database."""

import os
import threading
from collections.abc import Generator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, sessionmaker

from app.config import get_settings
from app.database import build_engine, get_db
from app.main import create_app
from app.models.document import Document
from app.services.audit_service import verify_audit_chain, verify_audit_checkpoint
from app.services.authentication import login_rate_limiter
from tests.conftest import register_and_login

TEST_POSTGRES_URL = os.environ.get(
    "TEST_POSTGRES_URL",
    "postgresql+psycopg://postgres:postgres@localhost:5432/trustvault_test",
)


@pytest.fixture()
def pg_db_factory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Generator[tuple[sessionmaker[Session], Path], None, None]:
    """Run Alembic migrations cleanly on the separate trustvault_test PostgreSQL database."""
    assert TEST_POSTGRES_URL.endswith("/trustvault_test"), (
        "PostgreSQL integration tests must target trustvault_test, never production/dev DB."
    )
    storage_dir = tmp_path / "pg_private_storage"
    storage_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("DATABASE_URL", TEST_POSTGRES_URL)
    monkeypatch.setenv("PRIVATE_STORAGE_DIR", str(storage_dir))
    monkeypatch.setenv("COOKIE_SECURE", "false")
    monkeypatch.setenv("SECRET_KEY", "pg-test-secret-key-at-least-32-bytes")
    monkeypatch.setenv("AUDIT_HMAC_KEY", "pg-test-hmac-key-at-least-32-bytes")

    get_settings.cache_clear()
    login_rate_limiter.clear_all()

    alembic_cfg = Config(str(Path(__file__).resolve().parent.parent / "alembic.ini"))
    command.downgrade(alembic_cfg, "base")
    command.upgrade(alembic_cfg, "head")

    pg_engine = build_engine(TEST_POSTGRES_URL)
    PgSessionLocal = sessionmaker(
        bind=pg_engine, autocommit=False, autoflush=False, expire_on_commit=False
    )
    try:
        yield PgSessionLocal, storage_dir
    finally:
        pg_engine.dispose()
        command.downgrade(alembic_cfg, "base")


@pytest.fixture()
def pg_client_factory(pg_db_factory):
    PgSessionLocal, _ = pg_db_factory
    application = create_app()

    def _override_get_db() -> Generator[Session, None, None]:
        db = PgSessionLocal()
        try:
            yield db
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    application.dependency_overrides[get_db] = _override_get_db
    clients: list[TestClient] = []

    def _make() -> TestClient:
        c = TestClient(application)
        clients.append(c)
        return c

    yield _make
    for c in clients:
        c.close()


def test_postgres_end_to_end_security_guarantees_g1_to_g5(pg_client_factory, pg_db_factory):
    PgSessionLocal, _ = pg_db_factory
    alice_c = pg_client_factory()
    bob_c = pg_client_factory()

    assert alice_c.get("/health").json()["database"] == "postgresql"

    alice = register_and_login(alice_c, username="pg_alice", email="pg_alice@example.com")
    bob = register_and_login(bob_c, username="pg_bob", email="pg_bob@example.com")

    # Upload private document
    up = alice_c.post(
        "/documents/upload",
        headers=alice["headers"],
        files={"file": ("pg_secret.txt", b"PostgreSQL Confidential Data", "text/plain")},
    )
    assert up.status_code == 201
    doc_id = up.json()["id"]

    # G1: Unauthorised access denied
    assert bob_c.get(f"/documents/{doc_id}/view").status_code == 403
    assert bob_c.get(f"/documents/{doc_id}/download").status_code == 403

    # G3: Share VIEW -> view works, download blocked
    share = alice_c.post(
        f"/documents/{doc_id}/share",
        headers=alice["headers"],
        json={"recipient_email": "pg_bob@example.com", "permission_level": "VIEW"},
    )
    assert share.status_code == 201
    perm_id = share.json()["id"]
    assert bob_c.get(f"/documents/{doc_id}/view").status_code == 200
    assert bob_c.get(f"/documents/{doc_id}/download").status_code == 403

    # G4: Non-owner cannot share, modify, revoke, or delete
    assert (
        bob_c.patch(
            f"/documents/{doc_id}/permissions/{perm_id}",
            headers=bob["headers"],
            json={"permission_level": "DOWNLOAD"},
        ).status_code
        == 403
    )
    assert (
        bob_c.delete(f"/documents/{doc_id}/permissions/{perm_id}", headers=bob["headers"]).status_code
        == 403
    )
    assert bob_c.delete(f"/documents/{doc_id}", headers=bob["headers"]).status_code == 403

    # G3: Owner upgrades VIEW -> DOWNLOAD on PostgreSQL, download succeeds
    assert (
        alice_c.patch(
            f"/documents/{doc_id}/permissions/{perm_id}",
            headers=alice["headers"],
            json={"permission_level": "DOWNLOAD"},
        ).status_code
        == 200
    )
    assert bob_c.get(f"/documents/{doc_id}/download").status_code == 200

    # G2 + Concurrency: concurrent access + revocation under pg_advisory_xact_lock & FOR UPDATE
    barrier = threading.Barrier(2)
    statuses: list[int] = []

    def reader():
        barrier.wait()
        for _ in range(6):
            statuses.append(bob_c.get(f"/documents/{doc_id}/view").status_code)

    def revoker():
        barrier.wait()
        r = alice_c.delete(
            f"/documents/{doc_id}/permissions/{perm_id}", headers=alice["headers"]
        )
        assert r.status_code == 200

    t1 = threading.Thread(target=reader)
    t2 = threading.Thread(target=revoker)
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    assert all(s in (200, 403) for s in statuses)
    assert bob_c.get(f"/documents/{doc_id}/view").status_code == 403

    # G5: Hash chain & checkpoint validate cleanly on PostgreSQL
    with PgSessionLocal() as db:
        report = verify_audit_chain(db)
        assert report["valid"] is True
        assert verify_audit_checkpoint(
            db,
            expected_total=report["total_records"],
            expected_head_hash=report["head_hash"],
            expected_hmac=report["checkpoint_hmac"],
        ) is True


def test_postgres_audit_trigger_blocks_mutation_and_detects_tampering(pg_client_factory, pg_db_factory):
    PgSessionLocal, _ = pg_db_factory
    c = pg_client_factory()
    register_and_login(c, username="pg_user", email="pg_user@example.com")

    with PgSessionLocal() as db:
        # PostgreSQL trigger trg_audit_logs_immutable blocks UPDATE and DELETE
        with pytest.raises(DBAPIError, match="audit_logs is append-only"):
            db.execute(text("UPDATE audit_logs SET action = 'FORGED' WHERE id = 1"))
        db.rollback()

        with pytest.raises(DBAPIError, match="audit_logs is append-only"):
            db.execute(text("DELETE FROM audit_logs WHERE id = 1"))
        db.rollback()

        # Simulate DBA disabling trigger and tampering -> verify_audit_chain detects it
        db.execute(text("ALTER TABLE audit_logs DISABLE TRIGGER trg_audit_logs_immutable"))
        db.execute(text("UPDATE audit_logs SET action = 'FORGED' WHERE id = 1"))
        db.execute(text("ALTER TABLE audit_logs ENABLE TRIGGER trg_audit_logs_immutable"))
        db.commit()

        report = verify_audit_chain(db)
        assert report["valid"] is False
        assert report["broken_at_id"] == 1


def test_postgres_transaction_rollback_on_audit_failure(
    pg_client_factory, pg_db_factory, monkeypatch: pytest.MonkeyPatch
):
    PgSessionLocal, storage_dir = pg_db_factory
    c = pg_client_factory()
    auth = register_and_login(c, username="pg_tx", email="pg_tx@example.com")

    from app.services import document_service

    def boom(*_args, **_kwargs):
        raise RuntimeError("Simulated PostgreSQL audit failure")

    monkeypatch.setattr(document_service, "record_audit", boom)

    with pytest.raises(RuntimeError):
        c.post(
            "/documents/upload",
            headers=auth["headers"],
            files={"file": ("pg_rollback.txt", b"Should roll back", "text/plain")},
        )

    with PgSessionLocal() as db:
        assert db.execute(select(Document)).scalars().all() == []
        assert list(storage_dir.iterdir()) == []
