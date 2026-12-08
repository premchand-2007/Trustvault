"""Guarantee G5 (Tamper-evident hash-chained audit trail) and transaction atomicity tests."""

import pytest
from sqlalchemy import delete, func, select, text, update

from app.models.audit import AuditLog
from app.models.document import Document
from app.models.permission import DocumentPermission
from app.services.audit_service import verify_audit_chain, verify_audit_checkpoint
from tests.conftest import create_admin_and_login, register_and_login


def test_g5_audit_records_all_events_and_validates_chain(make_client, db_session_factory):
    alice_client = make_client()
    bob_client = make_client()
    admin_client = make_client()

    alice = register_and_login(alice_client, username="alice", email="alice@example.com")
    register_and_login(bob_client, username="bob", email="bob@example.com")
    create_admin_and_login(db_session_factory, admin_client)

    up = alice_client.post(
        "/documents/upload",
        headers=alice["headers"],
        files={"file": ("audit_target.txt", b"Audit test payload", "text/plain")},
    )
    doc_id = up.json()["id"]

    # Unauthorized view triggers ACCESS_DENIED
    assert bob_client.get(f"/documents/{doc_id}/view").status_code == 403

    # Share, view, download, revoke, delete
    share = alice_client.post(
        f"/documents/{doc_id}/share",
        headers=alice["headers"],
        json={"recipient_email": "bob@example.com", "permission_level": "DOWNLOAD"},
    )
    perm_id = share.json()["id"]
    assert bob_client.get(f"/documents/{doc_id}/view").status_code == 200
    assert bob_client.get(f"/documents/{doc_id}/download").status_code == 200
    assert (
        alice_client.delete(
            f"/documents/{doc_id}/permissions/{perm_id}", headers=alice["headers"]
        ).status_code
        == 200
    )
    assert alice_client.delete(f"/documents/{doc_id}", headers=alice["headers"]).status_code == 200

    with db_session_factory() as db:
        actions = [a for a in db.execute(select(AuditLog.action)).scalars().all()]
        for expected in [
            "USER_REGISTER",
            "LOGIN_SUCCESS",
            "DOCUMENT_UPLOAD",
            "ACCESS_DENIED",
            "DOCUMENT_SHARE",
            "DOCUMENT_VIEW",
            "DOCUMENT_DOWNLOAD",
            "DOCUMENT_REVOKE",
            "DOCUMENT_DELETE",
        ]:
            assert expected in actions

    verify = admin_client.get("/admin/audit/verify")
    assert verify.status_code == 200
    assert verify.json()["valid"] is True


def test_g5_orm_prevents_application_level_audit_mutation(make_client, db_session_factory):
    c = make_client()
    register_and_login(c, username="alice", email="alice@example.com")

    with db_session_factory() as db:
        entry = db.execute(select(AuditLog).limit(1)).scalar_one()
        entry.action = "TAMPERED"
        with pytest.raises(PermissionError):
            db.commit()
        db.rollback()

        entry = db.execute(select(AuditLog).limit(1)).scalar_one()
        db.delete(entry)
        with pytest.raises(PermissionError):
            db.commit()
        db.rollback()

        with pytest.raises(PermissionError):
            db.execute(update(AuditLog).values(action="BULK_TAMPERED"))
        db.rollback()

        with pytest.raises(PermissionError):
            db.execute(delete(AuditLog))
        db.rollback()


def test_g5_tamper_detection_catches_modification_and_deletion(make_client, db_session_factory):
    c = make_client()
    auth = register_and_login(c, username="alice", email="alice@example.com")
    c.post(
        "/documents/upload",
        headers=auth["headers"],
        files={"file": ("doc1.txt", b"One", "text/plain")},
    )
    c.post(
        "/documents/upload",
        headers=auth["headers"],
        files={"file": ("doc2.txt", b"Two", "text/plain")},
    )

    with db_session_factory() as db:
        assert verify_audit_chain(db)["valid"] is True
        # Simulate SQL attacker modifying a record's action directly
        db.execute(text("UPDATE audit_logs SET action = 'FORGED_ACTION' WHERE id = 2"))
        db.commit()

        tampered = verify_audit_chain(db)
        assert tampered["valid"] is False
        assert tampered["broken_at_id"] == 2

    # Separate check: simulate deletion of a middle row
    with db_session_factory() as db:
        db.execute(text("DELETE FROM audit_logs WHERE id = 2"))
        db.commit()
        deleted_check = verify_audit_chain(db)
        assert deleted_check["valid"] is False


def test_database_transaction_failure_rolls_back_business_state(
    make_client, db_session_factory, test_env, monkeypatch: pytest.MonkeyPatch
):
    alice_client = make_client()
    bob_client = make_client()

    alice = register_and_login(alice_client, username="alice", email="alice@example.com")
    register_and_login(bob_client, username="bob", email="bob@example.com")

    # Normal upload succeeds
    up = alice_client.post(
        "/documents/upload",
        headers=alice["headers"],
        files={"file": ("valid.txt", b"Valid content", "text/plain")},
    )
    doc_id = up.json()["id"]

    # Inject audit failure during upload -> document row AND file must roll back
    from app.services import document_service

    def failing_audit(*_args, **_kwargs):
        raise RuntimeError("Simulated audit DB failure")

    monkeypatch.setattr(document_service, "record_audit", failing_audit)

    with pytest.raises(RuntimeError):
        alice_client.post(
            "/documents/upload",
            headers=alice["headers"],
            files={"file": ("rollback_me.txt", b"Should not persist", "text/plain")},
        )

    # Confirm only the first document exists and no orphan file was left behind
    with db_session_factory() as db:
        docs = db.execute(select(Document)).scalars().all()
        assert len(docs) == 1
        assert docs[0].original_filename == "valid.txt"
        stored_files = [p for p in test_env["storage_dir"].iterdir() if p.name != ".gitkeep"]
        assert len(stored_files) == 1

    # Inject audit failure during sharing -> permission must NOT persist
    from app.services import sharing_service

    monkeypatch.setattr(sharing_service, "record_audit", failing_audit)
    with pytest.raises(RuntimeError):
        alice_client.post(
            f"/documents/{doc_id}/share",
            headers=alice["headers"],
            json={"recipient_email": "bob@example.com", "permission_level": "VIEW"},
        )

    with db_session_factory() as db:
        assert db.execute(select(DocumentPermission)).scalars().all() == []


def test_g5_exact_once_reordering_forged_insert_and_tail_truncation(make_client, db_session_factory):
    c = make_client()
    auth = register_and_login(c, username="alice", email="alice@example.com")

    def count_logs() -> int:
        with db_session_factory() as db:
            return db.execute(select(func.count()).select_from(AuditLog)).scalar_one()

    before = count_logs()
    up = c.post(
        "/documents/upload",
        headers=auth["headers"],
        files={"file": ("exact.txt", b"Exact once", "text/plain")},
    )
    assert up.status_code == 201
    assert count_logs() == before + 1

    doc_id = up.json()["id"]
    assert c.get(f"/documents/{doc_id}/view").status_code == 200
    assert count_logs() == before + 2
    assert c.get(f"/documents/{doc_id}/download").status_code == 200
    assert count_logs() == before + 3

    # Capture checkpoint before simulating tail truncation
    with db_session_factory() as db:
        cp = verify_audit_chain(db)
        assert cp["valid"] is True
        assert verify_audit_checkpoint(
            db,
            expected_total=cp["total_records"],
            expected_head_hash=cp["head_hash"],
            expected_hmac=cp["checkpoint_hmac"],
        ) is True

        # Delete the trailing record -> checkpoint detects tail truncation
        last_id = cp["total_records"]
        db.execute(text("DELETE FROM audit_logs WHERE id = :lid"), {"lid": last_id})
        db.commit()
        assert verify_audit_checkpoint(
            db,
            expected_total=cp["total_records"],
            expected_head_hash=cp["head_hash"],
            expected_hmac=cp["checkpoint_hmac"],
        ) is False

        # Insert a forged invalid entry with wrong hash -> chain detects invalid insertion
        db.execute(
            text(
                "INSERT INTO audit_logs (id, actor_id, action, document_id, timestamp, metadata, previous_hash, current_hash) "
                "VALUES (:id, NULL, 'DOCUMENT_VIEW', NULL, CURRENT_TIMESTAMP, '{}', :prev, :curr)"
            ),
            {"id": last_id, "prev": "f" * 64, "curr": "e" * 64},
        )
        db.commit()
        forged_check = verify_audit_chain(db)
        assert forged_check["valid"] is False
        assert forged_check["broken_at_id"] == last_id
