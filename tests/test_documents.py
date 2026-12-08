"""Private document upload, validation, path traversal prevention, and deletion tests."""

from pathlib import Path

from sqlalchemy import select

from app.config import get_settings
from app.models.audit import AuditLog
from app.models.document import Document
from app.services.storage_service import resolve_storage_path
from tests.conftest import register_and_login


def test_private_upload_stores_outside_static_and_hides_storage_key(make_client, test_env, db_session_factory):
    c = make_client()
    auth = register_and_login(c, username="alice", email="alice@example.com")

    res = c.post(
        "/documents/upload",
        headers=auth["headers"],
        files={"file": ("secret_report.txt", b"Top secret financial plan", "text/plain")},
    )
    assert res.status_code == 201
    payload = res.json()
    assert "storage_key" not in payload
    assert payload["original_filename"] == "secret_report.txt"
    assert payload["permission_level"] == "OWNER"

    with db_session_factory() as db:
        doc = db.execute(select(Document)).scalar_one()
        stored_path = test_env["storage_dir"] / doc.storage_key
        assert stored_path.is_file()
        assert stored_path.read_bytes() == b"Top secret financial plan"
        # Ensure storage key is unguessable and never accessible via /static
        static_attempt = c.get(f"/static/{doc.storage_key}")
        assert static_attempt.status_code == 404


def test_path_traversal_and_invalid_file_uploads_are_blocked(make_client):
    c = make_client()
    auth = register_and_login(c, username="alice", email="alice@example.com")

    # Filename traversal gets stripped safely to basename
    traversal = c.post(
        "/documents/upload",
        headers=auth["headers"],
        files={"file": ("../../etc/passwd.txt", b"safe text", "text/plain")},
    )
    assert traversal.status_code == 201
    assert traversal.json()["original_filename"] == "passwd.txt"

    # Direct storage path resolution rejects traversal
    try:
        resolve_storage_path("../outside.bin")
        assert False, "Expected ValueError on traversal storage_key"
    except ValueError:
        pass

    # Disallowed executable / HTML / SVG uploads fail
    for bad_name, content in [
        ("payload.html", b"<script>alert(1)</script>"),
        ("icon.svg", b"<svg onload=alert(1)></svg>"),
        ("empty.txt", b""),
        ("fake.pdf", b"not actually a pdf"),
        ("fake.png", b"not actually a png"),
        ("bad.json", b"{invalid json"),
        ("binary.txt", b"abc\x00def"),
    ]:
        res = c.post(
            "/documents/upload",
            headers=auth["headers"],
            files={"file": (bad_name, content, "application/octet-stream")},
        )
        assert res.status_code == 400, f"Expected 400 for {bad_name}, got {res.status_code}"


def test_document_deletion_removes_file_and_returns_404_afterward(make_client, test_env, db_session_factory):
    c = make_client()
    auth = register_and_login(c, username="alice", email="alice@example.com")

    up = c.post(
        "/documents/upload",
        headers=auth["headers"],
        files={"file": ("brief.txt", b"Confidential brief", "text/plain")},
    )
    doc_id = up.json()["id"]

    with db_session_factory() as db:
        doc = db.execute(select(Document)).scalar_one()
        stored_path = Path(test_env["storage_dir"]) / doc.storage_key
        assert stored_path.is_file()

    del_res = c.delete(f"/documents/{doc_id}", headers=auth["headers"])
    assert del_res.status_code == 200
    assert not stored_path.exists()

    assert c.get(f"/documents/{doc_id}").status_code == 404
    assert c.get(f"/documents/{doc_id}/view").status_code == 404
    assert c.get(f"/documents/{doc_id}/download").status_code == 404


def test_oversized_upload_non_uuid_storage_key_and_unauth_audit_logging(
    make_client, test_env, db_session_factory, monkeypatch
):
    monkeypatch.setenv("MAX_FILE_SIZE_BYTES", "64")
    get_settings.cache_clear()

    c = make_client()
    anon_doc = c.get("/documents/00000000-0000-0000-0000-000000000001/download")
    assert anon_doc.status_code == 401

    auth = register_and_login(c, username="alice", email="alice@example.com")
    too_big = c.post(
        "/documents/upload",
        headers=auth["headers"],
        files={"file": ("huge.txt", b"A" * 128, "text/plain")},
    )
    assert too_big.status_code == 413
    assert [p for p in test_env["storage_dir"].iterdir() if p.name != ".gitkeep"] == []

    # Storage key resolver rejects non-UUID filenames like .gitkeep
    for bad_key in (".gitkeep", "arbitrary.txt", "../evil.bin", "123.bin"):
        try:
            resolve_storage_path(bad_key)
            assert False, f"Expected ValueError for {bad_key}"
        except ValueError:
            pass

    with db_session_factory() as db:
        denied = db.execute(select(AuditLog).where(AuditLog.action == "ACCESS_DENIED")).scalars().all()
        assert len(denied) >= 1
