"""Guarantee G2 (Immediate revocation) and concurrent revocation/access tests."""

import threading

from tests.conftest import register_and_login


def test_g2_immediate_revocation_takes_effect_on_next_request(make_client):
    alice_client = make_client()
    bob_client = make_client()

    alice = register_and_login(alice_client, username="alice", email="alice@example.com")
    register_and_login(bob_client, username="bob", email="bob@example.com")

    up = alice_client.post(
        "/documents/upload",
        headers=alice["headers"],
        files={"file": ("merger.txt", b"Project Merger Confidential", "text/plain")},
    )
    doc_id = up.json()["id"]

    share = alice_client.post(
        f"/documents/{doc_id}/share",
        headers=alice["headers"],
        json={"recipient_email": "bob@example.com", "permission_level": "DOWNLOAD"},
    )
    perm_id = share.json()["id"]

    # Bob succeeds before revocation
    assert bob_client.get(f"/documents/{doc_id}").status_code == 200
    assert bob_client.get(f"/documents/{doc_id}/view").status_code == 200
    assert bob_client.get(f"/documents/{doc_id}/download").status_code == 200

    # Owner revokes permission
    rev = alice_client.delete(
        f"/documents/{doc_id}/permissions/{perm_id}",
        headers=alice["headers"],
    )
    assert rev.status_code == 200
    assert rev.json()["is_active"] is False

    # Every repeated request fails immediately (zero caching)
    assert bob_client.get(f"/documents/{doc_id}").status_code == 403
    assert bob_client.get(f"/documents/{doc_id}/view").status_code == 403
    assert bob_client.get(f"/documents/{doc_id}/download").status_code == 403
    assert bob_client.get("/documents/shared-with-me").json() == []


def test_concurrent_revocation_and_access_leaves_valid_audit_chain(make_client, db_session_factory):
    alice_client = make_client()
    bob_client = make_client()

    alice = register_and_login(alice_client, username="alice", email="alice@example.com")
    register_and_login(bob_client, username="bob", email="bob@example.com")

    up = alice_client.post(
        "/documents/upload",
        headers=alice["headers"],
        files={"file": ("concurrent.txt", b"Concurrent payload", "text/plain")},
    )
    doc_id = up.json()["id"]

    share = alice_client.post(
        f"/documents/{doc_id}/share",
        headers=alice["headers"],
        json={"recipient_email": "bob@example.com", "permission_level": "VIEW"},
    )
    perm_id = share.json()["id"]

    barrier = threading.Barrier(2)
    bob_statuses: list[int] = []
    revoke_status: list[int] = []

    def bob_reader():
        barrier.wait()
        for _ in range(10):
            r = bob_client.get(f"/documents/{doc_id}/view")
            bob_statuses.append(r.status_code)

    def alice_revoker():
        barrier.wait()
        r = alice_client.delete(
            f"/documents/{doc_id}/permissions/{perm_id}",
            headers=alice["headers"],
        )
        revoke_status.append(r.status_code)

    t1 = threading.Thread(target=bob_reader)
    t2 = threading.Thread(target=alice_revoker)
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    assert revoke_status == [200]
    assert all(code in (200, 403) for code in bob_statuses)
    # After threads join, Bob is guaranteed blocked
    assert bob_client.get(f"/documents/{doc_id}/view").status_code == 403

    # Audit hash chain remains completely valid despite concurrent writes
    from app.services.audit_service import verify_audit_chain

    with db_session_factory() as db:
        report = verify_audit_chain(db)
        assert report["valid"] is True
