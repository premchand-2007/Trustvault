"""Guarantees G1 (No unauthorised access), G3 (VIEW vs DOWNLOAD), and G4 (Owner-only)."""

import uuid

from tests.conftest import register_and_login


def test_g1_no_unauthorised_access_or_idor(make_client):
    alice_client = make_client()
    bob_client = make_client()

    alice = register_and_login(alice_client, username="alice", email="alice@example.com")
    register_and_login(bob_client, username="bob", email="bob@example.com")

    up = alice_client.post(
        "/documents/upload",
        headers=alice["headers"],
        files={"file": ("alice_secret.txt", b"Alice private payload", "text/plain")},
    )
    assert up.status_code == 201
    doc_id = up.json()["id"]

    # Bob cannot inspect, view, or download Alice's private document
    assert bob_client.get(f"/documents/{doc_id}").status_code == 403
    assert bob_client.get(f"/documents/{doc_id}/view").status_code == 403
    assert bob_client.get(f"/documents/{doc_id}/download").status_code == 403

    # Bob guessing another document UUID fails with 404 without leaking data
    random_id = str(uuid.uuid4())
    assert bob_client.get(f"/documents/{random_id}").status_code == 404
    assert bob_client.get(f"/documents/{random_id}/view").status_code == 404
    assert bob_client.get(f"/documents/{random_id}/download").status_code == 404


def test_g3_view_vs_download_permission_enforcement(make_client):
    alice_client = make_client()
    bob_client = make_client()

    alice = register_and_login(alice_client, username="alice", email="alice@example.com")
    register_and_login(bob_client, username="bob", email="bob@example.com")

    up = alice_client.post(
        "/documents/upload",
        headers=alice["headers"],
        files={"file": ("contract.txt", b"Confidential contract terms", "text/plain")},
    )
    doc_id = up.json()["id"]

    # Share with VIEW only
    share = alice_client.post(
        f"/documents/{doc_id}/share",
        headers=alice["headers"],
        json={"recipient_email": "bob@example.com", "permission_level": "VIEW"},
    )
    assert share.status_code == 201
    perm_id = share.json()["id"]

    # Duplicate active sharing must fail (409)
    dup_share = alice_client.post(
        f"/documents/{doc_id}/share",
        headers=alice["headers"],
        json={"recipient_email": "bob@example.com", "permission_level": "DOWNLOAD"},
    )
    assert dup_share.status_code == 409

    # Bob can view, CANNOT download
    view_res = bob_client.get(f"/documents/{doc_id}/view")
    assert view_res.status_code == 200
    assert view_res.content == b"Confidential contract terms"
    assert bob_client.get(f"/documents/{doc_id}/download").status_code == 403

    # Alice revokes VIEW and grants DOWNLOAD
    assert (
        alice_client.delete(
            f"/documents/{doc_id}/permissions/{perm_id}",
            headers=alice["headers"],
        ).status_code
        == 200
    )
    re_share = alice_client.post(
        f"/documents/{doc_id}/share",
        headers=alice["headers"],
        json={"recipient_email": "bob@example.com", "permission_level": "DOWNLOAD"},
    )
    assert re_share.status_code == 201

    dl_res = bob_client.get(f"/documents/{doc_id}/download")
    assert dl_res.status_code == 200
    assert dl_res.content == b"Confidential contract terms"
    assert "attachment" in dl_res.headers["content-disposition"]


def test_g4_owner_only_operations_blocked_for_shared_recipient(make_client):
    alice_client = make_client()
    bob_client = make_client()
    charlie_client = make_client()

    alice = register_and_login(alice_client, username="alice", email="alice@example.com")
    bob = register_and_login(bob_client, username="bob", email="bob@example.com")
    register_and_login(charlie_client, username="charlie", email="charlie@example.com")

    up = alice_client.post(
        "/documents/upload",
        headers=alice["headers"],
        files={"file": ("board_deck.txt", b"Board financials", "text/plain")},
    )
    doc_id = up.json()["id"]

    # Grant Bob full DOWNLOAD access
    share = alice_client.post(
        f"/documents/{doc_id}/share",
        headers=alice["headers"],
        json={"recipient_email": "bob@example.com", "permission_level": "DOWNLOAD"},
    )
    perm_id = share.json()["id"]

    # Bob still cannot share, inspect permissions, revoke, view audit, or delete
    assert (
        bob_client.post(
            f"/documents/{doc_id}/share",
            headers=bob["headers"],
            json={"recipient_email": "charlie@example.com", "permission_level": "VIEW"},
        ).status_code
        == 403
    )
    assert bob_client.get(f"/documents/{doc_id}/permissions").status_code == 403
    assert (
        bob_client.delete(
            f"/documents/{doc_id}/permissions/{perm_id}", headers=bob["headers"]
        ).status_code
        == 403
    )
    assert bob_client.get(f"/documents/{doc_id}/audit").status_code == 403
    assert bob_client.delete(f"/documents/{doc_id}", headers=bob["headers"]).status_code == 403
