"""Authentication, session security, brute-force, CSRF, and RBAC tests."""

from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.models.audit import AuditLog
from app.models.session import UserSession
from app.models.user import User
from tests.conftest import create_admin_and_login, register_and_login


def test_register_hashes_password_with_argon2id_and_rejects_duplicates(client, db_session_factory):
    res = client.post(
        "/auth/register",
        json={
            "username": "alice",
            "email": "Alice@Example.com",
            "password": "StrongPassword123",
            "confirm_password": "StrongPassword123",
        },
    )
    assert res.status_code == 201
    assert res.json()["email"] == "alice@example.com"
    assert res.json()["role"] == "USER"

    with db_session_factory() as db:
        user = db.execute(select(User).where(User.email == "alice@example.com")).scalar_one()
        assert user.password_hash.startswith("$argon2id$")
        assert "StrongPassword123" not in user.password_hash

    dup = client.post(
        "/auth/register",
        json={
            "username": "alice2",
            "email": "alice@example.com",
            "password": "StrongPassword123",
            "confirm_password": "StrongPassword123",
        },
    )
    assert dup.status_code == 409


def test_unauthenticated_access_fails_and_logout_invalidates_session(make_client):
    c = make_client()
    assert c.get("/auth/me").status_code == 401
    assert c.get("/documents/owned").status_code == 401

    auth = register_and_login(c, username="bob", email="bob@example.com")
    assert c.get("/auth/me").status_code == 200

    # Logout without CSRF fails (403)
    assert c.post("/auth/logout").status_code == 403

    # Logout with valid CSRF succeeds and destroys server session
    logout_res = c.post("/auth/logout", headers=auth["headers"])
    assert logout_res.status_code == 200
    assert c.get("/auth/me").status_code == 401


def test_expired_session_is_rejected(make_client, db_session_factory):
    c = make_client()
    register_and_login(c, username="eve", email="eve@example.com")
    assert c.get("/auth/me").status_code == 200

    with db_session_factory() as db:
        sess = db.execute(select(UserSession)).scalar_one()
        sess.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
        db.commit()

    assert c.get("/auth/me").status_code == 401
    with db_session_factory() as db:
        assert db.execute(select(UserSession)).scalar_one_or_none() is None


def test_brute_force_login_protection_locks_after_max_attempts(make_client, db_session_factory):
    c = make_client()
    c.post(
        "/auth/register",
        json={
            "username": "charlie",
            "email": "charlie@example.com",
            "password": "StrongPassword123",
            "confirm_password": "StrongPassword123",
        },
    )

    for _ in range(5):
        r = c.post(
            "/auth/login",
            json={"email": "charlie@example.com", "password": "WrongPassword999"},
        )
        assert r.status_code == 401

    blocked = c.post(
        "/auth/login",
        json={"email": "charlie@example.com", "password": "StrongPassword123"},
    )
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers

    with db_session_factory() as db:
        failures = (
            db.execute(select(AuditLog).where(AuditLog.action == "LOGIN_FAILURE"))
            .scalars()
            .all()
        )
        assert len(failures) == 6


def test_csrf_protection_blocks_missing_or_invalid_token(make_client):
    c = make_client()
    register_and_login(c, username="dana", email="dana@example.com")

    no_csrf = c.post(
        "/documents/upload",
        files={"file": ("notes.txt", b"secret data", "text/plain")},
    )
    assert no_csrf.status_code == 403

    bad_csrf = c.post(
        "/documents/upload",
        headers={"X-CSRF-Token": "forged-token"},
        files={"file": ("notes.txt", b"secret data", "text/plain")},
    )
    assert bad_csrf.status_code == 403


def test_admin_endpoints_reject_ordinary_user_and_allow_admin(make_client, db_session_factory):
    user_client = make_client()
    register_and_login(user_client, username="normal", email="normal@example.com")

    assert user_client.get("/admin/overview").status_code == 403
    assert user_client.get("/admin/users").status_code == 403
    assert user_client.get("/admin/audit").status_code == 403
    assert user_client.get("/admin/audit/verify").status_code == 403
    assert user_client.get("/admin-dashboard").status_code == 403

    admin_client = make_client()
    create_admin_and_login(db_session_factory, admin_client)
    assert admin_client.get("/admin/overview").status_code == 200
    assert admin_client.get("/admin/users").status_code == 200
    assert admin_client.get("/admin/audit/verify").json()["valid"] is True
    assert admin_client.get("/admin-dashboard").status_code == 200
