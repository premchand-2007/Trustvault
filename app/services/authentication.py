"""Authentication, Argon2id password hashing, brute-force protection, and session management."""

import hashlib
import logging
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from fastapi import HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

logger = logging.getLogger("trustvault.auth")

from app.config import get_settings
from app.models.session import UserSession
from app.models.user import User
from app.services.audit_service import record_audit, record_audit_and_commit

_password_hasher = PasswordHasher(
    time_cost=2,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def normalize_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def hash_password(plain_password: str) -> str:
    """Hash password with Argon2id."""
    return _password_hasher.hash(plain_password)


def verify_password(password_hash: str, plain_password: str) -> bool:
    """Verify password against stored Argon2id hash in constant time."""
    if not password_hash or not plain_password:
        return False
    try:
        return _password_hasher.verify(password_hash, plain_password)
    except (VerifyMismatchError, InvalidHashError) as exc:
        logger.warning("Login stage=password_verify rejected (%s)", type(exc).__name__)
        return False


def hash_token(raw_token: str) -> str:
    """Hash session or CSRF token using SHA-256 before database storage."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


class LoginRateLimiter:
    """Thread-safe sliding-window brute-force protection for login attempts."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._failures: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, key: str, window_seconds: int, now: float) -> deque[float]:
        bucket = self._failures[key]
        cutoff = now - window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        return bucket

    def is_blocked(self, email: str, ip_address: str) -> tuple[bool, int]:
        settings = get_settings()
        window_seconds = settings.LOGIN_WINDOW_MINUTES * 60
        max_attempts = settings.LOGIN_MAX_ATTEMPTS
        now = time.monotonic()

        with self._lock:
            for key in (f"email:{email}", f"pair:{email}:{ip_address}"):
                bucket = self._prune(key, window_seconds, now)
                if len(bucket) >= max_attempts:
                    retry_after = max(1, int(window_seconds - (now - bucket[0])))
                    return True, retry_after
        return False, 0

    def record_failure(self, email: str, ip_address: str) -> None:
        settings = get_settings()
        window_seconds = settings.LOGIN_WINDOW_MINUTES * 60
        now = time.monotonic()
        with self._lock:
            for key in (f"email:{email}", f"pair:{email}:{ip_address}"):
                bucket = self._prune(key, window_seconds, now)
                bucket.append(now)

    def reset(self, email: str, ip_address: str) -> None:
        with self._lock:
            self._failures.pop(f"email:{email}", None)
            self._failures.pop(f"pair:{email}:{ip_address}", None)

    def clear_all(self) -> None:
        with self._lock:
            self._failures.clear()


login_rate_limiter = LoginRateLimiter()


def set_auth_cookies(response: Response, raw_session_token: str, raw_csrf_token: str) -> None:
    """Attach HttpOnly session cookie and SameSite CSRF cookie."""
    settings = get_settings()
    max_age = settings.SESSION_TTL_MINUTES * 60

    response.set_cookie(
        key=settings.SESSION_COOKIE_NAME,
        value=raw_session_token,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        max_age=max_age,
        path="/",
    )
    response.set_cookie(
        key=settings.CSRF_COOKIE_NAME,
        value=raw_csrf_token,
        httponly=False,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        max_age=max_age,
        path="/",
    )


def clear_auth_cookies(response: Response) -> None:
    """Expire authentication and CSRF cookies on logout."""
    settings = get_settings()
    response.delete_cookie(key=settings.SESSION_COOKIE_NAME, path="/")
    response.delete_cookie(key=settings.CSRF_COOKIE_NAME, path="/")


def create_server_session(
    db: Session,
    *,
    user: User,
    ip_address: str | None,
    user_agent: str | None,
) -> tuple[UserSession, str, str]:
    """Create a fresh server-side session with random tokens."""
    settings = get_settings()
    raw_session_token = secrets.token_urlsafe(32)
    raw_csrf_token = secrets.token_urlsafe(32)
    expires_at = utc_now() + timedelta(minutes=settings.SESSION_TTL_MINUTES)

    session_row = UserSession(
        user_id=user.id,
        session_token_hash=hash_token(raw_session_token),
        csrf_token_hash=hash_token(raw_csrf_token),
        ip_address=(ip_address or "")[:64] or None,
        user_agent=(user_agent or "")[:255] or None,
        expires_at=expires_at,
    )
    db.add(session_row)
    db.flush()
    return session_row, raw_session_token, raw_csrf_token


def get_valid_session(db: Session, raw_session_token: str | None) -> UserSession | None:
    """Look up server-side session by hashed cookie token and enforce expiration."""
    if not raw_session_token:
        return None

    token_hash = hash_token(raw_session_token)
    session_row = db.execute(
        select(UserSession).where(UserSession.session_token_hash == token_hash)
    ).scalar_one_or_none()
    if session_row is None:
        return None

    if normalize_utc(session_row.expires_at) <= utc_now():
        try:
            db.delete(session_row)
            db.commit()
        except SQLAlchemyError:
            db.rollback()
        return None

    return session_row


def register_user(
    db: Session,
    *,
    username: str,
    email: str,
    password: str,
    ip_address: str | None,
) -> User:
    """Register a new standard USER account and log USER_REGISTER atomically."""
    existing = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    user = User(
        username=username,
        email=email,
        password_hash=hash_password(password),
        role="USER",
        is_active=True,
    )
    try:
        db.add(user)
        db.flush()

        record_audit(
            db,
            action="USER_REGISTER",
            actor_id=user.id,
            metadata={"email": user.email, "username": user.username, "ip": ip_address},
        )
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        ) from exc
    db.refresh(user)
    return user


def authenticate_user(
    db: Session,
    *,
    email: str,
    password: str,
    ip_address: str | None,
    user_agent: str | None,
) -> tuple[User, UserSession, str, str]:
    """Authenticate credentials, enforce brute-force limits, and issue session."""
    client_ip = ip_address or "unknown"
    blocked, retry_after = login_rate_limiter.is_blocked(email, client_ip)
    if blocked:
        logger.warning("Login stage=rate_limit blocked ip=%s", client_ip)
        record_audit_and_commit(
            db,
            action="LOGIN_FAILURE",
            actor_id=None,
            metadata={"email": email, "ip": client_ip, "reason": "rate_limited"},
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    user = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
    logger.info(
        "Login stage=user_lookup found=%s active=%s",
        user is not None,
        bool(user.is_active) if user is not None else False,
    )
    pw_ok = bool(user is not None and user.is_active and verify_password(user.password_hash, password))
    if not pw_ok:
        login_rate_limiter.record_failure(email, client_ip)
        record_audit_and_commit(
            db,
            action="LOGIN_FAILURE",
            actor_id=user.id if user is not None else None,
            metadata={"email": email, "ip": client_ip, "reason": "invalid_credentials"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    assert user is not None
    login_rate_limiter.reset(email, client_ip)
    try:
        session_row, raw_session_token, raw_csrf_token = create_server_session(
            db,
            user=user,
            ip_address=client_ip,
            user_agent=user_agent,
        )
        logger.info("Login stage=session_create user_id=%s session_id=%s", user.id, session_row.id)
        record_audit(
            db,
            action="LOGIN_SUCCESS",
            actor_id=user.id,
            metadata={"ip": client_ip, "session_id": str(session_row.id)},
        )
        db.commit()
        logger.info("Login stage=audit_commit_ok user_id=%s", user.id)
    except Exception:
        db.rollback()
        logger.exception("Login stage=session_or_audit_failed user_id=%s", user.id)
        raise
    return user, session_row, raw_session_token, raw_csrf_token


def logout_session(db: Session, *, session_row: UserSession, ip_address: str | None) -> None:
    """Invalidate server-side session and record LOGOUT."""
    user_id = session_row.user_id
    session_id = str(session_row.id)
    db.delete(session_row)
    record_audit(
        db,
        action="LOGOUT",
        actor_id=user_id,
        metadata={"ip": ip_address, "session_id": session_id},
    )
    db.commit()
