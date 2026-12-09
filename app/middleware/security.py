"""Security headers middleware, session dependencies, CSRF validation, and RBAC."""

import secrets

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

from app.config import get_settings
from app.database import get_db
from app.models.session import UserSession
from app.models.user import User
from app.services.audit_service import record_audit_and_commit
from app.services.authentication import get_valid_session, hash_token


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Apply baseline defensive HTTP security headers to every response."""

    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        if request.url.scheme == "https" or proto == "https":
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        # Allow Swagger UI assets on /docs and /redoc; enforce strict CSP on app pages.
        path = request.url.path
        if not (path.startswith("/docs") or path.startswith("/redoc") or path.startswith("/openapi.json")):
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; "
                "script-src 'self' https://cdn.jsdelivr.net; "
                "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
                "font-src 'self' https://cdn.jsdelivr.net https://fonts.gstatic.com; "
                "img-src 'self' data: blob:; "
                "frame-src 'self' blob:; "
                "object-src 'none'; "
                "base-uri 'self'; "
                "frame-ancestors 'none';",
            )
        return response


def get_client_ip(request: Request) -> str:
    """Extract client IP address safely."""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    if request.client:
        return request.client.host[:64]
    return "unknown"


def get_optional_session_and_user(
    request: Request,
    db: Session = Depends(get_db),
) -> tuple[UserSession, User] | None:
    """Return active (session, user) if authenticated, else None."""
    settings = get_settings()
    raw_token = request.cookies.get(settings.SESSION_COOKIE_NAME)
    session_row = get_valid_session(db, raw_token)
    if session_row is None:
        return None
    user = db.execute(select(User).where(User.id == session_row.user_id)).scalar_one_or_none()
    if user is None or not user.is_active:
        return None
    return session_row, user


def get_current_session_and_user(
    request: Request,
    db: Session = Depends(get_db),
) -> tuple[UserSession, User]:
    """Require a valid, non-expired server-side session."""
    result = get_optional_session_and_user(request, db)
    if result is None:
        if request.url.path.startswith(("/documents", "/admin")):
            record_audit_and_commit(
                db,
                action="ACCESS_DENIED",
                actor_id=None,
                metadata={
                    "reason": "unauthenticated",
                    "path": request.url.path,
                    "ip": get_client_ip(request),
                },
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    return result


def get_current_user(
    session_and_user: tuple[UserSession, User] = Depends(get_current_session_and_user),
) -> User:
    """Return authenticated User from server-side session."""
    return session_and_user[1]


def require_csrf(
    request: Request,
    db: Session = Depends(get_db),
    session_and_user: tuple[UserSession, User] = Depends(get_current_session_and_user),
) -> tuple[UserSession, User]:
    """Enforce session-bound CSRF token verification for state-changing requests."""
    session_row, user = session_and_user
    provided = request.headers.get("X-CSRF-Token")
    if not provided or not secrets.compare_digest(
        hash_token(provided), session_row.csrf_token_hash
    ):
        record_audit_and_commit(
            db,
            action="ACCESS_DENIED",
            actor_id=user.id,
            metadata={
                "reason": "csrf_validation_failed",
                "path": request.url.path,
                "ip": get_client_ip(request),
            },
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing CSRF token.",
        )
    return session_row, user


def require_admin(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> User:
    """Restrict administrative endpoints strictly to ADMIN role."""
    if user.role != "ADMIN":
        record_audit_and_commit(
            db,
            action="ACCESS_DENIED",
            actor_id=user.id,
            metadata={
                "reason": "admin_role_required",
                "path": request.url.path,
                "ip": get_client_ip(request),
            },
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required.",
        )
    return user
