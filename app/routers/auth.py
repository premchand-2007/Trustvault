"""Authentication and user lookup routes."""

import logging
import secrets

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

logger = logging.getLogger("trustvault.routes.auth")

from app.config import get_settings
from app.database import get_db
from app.middleware.security import (
    get_client_ip,
    get_current_session_and_user,
    get_current_user,
    require_csrf,
)
from app.models.session import UserSession
from app.models.user import User
from app.schemas.auth import AuthMeResponse, LoginRequest, RegisterRequest, UserResponse
from app.schemas.sharing import UserSearchResult
from app.services.authentication import (
    authenticate_user,
    clear_auth_cookies,
    hash_token,
    logout_session,
    register_user,
    set_auth_cookies,
)
from app.services.sharing_service import search_users_by_email

router = APIRouter(tags=["Authentication"])


@router.post("/auth/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, request: Request, db: Session = Depends(get_db)) -> UserResponse:
    """Register a new standard USER account with Argon2id password hashing."""
    user = register_user(
        db,
        username=payload.username,
        email=payload.email,
        password=payload.password,
        ip_address=get_client_ip(request),
    )
    return UserResponse.model_validate(user)


@router.post("/auth/login", response_model=AuthMeResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthMeResponse:
    """Authenticate user credentials and issue HttpOnly server-side session cookies."""
    try:
        user, _, raw_session_token, raw_csrf_token = authenticate_user(
            db,
            email=payload.email,
            password=payload.password,
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent"),
        )
        set_auth_cookies(response, raw_session_token, raw_csrf_token)
        return AuthMeResponse(user=UserResponse.model_validate(user), csrf_token=raw_csrf_token)
    except HTTPException:
        raise
    except SQLAlchemyError as exc:
        db.rollback()
        logger.exception("Database error during POST /auth/login (%s)", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Authentication service unavailable. Please check database status and try again.",
        ) from exc
    except Exception as exc:
        db.rollback()
        logger.exception("Unexpected error during POST /auth/login (%s)", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An unexpected error occurred during sign in.",
        ) from exc


@router.post("/auth/logout", status_code=status.HTTP_200_OK)
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    session_and_user: tuple[UserSession, User] = Depends(require_csrf),
) -> dict[str, str]:
    """Invalidate the current server-side session and clear cookies."""
    session_row, _ = session_and_user
    logout_session(db, session_row=session_row, ip_address=get_client_ip(request))
    clear_auth_cookies(response)
    return {"message": "Logged out successfully."}


@router.get("/auth/me", response_model=AuthMeResponse)
def get_me(
    request: Request,
    session_and_user: tuple[UserSession, User] = Depends(get_current_session_and_user),
) -> AuthMeResponse:
    """Return currently authenticated user profile and verified CSRF token."""
    settings = get_settings()
    session_row, user = session_and_user
    csrf_cookie = request.cookies.get(settings.CSRF_COOKIE_NAME) or ""
    csrf_valid = bool(
        csrf_cookie
        and secrets.compare_digest(hash_token(csrf_cookie), session_row.csrf_token_hash)
    )
    return AuthMeResponse(
        user=UserResponse.model_validate(user),
        csrf_token=csrf_cookie if csrf_valid else "",
    )


@router.get("/users/search", response_model=list[UserSearchResult])
def search_users(
    q: str = Query(..., min_length=2, max_length=128),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[UserSearchResult]:
    """Search registered users by email for document sharing."""
    users = search_users_by_email(db, query=q, exclude_user_id=current_user.id)
    return [UserSearchResult(id=u.id, username=u.username, email=u.email) for u in users]
