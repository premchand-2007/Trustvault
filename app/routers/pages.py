"""Server-rendered HTML5 application page routes (Pages 1-11)."""

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from app.middleware.security import get_optional_session_and_user
from app.models.session import UserSession
from app.models.user import User

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

router = APIRouter(include_in_schema=False)


def _render_app_page(
    request: Request,
    template_name: str,
    *,
    user: User | None,
    active_page: str,
    page_title: str,
) -> HTMLResponse:
    return templates.TemplateResponse(
        request=request,
        name=template_name,
        context={
            "user": user,
            "active_page": active_page,
            "page_title": page_title,
        },
    )


@router.get("/", response_class=HTMLResponse)
def landing_page(
    request: Request,
    session_and_user: tuple[UserSession, User] | None = Depends(get_optional_session_and_user),
) -> HTMLResponse:
    user = session_and_user[1] if session_and_user else None
    return _render_app_page(
        request,
        "landing.html",
        user=user,
        active_page="landing",
        page_title="TrustVault — Secure Document Sharing",
    )


@router.get("/register", response_class=HTMLResponse)
def register_page(
    request: Request,
    session_and_user: tuple[UserSession, User] | None = Depends(get_optional_session_and_user),
) -> HTMLResponse:
    if session_and_user:
        return RedirectResponse(url="/dashboard", status_code=status.HTTP_302_FOUND)  # type: ignore[return-value]
    return _render_app_page(
        request,
        "register.html",
        user=None,
        active_page="register",
        page_title="Register — TrustVault",
    )


@router.get("/login", response_class=HTMLResponse)
def login_page(
    request: Request,
    session_and_user: tuple[UserSession, User] | None = Depends(get_optional_session_and_user),
) -> HTMLResponse:
    if session_and_user:
        return RedirectResponse(url="/dashboard", status_code=status.HTTP_302_FOUND)  # type: ignore[return-value]
    return _render_app_page(
        request,
        "login.html",
        user=None,
        active_page="login",
        page_title="Login — TrustVault",
    )


def _require_page_user(
    session_and_user: tuple[UserSession, User] | None,
) -> User | RedirectResponse:
    if session_and_user is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
    return session_and_user[1]


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(
    request: Request,
    session_and_user: tuple[UserSession, User] | None = Depends(get_optional_session_and_user),
) -> HTMLResponse:
    res = _require_page_user(session_and_user)
    if isinstance(res, RedirectResponse):
        return res  # type: ignore[return-value]
    return _render_app_page(
        request, "dashboard.html", user=res, active_page="dashboard", page_title="Dashboard — TrustVault"
    )


@router.get("/my-documents", response_class=HTMLResponse)
def my_documents_page(
    request: Request,
    session_and_user: tuple[UserSession, User] | None = Depends(get_optional_session_and_user),
) -> HTMLResponse:
    res = _require_page_user(session_and_user)
    if isinstance(res, RedirectResponse):
        return res  # type: ignore[return-value]
    return _render_app_page(
        request,
        "my_documents.html",
        user=res,
        active_page="my-documents",
        page_title="My Documents — TrustVault",
    )


@router.get("/upload", response_class=HTMLResponse)
def upload_page(
    request: Request,
    session_and_user: tuple[UserSession, User] | None = Depends(get_optional_session_and_user),
) -> HTMLResponse:
    res = _require_page_user(session_and_user)
    if isinstance(res, RedirectResponse):
        return res  # type: ignore[return-value]
    return _render_app_page(
        request,
        "upload.html",
        user=res,
        active_page="upload",
        page_title="Upload Document — TrustVault",
    )


@router.get("/shared-with-me", response_class=HTMLResponse)
def shared_with_me_page(
    request: Request,
    session_and_user: tuple[UserSession, User] | None = Depends(get_optional_session_and_user),
) -> HTMLResponse:
    res = _require_page_user(session_and_user)
    if isinstance(res, RedirectResponse):
        return res  # type: ignore[return-value]
    return _render_app_page(
        request,
        "shared_with_me.html",
        user=res,
        active_page="shared-with-me",
        page_title="Shared With Me — TrustVault",
    )


@router.get("/share", response_class=HTMLResponse)
def share_page(
    request: Request,
    session_and_user: tuple[UserSession, User] | None = Depends(get_optional_session_and_user),
) -> HTMLResponse:
    res = _require_page_user(session_and_user)
    if isinstance(res, RedirectResponse):
        return res  # type: ignore[return-value]
    return _render_app_page(
        request,
        "share.html",
        user=res,
        active_page="share",
        page_title="Share Document — TrustVault",
    )


@router.get("/manage-access", response_class=HTMLResponse)
def manage_access_page(
    request: Request,
    session_and_user: tuple[UserSession, User] | None = Depends(get_optional_session_and_user),
) -> HTMLResponse:
    res = _require_page_user(session_and_user)
    if isinstance(res, RedirectResponse):
        return res  # type: ignore[return-value]
    return _render_app_page(
        request,
        "manage_access.html",
        user=res,
        active_page="manage-access",
        page_title="Manage Access — TrustVault",
    )


@router.get("/audit-logs", response_class=HTMLResponse)
def audit_logs_page(
    request: Request,
    session_and_user: tuple[UserSession, User] | None = Depends(get_optional_session_and_user),
) -> HTMLResponse:
    res = _require_page_user(session_and_user)
    if isinstance(res, RedirectResponse):
        return res  # type: ignore[return-value]
    return _render_app_page(
        request,
        "audit_logs.html",
        user=res,
        active_page="audit-logs",
        page_title="Audit Logs — TrustVault",
    )


@router.get("/profile", response_class=HTMLResponse)
def profile_page(
    request: Request,
    session_and_user: tuple[UserSession, User] | None = Depends(get_optional_session_and_user),
) -> HTMLResponse:
    res = _require_page_user(session_and_user)
    if isinstance(res, RedirectResponse):
        return res  # type: ignore[return-value]
    return _render_app_page(
        request,
        "profile.html",
        user=res,
        active_page="profile",
        page_title="Profile & Session Security — TrustVault",
    )


@router.get("/admin-dashboard", response_class=HTMLResponse)
def admin_dashboard_page(
    request: Request,
    session_and_user: tuple[UserSession, User] | None = Depends(get_optional_session_and_user),
) -> HTMLResponse:
    res = _require_page_user(session_and_user)
    if isinstance(res, RedirectResponse):
        return res  # type: ignore[return-value]
    if res.role != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required.",
        )
    return _render_app_page(
        request,
        "admin_dashboard.html",
        user=res,
        active_page="admin-dashboard",
        page_title="Admin Dashboard — TrustVault",
    )
