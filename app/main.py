"""DocuSafe FastAPI application entrypoint."""

import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Request, status
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import engine, get_db, redact_database_url, verify_database_connection
from app.middleware.security import SecurityHeadersMiddleware
from app.routers import admin, audit, auth, documents, pages, sharing

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("trustvault")

STATIC_DIR = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    storage_dir = settings.private_storage_path
    if settings.ENVIRONMENT == "production":
        dialect_name = verify_database_connection()
        if dialect_name != "postgresql":
            raise RuntimeError("Production mode requires a live PostgreSQL connection.")
    if os.getenv("RENDER") and settings.ENVIRONMENT != "production":
        logger.warning(
            "Running on Render with ENVIRONMENT=%s! Set ENVIRONMENT=production, DATABASE_URL, "
            "SECRET_KEY, AUDIT_HMAC_KEY, and COOKIE_SECURE=true in Render Environment Variables.",
            settings.ENVIRONMENT,
        )
    logger.info(
        "DocuSafe starting in %s mode; db_dialect=%s; db=%s; private storage at %s",
        settings.ENVIRONMENT,
        engine.dialect.name,
        redact_database_url(settings.DATABASE_URL),
        storage_dir,
    )
    yield


def create_app() -> FastAPI:
    """Build and configure the DocuSafe FastAPI application."""
    settings = get_settings()

    application = FastAPI(
        title=f"{settings.APP_NAME} – Secure Document Sharing & Management System",
        version="1.0.0",
        description="Zero-trust document sharing and management backend with immediate revocation and hash-chained audit logging.",
        debug=settings.DEBUG,
        lifespan=lifespan,
    )

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception(
            "Unhandled server error on %s %s (%s)",
            request.method,
            request.url.path,
            type(exc).__name__,
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "An internal server error occurred."},
        )

    application.add_middleware(SecurityHeadersMiddleware)

    # Mount ONLY public CSS/JS static assets; private documents live outside app/static.
    application.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    application.include_router(pages.router)
    application.include_router(auth.router)
    application.include_router(documents.router)
    application.include_router(sharing.router)
    application.include_router(audit.router)
    application.include_router(admin.router)

    @application.get("/favicon.ico", include_in_schema=False)
    def favicon() -> RedirectResponse:
        """Serve SVG favicon for direct browser /favicon.ico requests."""
        return RedirectResponse(url="/static/images/favicon.svg", status_code=307)

    @application.get("/health", tags=["Health"])
    def health_check(db: Session = Depends(get_db)) -> JSONResponse:
        """Database and storage readiness check for cloud deployments."""
        try:
            db.execute(text("SELECT 1"))
            _ = settings.private_storage_path
            dialect = db.get_bind().dialect.name
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={"status": "ok", "service": settings.APP_NAME, "database": dialect},
            )
        except Exception as exc:
            logger.warning("Readiness health check failed (%s)", type(exc).__name__)
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"status": "error", "detail": "Service readiness check failed."},
            )

    return application


app = create_app()
