"""TrustVault FastAPI application entrypoint."""

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import engine, get_db, verify_database_connection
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
    logger.info(
        "TrustVault starting in %s mode; db_dialect=%s; private storage at %s",
        settings.ENVIRONMENT,
        engine.dialect.name,
        storage_dir,
    )
    yield


def create_app() -> FastAPI:
    """Build and configure the TrustVault FastAPI application."""
    settings = get_settings()

    application = FastAPI(
        title=f"{settings.APP_NAME} – Secure Document Sharing API",
        version="1.0.0",
        description="Zero-trust document sharing backend with immediate revocation and hash-chained audit logging.",
        lifespan=lifespan,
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
    def health_check(db: Session = Depends(get_db)) -> dict[str, str]:
        """Database and storage readiness check for cloud deployments."""
        db.execute(text("SELECT 1"))
        _ = settings.private_storage_path
        dialect = db.get_bind().dialect.name
        return {"status": "ok", "service": settings.APP_NAME, "database": dialect}

    return application


app = create_app()
