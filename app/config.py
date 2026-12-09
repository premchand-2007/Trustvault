"""Application configuration loaded from environment variables."""

from functools import lru_cache
import os
from pathlib import Path
from typing import Literal

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parent.parent


def _normalize_database_url(url: str) -> str:
    """Normalize PostgreSQL URLs to SQLAlchemy's psycopg (v3) driver."""
    cleaned = url.strip()
    if cleaned.startswith("postgres://"):
        return "postgresql+psycopg://" + cleaned[len("postgres://"):]
    if cleaned.startswith("postgresql://"):
        return "postgresql+psycopg://" + cleaned[len("postgresql://"):]
    if cleaned.startswith("postgresql+psycopg2://"):
        return "postgresql+psycopg://" + cleaned[len("postgresql+psycopg2://"):]
    return cleaned


class Settings(BaseSettings):
    """Runtime settings backed by environment variables and .env file."""

    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "TrustVault"
    ENVIRONMENT: Literal["development", "production", "test"] = "development"
    DEBUG: bool = False

    DATABASE_URL: str = "postgresql+psycopg://postgres:postgres@localhost:5432/trustvault"

    SECRET_KEY: str = "dev-insecure-change-me-in-production-trustvault-key"
    AUDIT_HMAC_KEY: str = "dev-insecure-change-me-in-production-audit-hmac-key"

    SESSION_TTL_MINUTES: int = 60
    COOKIE_SECURE: bool = False
    COOKIE_SAMESITE: Literal["lax", "strict", "none"] = "lax"
    SESSION_COOKIE_NAME: str = "tv_session"
    CSRF_COOKIE_NAME: str = "tv_csrf"

    LOGIN_MAX_ATTEMPTS: int = 5
    LOGIN_WINDOW_MINUTES: int = 15

    PRIVATE_STORAGE_DIR: str = "./private_storage"
    MAX_FILE_SIZE_BYTES: int = 10 * 1024 * 1024  # 10 MB

    @field_validator("DATABASE_URL", mode="before")
    @classmethod
    def normalize_db_url(cls, value: str) -> str:
        return _normalize_database_url(value)

    @model_validator(mode="after")
    def validate_database_and_environment(self) -> "Settings":
        """Enforce PostgreSQL outside isolated test runs and strong secrets in production."""
        is_postgres = self.DATABASE_URL.startswith("postgresql+psycopg://")
        is_sqlite = self.DATABASE_URL.startswith("sqlite")

        if self.ENVIRONMENT == "production":
            if "DATABASE_URL" not in self.model_fields_set:
                raise ValueError(
                    "Production mode requires DATABASE_URL to be explicitly configured "
                    "(default localhost database is prohibited)."
                )
            if not is_postgres:
                raise ValueError(
                    "Production mode requires a PostgreSQL DATABASE_URL (SQLite is prohibited)."
                )
            if "dev-insecure" in self.SECRET_KEY or "CHANGE_ME" in self.SECRET_KEY:
                raise ValueError("Production mode requires a strong non-default SECRET_KEY.")
            if "dev-insecure" in self.AUDIT_HMAC_KEY or "CHANGE_ME" in self.AUDIT_HMAC_KEY:
                raise ValueError("Production mode requires a strong non-default AUDIT_HMAC_KEY.")
            if "COOKIE_SECURE" not in self.model_fields_set:
                self.COOKIE_SECURE = True
            self.DEBUG = False
        elif self.ENVIRONMENT == "development":
            if not is_postgres:
                raise ValueError(
                    "Development mode requires a PostgreSQL DATABASE_URL. "
                    "SQLite is only permitted when ENVIRONMENT=test."
                )
        else:
            if not (is_postgres or is_sqlite):
                raise ValueError("Unsupported DATABASE_URL scheme.")

        return self

    @property
    def private_storage_path(self) -> Path:
        """Resolve and ensure private storage directory sits outside static web files."""
        raw_dir = self.PRIVATE_STORAGE_DIR
        if raw_dir == "./private_storage" and os.getenv("VERCEL"):
            raw_dir = "/tmp/trustvault_private"
        raw = Path(raw_dir)
        resolved = raw.resolve() if raw.is_absolute() else (BASE_DIR / raw).resolve()
        static_dir = (BASE_DIR / "app" / "static").resolve()
        if resolved == static_dir or static_dir in resolved.parents:
            raise ValueError("PRIVATE_STORAGE_DIR must never reside inside app/static.")
        try:
            resolved.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise RuntimeError(
                f"Private storage directory '{resolved}' is not writable. "
                "Configure PRIVATE_STORAGE_DIR to a writable persistent path."
            ) from exc
        return resolved


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
