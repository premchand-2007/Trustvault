"""SQLAlchemy database engine, session factory, and declarative base."""

from collections.abc import Generator
from urllib.parse import urlsplit, urlunsplit

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings


class Base(DeclarativeBase):
    """Base class for all SQLAlchemy ORM models."""


def redact_database_url(url: str) -> str:
    """Return a sanitized database URI without credentials for safe logging."""
    try:
        parts = urlsplit(url)
        if not parts.netloc:
            return f"{parts.scheme}://<local>"
        host_port = parts.hostname or ""
        if parts.port:
            host_port = f"{host_port}:{parts.port}"
        netloc = f"***@{host_port}" if (parts.username or parts.password) else host_port
        return urlunsplit((parts.scheme, netloc, parts.path, "", ""))
    except Exception:
        return "<database>"


def build_engine(database_url: str | None = None) -> Engine:
    """Create SQLAlchemy engine configured for PostgreSQL (or SQLite when ENVIRONMENT=test)."""
    settings = get_settings()
    url = database_url or settings.DATABASE_URL
    connect_args: dict = {}
    engine_kwargs: dict = {"pool_pre_ping": True}

    if url.startswith("sqlite"):
        if settings.ENVIRONMENT != "test":
            raise RuntimeError("SQLite engine is only permitted when ENVIRONMENT=test.")
        connect_args["check_same_thread"] = False
    else:
        engine_kwargs["pool_size"] = 5
        engine_kwargs["max_overflow"] = 10
        engine_kwargs["pool_recycle"] = 300

    db_engine = create_engine(url, connect_args=connect_args, **engine_kwargs)

    if url.startswith("sqlite"):
        @event.listens_for(db_engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection, _connection_record) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.close()

    return db_engine


engine = build_engine()
SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)


def verify_database_connection(target_engine: Engine | None = None) -> str:
    """Verify live database connectivity and return the active SQLAlchemy dialect name."""
    eng = target_engine or engine
    try:
        with eng.connect() as conn:
            conn.execute(text("SELECT 1"))
    except SQLAlchemyError as exc:
        redacted = redact_database_url(str(eng.url))
        raise RuntimeError(
            f"Database connection check failed for {redacted}. "
            "Verify PostgreSQL DATABASE_URL, SSL settings, and network connectivity."
        ) from exc
    return eng.dialect.name


def get_db() -> Generator[Session, None, None]:
    """Provide a transactional SQLAlchemy session per HTTP request."""
    db = SessionLocal()
    try:
        yield db
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
