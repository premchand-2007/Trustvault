"""Alembic migration environment configured to use TrustVault DATABASE_URL."""

import logging
from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool
from sqlalchemy.exc import SQLAlchemyError

from app.config import get_settings
from app.database import Base, redact_database_url
from app.models import AuditLog, Document, DocumentPermission, User, UserSession  # noqa: F401

logger = logging.getLogger("alembic.env")

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def get_url() -> str:
    get_settings.cache_clear()
    settings = get_settings()
    return settings.DATABASE_URL


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode."""
    url = get_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        compare_type=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode."""
    get_settings.cache_clear()
    settings = get_settings()
    redacted_url = redact_database_url(settings.DATABASE_URL)
    logger.info("Running Alembic migrations against %s (env=%s)", redacted_url, settings.ENVIRONMENT)

    configuration = config.get_section(config.config_ini_section, {})
    configuration["sqlalchemy.url"] = settings.DATABASE_URL
    connectable = engine_from_config(
        configuration,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    try:
        with connectable.connect() as connection:
            if settings.ENVIRONMENT == "production" and connection.dialect.name != "postgresql":
                raise RuntimeError("Production migrations must target PostgreSQL.")
            context.configure(
                connection=connection,
                target_metadata=target_metadata,
                compare_type=True,
            )
            with context.begin_transaction():
                context.run_migrations()
    except SQLAlchemyError as exc:
        raise RuntimeError(
            f"Alembic migration connection failed for {redacted_url}. "
            "Verify Render DATABASE_URL uses the PostgreSQL Internal Database URL and the DB is running."
        ) from exc


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
