"""Tamper-evident append-only audit log ORM model."""

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import JSON, BigInteger, DateTime, ForeignKey, Integer, String, Uuid, event
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, Session, mapped_column, relationship

from app.database import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class AuditLog(Base):
    """Append-only, SHA-256 hash-chained audit record."""

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"),
        primary_key=True,
        autoincrement=True,
    )
    actor_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    document_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("documents.id", ondelete="RESTRICT"), nullable=True, index=True
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )
    event_metadata: Mapped[dict[str, Any]] = mapped_column(
        "metadata",
        JSONB().with_variant(JSON, "sqlite"),
        nullable=False,
        default=dict,
    )
    previous_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    current_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)

    actor = relationship("User", foreign_keys=[actor_id])


@event.listens_for(AuditLog, "before_update")
def _prevent_audit_update(_mapper, _connection, _target) -> None:
    raise PermissionError("Audit logs are append-only and cannot be modified via the application.")


@event.listens_for(AuditLog, "before_delete")
def _prevent_audit_delete(_mapper, _connection, _target) -> None:
    raise PermissionError("Audit logs are append-only and cannot be deleted via the application.")


@event.listens_for(Session, "do_orm_execute")
def _prevent_bulk_audit_mutation(execute_state) -> None:
    """Block bulk ORM update/delete statements targeting AuditLog."""
    if execute_state.is_update or execute_state.is_delete:
        stmt = execute_state.statement
        target_table = getattr(stmt, "table", None)
        if target_table is not None and target_table.name == AuditLog.__tablename__:
            raise PermissionError("Audit logs are append-only and cannot be bulk-modified or deleted.")
