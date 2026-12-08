"""Tamper-evident SHA-256 hash-chained audit logging service (Guarantee G5)."""

import hashlib
import hmac
import json
import threading
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import event, select, text
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.audit import AuditLog

GENESIS_HASH = "0" * 64
_AUDIT_CHAIN_SEMAPHORE = threading.BoundedSemaphore(1)


@event.listens_for(Session, "after_transaction_end")
def _release_audit_chain_lock(session: Session, transaction) -> None:
    """Release the chain lock once the session's top-level transaction commits or rolls back."""
    if transaction.parent is None and session.info.pop("_holds_audit_lock", False):
        _AUDIT_CHAIN_SEMAPHORE.release()

AUDIT_ACTIONS = frozenset(
    {
        "USER_REGISTER",
        "LOGIN_SUCCESS",
        "LOGIN_FAILURE",
        "LOGOUT",
        "DOCUMENT_UPLOAD",
        "DOCUMENT_VIEW",
        "DOCUMENT_DOWNLOAD",
        "DOCUMENT_SHARE",
        "DOCUMENT_PERMISSION_UPDATE",
        "DOCUMENT_REVOKE",
        "DOCUMENT_DELETE",
        "ACCESS_DENIED",
        "ADMIN_AUDIT_VERIFY",
    }
)


def _normalize_timestamp(ts: datetime) -> datetime:
    """Normalize datetimes across PostgreSQL (tz-aware) and SQLite (naive)."""
    if ts.tzinfo is None:
        return ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc)


def compute_entry_hash(
    *,
    actor_id: uuid.UUID | None,
    action: str,
    document_id: uuid.UUID | None,
    timestamp: datetime,
    event_metadata: dict[str, Any],
    previous_hash: str,
) -> str:
    """Compute canonical SHA-256 digest binding this entry to the previous hash."""
    normalized_ts = _normalize_timestamp(timestamp).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    payload = {
        "actor_id": str(actor_id) if actor_id is not None else None,
        "action": action,
        "document_id": str(document_id) if document_id is not None else None,
        "timestamp": normalized_ts,
        "metadata": event_metadata or {},
        "previous_hash": previous_hash,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_checkpoint_hmac(head_hash: str, total_records: int) -> str:
    """Compute an HMAC-SHA256 checkpoint over chain head and count for external anchoring."""
    settings = get_settings()
    msg = f"{total_records}:{head_hash}".encode("utf-8")
    return hmac.new(settings.AUDIT_HMAC_KEY.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def record_audit(
    db: Session,
    *,
    action: str,
    actor_id: uuid.UUID | None = None,
    document_id: uuid.UUID | None = None,
    metadata: dict[str, Any] | None = None,
) -> AuditLog:
    """Append an immutable hash-chained audit record inside the caller's transaction.

    Must be serialized to prevent concurrent forks in the hash chain.
    """
    if action not in AUDIT_ACTIONS:
        raise ValueError(f"Unsupported audit action: {action}")

    safe_metadata = dict(metadata or {})
    now = datetime.now(timezone.utc)

    if not db.info.get("_holds_audit_lock"):
        _AUDIT_CHAIN_SEMAPHORE.acquire()
        db.info["_holds_audit_lock"] = True

    try:
        bind = db.get_bind()
        if bind is not None and bind.dialect.name == "postgresql":
            db.execute(text("SELECT pg_advisory_xact_lock(735701)"))

        last_entry = db.execute(
            select(AuditLog).order_by(AuditLog.id.desc()).limit(1)
        ).scalar_one_or_none()
        previous_hash = last_entry.current_hash if last_entry is not None else GENESIS_HASH

        current_hash = compute_entry_hash(
            actor_id=actor_id,
            action=action,
            document_id=document_id,
            timestamp=now,
            event_metadata=safe_metadata,
            previous_hash=previous_hash,
        )

        entry = AuditLog(
            actor_id=actor_id,
            action=action,
            document_id=document_id,
            timestamp=now,
            event_metadata=safe_metadata,
            previous_hash=previous_hash,
            current_hash=current_hash,
        )
        db.add(entry)
        db.flush()
        return entry
    except Exception:
        if not db.in_transaction() and db.info.pop("_holds_audit_lock", False):
            _AUDIT_CHAIN_SEMAPHORE.release()
        raise


def record_audit_and_commit(
    db: Session,
    *,
    action: str,
    actor_id: uuid.UUID | None = None,
    document_id: uuid.UUID | None = None,
    metadata: dict[str, Any] | None = None,
) -> AuditLog:
    """Record and immediately commit an audit event (used before raising HTTP 401/403/404)."""
    entry = record_audit(
        db,
        action=action,
        actor_id=actor_id,
        document_id=document_id,
        metadata=metadata,
    )
    db.commit()
    return entry


def verify_audit_chain(db: Session) -> dict[str, Any]:
    """Walk the entire audit chain and detect modifications, deletions, or reordering."""
    entries = db.execute(select(AuditLog).order_by(AuditLog.id.asc())).scalars().all()
    total = len(entries)
    expected_prev = GENESIS_HASH
    expected_id: int | None = 1 if total > 0 else None

    for index, entry in enumerate(entries):
        if expected_id is not None and entry.id != expected_id:
            return {
                "valid": False,
                "total_records": total,
                "checked_records": index,
                "broken_at_id": entry.id,
                "error": f"Sequence gap detected before audit ID {entry.id} (expected {expected_id}).",
                "head_hash": expected_prev,
                "checkpoint_hmac": compute_checkpoint_hmac(expected_prev, index),
            }

        if entry.previous_hash != expected_prev:
            return {
                "valid": False,
                "total_records": total,
                "checked_records": index,
                "broken_at_id": entry.id,
                "error": f"Previous hash mismatch at audit ID {entry.id}.",
                "head_hash": expected_prev,
                "checkpoint_hmac": compute_checkpoint_hmac(expected_prev, index),
            }

        recomputed = compute_entry_hash(
            actor_id=entry.actor_id,
            action=entry.action,
            document_id=entry.document_id,
            timestamp=entry.timestamp,
            event_metadata=entry.event_metadata or {},
            previous_hash=entry.previous_hash,
        )
        if recomputed != entry.current_hash:
            return {
                "valid": False,
                "total_records": total,
                "checked_records": index,
                "broken_at_id": entry.id,
                "error": f"Hash digest mismatch (tampered payload) at audit ID {entry.id}.",
                "head_hash": expected_prev,
                "checkpoint_hmac": compute_checkpoint_hmac(expected_prev, index),
            }

        expected_prev = entry.current_hash
        expected_id = entry.id + 1

    return {
        "valid": True,
        "total_records": total,
        "checked_records": total,
        "broken_at_id": None,
        "error": None,
        "head_hash": expected_prev,
        "checkpoint_hmac": compute_checkpoint_hmac(expected_prev, total),
    }


def verify_audit_checkpoint(
    db: Session, *, expected_total: int, expected_head_hash: str, expected_hmac: str
) -> bool:
    """Detect tail truncation or full-chain replacement against an external checkpoint."""
    expected_digest = compute_checkpoint_hmac(expected_head_hash, expected_total)
    if not hmac.compare_digest(expected_digest, expected_hmac):
        return False
    report = verify_audit_chain(db)
    return (
        report["valid"] is True
        and report["total_records"] == expected_total
        and report["head_hash"] == expected_head_hash
    )
