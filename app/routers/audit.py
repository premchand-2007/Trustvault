"""Document-level and user-scoped audit log routes."""

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.middleware.security import get_client_ip, get_current_user
from app.models.audit import AuditLog
from app.models.document import Document
from app.models.user import User
from app.services.audit_service import verify_audit_chain
from app.services.authorization import authorize_document_access

router = APIRouter(tags=["Audit"])


def serialize_audit_entries(db: Session, entries: list[AuditLog]) -> list[dict]:
    """Attach actor email/username and document filename safely for audit UI."""
    actor_ids = {e.actor_id for e in entries if e.actor_id is not None}
    doc_ids = {e.document_id for e in entries if e.document_id is not None}

    users_by_id = {}
    if actor_ids:
        for u in db.execute(select(User).where(User.id.in_(actor_ids))).scalars().all():
            users_by_id[u.id] = u

    docs_by_id = {}
    if doc_ids:
        for d in db.execute(select(Document).where(Document.id.in_(doc_ids))).scalars().all():
            docs_by_id[d.id] = d

    results = []
    for e in entries:
        actor = users_by_id.get(e.actor_id) if e.actor_id else None
        doc = docs_by_id.get(e.document_id) if e.document_id else None
        results.append(
            {
                "id": e.id,
                "actor_id": str(e.actor_id) if e.actor_id else None,
                "actor_email": actor.email if actor else None,
                "actor_username": actor.username if actor else None,
                "action": e.action,
                "document_id": str(e.document_id) if e.document_id else None,
                "document_name": doc.original_filename if doc else None,
                "timestamp": e.timestamp.isoformat(),
                "metadata": e.event_metadata or {},
                "previous_hash": e.previous_hash,
                "current_hash": e.current_hash,
            }
        )
    return results


@router.get("/documents/{document_id}/audit")
def get_document_audit(
    document_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict:
    """Return tamper-evident audit trail for a document owned by the user (or admin)."""
    doc, _ = authorize_document_access(
        db,
        user=current_user,
        document_id=document_id,
        required_action="MANAGE",
        client_ip=get_client_ip(request),
    )
    entries = (
        db.execute(
            select(AuditLog)
            .where(AuditLog.document_id == doc.id)
            .order_by(AuditLog.id.desc())
        )
        .scalars()
        .all()
    )
    integrity = verify_audit_chain(db)
    return {
        "document_id": str(doc.id),
        "chain_valid": integrity["valid"],
        "events": serialize_audit_entries(db, list(entries)),
    }


@router.get("/audit/my-activity")
def get_my_audit_activity(
    action: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict:
    """Return audit events where current user is the actor or owns the target document."""
    owned_doc_ids = select(Document.id).where(Document.owner_id == current_user.id)
    stmt = select(AuditLog).where(
        or_(
            AuditLog.actor_id == current_user.id,
            AuditLog.document_id.in_(owned_doc_ids),
        )
    )
    if action:
        stmt = stmt.where(AuditLog.action == action)

    entries = db.execute(stmt.order_by(AuditLog.id.desc()).limit(limit)).scalars().all()
    integrity = verify_audit_chain(db)
    return {
        "chain_valid": integrity["valid"],
        "events": serialize_audit_entries(db, list(entries)),
    }
