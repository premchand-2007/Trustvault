"""Administrator-only system inspection and audit integrity verification routes."""

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.middleware.security import get_client_ip, require_admin
from app.models.audit import AuditLog
from app.models.document import Document
from app.models.permission import DocumentPermission
from app.models.user import User
from app.routers.audit import serialize_audit_entries
from app.schemas.auth import UserResponse
from app.services.audit_service import record_audit_and_commit, verify_audit_chain

router = APIRouter(prefix="/admin", tags=["Admin"])


@router.get("/overview")
def admin_overview(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_admin),
) -> dict:
    """Return high-level system statistics and audit chain status for admins."""
    total_users = db.execute(select(func.count()).select_from(User)).scalar_one()
    total_documents = db.execute(
        select(func.count()).select_from(Document).where(Document.is_deleted.is_(False))
    ).scalar_one()
    total_permissions = db.execute(
        select(func.count()).select_from(DocumentPermission)
    ).scalar_one()
    active_permissions = db.execute(
        select(func.count())
        .select_from(DocumentPermission)
        .where(DocumentPermission.is_active.is_(True))
    ).scalar_one()
    recent = (
        db.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(15))
        .scalars()
        .all()
    )
    integrity = verify_audit_chain(db)
    return {
        "total_users": total_users,
        "total_documents": total_documents,
        "total_permissions": total_permissions,
        "active_permissions": active_permissions,
        "integrity": integrity,
        "recent_events": serialize_audit_entries(db, list(recent)),
    }


@router.get("/users", response_model=list[UserResponse])
def admin_list_users(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_admin),
) -> list[UserResponse]:
    """List registered users (safe fields only; never password hashes)."""
    users = db.execute(select(User).order_by(User.created_at.desc())).scalars().all()
    return [UserResponse.model_validate(u) for u in users]


@router.get("/audit")
def admin_get_audit(
    action: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _admin: User = Depends(require_admin),
) -> dict:
    """Inspect global audit trail with optional action filter."""
    stmt = select(AuditLog)
    if action:
        stmt = stmt.where(AuditLog.action == action)
    entries = (
        db.execute(stmt.order_by(AuditLog.id.desc()).offset(offset).limit(limit))
        .scalars()
        .all()
    )
    return {
        "count": len(entries),
        "events": serialize_audit_entries(db, list(entries)),
    }


@router.get("/audit/verify")
def admin_verify_audit_chain(
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> dict:
    """Verify SHA-256 hash chain integrity across all audit records and log verification."""
    report = verify_audit_chain(db)
    record_audit_and_commit(
        db,
        action="ADMIN_AUDIT_VERIFY",
        actor_id=admin.id,
        metadata={
            "valid": report["valid"],
            "checked_records": report["checked_records"],
            "ip": get_client_ip(request),
        },
    )
    return report
