"""Backend authorisation enforcement (Guarantees G1, G2, G3, G4)."""

import uuid
from typing import Literal

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.document import Document
from app.models.permission import DocumentPermission
from app.models.user import User
from app.services.audit_service import record_audit_and_commit


def authorize_document_access(
    db: Session,
    *,
    user: User,
    document_id: uuid.UUID,
    required_action: Literal["VIEW", "DOWNLOAD", "MANAGE"],
    client_ip: str | None = None,
) -> tuple[Document, Literal["OWNER", "VIEW", "DOWNLOAD"]]:
    """Enforce G1-G4 directly against PostgreSQL on every single request.

    Never caches authorization decisions and never trusts client-supplied IDs or roles.
    """
    document = db.execute(
        select(Document).where(Document.id == document_id, Document.is_deleted.is_(False))
    ).scalar_one_or_none()

    if document is None:
        record_audit_and_commit(
            db,
            action="ACCESS_DENIED",
            actor_id=user.id,
            document_id=None,
            metadata={
                "probed_document_id": str(document_id),
                "required_action": required_action,
                "reason": "document_not_found",
                "ip": client_ip,
            },
        )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document not found.",
        )

    if document.owner_id == user.id:
        return document, "OWNER"

    if required_action == "MANAGE":
        if user.role == "ADMIN":
            return document, "OWNER"
        record_audit_and_commit(
            db,
            action="ACCESS_DENIED",
            actor_id=user.id,
            document_id=document.id,
            metadata={
                "required_action": required_action,
                "reason": "owner_only_operation",
                "ip": client_ip,
            },
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the document owner can perform this action.",
        )

    # Fresh database check for active, non-revoked sharing permission (G2).
    perm_stmt = select(DocumentPermission).where(
        DocumentPermission.document_id == document.id,
        DocumentPermission.shared_with_user_id == user.id,
        DocumentPermission.is_active.is_(True),
        DocumentPermission.revoked_at.is_(None),
    )
    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        perm_stmt = perm_stmt.with_for_update()

    permission = db.execute(perm_stmt).scalar_one_or_none()

    if permission is None:
        record_audit_and_commit(
            db,
            action="ACCESS_DENIED",
            actor_id=user.id,
            document_id=document.id,
            metadata={
                "required_action": required_action,
                "reason": "no_active_permission",
                "ip": client_ip,
            },
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to access this document.",
        )

    if required_action == "DOWNLOAD" and permission.permission_level != "DOWNLOAD":
        record_audit_and_commit(
            db,
            action="ACCESS_DENIED",
            actor_id=user.id,
            document_id=document.id,
            metadata={
                "required_action": required_action,
                "granted_level": permission.permission_level,
                "reason": "view_only_cannot_download",
                "ip": client_ip,
            },
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Download is not permitted for VIEW-only access.",
        )

    granted: Literal["VIEW", "DOWNLOAD"] = (
        "DOWNLOAD" if permission.permission_level == "DOWNLOAD" else "VIEW"
    )
    return document, granted
