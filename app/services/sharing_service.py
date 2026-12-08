"""Document sharing and immediate revocation service (Guarantees G2, G3, G4)."""

import uuid
from datetime import datetime, timezone
from typing import Literal

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.permission import DocumentPermission
from app.models.user import User
from app.services.audit_service import record_audit
from app.services.authorization import authorize_document_access


def search_users_by_email(
    db: Session, *, query: str, exclude_user_id: uuid.UUID
) -> list[User]:
    """Search active registered users by email fragment."""
    cleaned = query.strip().lower()
    if len(cleaned) < 2:
        return []
    return list(
        db.execute(
            select(User)
            .where(
                User.email.ilike(f"%{cleaned}%"),
                User.id != exclude_user_id,
                User.is_active.is_(True),
            )
            .order_by(User.email.asc())
            .limit(10)
        )
        .scalars()
        .all()
    )


def share_document(
    db: Session,
    *,
    actor: User,
    document_id: uuid.UUID,
    recipient_email: str,
    permission_level: Literal["VIEW", "DOWNLOAD"],
    client_ip: str | None = None,
) -> tuple[DocumentPermission, User]:
    """Grant VIEW or DOWNLOAD access to a registered user (owner/admin only)."""
    doc, _ = authorize_document_access(
        db,
        user=actor,
        document_id=document_id,
        required_action="MANAGE",
        client_ip=client_ip,
    )

    recipient = db.execute(
        select(User).where(User.email == recipient_email, User.is_active.is_(True))
    ).scalar_one_or_none()
    if recipient is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Recipient user not found.",
        )

    if recipient.id == doc.owner_id or recipient.id == actor.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot share a document with its owner or yourself.",
        )

    existing_active = db.execute(
        select(DocumentPermission).where(
            DocumentPermission.document_id == doc.id,
            DocumentPermission.shared_with_user_id == recipient.id,
            DocumentPermission.is_active.is_(True),
        )
    ).scalar_one_or_none()
    if existing_active is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This user already has active access to this document. Revoke access before re-sharing.",
        )

    permission = DocumentPermission(
        document_id=doc.id,
        owner_id=doc.owner_id,
        shared_with_user_id=recipient.id,
        permission_level=permission_level,
        is_active=True,
    )
    db.add(permission)
    try:
        db.flush()
        record_audit(
            db,
            action="DOCUMENT_SHARE",
            actor_id=actor.id,
            document_id=doc.id,
            metadata={
                "permission_id": str(permission.id),
                "recipient_id": str(recipient.id),
                "recipient_email": recipient.email,
                "permission_level": permission_level,
                "ip": client_ip,
            },
        )
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Active sharing permission already exists for this recipient.",
        ) from exc

    db.refresh(permission)
    return permission, recipient


def list_document_permissions(
    db: Session,
    *,
    actor: User,
    document_id: uuid.UUID,
    client_ip: str | None = None,
) -> list[tuple[DocumentPermission, User]]:
    """List active and revoked permissions for a document (owner/admin only)."""
    doc, _ = authorize_document_access(
        db,
        user=actor,
        document_id=document_id,
        required_action="MANAGE",
        client_ip=client_ip,
    )
    stmt = (
        select(DocumentPermission, User)
        .join(User, DocumentPermission.shared_with_user_id == User.id)
        .where(DocumentPermission.document_id == doc.id)
        .order_by(DocumentPermission.created_at.desc())
    )
    return list(db.execute(stmt).all())


def revoke_permission(
    db: Session,
    *,
    actor: User,
    document_id: uuid.UUID,
    permission_id: uuid.UUID,
    client_ip: str | None = None,
) -> DocumentPermission:
    """Immediately revoke a sharing permission in PostgreSQL (Guarantee G2)."""
    doc, _ = authorize_document_access(
        db,
        user=actor,
        document_id=document_id,
        required_action="MANAGE",
        client_ip=client_ip,
    )

    stmt = select(DocumentPermission).where(
        DocumentPermission.id == permission_id,
        DocumentPermission.document_id == doc.id,
    )
    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update()

    permission = db.execute(stmt).scalar_one_or_none()
    if permission is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Sharing permission not found.",
        )

    if not permission.is_active:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Sharing permission is already revoked.",
        )

    permission.is_active = False
    permission.revoked_at = datetime.now(timezone.utc)

    record_audit(
        db,
        action="DOCUMENT_REVOKE",
        actor_id=actor.id,
        document_id=doc.id,
        metadata={
            "permission_id": str(permission.id),
            "revoked_user_id": str(permission.shared_with_user_id),
            "previous_level": permission.permission_level,
            "ip": client_ip,
        },
    )
    db.commit()
    db.refresh(permission)
    return permission


def update_permission_level(
    db: Session,
    *,
    actor: User,
    document_id: uuid.UUID,
    permission_id: uuid.UUID,
    new_level: Literal["VIEW", "DOWNLOAD"],
    client_ip: str | None = None,
) -> DocumentPermission:
    """Modify an active permission level between VIEW and DOWNLOAD (owner/admin only)."""
    doc, _ = authorize_document_access(
        db,
        user=actor,
        document_id=document_id,
        required_action="MANAGE",
        client_ip=client_ip,
    )

    stmt = select(DocumentPermission).where(
        DocumentPermission.id == permission_id,
        DocumentPermission.document_id == doc.id,
    )
    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update()

    permission = db.execute(stmt).scalar_one_or_none()
    if permission is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Sharing permission not found.",
        )

    if not permission.is_active:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot modify a revoked sharing permission.",
        )

    old_level = permission.permission_level
    if old_level == new_level:
        return permission

    permission.permission_level = new_level
    record_audit(
        db,
        action="DOCUMENT_PERMISSION_UPDATE",
        actor_id=actor.id,
        document_id=doc.id,
        metadata={
            "permission_id": str(permission.id),
            "recipient_id": str(permission.shared_with_user_id),
            "old_level": old_level,
            "new_level": new_level,
            "ip": client_ip,
        },
    )
    db.commit()
    db.refresh(permission)
    return permission
