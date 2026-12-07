"""Document upload, listing, viewing, downloading, and deletion service."""

import uuid
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.document import Document
from app.models.permission import DocumentPermission
from app.models.user import User
from app.services.audit_service import record_audit
from app.services.authorization import authorize_document_access
from app.services.storage_service import delete_private_file, read_private_file, save_private_file


def upload_document(
    db: Session,
    *,
    owner: User,
    filename: str | None,
    content: bytes,
    client_ip: str | None = None,
) -> Document:
    """Validate and store a private document and commit metadata + audit log atomically."""
    safe_name, storage_key, content_type, file_size, sha256_checksum = save_private_file(
        filename, content
    )

    try:
        doc = Document(
            owner_id=owner.id,
            original_filename=safe_name,
            storage_key=storage_key,
            content_type=content_type,
            file_size=file_size,
            sha256_checksum=sha256_checksum,
            is_deleted=False,
        )
        db.add(doc)
        db.flush()

        record_audit(
            db,
            action="DOCUMENT_UPLOAD",
            actor_id=owner.id,
            document_id=doc.id,
            metadata={
                "filename": safe_name,
                "content_type": content_type,
                "file_size": file_size,
                "sha256": sha256_checksum,
                "ip": client_ip,
            },
        )
        db.commit()
        db.refresh(doc)
        return doc
    except Exception:
        db.rollback()
        delete_private_file(storage_key)
        raise


def list_owned_documents(db: Session, *, owner_id: uuid.UUID) -> list[Document]:
    """Return active documents owned by the user."""
    return list(
        db.execute(
            select(Document)
            .where(Document.owner_id == owner_id, Document.is_deleted.is_(False))
            .order_by(Document.created_at.desc())
        )
        .scalars()
        .all()
    )


def list_shared_with_user(
    db: Session, *, user_id: uuid.UUID
) -> list[tuple[DocumentPermission, Document, User]]:
    """Return active non-revoked permissions and document/owner metadata shared with user."""
    stmt = (
        select(DocumentPermission, Document, User)
        .join(Document, DocumentPermission.document_id == Document.id)
        .join(User, Document.owner_id == User.id)
        .where(
            DocumentPermission.shared_with_user_id == user_id,
            DocumentPermission.is_active.is_(True),
            DocumentPermission.revoked_at.is_(None),
            Document.is_deleted.is_(False),
        )
        .order_by(DocumentPermission.created_at.desc())
    )
    return list(db.execute(stmt).all())


def get_document_metadata(
    db: Session,
    *,
    user: User,
    document_id: uuid.UUID,
    client_ip: str | None = None,
) -> tuple[Document, str]:
    """Verify at least VIEW access and return document + effective permission."""
    return authorize_document_access(
        db,
        user=user,
        document_id=document_id,
        required_action="VIEW",
        client_ip=client_ip,
    )


def get_document_for_view(
    db: Session,
    *,
    user: User,
    document_id: uuid.UUID,
    client_ip: str | None = None,
) -> tuple[Document, str, bytes]:
    """Authorize VIEW access, read private file bytes, and commit DOCUMENT_VIEW audit log."""
    doc, level = authorize_document_access(
        db,
        user=user,
        document_id=document_id,
        required_action="VIEW",
        client_ip=client_ip,
    )
    content = read_private_file(doc.storage_key)
    record_audit(
        db,
        action="DOCUMENT_VIEW",
        actor_id=user.id,
        document_id=doc.id,
        metadata={"permission_level": level, "filename": doc.original_filename, "ip": client_ip},
    )
    db.commit()
    return doc, level, content


def get_document_for_download(
    db: Session,
    *,
    user: User,
    document_id: uuid.UUID,
    client_ip: str | None = None,
) -> tuple[Document, str, bytes]:
    """Authorize DOWNLOAD access, read private file bytes, and commit DOCUMENT_DOWNLOAD audit log."""
    doc, level = authorize_document_access(
        db,
        user=user,
        document_id=document_id,
        required_action="DOWNLOAD",
        client_ip=client_ip,
    )
    content = read_private_file(doc.storage_key)
    record_audit(
        db,
        action="DOCUMENT_DOWNLOAD",
        actor_id=user.id,
        document_id=doc.id,
        metadata={"permission_level": level, "filename": doc.original_filename, "ip": client_ip},
    )
    db.commit()
    return doc, level, content


def delete_document(
    db: Session,
    *,
    user: User,
    document_id: uuid.UUID,
    client_ip: str | None = None,
) -> None:
    """Owner/admin delete: soft-delete metadata to preserve audit FK, revoke all shares, erase bytes."""
    doc, _ = authorize_document_access(
        db,
        user=user,
        document_id=document_id,
        required_action="MANAGE",
        client_ip=client_ip,
    )

    now = datetime.now(timezone.utc)
    doc.is_deleted = True
    doc.deleted_at = now
    storage_key = doc.storage_key

    active_perms = db.execute(
        select(DocumentPermission).where(
            DocumentPermission.document_id == doc.id,
            DocumentPermission.is_active.is_(True),
        )
    ).scalars().all()
    for perm in active_perms:
        perm.is_active = False
        perm.revoked_at = now

    record_audit(
        db,
        action="DOCUMENT_DELETE",
        actor_id=user.id,
        document_id=doc.id,
        metadata={
            "filename": doc.original_filename,
            "revoked_permissions": len(active_perms),
            "ip": client_ip,
        },
    )
    db.commit()
    delete_private_file(storage_key)
