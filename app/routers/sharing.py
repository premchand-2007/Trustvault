"""Document sharing and permission revocation routes (Guarantees G2, G3, G4)."""

import uuid

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.middleware.security import get_client_ip, get_current_user, require_csrf
from app.models.session import UserSession
from app.models.user import User
from app.schemas.sharing import PermissionResponse, PermissionUpdateRequest, ShareDocumentRequest
from app.services.sharing_service import (
    list_document_permissions,
    revoke_permission,
    share_document,
    update_permission_level,
)

router = APIRouter(prefix="/documents", tags=["Sharing"])


@router.post(
    "/{document_id}/share",
    response_model=PermissionResponse,
    status_code=status.HTTP_201_CREATED,
)
def grant_share(
    document_id: uuid.UUID,
    payload: ShareDocumentRequest,
    request: Request,
    db: Session = Depends(get_db),
    session_and_user: tuple[UserSession, User] = Depends(require_csrf),
) -> PermissionResponse:
    """Share a document with a specific registered user (owner/admin only)."""
    _, actor = session_and_user
    perm, recipient = share_document(
        db,
        actor=actor,
        document_id=document_id,
        recipient_email=payload.recipient_email,
        permission_level=payload.permission_level,
        client_ip=get_client_ip(request),
    )
    return PermissionResponse(
        id=perm.id,
        document_id=perm.document_id,
        owner_id=perm.owner_id,
        shared_with_user_id=perm.shared_with_user_id,
        recipient_username=recipient.username,
        recipient_email=recipient.email,
        permission_level=perm.permission_level,  # type: ignore[arg-type]
        is_active=perm.is_active,
        created_at=perm.created_at,
        revoked_at=perm.revoked_at,
    )


@router.get("/{document_id}/permissions", response_model=list[PermissionResponse])
def get_permissions(
    document_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[PermissionResponse]:
    """List sharing permissions for a document (owner/admin only)."""
    rows = list_document_permissions(
        db,
        actor=current_user,
        document_id=document_id,
        client_ip=get_client_ip(request),
    )
    return [
        PermissionResponse(
            id=perm.id,
            document_id=perm.document_id,
            owner_id=perm.owner_id,
            shared_with_user_id=perm.shared_with_user_id,
            recipient_username=recipient.username,
            recipient_email=recipient.email,
            permission_level=perm.permission_level,  # type: ignore[arg-type]
            is_active=perm.is_active,
            created_at=perm.created_at,
            revoked_at=perm.revoked_at,
        )
        for perm, recipient in rows
    ]


@router.delete(
    "/{document_id}/permissions/{permission_id}",
    response_model=PermissionResponse,
    status_code=status.HTTP_200_OK,
)
def revoke_share(
    document_id: uuid.UUID,
    permission_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    session_and_user: tuple[UserSession, User] = Depends(require_csrf),
) -> PermissionResponse:
    """Immediately revoke a sharing permission (owner/admin only)."""
    _, actor = session_and_user
    perm = revoke_permission(
        db,
        actor=actor,
        document_id=document_id,
        permission_id=permission_id,
        client_ip=get_client_ip(request),
    )
    recipient = db.get(User, perm.shared_with_user_id)
    return PermissionResponse(
        id=perm.id,
        document_id=perm.document_id,
        owner_id=perm.owner_id,
        shared_with_user_id=perm.shared_with_user_id,
        recipient_username=recipient.username if recipient else "unknown",
        recipient_email=recipient.email if recipient else "unknown",
        permission_level=perm.permission_level,  # type: ignore[arg-type]
        is_active=perm.is_active,
        created_at=perm.created_at,
        revoked_at=perm.revoked_at,
    )


@router.patch(
    "/{document_id}/permissions/{permission_id}",
    response_model=PermissionResponse,
    status_code=status.HTTP_200_OK,
)
def modify_share_permission(
    document_id: uuid.UUID,
    permission_id: uuid.UUID,
    payload: PermissionUpdateRequest,
    request: Request,
    db: Session = Depends(get_db),
    session_and_user: tuple[UserSession, User] = Depends(require_csrf),
) -> PermissionResponse:
    """Update an active sharing permission between VIEW and DOWNLOAD (owner/admin only)."""
    _, actor = session_and_user
    perm = update_permission_level(
        db,
        actor=actor,
        document_id=document_id,
        permission_id=permission_id,
        new_level=payload.permission_level,
        client_ip=get_client_ip(request),
    )
    recipient = db.get(User, perm.shared_with_user_id)
    return PermissionResponse(
        id=perm.id,
        document_id=perm.document_id,
        owner_id=perm.owner_id,
        shared_with_user_id=perm.shared_with_user_id,
        recipient_username=recipient.username if recipient else "unknown",
        recipient_email=recipient.email if recipient else "unknown",
        permission_level=perm.permission_level,  # type: ignore[arg-type]
        is_active=perm.is_active,
        created_at=perm.created_at,
        revoked_at=perm.revoked_at,
    )
