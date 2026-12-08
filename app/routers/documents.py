"""Protected document upload, listing, viewing, downloading, and deletion routes."""

import uuid
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, HTTPException, Request, Response, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.middleware.security import get_client_ip, get_current_user, require_csrf
from app.models.document import Document
from app.models.session import UserSession
from app.models.user import User
from app.schemas.document import DocumentResponse, SharedDocumentResponse
from app.services.document_service import (
    delete_document,
    get_document_for_download,
    get_document_for_view,
    get_document_metadata,
    list_owned_documents,
    list_shared_with_user,
    upload_document,
)

router = APIRouter(prefix="/documents", tags=["Documents"])


def _build_content_disposition(disposition_type: str, filename: str) -> str:
    ascii_safe = filename.replace('"', "_").replace(";", "_")
    encoded = quote(filename, safe="")
    return f"{disposition_type}; filename=\"{ascii_safe}\"; filename*=UTF-8''{encoded}"


def _to_document_response(
    doc: Document,
    owner: User,
    permission_level: str,
) -> DocumentResponse:
    return DocumentResponse(
        id=doc.id,
        owner_id=doc.owner_id,
        owner_username=owner.username,
        owner_email=owner.email,
        original_filename=doc.original_filename,
        content_type=doc.content_type,
        file_size=doc.file_size,
        sha256_checksum=doc.sha256_checksum,
        permission_level=permission_level,  # type: ignore[arg-type]
        created_at=doc.created_at,
        updated_at=doc.updated_at,
    )


@router.post("/upload", response_model=DocumentResponse, status_code=status.HTTP_201_CREATED)
async def upload_file(
    request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    session_and_user: tuple[UserSession, User] = Depends(require_csrf),
) -> DocumentResponse:
    """Upload a confidential document to private storage (private by default)."""
    _, user = session_and_user
    settings = get_settings()
    content = await file.read(settings.MAX_FILE_SIZE_BYTES + 1)
    if len(content) > settings.MAX_FILE_SIZE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"File exceeds maximum allowed size of {settings.MAX_FILE_SIZE_BYTES} bytes.",
        )
    doc = upload_document(
        db,
        owner=user,
        filename=file.filename,
        content=content,
        client_ip=get_client_ip(request),
    )
    return _to_document_response(doc, user, "OWNER")


@router.get("/owned", response_model=list[DocumentResponse])
def get_owned_documents(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[DocumentResponse]:
    """List documents owned by the authenticated user."""
    docs = list_owned_documents(db, owner_id=current_user.id)
    return [_to_document_response(doc, current_user, "OWNER") for doc in docs]


@router.get("/shared-with-me", response_model=list[SharedDocumentResponse])
def get_shared_with_me(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[SharedDocumentResponse]:
    """List documents currently shared with the authenticated user."""
    rows = list_shared_with_user(db, user_id=current_user.id)
    return [
        SharedDocumentResponse(
            permission_id=perm.id,
            document_id=doc.id,
            original_filename=doc.original_filename,
            content_type=doc.content_type,
            file_size=doc.file_size,
            owner_id=owner.id,
            owner_username=owner.username,
            owner_email=owner.email,
            permission_level=perm.permission_level,  # type: ignore[arg-type]
            shared_at=perm.created_at,
        )
        for perm, doc, owner in rows
    ]


@router.get("/{document_id}", response_model=DocumentResponse)
def get_document_details(
    document_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> DocumentResponse:
    """Get document metadata if user is owner or holds an active sharing permission."""
    doc, level = get_document_metadata(
        db,
        user=current_user,
        document_id=document_id,
        client_ip=get_client_ip(request),
    )
    owner = db.execute(select(User).where(User.id == doc.owner_id)).scalar_one()
    return _to_document_response(doc, owner, level)


@router.get("/{document_id}/view")
def view_document(
    document_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    """Stream document inline for authorized OWNER, VIEW, or DOWNLOAD users."""
    doc, _, content = get_document_for_view(
        db,
        user=current_user,
        document_id=document_id,
        client_ip=get_client_ip(request),
    )
    headers = {
        "Content-Disposition": _build_content_disposition("inline", doc.original_filename),
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store, no-cache, must-revalidate, private",
        "Pragma": "no-cache",
        "Content-Security-Policy": "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; sandbox",
    }
    return Response(content=content, media_type=doc.content_type, headers=headers)


@router.get("/{document_id}/download")
def download_document(
    document_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    """Download original file ONLY for authorized OWNER or DOWNLOAD users (G3)."""
    doc, _, content = get_document_for_download(
        db,
        user=current_user,
        document_id=document_id,
        client_ip=get_client_ip(request),
    )
    headers = {
        "Content-Disposition": _build_content_disposition("attachment", doc.original_filename),
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store, no-cache, must-revalidate, private",
        "Pragma": "no-cache",
    }
    return Response(content=content, media_type=doc.content_type, headers=headers)


@router.delete("/{document_id}", status_code=status.HTTP_200_OK)
def remove_document(
    document_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    session_and_user: tuple[UserSession, User] = Depends(require_csrf),
) -> dict[str, str]:
    """Delete a document (owner or admin only)."""
    _, user = session_and_user
    delete_document(
        db,
        user=user,
        document_id=document_id,
        client_ip=get_client_ip(request),
    )
    return {"message": "Document deleted successfully."}
