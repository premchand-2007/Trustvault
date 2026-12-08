"""Document sharing and permission schemas."""

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, field_validator


class ShareDocumentRequest(BaseModel):
    """Request to grant VIEW or DOWNLOAD access to a registered user."""

    model_config = ConfigDict(extra="forbid")

    recipient_email: EmailStr
    permission_level: Literal["VIEW", "DOWNLOAD"]

    @field_validator("recipient_email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()


class PermissionUpdateRequest(BaseModel):
    """Request to modify an active sharing permission level (owner/admin only)."""

    model_config = ConfigDict(extra="forbid")

    permission_level: Literal["VIEW", "DOWNLOAD"]


class PermissionResponse(BaseModel):
    """Sharing permission entry."""

    id: uuid.UUID
    document_id: uuid.UUID
    owner_id: uuid.UUID
    shared_with_user_id: uuid.UUID
    recipient_username: str
    recipient_email: str
    permission_level: Literal["VIEW", "DOWNLOAD"]
    is_active: bool
    created_at: datetime
    revoked_at: datetime | None = None


class UserSearchResult(BaseModel):
    """Minimal user info for recipient search."""

    id: uuid.UUID
    username: str
    email: str
