"""Document API response schemas (never expose internal storage keys or paths)."""

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict


class DocumentResponse(BaseModel):
    """Metadata for a confidential document."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    owner_id: uuid.UUID
    owner_username: str
    owner_email: str
    original_filename: str
    content_type: str
    file_size: int
    sha256_checksum: str
    permission_level: Literal["OWNER", "VIEW", "DOWNLOAD"]
    created_at: datetime
    updated_at: datetime


class SharedDocumentResponse(BaseModel):
    """Document shared with the authenticated user."""

    permission_id: uuid.UUID
    document_id: uuid.UUID
    original_filename: str
    content_type: str
    file_size: int
    owner_id: uuid.UUID
    owner_username: str
    owner_email: str
    permission_level: Literal["VIEW", "DOWNLOAD"]
    shared_at: datetime
