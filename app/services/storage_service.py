"""Private file storage service outside web root with strict validation."""

import hashlib
import json
import os
import re
import uuid
from pathlib import Path

from fastapi import HTTPException, status

from app.config import get_settings

ALLOWED_TYPES: dict[str, str] = {
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".txt": "text/plain; charset=utf-8",
    ".md": "text/plain; charset=utf-8",
    ".csv": "text/plain; charset=utf-8",
    ".json": "application/json",
}

_UNSAFE_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\"\\/<>:|?*]")
_VALID_STORAGE_KEY_RE = re.compile(r"^[a-f0-9]{32}\.bin(\.tmp)?$")


def sanitize_original_filename(filename: str | None) -> str:
    """Strip directory traversal components and unsafe header characters."""
    if not filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A valid filename is required.",
        )
    # Normalize Windows and POSIX separators before extracting basename.
    basename = filename.replace("\\", "/").split("/")[-1].strip()
    basename = _UNSAFE_CHARS_RE.sub("_", basename)
    if not basename or basename in {".", ".."} or basename.startswith(".."):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid filename.",
        )
    return basename[:255]


def validate_file_type_and_signature(safe_filename: str, content: bytes) -> str:
    """Validate extension against allowlist and verify file magic/content signature."""
    ext = Path(safe_filename).suffix.lower()
    if ext not in ALLOWED_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported file type '{ext or 'none'}'. Allowed: {', '.join(sorted(ALLOWED_TYPES))}.",
        )

    if len(content) == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file cannot be empty.",
        )

    if ext == ".pdf":
        if not content.startswith(b"%PDF-"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="File content does not match PDF signature.",
            )
    elif ext == ".png":
        if not content.startswith(b"\x89PNG\r\n\x1a\n"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="File content does not match PNG signature.",
            )
    elif ext in {".jpg", ".jpeg"}:
        if not content.startswith(b"\xff\xd8\xff"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="File content does not match JPEG signature.",
            )
    elif ext in {".txt", ".md", ".csv", ".json"}:
        if b"\x00" in content:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Binary null bytes are not permitted in text documents.",
            )
        try:
            decoded = content.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Text documents must be valid UTF-8.",
            ) from exc
        if ext == ".json":
            try:
                json.loads(decoded)
            except json.JSONDecodeError as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Uploaded .json file is not valid JSON.",
                ) from exc

    return ALLOWED_TYPES[ext]


def resolve_storage_path(storage_key: str) -> Path:
    """Resolve storage key strictly inside PRIVATE_STORAGE_DIR, preventing path traversal."""
    if not _VALID_STORAGE_KEY_RE.match(storage_key):
        raise ValueError("Invalid storage key format.")
    storage_root = get_settings().private_storage_path.resolve()
    target = (storage_root / storage_key).resolve()
    if not target.is_relative_to(storage_root) or target == storage_root:
        raise ValueError("Resolved storage path escapes private storage root.")
    return target


def save_private_file(filename: str | None, content: bytes) -> tuple[str, str, str, int, str]:
    """Validate and persist file under an unguessable storage key outside static web dir."""
    settings = get_settings()
    if len(content) > settings.MAX_FILE_SIZE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"File exceeds maximum allowed size of {settings.MAX_FILE_SIZE_BYTES} bytes.",
        )

    safe_name = sanitize_original_filename(filename)
    canonical_content_type = validate_file_type_and_signature(safe_name, content)
    storage_key = f"{uuid.uuid4().hex}.bin"
    target_path = resolve_storage_path(storage_key)
    temp_path = resolve_storage_path(f"{storage_key}.tmp")

    sha256_checksum = hashlib.sha256(content).hexdigest()
    temp_path.write_bytes(content)
    os.replace(temp_path, target_path)

    return safe_name, storage_key, canonical_content_type, len(content), sha256_checksum


def read_private_file(storage_key: str) -> bytes:
    """Read confidential document bytes from private storage."""
    target_path = resolve_storage_path(storage_key)
    if not target_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document file is no longer available.",
        )
    return target_path.read_bytes()


def delete_private_file(storage_key: str) -> None:
    """Remove confidential document bytes from private storage."""
    target_path = resolve_storage_path(storage_key)
    if target_path.is_file():
        target_path.unlink()
