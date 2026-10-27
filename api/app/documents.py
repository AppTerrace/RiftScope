"""Document intake: validate, hash and store uploaded evidence."""

import hashlib

from fastapi import HTTPException, UploadFile, status

from app.enums import DocumentKind
from app.models import Document, User

MAX_BYTES = 15 * 1024 * 1024
ALLOWED_TYPES = {
    "application/pdf": {".pdf"},
    "image/png": {".png"},
    "image/jpeg": {".jpg", ".jpeg"},
    "text/plain": {".txt"},
}


async def store_upload(upload: UploadFile, kind: DocumentKind, actor: User) -> Document:
    content_type = (upload.content_type or "").split(";")[0].strip().lower()
    if content_type not in ALLOWED_TYPES:
        raise HTTPException(
            status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            "Upload a PDF, PNG, JPEG or plain-text file",
        )
    data = await upload.read()
    if not data:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "The uploaded file is empty")
    if len(data) > MAX_BYTES:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "File exceeds 15 MB")
    return Document(
        kind=kind,
        filename=(upload.filename or "document")[:255],
        content_type=content_type,
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        data=data,
        uploaded_by=actor.id,
    )
