"""Document intake: validate, hash and store uploaded evidence."""

import hashlib
from urllib.parse import quote

from fastapi import HTTPException, UploadFile, status

from app import upload_scan
from app.enums import DocumentKind
from app.models import Document, User

MAX_BYTES = 15 * 1024 * 1024
ALLOWED_TYPES = {
    "application/pdf": {".pdf"},
    "image/png": {".png"},
    "image/jpeg": {".jpg", ".jpeg"},
    "text/plain": {".txt"},
}


def content_disposition(filename: str) -> str:
    """An ``attachment`` Content-Disposition value for any filename.

    HTTP headers are Latin-1, so a name outside it (CJK, Cyrillic, an emoji)
    cannot be sent as-is. The header carries an ASCII fallback for old clients
    and the real name as an RFC 5987 ``filename*`` that current browsers prefer.
    Quotes, backslashes and control characters never reach the header, so a
    crafted name cannot break out of the quoted string or add a header line.
    """
    fallback = "".join(
        c if 32 <= ord(c) < 127 and c not in '"\\' else "_" for c in filename
    ).strip()
    encoded = quote(filename, safe="", errors="replace")
    return f"attachment; filename=\"{fallback or 'document'}\"; filename*=UTF-8''{encoded}"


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
    await upload_scan.check_bytes(data, what="document", actor=actor)
    return Document(
        kind=kind,
        filename=(upload.filename or "document")[:255],
        content_type=content_type,
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        data=data,
        uploaded_by=actor.id,
    )
