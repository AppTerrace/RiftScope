"""Files a person attaches to a finding: what is accepted, and how large.

Stored as the project's documents are (app/documents.py): the bytes and their
SHA-256, never changed once written. What a file *is* is decided by what it
holds, not by the type or the name its sender gave it: a picture is a picture
by its first bytes, and a file that is none of the accepted kinds is refused.
"""

from __future__ import annotations

import hashlib
import json

from fastapi import HTTPException, UploadFile, status

from app import documents, uploads
from app.models import FindingAttachment, User
from app.scanning.normalize import storable

# One file: the same cap as a signed document.
MAX_BYTES = documents.MAX_BYTES
# One finding: this many files.
MAX_PER_FINDING = 20
# One retest a person did by hand: this many files as its evidence.
MAX_RETEST_FILES = 5
MAX_CAPTION = 300

PNG = "image/png"
JPEG = "image/jpeg"
PDF = "application/pdf"
TEXT = "text/plain"
# An HTTP Archive: a browser's or a proxy's recording of traffic.
HAR = "application/json"
IMAGES = (PNG, JPEG)

_ACCEPTED = "Attach a PNG or JPEG picture, a PDF, a plain-text file or a HAR recording"


def _is_text(data: bytes) -> bool:
    if b"\x00" in data:
        return False
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return not any(ord(c) < 32 and c not in "\t\n\r\f" for c in text[:65536])


def kind_of(filename: str, data: bytes) -> str | None:
    """The content type of an attachment, read from what it holds, or None
    for a file that is not one of the accepted kinds."""
    name = filename.lower()
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return PNG
    if data.startswith(b"\xff\xd8\xff"):
        return JPEG
    if data.startswith(b"%PDF-"):
        return PDF
    if name.endswith(".har"):
        try:
            parsed = json.loads(data)
        except (ValueError, RecursionError):
            return None
        return HAR if isinstance(parsed, dict) and isinstance(parsed.get("log"), dict) else None
    if name.endswith((".txt", ".log", ".md")) and _is_text(data):
        return TEXT
    return None


async def read(upload: UploadFile, caption: str, actor: User) -> FindingAttachment:
    """An uploaded file as an attachment not yet tied to a finding: read
    within the cap, typed by its content, hashed."""
    data = await uploads.read_bounded(
        upload, MAX_BYTES, f"File exceeds {MAX_BYTES // uploads.MB} MB"
    )
    if not data:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "The uploaded file is empty")
    filename = storable(upload.filename or "").strip()[:255] or "attachment"
    kind = kind_of(filename, data)
    if kind is None:
        raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, _ACCEPTED)
    return FindingAttachment(
        filename=filename,
        content_type=kind,
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        caption=" ".join(storable(caption).split())[:MAX_CAPTION],
        data=data,
        uploaded_by=actor.id,
    )
