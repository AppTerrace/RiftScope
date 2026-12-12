"""Files a person attaches to a finding: what is accepted, and how large.

Stored as the project's documents are (app/documents.py): the bytes and their
SHA-256, never changed once written. What a file *is* is decided by what it
holds, not by the type or the name its sender gave it: a picture is a picture
by its first bytes, and a file that is none of the accepted kinds is refused.

A file a person attaches was made outside the scan, and nothing of the
scan's masking has been over it. ``mask`` offers it at upload for the two
kinds that are text: a plain-text file, and a HAR recording, which is where
session cookies and tokens are most often attached by accident. A picture or
a PDF cannot be masked here and is stored as it was sent.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from typing import Any

from fastapi import HTTPException, UploadFile, status

from app import documents, redaction, uploads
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


# What an attached file is. An acceptance is the client's own document saying
# it accepts the finding's risk: kept on file with the acceptance, never
# counted as evidence of the finding (app/signoff.py) and never printed among
# its evidence.
EVIDENCE, ACCEPTANCE = "evidence", "acceptance"
KINDS = (EVIDENCE, ACCEPTANCE)
# A signed document is a PDF or a picture of one: not a traffic recording.
ACCEPTANCE_TYPES = (PDF, PNG, JPEG)


async def read(upload: UploadFile, caption: str, actor: User) -> FindingAttachment:
    """An uploaded file as an attachment not yet tied to a finding: read
    within the cap, typed by its content, hashed."""
    data = await uploads.read_bounded(
        upload,
        MAX_BYTES,
        f"File exceeds {MAX_BYTES // uploads.MB} MB",
        what="attachment",
        actor=actor,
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


# ── Masking at upload ────────────────────────────────────────────────────────

MASKABLE = (TEXT, HAR)
_NOT_MASKABLE = (
    "Only a plain-text file or a HAR recording can be masked here. Mask a picture or a "
    "PDF before attaching it, or attach it as it is"
)
_COOKIE = "[REDACTED:cookie]"


def _redact(text: str, hits: Counter[str]) -> str:
    # As stored evidence is masked (app/scanning/exchanges.py): secrets and
    # addresses, with hashes and timestamps left readable.
    result = redaction.redact(text, skip=redaction.EVIDENCE_SKIP)
    hits.update(result.hits)
    return result.text


def _masked_pair(name: str, value: str, hits: Counter[str]) -> str:
    """The value of a header, query parameter or form field, masked as the
    line ``name: value`` is: the rules that know a secret by the name
    beside it see the name."""
    head = f"{name}: "
    line = _redact(head + value, hits)
    return line[len(head) :] if line.startswith(head) else line


def _masked_har(node: Any, hits: Counter[str], under: str = "") -> Any:
    if isinstance(node, list):
        return [_masked_har(item, hits, under) for item in node]
    if isinstance(node, dict):
        out = {key: _masked_har(value, hits, key) for key, value in node.items()}
        name, value = node.get("name"), node.get("value")
        if isinstance(name, str) and isinstance(value, str) and value:
            if under == "cookies":
                # A cookie's value is a session, whatever it looks like.
                out["value"] = _COOKIE
                hits["cookie"] += 1
            else:
                out["value"] = _masked_pair(name, value, hits)
        return out
    if isinstance(node, str) and under not in ("name", "value"):
        if under == "url" and "?" in node:
            # A pair at a time: everything after ``token=`` is otherwise
            # taken for the token.
            head, _, query = node.partition("?")
            return _redact(head, hits) + "?" + "&".join(_redact(p, hits) for p in query.split("&"))
        return _redact(node, hits)
    return node


def mask(row: FindingAttachment) -> dict[str, int]:
    """Mask secrets and personal data in an attachment not yet stored, in
    place, and return how many values of each kind were masked. The size
    and the SHA-256 are then of the masked file: the one that is kept.

    What it does not reach: a picture, a PDF (refused, so that nobody takes
    one for masked), and a body a HAR holds encoded (base64), which is not
    read."""
    if row.content_type not in MASKABLE:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, _NOT_MASKABLE)
    hits: Counter[str] = Counter()
    if row.content_type == HAR:
        masked = json.dumps(
            _masked_har(json.loads(row.data), hits), ensure_ascii=False, separators=(",", ":")
        ).encode()
    else:
        masked = _redact(row.data.decode("utf-8"), hits).encode()
    row.data = masked
    row.size = len(masked)
    row.sha256 = hashlib.sha256(masked).hexdigest()
    return dict(hits)
