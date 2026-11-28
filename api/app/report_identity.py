"""Whose reports these are: the testing firm's identity.

One installation is one testing firm. An administrator sets the firm's name,
logo, contact line, confidentiality marking, signatories and cover text; every
human-readable report and letter then carries them where an author, a
letterhead or a signature stands. The product is named once, in a small
"Produced with RiftScope" line: it made the document, it did not author the
assessment.

With nothing set, the firm's name is the one the license was issued to; with
no license either, a report names no author at all.
"""

from __future__ import annotations

import base64
import io
from typing import Any

from sqlalchemy.orm import Session, undefer

from app import entitlements
from app.models import ReportSettingsRow, User

LANGS = ("en", "id")

# A logo is printed a few centimetres wide: this is far more than it needs,
# and small enough to embed in every report.
MAX_LOGO_BYTES = 512 * 1024
MAX_LOGO_SIDE = 4000  # pixels
MAX_SIGNATORIES = 4

_PNG = b"\x89PNG\r\n\x1a\n"
_JPEG = b"\xff\xd8\xff"


class LogoError(ValueError):
    """The file is not a logo a report can carry."""


def check_logo(data: bytes) -> str:
    """The content type of ``data`` if it is a PNG or JPEG a report can carry.

    Judged by what the bytes are, never by the file's name or the type the
    browser declared. SVG is refused with everything else that is not one of
    the two: it is a document that can carry script and references, and the
    logo is rendered by a browser on the server (reporting/pdf.py)."""
    if not data:
        raise LogoError("The file is empty")
    if len(data) > MAX_LOGO_BYTES:
        raise LogoError(f"The logo is larger than {MAX_LOGO_BYTES // 1024} KB")
    if data.startswith(_PNG):
        content_type = "image/png"
    elif data.startswith(_JPEG):
        content_type = "image/jpeg"
    else:
        raise LogoError("The logo must be a PNG or JPEG image")
    # The Word renderer reads the image's header for its size; an image it
    # cannot read would fail every report, so it is read here first.
    from docx.image.image import Image

    try:
        image = Image.from_blob(data)
        width, height = int(image.px_width), int(image.px_height)
    except Exception as e:  # a truncated or malformed header, whatever it raises
        raise LogoError("The image could not be read") from e
    if image.content_type != content_type or width < 1 or height < 1:
        raise LogoError("The image could not be read")
    if max(width, height) > MAX_LOGO_SIDE:
        raise LogoError(f"The logo is larger than {MAX_LOGO_SIDE} pixels on a side")
    return content_type


def logo_size(data: bytes) -> tuple[int, int]:
    """(width, height) in pixels of a stored logo."""
    from docx.image.image import Image

    image = Image.from_blob(data)
    return int(image.px_width), int(image.px_height)


def row(db: Session, *, with_logo: bool = False) -> ReportSettingsRow | None:
    query = db.query(ReportSettingsRow)
    if with_logo:
        query = query.options(undefer(ReportSettingsRow.logo))
    return query.filter(ReportSettingsRow.id == 1).first()


def ensure_row(db: Session) -> ReportSettingsRow:
    found = row(db)
    if found is None:
        found = ReportSettingsRow(id=1)
        db.add(found)
        db.flush()
    return found


def license_name(db: Session) -> str:
    """The organization the installed license was issued to, or ""."""
    return entitlements.current(db).org or ""


def _per_lang(value: Any) -> dict[str, str]:
    held = value if isinstance(value, dict) else {}
    return {lang: str(held.get(lang) or "") for lang in LANGS}


def _signatories(value: Any) -> list[dict[str, str]]:
    out = []
    for entry in value if isinstance(value, list) else []:
        if isinstance(entry, dict) and str(entry.get("name") or "").strip():
            out.append(
                {"name": str(entry["name"]).strip(), "title": str(entry.get("title") or "").strip()}
            )
    return out[:MAX_SIGNATORIES]


def settings_dict(db: Session) -> dict[str, Any]:
    """The identity as the Admin screen shows it."""
    found = row(db)
    who = db.get(User, found.updated_by) if found is not None and found.updated_by else None
    return {
        "firm_name": found.firm_name if found else "",
        "license_name": license_name(db),
        "contact_line": found.contact_line if found else "",
        "confidentiality": _per_lang(found.confidentiality if found else None),
        "cover_text": _per_lang(found.cover_text if found else None),
        "signatories": _signatories(found.signatories if found else None),
        "has_logo": bool(found and found.logo_content_type),
        "logo_content_type": found.logo_content_type if found else "",
        "require_separate_releaser": bool(found and found.require_separate_releaser),
        "updated_at": found.updated_at if found else None,
        "updated_by_name": (who.name or who.email) if who is not None else "",
    }


def requires_separate_releaser(db: Session) -> bool:
    found = row(db)
    return bool(found and found.require_separate_releaser)


def for_report(db: Session, lang: str) -> dict[str, Any]:
    """The identity as a report in ``lang`` carries it. Every value may be
    empty: the renderers then leave the place empty or fall back to the
    built-in word (the confidentiality marking)."""
    found = row(db, with_logo=True)
    logo = None
    if found is not None and found.logo and found.logo_content_type:
        width, height = logo_size(found.logo)
        logo = {
            "content_type": found.logo_content_type,
            "width": width,
            "height": height,
            "data": base64.b64encode(found.logo).decode("ascii"),
        }
    return {
        "firm_name": (found.firm_name if found else "") or license_name(db),
        "contact_line": found.contact_line if found else "",
        "confidentiality": _per_lang(found.confidentiality if found else None).get(lang, ""),
        "cover_text": _per_lang(found.cover_text if found else None).get(lang, ""),
        "signatories": _signatories(found.signatories if found else None),
        "logo": logo,
    }


def logo_stream(identity: dict[str, Any]) -> io.BytesIO | None:
    """The report's logo as a file the Word renderer can place, or ``None``."""
    logo = identity.get("logo") if identity else None
    if not logo or not logo.get("data"):
        return None
    return io.BytesIO(base64.b64decode(logo["data"]))
