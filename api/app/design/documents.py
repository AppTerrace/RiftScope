"""Taking a design document in: its sections, and what a newer version keeps.

Code, no model. A document is stored with its sections; reading them is the
reader's (app/design/reader.py), queued here.

**A newer version.** Uploading a document in place of an earlier one reads
again only what changed: a section whose text is the same as a section of
the earlier version (by hash) is *carried* — its items move to the new
document with the decisions a person took on them, and no model is asked.
An item of the earlier version whose sentence is still somewhere in the new
text moves too. One whose sentence is gone stays with the old version and is
marked stale: a rule the document no longer states, for a person to keep or
drop.
"""

from __future__ import annotations

import hashlib
import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session, undefer

from app.design import items as design_items
from app.design import reader
from app.design import sections as design_sections
from app.models import DesignDocument, DesignItem, DesignSection, Target, User
from app.specs.parsers import clean_text

MAX_BYTES = 25 * 1024 * 1024
# Design documents one target holds (older versions included).
MAX_DOCUMENTS = 40


class Refused(ValueError):
    """A document that cannot be taken in, with the reason."""


def ingest(
    db: Session,
    actor: User,
    target: Target,
    filename: str,
    content_type: str,
    data: bytes,
    *,
    replaces: DesignDocument | None = None,
) -> DesignDocument:
    """Store a document and its sections, carry over what an earlier
    version it replaces already holds, and queue the rest for reading.
    Flushes; the caller commits. Raises Refused, or DesignParseError for a
    file that cannot be read."""
    if not data:
        raise Refused("The uploaded document is empty")
    if len(data) > MAX_BYTES:
        raise Refused(f"A design document is {MAX_BYTES // (1024 * 1024)} MB at most")
    held = db.scalar(
        select(func.count(DesignDocument.id)).where(DesignDocument.target_id == target.id)
    )
    if int(held or 0) >= MAX_DOCUMENTS:
        raise Refused(f"A target holds {MAX_DOCUMENTS} design documents at most; remove one first")
    filename = clean_text(filename).strip()[:255] or "design"
    fmt, split = design_sections.read(data, filename, content_type)
    if not split.sections:
        raise Refused(
            "No text could be read from this document. A scanned PDF has pictures of pages "
            "and no text: export it with its text, or paste the text."
        )
    document = DesignDocument(
        project_id=target.project_id,
        target_id=target.id,
        filename=filename,
        content_type=clean_text(content_type)[:100],
        source_format=fmt,
        size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        data=data,
        pages=split.pages,
        replaces_id=replaces.id if replaces is not None else None,
        note=split.note[:400],
        uploaded_by=actor.id,
    )
    db.add(document)
    db.flush()
    rows: list[DesignSection] = []
    for section in split.sections:
        row = DesignSection(
            document_id=document.id,
            position=section.position,
            title=section.title[:300],
            page=section.page,
            text=section.text,
            chars=len(section.text),
            sha256=section.sha256,
        )
        db.add(row)
        rows.append(row)
    db.flush()
    if replaces is not None:
        carry_over(db, replaces, document, rows)
    db.refresh(document)
    reader.queue(document)
    db.flush()
    return document


def carry_over(
    db: Session, old: DesignDocument, new: DesignDocument, new_sections: list[DesignSection]
) -> dict[str, int]:
    """Move to a newer version what the earlier one holds and the new text
    still says. Returns counts."""
    by_hash: dict[str, DesignSection] = {}
    for section in new_sections:
        by_hash.setdefault(section.sha256, section)
    old_sections = {
        s.id: s
        for s in db.scalars(select(DesignSection).where(DesignSection.document_id == old.id))
    }
    whole = design_sections.normalized("\n".join(s.text for s in new_sections))
    carried_sections: set[uuid.UUID] = set()
    moved = stale = 0
    for item in db.scalars(select(DesignItem).where(DesignItem.document_id == old.id)):
        was = old_sections.get(item.section_id) if item.section_id else None
        same = by_hash.get(was.sha256) if was is not None else None
        if same is not None:
            item.document_id, item.section_id = new.id, same.id
            item.section_title, item.page, item.stale = same.title, same.page, False
            carried_sections.add(same.id)
            moved += 1
            continue
        quote = design_sections.normalized(item.quote)
        home = None
        if len(quote) >= design_items.MIN_QUOTE and quote in whole:
            home = next(
                (s for s in new_sections if quote in design_sections.normalized(s.text)), None
            )
        if home is not None:
            item.document_id, item.section_id = new.id, home.id
            item.section_title, item.page, item.stale = home.title, home.page, False
            moved += 1
        elif item.source != design_items.BY_PERSON or item.quote:
            item.stale = True
            stale += 1
    # A section with the same text as one that was read is not read again —
    # whether or not it gave any item then.
    read_before = {
        s.sha256 for s in old_sections.values() if s.state in (reader.READ, reader.CARRIED)
    }
    for section in new_sections:
        if section.sha256 in read_before:
            section.state = reader.CARRIED
            section.by = "carried"
    db.flush()
    return {"moved": moved, "stale": stale, "carried": len(carried_sections)}


def current(db: Session, target_id: uuid.UUID) -> list[DesignDocument]:
    """The documents of a target that no newer version replaces, newest first."""
    replaced = select(DesignDocument.replaces_id).where(
        DesignDocument.target_id == target_id, DesignDocument.replaces_id.is_not(None)
    )
    return list(
        db.scalars(
            select(DesignDocument)
            .where(DesignDocument.target_id == target_id, DesignDocument.id.not_in(replaced))
            .order_by(DesignDocument.created_at.desc())
        )
    )


def summary(db: Session, document: DesignDocument) -> dict[str, Any]:
    """States and counts of one document, for a screen."""
    sections = list(
        db.execute(
            select(
                DesignSection.state,
                DesignSection.by,
                DesignSection.kept,
                DesignSection.dropped,
                DesignSection.fell_back,
            ).where(DesignSection.document_id == document.id)
        )
    )
    states: dict[str, int] = {}
    for state, *_ in sections:
        states[state] = states.get(state, 0) + 1
    items = dict(
        db.execute(
            select(DesignItem.status, func.count(DesignItem.id))
            .where(DesignItem.document_id == document.id)
            .group_by(DesignItem.status)
        ).all()
    )
    return {
        "sections": len(sections),
        "sections_read": states.get(reader.READ, 0) + states.get(reader.CARRIED, 0),
        "sections_carried": states.get(reader.CARRIED, 0),
        "sections_by_model": sum(1 for _, by, *_ in sections if by == reader.MODEL),
        "sections_fell_back": sum(1 for *_, fell_back in sections if fell_back),
        "items": int(sum(items.values())),
        "items_pending": int(items.get(design_items.PENDING, 0)),
        "items_approved": int(items.get(design_items.APPROVED, 0)),
        "items_excluded": int(items.get(design_items.EXCLUDED, 0)),
        "dropped": int(sum(dropped or 0 for *_, dropped, _ in sections)),
    }


def section_text(db: Session, section_id: uuid.UUID) -> str:
    row = db.scalar(
        select(DesignSection)
        .where(DesignSection.id == section_id)
        .options(undefer(DesignSection.text))
    )
    return row.text if row is not None else ""


def month_usage(
    db: Session, since: Any, project_id: Any = None
) -> list[tuple[str, str, str, dict]]:
    """What reading design documents asked of models since ``since``: for the
    month's spend (app/ai/service.py). With ``project_id``, one project's."""
    query = select(DesignSection.seat, DesignSection.model, DesignSection.usage).where(
        DesignSection.read_at >= since, DesignSection.by == reader.MODEL
    )
    if project_id is not None:
        query = query.join(DesignDocument, DesignDocument.id == DesignSection.document_id).where(
            DesignDocument.project_id == project_id
        )
    return [
        ("reads_design", seat or "reading", model, usage or {})
        for seat, model, usage in db.execute(query)
    ]
