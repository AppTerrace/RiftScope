import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from fastapi import status as http_status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app import audit
from app.deps import DbSession, client_ip, require
from app.models import ScanWordlistEntry, User
from app.rbac import Permission
from app.scanning import killswitch, wordlists
from app.schemas import (
    KillSwitchIn,
    SystemStateOut,
    WordlistCategoryOut,
    WordlistEntryIn,
    WordlistEntryOut,
    WordlistEntryPatch,
    WordlistsOut,
)
from app.serializers import system_state_out

router = APIRouter(prefix="/system", tags=["system"])

Operator = Annotated[User, Depends(require(Permission.SCANS_RUN))]
Reader = Annotated[User, Depends(require(Permission.TARGETS_READ))]
# Probe lists are global scan configuration, so only an Admin may change them.
Manager = Annotated[User, Depends(require(Permission.SYSTEM_MANAGE))]


@router.get("/scan-state", response_model=SystemStateOut)
def scan_state(_: Reader, db: DbSession) -> SystemStateOut:
    return system_state_out(killswitch.get_state(db))


@router.post("/kill-switch", response_model=SystemStateOut, status_code=http_status.HTTP_200_OK)
def engage_kill_switch(
    body: KillSwitchIn, actor: Operator, db: DbSession, request: Request
) -> SystemStateOut:
    """Halt ALL scanning immediately. Running scans abort at their next request."""
    state = killswitch.halt(db, actor, body.reason)
    audit.record(
        db,
        actor=actor,
        action="killswitch.engage",
        entity_type="system",
        entity_id="1",
        ip=client_ip(request),
        details={"reason": body.reason},
    )
    db.commit()
    return system_state_out(state)


@router.post("/resume", response_model=SystemStateOut)
def resume_scanning(actor: Operator, db: DbSession, request: Request) -> SystemStateOut:
    state = killswitch.resume(db, actor)
    audit.record(
        db,
        actor=actor,
        action="killswitch.resume",
        entity_type="system",
        entity_id="1",
        ip=client_ip(request),
        details={},
    )
    db.commit()
    return system_state_out(state)


def _wordlists_payload(db: DbSession) -> WordlistsOut:
    resolved = wordlists.load(db)
    rows = list(db.scalars(select(ScanWordlistEntry).order_by(ScanWordlistEntry.created_at)))
    cats: list[WordlistCategoryOut] = []
    for cat in wordlists.CATEGORIES:
        cats.append(
            WordlistCategoryOut(
                category=cat,
                label=wordlists.LABELS[cat],
                defaults=wordlists.default_values(cat),
                effective=wordlists.effective_values(resolved, cat),
                entries=[WordlistEntryOut.model_validate(r) for r in rows if r.category == cat],
            )
        )
    return WordlistsOut(categories=cats)


@router.get("/scan-engines")
def get_scan_engines(_: Operator, db: DbSession) -> dict:
    """Which optional scan engines can actually run here (binary + content)."""
    from app.scanning import nuclei

    return {"nuclei": nuclei.availability(db)}


# A generous cap: the full Nuclei template library is well under this.
_MAX_TEMPLATES_BYTES = 300 * 1024 * 1024


@router.post("/nuclei-templates")
async def upload_nuclei_templates(
    actor: Manager, db: DbSession, request: Request, file: UploadFile = File(...)
) -> dict:
    """Upload a Nuclei templates archive (.zip/.tar.gz/.tgz/.tar). It is extracted
    and used by future scans — the easy alternative to a signed bundle or a mount."""
    from app.scanning import nuclei

    raw = await file.read()
    if len(raw) > _MAX_TEMPLATES_BYTES:
        raise HTTPException(
            http_status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            f"Archive exceeds {_MAX_TEMPLATES_BYTES // (1024 * 1024)} MB",
        )
    try:
        meta = nuclei.store_uploaded_archive(raw, file.filename or "templates")
    except ValueError as e:
        raise HTTPException(http_status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
    audit.record(
        db,
        actor=actor,
        action="nuclei_templates.upload",
        entity_type="system",
        entity_id="nuclei-templates",
        ip=client_ip(request),
        details={"filename": meta["filename"], "count": meta["count"]},
    )
    db.commit()
    return nuclei.availability(db)


@router.delete("/nuclei-templates")
def delete_nuclei_templates(actor: Manager, db: DbSession, request: Request) -> dict:
    """Remove an uploaded Nuclei templates set (a mounted dir or bundle, if any,
    then applies again)."""
    from app.scanning import nuclei

    removed = nuclei.clear_uploaded()
    if removed:
        audit.record(
            db,
            actor=actor,
            action="nuclei_templates.remove",
            entity_type="system",
            entity_id="nuclei-templates",
            ip=client_ip(request),
            details={},
        )
        db.commit()
    return nuclei.availability(db)


@router.get("/scan-wordlists", response_model=WordlistsOut)
def get_scan_wordlists(_: Operator, db: DbSession) -> WordlistsOut:
    """The probe lists each scan uses: built-in defaults, operator edits, and the
    resolved (effective) list per category."""
    return _wordlists_payload(db)


@router.post(
    "/scan-wordlists", response_model=WordlistEntryOut, status_code=http_status.HTTP_201_CREATED
)
def add_scan_wordlist_entry(
    body: WordlistEntryIn, actor: Manager, db: DbSession, request: Request
) -> WordlistEntryOut:
    """Add a probe-list entry (enabled=true) or pin a removal of a default
    (enabled=false with value matching a built-in)."""
    if body.category not in wordlists.CATEGORIES:
        raise HTTPException(http_status.HTTP_422_UNPROCESSABLE_ENTITY, "Unknown wordlist category")
    value = body.value.strip()
    if not value:
        raise HTTPException(http_status.HTTP_422_UNPROCESSABLE_ENTITY, "Value must not be empty")
    signature = body.signature if body.category == wordlists.SENSITIVE_FILE else None
    entry = ScanWordlistEntry(
        category=body.category,
        value=value,
        signature=(signature or None),
        enabled=body.enabled,
        created_by=actor.id,
    )
    db.add(entry)
    try:
        db.flush()
    except IntegrityError as e:
        db.rollback()
        raise HTTPException(
            http_status.HTTP_409_CONFLICT, "That value is already in this list"
        ) from e
    audit.record(
        db,
        actor=actor,
        action="wordlist.add",
        entity_type="scan_wordlist_entry",
        entity_id=entry.id,
        ip=client_ip(request),
        details={"category": entry.category, "value": entry.value, "enabled": entry.enabled},
    )
    db.commit()
    return WordlistEntryOut.model_validate(entry)


@router.patch("/scan-wordlists/{entry_id}", response_model=WordlistEntryOut)
def toggle_scan_wordlist_entry(
    entry_id: uuid.UUID, body: WordlistEntryPatch, actor: Manager, db: DbSession, request: Request
) -> WordlistEntryOut:
    entry = db.get(ScanWordlistEntry, entry_id)
    if entry is None:
        raise HTTPException(http_status.HTTP_404_NOT_FOUND, "Wordlist entry not found")
    entry.enabled = body.enabled
    audit.record(
        db,
        actor=actor,
        action="wordlist.toggle",
        entity_type="scan_wordlist_entry",
        entity_id=entry.id,
        ip=client_ip(request),
        details={"category": entry.category, "value": entry.value, "enabled": entry.enabled},
    )
    db.commit()
    return WordlistEntryOut.model_validate(entry)


@router.delete("/scan-wordlists/{entry_id}", status_code=http_status.HTTP_204_NO_CONTENT)
def delete_scan_wordlist_entry(
    entry_id: uuid.UUID, actor: Manager, db: DbSession, request: Request
) -> None:
    entry = db.get(ScanWordlistEntry, entry_id)
    if entry is None:
        raise HTTPException(http_status.HTTP_404_NOT_FOUND, "Wordlist entry not found")
    audit.record(
        db,
        actor=actor,
        action="wordlist.delete",
        entity_type="scan_wordlist_entry",
        entity_id=entry.id,
        ip=client_ip(request),
        details={"category": entry.category, "value": entry.value},
    )
    db.delete(entry)
    db.commit()
