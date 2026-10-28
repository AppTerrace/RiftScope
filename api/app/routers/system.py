import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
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
