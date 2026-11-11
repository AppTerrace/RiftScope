"""Scan presets: named, reusable combinations of profile, intensity, checks,
rate and Nuclei, picked at the top of the Run-scan dialog.

A preset only fills the form — the scan it leads to is planned, reviewed and
approved like any other, and a preset can never opt in to destructive testing.
Anyone who runs scans can use presets; only an Admin changes them.
"""

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit
from app.deps import DbSession, client_ip, require
from app.models import ScanPreset, User
from app.rbac import Permission
from app.scan_schemas import ScanPresetIn, ScanPresetOut

router = APIRouter(prefix="/system", tags=["system"])

Operator = Annotated[User, Depends(require(Permission.SCANS_RUN))]
Manager = Annotated[User, Depends(require(Permission.SYSTEM_MANAGE))]

MAX_PRESETS = 200


def _values(body: ScanPresetIn) -> dict[str, Any]:
    return {
        "name": body.name,
        "description": body.description.strip(),
        "profile": body.profile,
        "intensity": body.intensity,
        "checks": [c.value for c in body.checks] if body.checks is not None else None,
        "rate_per_second": body.rate_per_second,
        "use_nuclei": body.use_nuclei,
        "options": body.options,
    }


def export_presets(db: Session) -> list[dict[str, Any]]:
    """Every preset as plain data, for the scan-configuration export."""
    rows = db.scalars(select(ScanPreset).order_by(func.lower(ScanPreset.name)))
    return [
        {
            "name": p.name,
            "description": p.description,
            "profile": p.profile.value,
            "intensity": p.intensity.value,
            "checks": p.checks,
            "rate_per_second": p.rate_per_second,
            "use_nuclei": p.use_nuclei,
            "options": p.options or {},
        }
        for p in rows
    ]


def validate_presets(items: list[dict]) -> list[ScanPresetIn]:
    """Check an imported preset list in full before anything is changed.
    Raises ValueError naming the first bad entry."""
    out: list[ScanPresetIn] = []
    seen: set[str] = set()
    if len(items) > MAX_PRESETS:
        raise ValueError(f"presets: at most {MAX_PRESETS}")
    for i, item in enumerate(items):
        try:
            preset = ScanPresetIn(**item)
        except (ValidationError, TypeError) as e:
            detail = (
                "; ".join(str(err.get("msg", "invalid")) for err in e.errors())
                if isinstance(e, ValidationError)
                else "not an object"
            )
            raise ValueError(f"presets[{i}]: {detail}"[:500]) from e
        key = preset.name.lower()
        if key in seen:
            raise ValueError(f"presets[{i}]: duplicate name “{preset.name}”")
        seen.add(key)
        out.append(preset)
    return out


def replace_presets(db: Session, presets: list[ScanPresetIn], user_id: uuid.UUID) -> int:
    """Replace every preset with ``presets`` (already validated)."""
    for row in db.scalars(select(ScanPreset)):
        db.delete(row)
    db.flush()
    for body in presets:
        db.add(ScanPreset(**_values(body), created_by=user_id, updated_by=user_id))
    db.flush()
    return len(presets)


def _name_taken(db: Session, name: str, except_id: uuid.UUID | None = None) -> bool:
    stmt = select(ScanPreset.id).where(func.lower(ScanPreset.name) == name.lower())
    if except_id is not None:
        stmt = stmt.where(ScanPreset.id != except_id)
    return db.scalar(stmt.limit(1)) is not None


def _record(db: Session, request: Request, actor: User, preset: ScanPreset, action: str) -> None:
    audit.record(
        db,
        actor=actor,
        action=action,
        entity_type="scan_preset",
        entity_id=preset.id,
        ip=client_ip(request),
        details={
            "name": preset.name,
            "profile": preset.profile.value,
            "intensity": preset.intensity.value,
            "checks": preset.checks,
            "rate_per_second": preset.rate_per_second,
            "use_nuclei": preset.use_nuclei,
            "options": preset.options,
        },
    )


@router.get("/scan-presets", response_model=list[ScanPresetOut])
def list_presets(_: Operator, db: DbSession) -> list[ScanPresetOut]:
    rows = db.scalars(select(ScanPreset).order_by(func.lower(ScanPreset.name)))
    return [ScanPresetOut.model_validate(p) for p in rows]


@router.post("/scan-presets", response_model=ScanPresetOut, status_code=status.HTTP_201_CREATED)
def create_preset(
    body: ScanPresetIn, actor: Manager, db: DbSession, request: Request
) -> ScanPresetOut:
    if _name_taken(db, body.name):
        raise HTTPException(status.HTTP_409_CONFLICT, "A preset with that name already exists")
    count = db.scalar(select(func.count()).select_from(ScanPreset)) or 0
    if count >= MAX_PRESETS:
        raise HTTPException(status.HTTP_409_CONFLICT, f"At most {MAX_PRESETS} presets")
    preset = ScanPreset(**_values(body), created_by=actor.id, updated_by=actor.id)
    db.add(preset)
    db.flush()
    _record(db, request, actor, preset, "scan_preset.create")
    db.commit()
    return ScanPresetOut.model_validate(preset)


@router.put("/scan-presets/{preset_id}", response_model=ScanPresetOut)
def update_preset(
    preset_id: uuid.UUID, body: ScanPresetIn, actor: Manager, db: DbSession, request: Request
) -> ScanPresetOut:
    preset = db.get(ScanPreset, preset_id)
    if preset is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Preset not found")
    if _name_taken(db, body.name, except_id=preset.id):
        raise HTTPException(status.HTTP_409_CONFLICT, "A preset with that name already exists")
    for key, value in _values(body).items():
        setattr(preset, key, value)
    preset.updated_by = actor.id
    db.flush()
    _record(db, request, actor, preset, "scan_preset.update")
    db.commit()
    db.refresh(preset)
    return ScanPresetOut.model_validate(preset)


@router.delete("/scan-presets/{preset_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_preset(preset_id: uuid.UUID, actor: Manager, db: DbSession, request: Request) -> None:
    preset = db.get(ScanPreset, preset_id)
    if preset is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Preset not found")
    db.delete(preset)
    db.flush()
    _record(db, request, actor, preset, "scan_preset.delete")
    db.commit()
