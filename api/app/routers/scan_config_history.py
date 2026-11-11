"""Scan configuration history: list versions, preview and revert.

Anyone who runs scans can see what changed and who changed it; only an Admin
can revert. A revert goes through the import endpoint, so a stored document is
validated exactly like an uploaded one and nothing changes if any of it is
invalid.
"""

from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi import status as http_status
from pydantic import BaseModel, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import undefer

from app import audit
from app import scan_config_history as history
from app.deps import DbSession, client_ip, require
from app.models import ScanConfigVersion, User
from app.rbac import Permission
from app.schemas import ScanConfigExport

router = APIRouter(prefix="/system/scan-config/history", tags=["system"])

Operator = Annotated[User, Depends(require(Permission.SCANS_RUN))]
Manager = Annotated[User, Depends(require(Permission.SYSTEM_MANAGE))]


class ConfigVersionOut(BaseModel):
    id: int
    created_at: datetime
    actor_email: str
    actor_name: str
    action: str
    action_label: str
    # What changed relative to the version before it.
    summary: list[str]
    details: dict[str, Any]
    # The newest version is the configuration in force.
    current: bool


class ConfigRevertPreviewOut(BaseModel):
    id: int
    # What reverting to this version would change in today's configuration.
    changes: list[str]
    identical: bool


def _get(db: DbSession, version_id: int) -> ScanConfigVersion:
    version = db.get(ScanConfigVersion, version_id, options=[undefer(ScanConfigVersion.document)])
    if version is None:
        raise HTTPException(http_status.HTTP_404_NOT_FOUND, "Configuration version not found")
    return version


@router.get("", response_model=list[ConfigVersionOut])
def list_versions(
    _: Operator, db: DbSession, limit: int = Query(default=50, ge=1, le=history.KEEP_VERSIONS)
) -> list[ConfigVersionOut]:
    """Versions of the scan configuration, newest first."""
    rows = list(
        db.scalars(select(ScanConfigVersion).order_by(ScanConfigVersion.id.desc()).limit(limit))
    )
    actor_ids = {r.actor_id for r in rows if r.actor_id is not None}
    names = (
        {u.id: u.name for u in db.scalars(select(User).where(User.id.in_(actor_ids)))}
        if actor_ids
        else {}
    )
    newest = rows[0].id if rows else None
    return [
        ConfigVersionOut(
            id=r.id,
            created_at=r.created_at,
            actor_email=r.actor_email,
            actor_name=names.get(r.actor_id, "") if r.actor_id else "",
            action=r.action,
            action_label=history.action_label(r.action),
            summary=list(r.summary or []),
            details=dict(r.details or {}),
            current=r.id == newest,
        )
        for r in rows
    ]


@router.get("/{version_id}/preview", response_model=ConfigRevertPreviewOut)
def preview_revert(version_id: int, _: Operator, db: DbSession) -> ConfigRevertPreviewOut:
    """What a revert to this version would change, before anyone confirms it."""
    version = _get(db, version_id)
    current = history.current_document(db)
    return ConfigRevertPreviewOut(
        id=version.id,
        changes=history.summarize(current, version.document),
        identical=current == version.document,
    )


@router.post("/{version_id}/revert", response_model=ConfigVersionOut)
def revert_to_version(
    version_id: int, actor: Manager, db: DbSession, request: Request
) -> ConfigVersionOut:
    """Make this version the configuration again. Applied through the import
    path (validated in full first; all or nothing) and recorded as a new version."""
    from app.routers import system

    version = _get(db, version_id)
    current = history.current_document(db)
    if current == version.document:
        raise HTTPException(
            http_status.HTTP_409_CONFLICT, "This version is already the configuration in force"
        )
    try:
        body = ScanConfigExport(**version.document)
    except ValidationError as e:
        raise HTTPException(
            http_status.HTTP_422_UNPROCESSABLE_ENTITY,
            "This stored version no longer validates and cannot be applied",
        ) from e
    audit.record(
        db,
        actor=actor,
        action="scan_config.revert",
        entity_type="system",
        entity_id="scan-config",
        ip=client_ip(request),
        details={
            "version": version.id,
            "version_created_at": version.created_at.isoformat(),
            "changes": history.summarize(current, version.document),
        },
    )
    history.label_next_version(db, "scan_config.revert", {"reverted_to": version.id})
    # Validates everything, replaces the configuration and commits — together
    # with the audit entry above and the new version.
    system.import_scan_config(body, actor, db, request)
    newest = history.latest(db)
    if newest is None:  # cannot happen: the configuration just changed
        raise HTTPException(http_status.HTTP_500_INTERNAL_SERVER_ERROR, "Revert was not recorded")
    return ConfigVersionOut(
        id=newest.id,
        created_at=newest.created_at,
        actor_email=newest.actor_email,
        actor_name=actor.name,
        action=newest.action,
        action_label=history.action_label(newest.action),
        summary=list(newest.summary or []),
        details=dict(newest.details or {}),
        current=True,
    )
