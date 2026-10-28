import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy import ColumnElement, func, select
from sqlalchemy.orm import InstrumentedAttribute

from app import audit as audit_svc
from app.deps import DbSession, require
from app.models import AuditLog, User
from app.rbac import Permission
from app.schemas import AuditFacetsOut, AuditPageOut, AuditVerifyOut
from app.serializers import audit_out

router = APIRouter(prefix="/audit", tags=["audit"])

AuditReader = Annotated[User, Depends(require(Permission.AUDIT_READ))]

# A query is split on whitespace and every term must match; past this many
# terms the extra ones add cost without narrowing anything useful.
_MAX_SEARCH_TERMS = 8


def _like_escape(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


@router.get("", response_model=AuditPageOut)
def list_audit(
    _: AuditReader,
    db: DbSession,
    q: Annotated[str | None, Query(max_length=200)] = None,
    action: str | None = None,
    entity_type: str | None = None,
    actor: Annotated[str | None, Query(description="Actor email; empty for system")] = None,
    since: datetime | None = None,
    until: datetime | None = None,
    engagement_id: uuid.UUID | None = None,
    target_id: uuid.UUID | None = None,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    before_id: int | None = None,
) -> AuditPageOut:
    """Newest first. Page with ``offset`` (numbered pages, with ``total``) or with
    ``before_id`` (keyset: pass the last id seen; stays fast however deep you go)."""
    conds: list[ColumnElement[bool]] = []
    if action is not None:
        conds.append(AuditLog.action == action)
    if entity_type is not None:
        conds.append(AuditLog.entity_type == entity_type)
    if actor is not None:
        conds.append(AuditLog.actor_email == actor)
    if since is not None:
        conds.append(AuditLog.created_at >= since)
    if until is not None:
        conds.append(AuditLog.created_at < until)
    if engagement_id is not None:
        conds.append(AuditLog.engagement_id == engagement_id)
    if target_id is not None:
        conds.append(AuditLog.target_id == target_id)
    if q:
        haystack = audit_svc.search_text()
        for term in q.split()[:_MAX_SEARCH_TERMS]:
            conds.append(haystack.ilike(f"%{_like_escape(term)}%", escape="\\"))

    total = db.scalar(select(func.count()).select_from(AuditLog).where(*conds)) or 0
    page = select(AuditLog).where(*conds).order_by(AuditLog.id.desc()).limit(limit).offset(offset)
    if before_id is not None:
        page = page.where(AuditLog.id < before_id)
    return AuditPageOut(
        items=[audit_out(e) for e in db.scalars(page)], total=total, limit=limit, offset=offset
    )


@router.get("/facets", response_model=AuditFacetsOut)
def audit_facets(_: AuditReader, db: DbSession) -> AuditFacetsOut:
    def distinct(col: InstrumentedAttribute[str]) -> list[str]:
        return list(db.scalars(select(col).distinct().order_by(col)))

    return AuditFacetsOut(
        actions=distinct(AuditLog.action),
        entity_types=distinct(AuditLog.entity_type),
        actors=distinct(AuditLog.actor_email),
    )


@router.get("/verify", response_model=AuditVerifyOut)
def verify_audit(_: AuditReader, db: DbSession) -> AuditVerifyOut:
    ok, first_bad, entries = audit_svc.verify_chain(db)
    return AuditVerifyOut(ok=ok, entries=entries, first_bad_id=first_bad)
