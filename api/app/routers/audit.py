import re
import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy import ColumnElement, func, or_, select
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


# Projects were called engagements. Rows recorded before the rename keep the old
# word (the log is append-only), so filters, search and facets treat it as an
# alias: asking for "project.close" also finds "engagement.close".
_OLD, _NEW = "engagement", "project"


def _with_legacy(value: str) -> list[str]:
    legacy = re.sub(_NEW, _OLD, value, flags=re.IGNORECASE)
    return [value] if legacy == value else [value, legacy]


def _current_name(value: str) -> str:
    return value.replace(_OLD, _NEW)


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
    project_id: uuid.UUID | None = None,
    target_id: uuid.UUID | None = None,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    before_id: int | None = None,
) -> AuditPageOut:
    """Newest first. Page with ``offset`` (numbered pages, with ``total``) or with
    ``before_id`` (keyset: pass the last id seen; stays fast however deep you go)."""
    conds: list[ColumnElement[bool]] = []
    if action is not None:
        conds.append(AuditLog.action.in_(_with_legacy(action)))
    if entity_type is not None:
        conds.append(AuditLog.entity_type.in_(_with_legacy(entity_type)))
    if actor is not None:
        conds.append(AuditLog.actor_email == actor)
    if since is not None:
        conds.append(AuditLog.created_at >= since)
    if until is not None:
        conds.append(AuditLog.created_at < until)
    if project_id is not None:
        conds.append(AuditLog.project_id == project_id)
    if target_id is not None:
        conds.append(AuditLog.target_id == target_id)
    if q:
        haystack = audit_svc.search_text()
        for term in q.split()[:_MAX_SEARCH_TERMS]:
            conds.append(
                or_(
                    *(
                        haystack.ilike(f"%{_like_escape(t)}%", escape="\\")
                        for t in _with_legacy(term)
                    )
                )
            )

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
        return sorted({_current_name(v) for v in db.scalars(select(col).distinct())})

    return AuditFacetsOut(
        actions=distinct(AuditLog.action),
        entity_types=distinct(AuditLog.entity_type),
        actors=list(
            db.scalars(select(AuditLog.actor_email).distinct().order_by(AuditLog.actor_email))
        ),
    )


@router.get("/verify", response_model=AuditVerifyOut)
def verify_audit(_: AuditReader, db: DbSession) -> AuditVerifyOut:
    ok, first_bad, entries = audit_svc.verify_chain(db)
    return AuditVerifyOut(ok=ok, entries=entries, first_bad_id=first_bad)
