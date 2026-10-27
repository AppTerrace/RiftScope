import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select

from app import audit as audit_svc
from app.deps import DbSession, require
from app.models import AuditLog, User
from app.rbac import Permission
from app.schemas import AuditLogOut, AuditVerifyOut
from app.serializers import audit_out

router = APIRouter(prefix="/audit", tags=["audit"])

AuditReader = Annotated[User, Depends(require(Permission.AUDIT_READ))]


@router.get("", response_model=list[AuditLogOut])
def list_audit(
    _: AuditReader,
    db: DbSession,
    engagement_id: uuid.UUID | None = None,
    target_id: uuid.UUID | None = None,
    action: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    before_id: int | None = None,
) -> list[AuditLogOut]:
    stmt = select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)
    if engagement_id is not None:
        stmt = stmt.where(AuditLog.engagement_id == engagement_id)
    if target_id is not None:
        stmt = stmt.where(AuditLog.target_id == target_id)
    if action is not None:
        stmt = stmt.where(AuditLog.action == action)
    if before_id is not None:
        stmt = stmt.where(AuditLog.id < before_id)
    return [audit_out(e) for e in db.scalars(stmt)]


@router.get("/verify", response_model=AuditVerifyOut)
def verify_audit(_: AuditReader, db: DbSession) -> AuditVerifyOut:
    ok, first_bad = audit_svc.verify_chain(db)
    count = db.scalar(select(func.count()).select_from(AuditLog)) or 0
    return AuditVerifyOut(ok=ok, entries=count, first_bad_id=first_bad)
