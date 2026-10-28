import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from sqlalchemy import select

from app import audit
from app.deps import DbSession, client_ip, require
from app.documents import store_upload
from app.enums import DocumentKind, EngagementStatus
from app.models import Engagement, Organization, User
from app.rbac import Permission
from app.schemas import DocumentOut, EngagementCreateIn, EngagementOut, EngagementUpdateIn
from app.scoping import get_engagement_or_404, visible_engagements
from app.serializers import document_out, engagement_out

router = APIRouter(prefix="/engagements", tags=["engagements"])

Reader = Annotated[User, Depends(require(Permission.ENGAGEMENTS_READ))]
Manager = Annotated[User, Depends(require(Permission.ENGAGEMENTS_MANAGE))]


@router.get("", response_model=list[EngagementOut])
def list_engagements(user: Reader, db: DbSession) -> list[EngagementOut]:
    stmt = visible_engagements(select(Engagement), user).order_by(Engagement.created_at.desc())
    return [engagement_out(e) for e in db.scalars(stmt)]


@router.get("/{engagement_id}", response_model=EngagementOut)
def get_engagement(engagement_id: uuid.UUID, user: Reader, db: DbSession) -> EngagementOut:
    return engagement_out(get_engagement_or_404(db, user, engagement_id))


@router.post("", response_model=EngagementOut, status_code=status.HTTP_201_CREATED)
def create_engagement(
    body: EngagementCreateIn, actor: Manager, db: DbSession, request: Request
) -> EngagementOut:
    if db.get(Organization, body.organization_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Organization not found")
    if body.window_end <= body.window_start:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "The window must end after it starts")
    eng = Engagement(
        organization_id=body.organization_id,
        name=body.name,
        description=body.description,
        criticality=body.criticality,
        window_start=body.window_start,
        window_end=body.window_end,
        created_by=actor.id,
    )
    db.add(eng)
    db.flush()
    audit.record(
        db,
        actor=actor,
        action="engagement.create",
        entity_type="engagement",
        entity_id=eng.id,
        engagement_id=eng.id,
        ip=client_ip(request),
        details={"name": eng.name, "criticality": eng.criticality.value},
    )
    db.commit()
    return engagement_out(eng)


def _require_draft(eng: Engagement) -> None:
    if eng.status == EngagementStatus.CLOSED:
        raise HTTPException(status.HTTP_409_CONFLICT, "A closed engagement cannot be changed")


@router.patch("/{engagement_id}", response_model=EngagementOut)
def update_engagement(
    engagement_id: uuid.UUID,
    body: EngagementUpdateIn,
    actor: Manager,
    db: DbSession,
    request: Request,
) -> EngagementOut:
    eng = get_engagement_or_404(db, actor, engagement_id)
    _require_draft(eng)
    data = body.model_dump(exclude_unset=True)
    for field in (
        "name",
        "description",
        "criticality",
        "roe_signed_by",
        "roe_signed_on",
        "allow_private_ips",
        "allow_metadata_ip",
    ):
        if field in data:
            setattr(eng, field, data[field])
    start = data.get("window_start", eng.window_start)
    end = data.get("window_end", eng.window_end)
    if end <= start:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "The window must end after it starts")
    eng.window_start, eng.window_end = start, end
    audit.record(
        db,
        actor=actor,
        action="engagement.update",
        entity_type="engagement",
        entity_id=eng.id,
        engagement_id=eng.id,
        ip=client_ip(request),
        details={k: str(v) for k, v in data.items()},
    )
    db.commit()
    return engagement_out(eng)


@router.put("/{engagement_id}/roe", response_model=DocumentOut)
async def upload_roe(
    engagement_id: uuid.UUID,
    actor: Manager,
    db: DbSession,
    request: Request,
    file: UploadFile = File(...),
) -> DocumentOut:
    eng = get_engagement_or_404(db, actor, engagement_id)
    _require_draft(eng)
    doc = await store_upload(file, DocumentKind.ROE, actor)
    db.add(doc)
    db.flush()
    eng.roe_document_id = doc.id
    audit.record(
        db,
        actor=actor,
        action="engagement.roe_upload",
        entity_type="engagement",
        entity_id=eng.id,
        engagement_id=eng.id,
        ip=client_ip(request),
        details={"document_id": str(doc.id), "sha256": doc.sha256, "filename": doc.filename},
    )
    db.commit()
    return document_out(doc)


@router.post("/{engagement_id}/activate", response_model=EngagementOut)
def activate_engagement(
    engagement_id: uuid.UUID, actor: Manager, db: DbSession, request: Request
) -> EngagementOut:
    eng = get_engagement_or_404(db, actor, engagement_id)
    if eng.status == EngagementStatus.CLOSED:
        raise HTTPException(status.HTTP_409_CONFLICT, "A closed engagement cannot be reactivated")
    if eng.roe_document_id is None:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Upload the signed Rules of Engagement before activating"
        )
    if not eng.roe_signed_by or eng.roe_signed_on is None:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Record who signed the RoE and the date before activating"
        )
    eng.status = EngagementStatus.ACTIVE
    eng.activated_at = datetime.now(UTC)
    audit.record(
        db,
        actor=actor,
        action="engagement.activate",
        entity_type="engagement",
        entity_id=eng.id,
        engagement_id=eng.id,
        ip=client_ip(request),
        details={},
    )
    db.commit()
    return engagement_out(eng)


@router.post("/{engagement_id}/destructive-authorization", response_model=EngagementOut)
def authorize_destructive(
    engagement_id: uuid.UUID, actor: Manager, db: DbSession, request: Request
) -> EngagementOut:
    """Grant the second, higher-risk authorization: destructive testing.

    Only a manager can grant it, and only once a signed RoE is on file — the RoE
    is what must actually authorize destructive techniques. Per-scan opt-in is
    still required on top of this before any destructive traffic is sent.
    """
    eng = get_engagement_or_404(db, actor, engagement_id)
    if eng.status == EngagementStatus.CLOSED:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "A closed engagement cannot authorize destructive testing"
        )
    if eng.roe_document_id is None or not eng.roe_signed_by or eng.roe_signed_on is None:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Complete the signed Rules of Engagement before authorizing destructive testing",
        )
    eng.allow_destructive = True
    eng.destructive_authorized_by = actor.id
    eng.destructive_authorized_at = datetime.now(UTC)
    audit.record(
        db,
        actor=actor,
        action="engagement.destructive_authorize",
        entity_type="engagement",
        entity_id=eng.id,
        engagement_id=eng.id,
        ip=client_ip(request),
        details={},
    )
    db.commit()
    return engagement_out(eng)


@router.delete("/{engagement_id}/destructive-authorization", response_model=EngagementOut)
def revoke_destructive(
    engagement_id: uuid.UUID, actor: Manager, db: DbSession, request: Request
) -> EngagementOut:
    """Withdraw destructive authorization. In-flight scans keep their own grant;
    new destructive scans are refused once this is revoked."""
    eng = get_engagement_or_404(db, actor, engagement_id)
    if eng.allow_destructive:
        eng.allow_destructive = False
        eng.destructive_authorized_by = None
        eng.destructive_authorized_at = None
        audit.record(
            db,
            actor=actor,
            action="engagement.destructive_revoke",
            entity_type="engagement",
            entity_id=eng.id,
            engagement_id=eng.id,
            ip=client_ip(request),
            details={},
        )
        db.commit()
    return engagement_out(eng)


@router.post("/{engagement_id}/close", response_model=EngagementOut)
def close_engagement(
    engagement_id: uuid.UUID, actor: Manager, db: DbSession, request: Request
) -> EngagementOut:
    eng = get_engagement_or_404(db, actor, engagement_id)
    if eng.status == EngagementStatus.CLOSED:
        return engagement_out(eng)
    eng.status = EngagementStatus.CLOSED
    eng.closed_at = datetime.now(UTC)
    audit.record(
        db,
        actor=actor,
        action="engagement.close",
        entity_type="engagement",
        entity_id=eng.id,
        engagement_id=eng.id,
        ip=client_ip(request),
        details={},
    )
    db.commit()
    return engagement_out(eng)
