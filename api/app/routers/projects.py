import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from sqlalchemy import select

from app import audit
from app.deps import DbSession, HumanOnly, client_ip, require
from app.documents import store_upload
from app.entitlements import Feature, require_feature
from app.enums import DocumentKind, ProjectStatus
from app.models import Organization, Project, User
from app.rbac import Permission
from app.scanning import dispatch
from app.schemas import DocumentOut, ProjectCreateIn, ProjectOut, ProjectUpdateIn
from app.scoping import can_see_organization, get_project_or_404, visible_projects
from app.serializers import document_out, project_out

router = APIRouter(prefix="/projects", tags=["projects"])

Reader = Annotated[User, Depends(require(Permission.PROJECTS_READ))]
Manager = Annotated[User, Depends(require(Permission.PROJECTS_MANAGE))]


@router.get("", response_model=list[ProjectOut])
def list_projects(user: Reader, db: DbSession) -> list[ProjectOut]:
    stmt = visible_projects(select(Project), user).order_by(Project.created_at.desc())
    return [project_out(e) for e in db.scalars(stmt)]


@router.get("/{project_id}", response_model=ProjectOut)
def get_project(project_id: uuid.UUID, user: Reader, db: DbSession) -> ProjectOut:
    return project_out(get_project_or_404(db, user, project_id))


@router.post("", response_model=ProjectOut, status_code=status.HTTP_201_CREATED)
def create_project(
    body: ProjectCreateIn, actor: Manager, db: DbSession, request: Request
) -> ProjectOut:
    # An organization-pinned user cannot open a project for another client.
    if db.get(Organization, body.organization_id) is None or not can_see_organization(
        actor, body.organization_id
    ):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Organization not found")
    if body.window_end <= body.window_start:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "The window must end after it starts")
    eng = Project(
        organization_id=body.organization_id,
        name=body.name,
        description=body.description,
        pic=body.pic,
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
        action="project.create",
        entity_type="project",
        entity_id=eng.id,
        project_id=eng.id,
        ip=client_ip(request),
        details={"name": eng.name, "criticality": eng.criticality.value},
    )
    db.commit()
    return project_out(eng)


def _require_draft(eng: Project) -> None:
    if eng.status == ProjectStatus.CLOSED:
        raise HTTPException(status.HTTP_409_CONFLICT, "A closed project cannot be changed")


@router.patch("/{project_id}", response_model=ProjectOut)
def update_project(
    project_id: uuid.UUID,
    body: ProjectUpdateIn,
    actor: Manager,
    db: DbSession,
    request: Request,
) -> ProjectOut:
    eng = get_project_or_404(db, actor, project_id)
    _require_draft(eng)
    data = body.model_dump(exclude_unset=True)
    if eng.status == ProjectStatus.ACTIVE and (
        ("roe_signed_by" in data and not data["roe_signed_by"].strip())
        or ("roe_signed_on" in data and data["roe_signed_on"] is None)
    ):
        # Activation required them; an active project must not lose the record
        # of who signed its Rules of Engagement, and when.
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "An active project keeps who signed the RoE and the date; correct them, do not clear",
        )
    for field in (
        "name",
        "description",
        "pic",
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
        action="project.update",
        entity_type="project",
        entity_id=eng.id,
        project_id=eng.id,
        ip=client_ip(request),
        details={k: str(v) for k, v in data.items()},
    )
    db.commit()
    # A window moved to exclude this moment ends what is running under it.
    dispatch.enforce_gate(db)
    return project_out(eng)


@router.put("/{project_id}/roe", response_model=DocumentOut)
async def upload_roe(
    project_id: uuid.UUID,
    actor: Manager,
    db: DbSession,
    request: Request,
    file: UploadFile = File(...),
) -> DocumentOut:
    eng = get_project_or_404(db, actor, project_id)
    _require_draft(eng)
    doc = await store_upload(file, DocumentKind.ROE, actor)
    db.add(doc)
    db.flush()
    replaced = eng.roe_document_id
    eng.roe_document_id = doc.id
    details = {"document_id": str(doc.id), "sha256": doc.sha256, "filename": doc.filename}
    if replaced is not None:
        details["replaces"] = str(replaced)
    # The destructive grant was given against the document that was on file.
    # A different document has not been read for it: the grant goes, and a
    # person grants it again if the new Rules of Engagement authorize it.
    if replaced is not None and eng.allow_destructive:
        eng.allow_destructive = False
        eng.destructive_authorized_by = None
        eng.destructive_authorized_at = None
        details["destructive_authorization"] = "revoked"
    audit.record(
        db,
        actor=actor,
        action="project.roe_upload",
        entity_type="project",
        entity_id=eng.id,
        project_id=eng.id,
        ip=client_ip(request),
        details=details,
    )
    db.commit()
    return document_out(doc)


@router.post("/{project_id}/activate", response_model=ProjectOut)
def activate_project(
    project_id: uuid.UUID, actor: Manager, db: DbSession, request: Request
) -> ProjectOut:
    eng = get_project_or_404(db, actor, project_id)
    if eng.status == ProjectStatus.CLOSED:
        raise HTTPException(status.HTTP_409_CONFLICT, "A closed project cannot be reactivated")
    if eng.roe_document_id is None:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Upload the signed Rules of Engagement before activating"
        )
    if not eng.roe_signed_by or eng.roe_signed_on is None:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Record who signed the RoE and the date before activating"
        )
    eng.status = ProjectStatus.ACTIVE
    eng.activated_at = datetime.now(UTC)
    audit.record(
        db,
        actor=actor,
        action="project.activate",
        entity_type="project",
        entity_id=eng.id,
        project_id=eng.id,
        ip=client_ip(request),
        details={},
    )
    db.commit()
    return project_out(eng)


@router.post(
    "/{project_id}/destructive-authorization",
    response_model=ProjectOut,
    dependencies=[HumanOnly, require_feature(Feature.SCAN_DESTRUCTIVE)],
)
def authorize_destructive(
    project_id: uuid.UUID, actor: Manager, db: DbSession, request: Request
) -> ProjectOut:
    """Grant the second, higher-risk authorization: destructive testing.

    Only a manager can grant it, and only once a signed RoE is on file — the RoE
    is what must actually authorize destructive techniques. Per-scan opt-in is
    still required on top of this before any destructive traffic is sent.
    """
    eng = get_project_or_404(db, actor, project_id)
    if eng.status == ProjectStatus.CLOSED:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "A closed project cannot authorize destructive testing"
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
        action="project.destructive_authorize",
        entity_type="project",
        entity_id=eng.id,
        project_id=eng.id,
        ip=client_ip(request),
        details={},
    )
    db.commit()
    return project_out(eng)


@router.delete("/{project_id}/destructive-authorization", response_model=ProjectOut)
def revoke_destructive(
    project_id: uuid.UUID, actor: Manager, db: DbSession, request: Request
) -> ProjectOut:
    """Withdraw destructive authorization. In-flight scans keep their own grant;
    new destructive scans are refused once this is revoked."""
    eng = get_project_or_404(db, actor, project_id)
    if eng.allow_destructive:
        eng.allow_destructive = False
        eng.destructive_authorized_by = None
        eng.destructive_authorized_at = None
        audit.record(
            db,
            actor=actor,
            action="project.destructive_revoke",
            entity_type="project",
            entity_id=eng.id,
            project_id=eng.id,
            ip=client_ip(request),
            details={},
        )
        db.commit()
    return project_out(eng)


@router.post("/{project_id}/close", response_model=ProjectOut)
def close_project(
    project_id: uuid.UUID, actor: Manager, db: DbSession, request: Request
) -> ProjectOut:
    eng = get_project_or_404(db, actor, project_id)
    if eng.status == ProjectStatus.CLOSED:
        return project_out(eng)
    eng.status = ProjectStatus.CLOSED
    eng.closed_at = datetime.now(UTC)
    audit.record(
        db,
        actor=actor,
        action="project.close",
        entity_type="project",
        entity_id=eng.id,
        project_id=eng.id,
        ip=client_ip(request),
        details={},
    )
    db.commit()
    # Closing ends the authorization: scans running under it stop now, and the
    # ones waiting are refused by the gate when their turn comes.
    dispatch.enforce_gate(db)
    return project_out(eng)
