import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app import api_tokens, audit, compliance, practice, top10
from app.deps import DbSession, HumanOnly, client_ip, require
from app.documents import store_upload
from app.entitlements import Feature, require_feature
from app.enums import (
    OPEN_FINDING_STATUSES,
    DocumentKind,
    ProjectStatus,
    ScanStatus,
    Severity,
    TargetStatus,
    TargetType,
    VerificationStatus,
)
from app.models import (
    AiConversation,
    AiProposal,
    ApkAnalysis,
    CatalogFunction,
    Document,
    Finding,
    FindingIssueLink,
    MethodologyMark,
    Organization,
    Pentest,
    Project,
    Report,
    Scan,
    ScanSchedule,
    SpecDocument,
    Target,
    TargetIdentity,
    TrackerConnection,
    User,
    VerificationAttempt,
)
from app.rbac import Permission, has_permission
from app.scanning import dispatch
from app.schemas import (
    DocumentOut,
    ProjectAiLevelIn,
    ProjectCreateIn,
    ProjectOut,
    ProjectRowOut,
    ProjectUpdateIn,
)
from app.scoping import can_see_organization, get_project_or_404, visible_projects
from app.serializers import document_out, project_out

router = APIRouter(prefix="/projects", tags=["projects"])

Reader = Annotated[User, Depends(require(Permission.PROJECTS_READ))]
Manager = Annotated[User, Depends(require(Permission.PROJECTS_MANAGE))]
Deleter = Annotated[User, Depends(require(Permission.PROJECTS_DELETE))]


@router.get("", response_model=list[ProjectRowOut])
def list_projects(user: Reader, db: DbSession) -> list[ProjectRowOut]:
    """The projects ``user`` can see, newest first, each with what the list
    shows of it: its open findings by severity and, for whoever may read
    targets and scans, its targets, the ones not verified yet and the scan
    plans waiting for approval. One grouped query each, however many projects."""
    stmt = visible_projects(select(Project), user).order_by(Project.created_at.desc())
    projects = list(db.scalars(stmt))
    ids = [e.id for e in projects]

    open_counts: dict[uuid.UUID, dict[Severity, int]] = {}
    targets: dict[uuid.UUID, int] = {}
    unverified: dict[uuid.UUID, int] = {}
    waiting: dict[uuid.UUID, int] = {}
    reads_targets = has_permission(user.role, Permission.TARGETS_READ)
    if ids:
        for project_id, severity, n in db.execute(
            select(Finding.project_id, Finding.severity, func.count())
            .where(Finding.project_id.in_(ids), Finding.status.in_(OPEN_FINDING_STATUSES))
            .group_by(Finding.project_id, Finding.severity)
        ):
            open_counts.setdefault(project_id, {})[severity] = n
    if ids and reads_targets:

        def per_project(column, *where) -> dict[uuid.UUID, int]:
            rows = db.execute(
                select(column, func.count()).where(column.in_(ids), *where).group_by(column)
            )
            return {project_id: n for project_id, n in rows}

        targets = per_project(Target.project_id)
        unverified = per_project(
            Target.project_id,
            Target.type != TargetType.MOBILE_APP,
            Target.status != TargetStatus.RETIRED,
            Target.verification_status != VerificationStatus.VERIFIED,
        )
        waiting = per_project(Scan.project_id, Scan.status == ScanStatus.AWAITING_APPROVAL)

    return [
        ProjectRowOut(
            **project_out(e).model_dump(),
            open_findings={sev: open_counts.get(e.id, {}).get(sev, 0) for sev in Severity},
            target_count=targets.get(e.id, 0) if reads_targets else None,
            unverified_targets=unverified.get(e.id, 0) if reads_targets else None,
            plans_waiting=waiting.get(e.id, 0) if reads_targets else None,
        )
        for e in projects
    ]


@router.get("/{project_id}", response_model=ProjectOut)
def get_project(project_id: uuid.UUID, user: Reader, db: DbSession) -> ProjectOut:
    return project_out(get_project_or_404(db, user, project_id))


@router.post("", response_model=ProjectOut, status_code=status.HTTP_201_CREATED)
def create_project(
    body: ProjectCreateIn, actor: Manager, db: DbSession, request: Request
) -> ProjectOut:
    # An organization-pinned user cannot open a project for another client.
    org = db.get(Organization, body.organization_id)
    # The sample project's organization is no client: it is not one to pick.
    if org is None or org.is_sample or not can_see_organization(actor, body.organization_id):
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
        timezone=body.timezone,
        created_by=actor.id,
        # What a project starts with, until somebody chooses otherwise: the
        # current editions. (One that was there before keeps what it had.)
        compliance_frameworks=list(compliance.NEW_PROJECT_FRAMEWORKS),
        owasp_top10=top10.NEW_PROJECT_EDITION,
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
    # The sample project is as the system made it: its scope is what keeps it
    # to the practice target, and it takes no RoE.
    if eng.is_sample:
        raise HTTPException(status.HTTP_409_CONFLICT, practice.NO_CHANGES)


# The switches of a project that widen what its scans may reach or send, each
# one a statement about what its Rules of Engagement allow.
_SCOPE_SWITCHES = (
    "allow_private_ips",
    "allow_metadata_ip",
    "allow_port_scan",
    "allow_proof",
    "filters_in_scope",
    "allow_model_requests",
    "allow_design_to_model",
)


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
    # A switch that widens what a scan of this project may reach or send is a
    # person's to turn on, as the destructive grant is: never an API token's,
    # whoever the token is of. Turning one off narrows, and a token may.
    widened = [f for f in _SCOPE_SWITCHES if data.get(f) is True and not getattr(eng, f)]
    if widened and api_tokens.request_token(request) is not None:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "This change widens what the project's scans may do ("
            + ", ".join(widened)
            + "): it needs a signed-in person, not an API token",
        )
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
        "timezone",
        "roe_signed_by",
        "roe_signed_on",
        "allow_private_ips",
        "allow_metadata_ip",
        "allow_port_scan",
        "allow_proof",
        "filters_in_scope",
        "allow_model_requests",
        "allow_design_to_model",
        "keep_screenshots",
        "owasp_top10",
    ):
        if field in data:
            setattr(eng, field, data[field])
    if "compliance_frameworks" in data:
        asked = list(dict.fromkeys(data["compliance_frameworks"]))
        unknown = [f for f in asked if f not in compliance.FRAMEWORKS]
        if unknown or not asked:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "Choose at least one compliance framework of the catalog"
                + (f" (not one of them: {', '.join(unknown)[:120]})" if unknown else ""),
            )
        eng.compliance_frameworks = [f for f in compliance.FRAMEWORKS if f in asked]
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
    """Withdraw destructive authorization. New destructive scans are refused
    from now on, and a destructive scan that is running ends: here at once
    where this process runs it, within a poll where a worker does. What it had
    found is kept."""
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
        # One of the two keys is gone: what was sending under it stops now.
        dispatch.enforce_gate(db)
    return project_out(eng)


@router.put("/{project_id}/ai-level", response_model=ProjectOut)
def set_ai_level(
    project_id: uuid.UUID,
    body: ProjectAiLevelIn,
    actor: Manager,
    db: DbSession,
    request: Request,
) -> ProjectOut:
    """How much of the AI layer's work a model does for this project (No AI,
    Less, Half, Full — app/ai/levels.py). Null follows the installation's
    level. A project may ask for less than the installation allows; a level
    above it is refused, since it would only read as the installation's.
    Whatever the project's state: this is about what is spent, not about
    what is authorized."""
    from app.ai import levels as ai_levels
    from app.ai import service as ai_service

    eng = get_project_or_404(db, actor, project_id)
    most = ai_levels.parse(ai_service.settings_for(db).ai_level)
    if body.level is not None and ai_levels.rank(ai_levels.AiLevel(body.level)) > ai_levels.rank(
        most
    ):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            f"The installation's AI level is {ai_levels.LABEL[most]}: a project can choose "
            "that or less",
        )
    before = eng.ai_level
    if before != body.level:
        eng.ai_level = body.level
        audit.record(
            db,
            actor=actor,
            action="project.ai_level",
            entity_type="project",
            entity_id=eng.id,
            project_id=eng.id,
            ip=client_ip(request),
            details={"from": before, "to": body.level},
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


def remove_project(db: Session, eng: Project, actor: User, ip: str) -> None:
    """Delete a project with everything recorded under it; the caller commits.
    Raises 409 while a scan or an app analysis of it is under way."""
    # Hold the project row first: a scan, target or finding being added to it
    # waits for this to end and then finds the project gone, instead of
    # slipping in between the checks below and the delete.
    db.execute(select(Project.id).where(Project.id == eng.id).with_for_update())
    # And its scans, so one being approved or started at this moment is seen
    # by the check below rather than deleted from under the engine.
    db.execute(select(Scan.id).where(Scan.project_id == eng.id).with_for_update())

    def _count(model, *where) -> int:
        return db.scalar(select(func.count()).select_from(model).where(*where)) or 0

    in_flight = (ScanStatus.APPROVED, ScanStatus.QUEUED, ScanStatus.RUNNING)
    if _count(Scan, Scan.project_id == eng.id, Scan.status.in_(in_flight)):
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "A scan is running or queued in this project; wait for it or stop it",
        )
    if _count(
        ApkAnalysis,
        ApkAnalysis.project_id == eng.id,
        ApkAnalysis.job_status.in_(("queued", "running")),
    ):
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "An app analysis is still running in this project; wait for it to finish",
        )

    target_ids = select(Target.id).where(Target.project_id == eng.id).scalar_subquery()
    documents = {eng.roe_document_id} | set(
        db.scalars(
            select(Target.letter_document_id).where(
                Target.project_id == eng.id, Target.letter_document_id.is_not(None)
            )
        )
    )
    documents.discard(None)
    removed = {
        "targets": _count(Target, Target.project_id == eng.id),
        "scans": _count(Scan, Scan.project_id == eng.id),
        "findings": _count(Finding, Finding.project_id == eng.id),
        "reports": _count(Report, Report.project_id == eng.id),
        "specs": _count(SpecDocument, SpecDocument.project_id == eng.id),
        "apk_analyses": _count(ApkAnalysis, ApkAnalysis.project_id == eng.id),
        "schedules": _count(ScanSchedule, ScanSchedule.project_id == eng.id),
        "ai_proposals": _count(AiProposal, AiProposal.project_id == eng.id),
    }

    # Children before parents: issue links and findings point at scans and
    # catalog functions, which point at specs; everything points at targets.
    # The rows the database would cascade to (schedules, the tracker link,
    # issue links) are deleted here too, so every row lock is taken before the
    # audit lock below, as in target deletion.
    db.execute(delete(VerificationAttempt).where(VerificationAttempt.target_id.in_(target_ids)))
    for model in (
        FindingIssueLink,
        MethodologyMark,
        Finding,
        Scan,
        Pentest,
        TargetIdentity,
        ScanSchedule,
        CatalogFunction,
        SpecDocument,
        ApkAnalysis,
        Report,
        AiProposal,
        # What people asked a model about this project, and what it answered
        # (app/ai/ask): each conversation's messages go with it.
        AiConversation,
        TrackerConnection,
        Target,
    ):
        db.execute(delete(model).where(model.project_id == eng.id))

    audit.record(
        db,
        actor=actor,
        action="project.delete",
        entity_type="project",
        entity_id=eng.id,
        project_id=eng.id,
        ip=ip,
        details={
            "name": eng.name,
            "organization": eng.organization.name,
            "removed": {**removed, "documents": len(documents)},
        },
    )
    org = eng.organization
    db.delete(eng)
    db.flush()
    # The RoE and the letters were uploaded for this project alone (each upload
    # is a document of its own), so nothing else refers to them now.
    if documents:
        db.execute(delete(Document).where(Document.id.in_(documents)))
    # The sample project's organization was made for it and is no client.
    if org.is_sample and not db.scalar(
        select(func.count()).select_from(Project).where(Project.organization_id == org.id)
    ):
        db.delete(org)


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=[HumanOnly])
def delete_project(project_id: uuid.UUID, actor: Deleter, db: DbSession, request: Request) -> None:
    """Permanently delete a project with everything recorded under it: its
    targets, scans, findings, reports, specs, app analyses, schedules, tracker
    link, AI proposals and the documents uploaded for it (the RoE, ownership
    letters). Admin only, and only by a signed-in person, not an API token.
    The audit log keeps the record of the project and of this deletion.

    Refused while a scan or an app analysis of the project is under way: the
    engine would go on writing to what is being removed."""
    eng = get_project_or_404(db, actor, project_id)
    remove_project(db, eng, actor, client_ip(request))
    db.commit()
