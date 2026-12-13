import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from pydantic import ValidationError
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app import api_tokens, audit, authorization, compliance, practice, top10
from app.deps import DbSession, HumanOnly, StepUp, client_ip, require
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
    Authorization,
    CatalogFunction,
    Document,
    Finding,
    FindingIssueLink,
    MethodologyMark,
    Organization,
    Pentest,
    Project,
    ProjectMember,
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
    AuthorizationAmendIn,
    AuthorizationOut,
    AuthorizationTermsIn,
    DocumentOut,
    ProjectAccessIn,
    ProjectAccessOut,
    ProjectAiLevelIn,
    ProjectCreateIn,
    ProjectHaltIn,
    ProjectOut,
    ProjectPersonOut,
    ProjectRowOut,
    ProjectUpdateIn,
)
from app.scoping import (
    can_see_organization,
    get_project_or_404,
    passes_restriction,
    visible_projects,
)
from app.serializers import authorization_out, document_out, project_out

router = APIRouter(prefix="/projects", tags=["projects"])

Reader = Annotated[User, Depends(require(Permission.PROJECTS_READ))]
Manager = Annotated[User, Depends(require(Permission.PROJECTS_MANAGE))]
Deleter = Annotated[User, Depends(require(Permission.PROJECTS_DELETE))]
# Whoever may run a scan may halt a project's testing.
Runner = Annotated[User, Depends(require(Permission.SCANS_RUN))]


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
        owasp_top10=top10.new_project_edition(),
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


def _amend_first(eng: Project, what: str) -> HTTPException:
    version = eng.authorization.version if eng.authorization else 0
    return HTTPException(
        status.HTTP_409_CONFLICT,
        f"The project's authorization (version {version}) does not cover this: {what}. "
        f"To change it, {authorization.AMEND} (the project's Settings, Rules of Engagement, Amend)",
    )


def _hold_to_authorization(eng: Project, data: dict, *, by_token: bool) -> None:
    """Refuse a change to an active project's fields that goes beyond what
    its authorization record permits, or that would rewrite what the record
    says (NIST SP 800-115 section 7.2: a deviation needs the original
    signatory's permission, normally in writing). A change that stays inside
    the record is the team's to make."""
    record = eng.authorization
    if record is None:
        return
    signer = data.get("roe_signed_by", eng.roe_signed_by)
    signed = data.get("roe_signed_on", eng.roe_signed_on)
    if (signer or "").strip() != (eng.roe_signed_by or "").strip() or signed != eng.roe_signed_on:
        raise _amend_first(eng, "who signed the Rules of Engagement, and when, are part of it")
    over = authorization.beyond(eng, data)
    if over:
        raise _amend_first(eng, "; ".join(over))
    # Inside the record a person may move the window; an API token may only
    # shorten it, as it may only turn a switch off.
    start = data.get("window_start", eng.window_start)
    end = data.get("window_end", eng.window_end)
    if by_token and (start < eng.window_start or end > eng.window_end):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "Opening the test window earlier or closing it later needs a signed-in person, "
            "not an API token",
        )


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
    if eng.status == ProjectStatus.ACTIVE and not eng.is_sample:
        _hold_to_authorization(eng, data, by_token=api_tokens.request_token(request) is not None)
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
    if eng.status == ProjectStatus.ACTIVE and eng.authorization is not None:
        raise _amend_first(eng, "the signed document is the one its record was made with")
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


def _terms(body: AuthorizationTermsIn | AuthorizationAmendIn) -> authorization.Terms:
    daily = body.daily_hours
    return authorization.Terms(
        approver_name=body.approver_name,
        approver_title=body.approver_title,
        approver_organization=body.approver_organization,
        approver_contact=body.approver_contact,
        signed_on=body.signed_on,
        out_of_scope=body.out_of_scope,
        sign_in_hosts=body.sign_in_hosts,
        daily_hours=({"from": daily.start, "to": daily.end, "days": daily.days} if daily else None),
        clear_daily_hours=bool(getattr(body, "clear_daily_hours", False)),
        rate_ceiling=body.rate_ceiling,
        clear_rate_ceiling=bool(getattr(body, "clear_rate_ceiling", False)),
        emergency_contact=body.emergency_contact,
        data_handling=body.data_handling,
        note=getattr(body, "note", ""),
        techniques=dict(body.techniques),
    )


def _record_details(record: Authorization) -> dict:
    """What an audit entry keeps of a version: enough to tell which one."""
    return {
        "authorization_id": str(record.id),
        "version": record.version,
        "document_id": str(record.document_id),
        "sha256": record.document_sha256,
        "approver": record.approver_name,
        "window": f"{record.window_start.isoformat()} to {record.window_end.isoformat()}",
        "techniques": sorted(k for k, v in (record.techniques or {}).items() if v),
        "targets": len(record.scope or []),
        "out_of_scope": len(record.out_of_scope or []),
    }


@router.post("/{project_id}/activate", response_model=ProjectOut, dependencies=[HumanOnly])
def activate_project(
    project_id: uuid.UUID,
    actor: Manager,
    db: DbSession,
    request: Request,
    body: AuthorizationTermsIn | None = None,
) -> ProjectOut:
    """Activate a project: from now on its targets can be tested, inside what
    its Rules of Engagement permit. Activation records that as version 1 of
    the project's authorization (app/authorization.py): the signatory, the
    window, the targets in scope, the techniques permitted and the signed
    document with its hash. The body adds what the project's own fields do
    not hold (hosts out of scope, hours of the day, a rate ceiling, who to
    call, how data is handled); all of it is optional. A signed-in person's
    act, like an amendment: the record is a person's statement of what a
    document says, and an API token cannot make it."""
    eng = get_project_or_404(db, actor, project_id)
    if eng.status == ProjectStatus.CLOSED:
        raise HTTPException(status.HTTP_409_CONFLICT, "A closed project cannot be reactivated")
    if eng.status == ProjectStatus.ACTIVE and (eng.authorization is not None or eng.is_sample):
        return project_out(eng)
    if eng.roe_document_id is None or eng.roe_document is None:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Upload the signed Rules of Engagement before activating"
        )
    if not eng.roe_signed_by or eng.roe_signed_on is None:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Record who signed the RoE and the date before activating"
        )
    terms = _terms(body or AuthorizationTermsIn())
    # The document permits at least what the project has switched on: a
    # switch that is on is a statement that it does.
    narrower = sorted(
        authorization.LABELS[name]
        for name, switch in authorization.TECHNIQUES.items()
        if getattr(eng, switch) and terms.techniques.get(name) is False
    )
    if narrower:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "The project has switched on what this says the document does not permit ("
            + ", ".join(narrower)
            + "): switch it off first",
        )
    try:
        record = authorization.issue(
            db,
            eng,
            actor,
            origin=authorization.ACTIVATION,
            document=eng.roe_document,
            terms=terms,
        )
    except authorization.Invalid as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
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
        details=_record_details(record),
    )
    db.commit()
    return project_out(eng)


@router.get("/{project_id}/authorizations", response_model=list[AuthorizationOut])
def list_authorizations(
    project_id: uuid.UUID, user: Reader, db: DbSession
) -> list[AuthorizationOut]:
    """Every version of the project's authorization record, newest first."""
    eng = get_project_or_404(db, user, project_id)
    rows = db.scalars(
        select(Authorization)
        .where(Authorization.project_id == eng.id)
        .order_by(Authorization.version.desc())
    ).all()
    return [authorization_out(r, in_force=r.id == eng.authorization_id) for r in rows]


@router.post(
    "/{project_id}/authorization",
    response_model=AuthorizationOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[HumanOnly],
)
async def amend_authorization(
    project_id: uuid.UUID,
    actor: Manager,
    db: DbSession,
    request: Request,
    file: UploadFile = File(...),
    terms: str = Form(...),
) -> AuthorizationOut:
    """Record an amendment: the next version of an active project's
    authorization, which is in force from this moment.

    ``file`` is the signatory's written permission for the change (an amended
    Rules of Engagement, a signed letter, a saved message). ``terms`` is a
    JSON object (``AuthorizationAmendIn``): a note of what changed and why,
    and the terms that change; what it does not name stays as it was. The
    window it names becomes the project's window, and a technique it permits
    or withdraws is switched on or off with it, except destructive testing,
    which keeps its own grant. A signed-in person's act: an API token cannot.
    """
    eng = get_project_or_404(db, actor, project_id)
    _require_draft(eng)
    if eng.status != ProjectStatus.ACTIVE or eng.authorization is None:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Only an active project's authorization is amended: a draft is changed as it is, "
            "and recorded when it is activated",
        )
    try:
        body = AuthorizationAmendIn.model_validate_json(terms)
    except ValidationError as e:
        first = e.errors()[0]
        where = ".".join(str(p) for p in first.get("loc", ()))
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, f"terms: {where}: {first.get('msg', 'invalid')}"
        ) from e
    before = eng.authorization
    start = body.window_start or before.window_start
    end = body.window_end or before.window_end
    if end <= start:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "The window must end after it starts")
    scope = None
    if body.target_ids is not None:
        scope = authorization.scope_of(db, eng, set(body.target_ids))
        if len(scope) != len(set(body.target_ids)):
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY, "A target named is not one of this project's"
            )
    doc = await store_upload(file, DocumentKind.ROE, actor)
    db.add(doc)
    db.flush()
    try:
        record = authorization.issue(
            db,
            eng,
            actor,
            origin=authorization.AMENDMENT,
            document=doc,
            terms=_terms(body),
            scope=scope,
            window=(start, end),
        )
    except authorization.Invalid as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
    # The project follows its record. The window named is the project's
    # window; where none is named, the project's own stays, cut to the
    # record's if it reached beyond.
    if body.window_start is not None or body.window_end is not None:
        eng.window_start, eng.window_end = start, end
    else:
        eng.window_start = max(eng.window_start, start)
        eng.window_end = min(eng.window_end, end)
        if eng.window_end <= eng.window_start:
            eng.window_start, eng.window_end = start, end
    applied: dict[str, bool] = {}
    for name, allowed in body.techniques.items():
        switch = authorization.TECHNIQUES[name]
        if name == "destructive":
            # Permitting it lifts the ceiling; granting it stays a person's
            # separate act (and a license's). Withdrawing it takes the grant.
            if not allowed and eng.allow_destructive:
                eng.allow_destructive = False
                eng.destructive_authorized_by = None
                eng.destructive_authorized_at = None
                applied[switch] = False
            continue
        if getattr(eng, switch) != allowed:
            setattr(eng, switch, allowed)
            applied[switch] = allowed
    if body.approver_name is not None:
        eng.roe_signed_by = record.approver_name
    if body.signed_on is not None:
        eng.roe_signed_on = record.signed_on
    audit.record(
        db,
        actor=actor,
        action="project.authorization_amend",
        entity_type="project",
        entity_id=eng.id,
        project_id=eng.id,
        ip=client_ip(request),
        details={
            **_record_details(record),
            "replaces_version": before.version,
            "note": record.note[:500],
            "switched": applied,
        },
    )
    db.commit()
    # What the new version no longer permits stops now.
    dispatch.enforce_gate(db)
    return authorization_out(record, in_force=True)


@router.post("/{project_id}/halt", response_model=ProjectOut)
def halt_project(
    project_id: uuid.UUID, body: ProjectHaltIn, actor: Runner, db: DbSession, request: Request
) -> ProjectOut:
    """Halt the testing of one project, now: the client called, something
    broke, a scan is doing what nobody meant. The gate refuses every target
    of the project from this moment, so its running scans end at their next
    request (keeping what they found), and nothing waiting starts. Other
    projects carry on; the kill switch is the control that stops everything.

    Anyone who may run a scan may halt, with an API token too: stopping
    narrows. Scans that ended are not started again when the halt is lifted.
    """
    eng = get_project_or_404(db, actor, project_id)
    if eng.status != ProjectStatus.ACTIVE:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Only an active project is halted: nothing else is tested"
        )
    if eng.halted_at is not None:
        return project_out(eng)
    eng.halted_at = datetime.now(UTC)
    eng.halted_by = actor.id
    eng.halted_by_name = actor.name or actor.email
    eng.halt_reason = body.reason.strip()
    audit.record(
        db,
        actor=actor,
        action="project.halt",
        entity_type="project",
        entity_id=eng.id,
        project_id=eng.id,
        ip=client_ip(request),
        details={"reason": eng.halt_reason},
    )
    db.commit()
    # The scans this process runs end now; a separate worker's at its next
    # look at the gate, a few seconds on.
    dispatch.enforce_gate(db)
    return project_out(eng)


@router.delete("/{project_id}/halt", response_model=ProjectOut, dependencies=[HumanOnly])
def resume_project(
    project_id: uuid.UUID, actor: Runner, db: DbSession, request: Request
) -> ProjectOut:
    """Lift the halt: whoever may resume scanning after the kill switch (a
    Lead or an Admin), or the person who set it; signed in, not a token. From
    then on scans of the project can be planned, approved and started again;
    the ones the halt ended stay ended."""
    eng = get_project_or_404(db, actor, project_id)
    if eng.halted_at is None:
        return project_out(eng)
    if not has_permission(actor.role, Permission.SCANS_RESUME) and eng.halted_by != actor.id:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "Only a Lead, an Admin or the person who halted the project's testing "
            "can lift the halt",
        )
    was = {
        "halted_by": eng.halted_by_name,
        "halted_at": eng.halted_at.isoformat(),
        "reason": eng.halt_reason,
    }
    eng.halted_at = None
    eng.halted_by = None
    eng.halted_by_name = ""
    eng.halt_reason = ""
    audit.record(
        db,
        actor=actor,
        action="project.resume",
        entity_type="project",
        entity_id=eng.id,
        project_id=eng.id,
        ip=client_ip(request),
        details=was,
    )
    db.commit()
    return project_out(eng)


@router.post(
    "/{project_id}/destructive-authorization",
    response_model=ProjectOut,
    dependencies=[HumanOnly, StepUp, require_feature(Feature.SCAN_DESTRUCTIVE)],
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
    if (
        eng.status == ProjectStatus.ACTIVE
        and eng.authorization is not None
        and not (eng.authorization.techniques or {}).get("destructive")
    ):
        raise _amend_first(eng, authorization.LABELS["destructive"])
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


def _person(u: User) -> ProjectPersonOut:
    return ProjectPersonOut(id=u.id, name=u.name, email=u.email, role=u.role)


def _access_out(db: Session, eng: Project) -> ProjectAccessOut:
    people = db.scalars(
        select(User).where(User.is_active.is_(True)).order_by(User.name, User.email)
    )
    candidates = [u for u in people if can_see_organization(u, eng.organization_id)]
    named = set(db.scalars(select(ProjectMember.user_id).where(ProjectMember.project_id == eng.id)))
    return ProjectAccessOut(
        restricted=eng.restricted,
        members=[_person(u) for u in candidates if u.id in named],
        candidates=[_person(u) for u in candidates],
    )


@router.get("/{project_id}/access", response_model=ProjectAccessOut)
def get_access(project_id: uuid.UUID, actor: Manager, db: DbSession) -> ProjectAccessOut:
    """Whether the project is restricted, who its members are, and who could
    be named. For whoever manages projects and can open this one."""
    return _access_out(db, get_project_or_404(db, actor, project_id))


@router.put("/{project_id}/access", response_model=ProjectAccessOut, dependencies=[HumanOnly])
def set_access(
    project_id: uuid.UUID,
    body: ProjectAccessIn,
    actor: Manager,
    db: DbSession,
    request: Request,
) -> ProjectAccessOut:
    """Restrict a project to its named members, or open it again
    (app/scoping.py). A restricted project is opened by its members and by
    administrators; to anyone else it does not exist.

    A member is an active account that could open the project if it were not
    restricted: naming someone pinned to another client does not get them
    past that rule, so it is refused here. Whoever restricts a project is on
    the list, unless an administrator: one cannot close a project to oneself
    and be left unable to open it again.

    Granting access is a person's to do: an API token is refused."""
    eng = get_project_or_404(db, actor, project_id, lock_access=True)
    wanted = set(body.member_ids)
    people = {u.id: u for u in db.scalars(select(User).where(User.id.in_(wanted)))}
    if any(
        uid not in people
        or not people[uid].is_active
        or not can_see_organization(people[uid], eng.organization_id)
        for uid in wanted
    ):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "A member is an active account that could open this client's projects",
        )
    if body.restricted and not passes_restriction(actor) and actor.id not in wanted:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "This would close the project to you: add yourself as a member",
        )
    rows = {
        m.user_id: m
        for m in db.scalars(select(ProjectMember).where(ProjectMember.project_id == eng.id))
    }
    added, removed = sorted(wanted - set(rows), key=str), sorted(set(rows) - wanted, key=str)
    if added or removed or eng.restricted != body.restricted:
        for uid in removed:
            db.delete(rows[uid])
        for uid in added:
            db.add(ProjectMember(project_id=eng.id, user_id=uid, added_by=actor.id))
        was, eng.restricted = eng.restricted, body.restricted
        audit.record(
            db,
            actor=actor,
            action="project.access",
            entity_type="project",
            entity_id=eng.id,
            project_id=eng.id,
            ip=client_ip(request),
            # People by account id, not by name or address.
            details={
                "restricted": {"from": was, "to": body.restricted},
                "added": [str(u) for u in added],
                "removed": [str(u) for u in removed],
                "members": len(wanted),
            },
        )
        db.commit()
    return _access_out(db, eng)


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
    # The authorization record outlives the project: its versions stay, and
    # so do the documents they were recorded with. NIST SP 800-115 section
    # 7.4.2 counts the ROE among the assessment data to keep ("Maintaining
    # accurate records for an assessment provides an organization with an
    # audit trail"); how long is the ROE's own to say (docs/adr/0005).
    kept_documents = set(
        db.scalars(
            select(Authorization.document_id).where(
                Authorization.project_id == eng.id, Authorization.document_id.is_not(None)
            )
        )
    )
    versions = _count(Authorization, Authorization.project_id == eng.id)
    documents -= kept_documents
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
            "kept": {"authorization_versions": versions, "documents": len(kept_documents)},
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


@router.delete(
    "/{project_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=[HumanOnly, StepUp]
)
def delete_project(project_id: uuid.UUID, actor: Deleter, db: DbSession, request: Request) -> None:
    """Permanently delete a project with everything recorded under it: its
    targets, scans, findings, reports, specs, app analyses, schedules, tracker
    link, AI proposals and the ownership letters uploaded for it. Admin only,
    and only by a signed-in person, not an API token. The audit log keeps the
    record of the project and of this deletion.

    Kept: every version of the project's authorization record and the signed
    documents they were recorded with (app/authorization.py). They are what
    shows afterwards that the testing was permitted, and are listed under
    ``GET /api/authorizations?deleted=true``.

    Refused while a scan or an app analysis of the project is under way: the
    engine would go on writing to what is being removed."""
    eng = get_project_or_404(db, actor, project_id)
    remove_project(db, eng, actor, client_ip(request))
    db.commit()
