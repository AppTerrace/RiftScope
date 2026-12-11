import ipaddress
import re
import uuid
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Request,
    Response,
    UploadFile,
    status,
)
from sqlalchemy import ColumnElement, delete, func, select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import audit, practice, target_auth, target_identities, verification
from app.crypto import encrypt_json
from app.deps import DbSession, HumanOnly, client_ip, require
from app.documents import store_upload
from app.entitlements import Feature, Limit, assert_limit, require_feature
from app.enums import (
    OPEN_FINDING_STATUSES,
    DocumentKind,
    ProjectStatus,
    ScanStatus,
    Severity,
    TargetAuthKind,
    TargetStatus,
    TargetType,
    VerificationMethod,
    VerificationStatus,
)
from app.gate import (
    NETWORK_RANGE_REASON,
    TargetNotActionable,
    assert_actionable,
    evaluate_target,
    roe_gaps,
    roe_needs,
)
from app.models import (
    AiConversation,
    ApkAnalysis,
    CatalogFunction,
    Document,
    Finding,
    MethodologyMark,
    Pentest,
    Project,
    Scan,
    ScanSchedule,
    SpecDocument,
    Target,
    TargetIdentity,
    User,
    VerificationAttempt,
)
from app.rbac import Permission, Role, has_permission
from app.routers.letters import own_letter
from app.scanning import dispatch, netscan, watch
from app.scanning import settings as scan_settings
from app.scanning.policy import ip_category
from app.schemas import (
    MAX_BULK_TARGETS,
    GateDecisionOut,
    TargetAuthIn,
    TargetAuthOut,
    TargetAuthTestOut,
    TargetBulkIn,
    TargetBulkOut,
    TargetBulkRowOut,
    TargetCreateIn,
    TargetFactOut,
    TargetIdentityCreateIn,
    TargetIdentityIn,
    TargetIdentityOut,
    TargetLastRunOut,
    TargetOut,
    TargetRowOut,
    TargetSummaryOut,
    TargetUpdateIn,
    VerificationAttemptOut,
    VerificationInstructionsOut,
    VerifyIn,
)
from app.scoping import get_project_or_404, get_target_or_404, visible_projects
from app.serializers import attempt_out, target_out, target_row_out
from app.urls import InvalidTargetUrl, normalize_base_url, parse_target_entry, same_target_url

router = APIRouter(tags=["targets"])

TReader = Annotated[User, Depends(require(Permission.TARGETS_READ))]
TManager = Annotated[User, Depends(require(Permission.TARGETS_MANAGE))]
TVerifier = Annotated[User, Depends(require(Permission.TARGETS_VERIFY))]
Runner = Annotated[User, Depends(require(Permission.SCANS_RUN))]


@router.get("/targets", response_model=list[TargetSummaryOut])
def list_all_targets(user: TReader, db: DbSession) -> list[TargetSummaryOut]:
    """Flat list of every target the user can see, newest first, each with its
    live gate decision, open findings by severity and newest run."""
    eng_ids = select(visible_projects(select(Project.id), user).subquery().c.id)
    targets = db.scalars(
        select(Target).where(Target.project_id.in_(eng_ids)).order_by(Target.created_at.desc())
    ).all()
    return _summaries(db, user, targets, lambda model: model.project_id.in_(eng_ids))


@router.get("/projects/{project_id}/targets", response_model=list[TargetSummaryOut])
def list_targets(project_id: uuid.UUID, user: TReader, db: DbSession) -> list[TargetSummaryOut]:
    """The project's targets, oldest first, each with its gate decision, open
    findings by severity and newest run. A few queries, however many targets."""
    get_project_or_404(db, user, project_id)
    targets = db.scalars(
        select(Target).where(Target.project_id == project_id).order_by(Target.created_at)
    ).all()
    return _summaries(db, user, targets, lambda model: model.project_id == project_id)


def _summaries(
    db: Session,
    viewer: User,
    targets: Sequence[Target],
    in_scope: Callable[[Any], ColumnElement[bool]],
) -> list[TargetSummaryOut]:
    """``targets`` as their lists show them. ``in_scope`` narrows a model with a
    ``project_id`` (findings, scans, analyses) to the projects listed."""
    open_counts: dict[uuid.UUID, dict[Severity, int]] = {}
    for target_id, severity, n in db.execute(
        select(Finding.target_id, Finding.severity, func.count())
        .where(in_scope(Finding), Finding.status.in_(OPEN_FINDING_STATUSES))
        .group_by(Finding.target_id, Finding.severity)
    ):
        open_counts.setdefault(target_id, {})[severity] = n

    # Newest scan per target, a pentest's rounds included (DISTINCT ON keeps
    # the first row of each target).
    last_scans: dict[uuid.UUID, TargetLastRunOut] = {}
    for row in db.execute(
        select(
            Scan.id,
            Scan.target_id,
            Scan.status,
            Scan.profile,
            Scan.pentest_id,
            Scan.round,
            Scan.created_at,
            Scan.finished_at,
            Scan.findings_total,
            Scan.findings_new,
            Scan.findings_reopened,
        )
        .where(in_scope(Scan))
        .ext(distinct_on(Scan.target_id))
        .order_by(Scan.target_id, Scan.created_at.desc())
    ):
        last_scans[row.target_id] = TargetLastRunOut(
            kind="round" if row.pentest_id is not None else "scan",
            id=row.id,
            status=row.status,
            profile=row.profile,
            round=row.round,
            created_at=row.created_at,
            finished_at=row.finished_at,
            findings_total=row.findings_total,
            findings_new=row.findings_new,
            findings_reopened=row.findings_reopened,
        )

    # A mobile app has analyses where another target has scans: its newest
    # analysis is its last run, and an analysis that is stored has completed.
    last_builds: dict[uuid.UUID, TargetLastRunOut] = {}
    for build in db.execute(
        select(
            ApkAnalysis.id,
            ApkAnalysis.target_id,
            ApkAnalysis.version_name,
            ApkAnalysis.version_code,
            ApkAnalysis.created_at,
            ApkAnalysis.findings_total,
            ApkAnalysis.findings_new,
            ApkAnalysis.findings_reopened,
        )
        .where(in_scope(ApkAnalysis))
        .ext(distinct_on(ApkAnalysis.target_id))
        .order_by(ApkAnalysis.target_id, ApkAnalysis.created_at.desc())
    ):
        version = build.version_name or ""
        if build.version_code:
            version = f"{version} ({build.version_code})" if version else build.version_code
        last_builds[build.target_id] = TargetLastRunOut(
            kind="build",
            id=build.id,
            status=ScanStatus.COMPLETED,
            version=version,
            created_at=build.created_at,
            finished_at=build.created_at,
            findings_total=build.findings_total,
            findings_new=build.findings_new,
            findings_reopened=build.findings_reopened,
        )

    uploaders = _letter_uploaders(db, targets)
    second = scan_settings.load(db).letter_second_approver
    watched = watch.states(db, in_scope(ScanSchedule))
    out = []
    for t in targets:
        counts = open_counts.get(t.id, {})
        last = last_builds.get(t.id) if t.type == TargetType.MOBILE_APP else None
        last = last or last_scans.get(t.id)
        out.append(
            TargetSummaryOut(
                **_row(t, viewer, uploaders, second_approver=second).model_dump(),
                open_findings={sev: counts.get(sev, 0) for sev in Severity},
                last_scan_at=last.created_at if last else None,
                last_scan_status=last.status if last else None,
                last_run=last,
                watch=watched.get(t.id),
            )
        )
    return out


def _letter_uploaders(
    db: Session, targets: Sequence[Target]
) -> dict[uuid.UUID, tuple[uuid.UUID, str]]:
    """Who uploaded each signed letter the targets carry: document → (user, name)."""
    ids = {t.letter_document_id for t in targets if t.letter_document_id is not None}
    if not ids:
        return {}
    rows = db.execute(
        select(Document.id, User.id, User.name, User.email)
        .join(User, User.id == Document.uploaded_by)
        .where(Document.id.in_(ids))
    )
    return {doc_id: (user_id, name or email) for doc_id, user_id, name, email in rows}


def _row(
    target: Target,
    viewer: User,
    uploaders: dict[uuid.UUID, tuple[uuid.UUID, str]],
    *,
    second_approver: bool,
) -> TargetRowOut:
    """A target as its reader sees it: the gate's decision, what its Rules of
    Engagement must cover, who uploaded its letter and whether the reader may
    approve that letter (the four-eyes rule of _require_independent_reviewer)."""
    row = target_row_out(target)
    row.roe_needs = roe_needs(target)
    row.roe_gaps = roe_gaps(target)
    uploader = uploaders.get(target.letter_document_id) if target.letter_document_id else None
    row.letter_uploaded_by_name = uploader[1] if uploader else None
    row.can_approve_letter = bool(
        uploader is not None
        and target.verification_status == VerificationStatus.PENDING_REVIEW
        and has_permission(viewer.role, Permission.TARGETS_VERIFY)
        # The approval policy: a second person, unless it was switched off.
        and (not second_approver or (uploader[0] != viewer.id and target.created_by != viewer.id))
    )
    return row


@router.post(
    "/projects/{project_id}/targets",
    response_model=TargetOut,
    status_code=status.HTTP_201_CREATED,
)
def create_target(
    project_id: uuid.UUID, body: TargetCreateIn, actor: TManager, db: DbSession, request: Request
) -> TargetOut:
    eng = get_project_or_404(db, actor, project_id)
    if eng.status == ProjectStatus.CLOSED:
        raise HTTPException(status.HTTP_409_CONFLICT, "Cannot add targets to a closed project")
    if eng.is_sample:
        raise HTTPException(status.HTTP_409_CONFLICT, practice.NO_TARGETS)
    _refuse_mobile_type(body.type)
    assert_limit(db, Limit.ACTIVE_TARGETS)
    try:
        base_url, hostname = _address(body.type, body.base_url)
    except InvalidTargetUrl as e:
        raise HTTPException(422, str(e)) from e
    # A target saved with its scheme's own port spelled out is this one too.
    stored = db.scalars(select(Target.base_url).where(Target.project_id == project_id))
    if any(same_target_url(u) == base_url for u in stored):
        raise HTTPException(status.HTTP_409_CONFLICT, "That base URL is already a target here")
    target = Target(
        project_id=project_id,
        type=body.type,
        label=body.label,
        base_url=base_url,
        hostname=hostname,
        verification_token=verification.new_token(),
        created_by=actor.id,
    )
    db.add(target)
    try:
        db.flush()
    except IntegrityError as e:
        db.rollback()
        raise HTTPException(
            status.HTTP_409_CONFLICT, "That base URL is already a target here"
        ) from e
    audit.record(
        db,
        actor=actor,
        action="target.create",
        entity_type="target",
        entity_id=target.id,
        project_id=project_id,
        target_id=target.id,
        ip=client_ip(request),
        details={"base_url": base_url, "type": target.type.value},
    )
    db.commit()
    return target_out(target)


def _address(kind: TargetType, raw: str, default_scheme: str | None = None) -> tuple[str, str]:
    """(the address a target is stored under, its host) for what was typed:
    a URL — or, with ``default_scheme``, a bare host — for a web application,
    an API or a host; a CIDR for a network range. Raises InvalidTargetUrl."""
    if kind == TargetType.NETWORK_RANGE:
        try:
            network = str(netscan.parse_network(raw))
        except netscan.InvalidNetwork as e:
            raise InvalidTargetUrl(str(e)) from e
        return network, network
    if "/" in raw.strip() and "://" not in raw and _looks_like_a_range(raw):
        raise InvalidTargetUrl(
            f"{raw.strip()} is a network range: add it with the type Network range"
        )
    if default_scheme is not None:
        return parse_target_entry(raw, default_scheme)
    return normalize_base_url(raw)


def _looks_like_a_range(raw: str) -> bool:
    try:
        ipaddress.ip_network(raw.strip(), strict=False)
    except ValueError:
        return False
    return True


RANGE_VERIFICATION = (
    "A network range is verified by a signed authorization letter that names it: a DNS "
    "record or a file on one host says nothing about the others"
)


def _refuse_range(target: Target, what: str = NETWORK_RANGE_REASON) -> None:
    if target.type == TargetType.NETWORK_RANGE:
        raise HTTPException(status.HTTP_409_CONFLICT, what)


def _require_network_target(target: Target) -> None:
    """Verification, credentials, scan settings and readiness are about an
    address on the network. A mobile app target has none."""
    if target.type == TargetType.MOBILE_APP:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "This does not apply to a mobile app target: it is analysed from its APK or IPA, "
            "not reached over the network",
        )


def _refuse_mobile_type(kind: TargetType | None) -> None:
    if kind == TargetType.MOBILE_APP:
        raise HTTPException(
            422, "A mobile app is added by uploading its APK, not by an address or a type change"
        )


def _address_warning(hostname: str, project: Project) -> str | None:
    """Why scans of a literal IP (or of a network range) would be blocked by
    egress policy, if they would be."""
    if "/" in hostname:
        # A range: judged by its first address, which stands for the rest.
        hostname = hostname.split("/", 1)[0]
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        return None  # a hostname; what it resolves to is checked at scan time
    category = ip_category(hostname)
    if category == "metadata" and not project.allow_metadata_ip:
        return "Cloud metadata address: scans are blocked unless the project allows it"
    if category in ("private", "loopback", "link-local", "reserved") and not (
        project.allow_private_ips
    ):
        return (
            f"{category.capitalize()} address: scans are blocked unless the project "
            "allows private IPs"
        )
    return None


@router.post("/projects/{project_id}/targets/bulk", response_model=TargetBulkOut)
def bulk_create_targets(
    project_id: uuid.UUID, body: TargetBulkIn, actor: TManager, db: DbSession, request: Request
) -> TargetBulkOut:
    """Add many targets from pasted lines: ``<target> [label]``, where target is a URL,
    IP, IP:port or hostname. Every line is checked first; with ``dry_run`` nothing is
    written, otherwise the valid lines are added and the rest reported as skipped."""
    project = get_project_or_404(db, actor, project_id)
    if project.status == ProjectStatus.CLOSED:
        raise HTTPException(status.HTTP_409_CONFLICT, "Cannot add targets to a closed project")
    if project.is_sample:
        raise HTTPException(status.HTTP_409_CONFLICT, practice.NO_TARGETS)
    _refuse_mobile_type(body.type)

    entries = [
        (n, line.strip())
        for n, line in enumerate(body.lines, start=1)
        if line.strip() and not line.strip().startswith("#")
    ]
    if not entries:
        raise HTTPException(422, "Paste at least one target")
    if len(entries) > MAX_BULK_TARGETS:
        raise HTTPException(422, f"At most {MAX_BULK_TARGETS} targets per paste")

    existing = {
        same_target_url(u)
        for u in db.scalars(select(Target.base_url).where(Target.project_id == project_id))
    }
    seen: dict[str, int] = {}
    rows: list[TargetBulkRowOut] = []
    to_add: list[tuple[TargetBulkRowOut, str, str]] = []  # (row, base_url, hostname)
    for n, line in entries:
        # The target, then an optional label after whitespace or a comma (CSV pastes).
        raw, *rest = re.split(r"[\s,]+", line, maxsplit=1)
        label = (rest[0] if rest else "").strip()[:200]
        row = TargetBulkRowOut(
            line=n, input=line, base_url=None, hostname=None, label=label, outcome="ok"
        )
        rows.append(row)
        try:
            base_url, hostname = _address(body.type, raw, body.default_scheme)
        except InvalidTargetUrl as e:
            row.outcome, row.message = "invalid", str(e)
            continue
        row.base_url, row.hostname = base_url, hostname
        if base_url in existing:
            row.outcome, row.message = "exists", "Already a target in this project"
        elif base_url in seen:
            row.outcome, row.message = "duplicate", f"Same as line {seen[base_url]}"
        else:
            seen[base_url] = n
            row.warning = _address_warning(hostname, project)
            to_add.append((row, base_url, hostname))

    if body.dry_run or not to_add:
        return TargetBulkOut(rows=rows, created=0)

    assert_limit(db, Limit.ACTIVE_TARGETS, adding=len(to_add))
    ip = client_ip(request)
    for row, base_url, hostname in to_add:
        target = Target(
            project_id=project_id,
            type=body.type,
            label=row.label,
            base_url=base_url,
            hostname=hostname,
            verification_token=verification.new_token(),
            created_by=actor.id,
        )
        db.add(target)
        try:
            db.flush()
        except IntegrityError as e:  # someone added this one in the meantime
            db.rollback()
            raise HTTPException(
                status.HTTP_409_CONFLICT, "Targets changed while adding; check again and retry"
            ) from e
        # One entry per target, so each target's activity starts complete.
        audit.record(
            db,
            actor=actor,
            action="target.create",
            entity_type="target",
            entity_id=target.id,
            project_id=project_id,
            target_id=target.id,
            ip=ip,
            details={"base_url": base_url, "type": target.type.value, "bulk": True},
        )
        row.outcome, row.target_id = "created", target.id
    try:
        db.commit()
    except IntegrityError as e:  # someone added one of these in the meantime
        db.rollback()
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Targets changed while adding; check again and retry"
        ) from e
    return TargetBulkOut(rows=rows, created=len(to_add))


@router.get("/targets/{target_id}", response_model=TargetRowOut)
def get_target(target_id: uuid.UUID, user: TReader, db: DbSession) -> TargetRowOut:
    """One target with its project and live gate decision, for the target page,
    as its reader sees it (see _row)."""
    target = get_target_or_404(db, user, target_id)
    return _row(
        target,
        user,
        _letter_uploaders(db, [target]),
        second_approver=scan_settings.load(db).letter_second_approver,
    )


@router.patch("/targets/{target_id}", response_model=TargetOut)
def update_target(
    target_id: uuid.UUID, body: TargetUpdateIn, actor: TManager, db: DbSession, request: Request
) -> TargetOut:
    target = get_target_or_404(db, actor, target_id)
    if body.label is not None:
        target.label = body.label
    if body.type is not None and body.type != target.type:
        # An app does not become an address, nor an address an app — nor a
        # range one host, or a host a range.
        _refuse_mobile_type(body.type)
        _require_network_target(target)
        if TargetType.NETWORK_RANGE in (body.type, target.type):
            raise HTTPException(
                422, "A network range is added as one; another target cannot become a range"
            )
        target.type = body.type
    if body.tech_stack is not None:
        target.tech_stack = body.tech_stack
    audit.record(
        db,
        actor=actor,
        action="target.update",
        entity_type="target",
        entity_id=target.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=client_ip(request),
        details=body.model_dump(exclude_unset=True, mode="json"),
    )
    db.commit()
    return target_out(target)


# ── Authenticated scanning ───────────────────────────────────────────────────


@router.get("/targets/{target_id}/auth", response_model=TargetAuthOut)
def get_target_auth(target_id: uuid.UUID, user: TManager, db: DbSession) -> TargetAuthOut:
    """The target's authenticated-scan configuration, with secrets withheld."""
    return target_auth.auth_out(get_target_or_404(db, user, target_id))


@router.put(
    "/targets/{target_id}/auth",
    response_model=TargetAuthOut,
    dependencies=[require_feature(Feature.SCAN_AUTHENTICATED)],
)
def set_target_auth(
    target_id: uuid.UUID, body: TargetAuthIn, actor: TManager, db: DbSession, request: Request
) -> TargetAuthOut:
    """Set or replace how the scanner logs in to this target. The one secret
    value is encrypted at rest; everything else is stored as plain config. On an
    edit, omit ``secret`` to keep the stored one."""
    target = get_target_or_404(db, actor, target_id)
    _require_network_target(target)
    _refuse_range(target)
    try:
        kind, config, secret = target_auth.to_storage(body, target)
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    _hold_login(target.project, config)
    target.auth_kind = kind
    target.auth_config = config
    target.auth_secret_enc = encrypt_json(secret) if secret else None
    target.auth_updated_at = datetime.now(UTC)
    target.auth_updated_by = actor.id
    audit.record(
        db,
        actor=actor,
        action="target.auth.update",
        entity_type="target",
        entity_id=target.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=client_ip(request),
        # Never the secret: only its kind and which non-secret fields were set
        # — and, by name, the hosts a browser login may reach to sign in.
        details={
            "kind": kind.value,
            "config_fields": sorted(config.keys()),
            **({"sign_in_hosts": config["sign_in_hosts"]} if config.get("sign_in_hosts") else {}),
        },
    )
    db.commit()
    return target_auth.auth_out(target)


@router.delete("/targets/{target_id}/auth", response_model=TargetAuthOut)
def clear_target_auth(
    target_id: uuid.UUID, actor: TManager, db: DbSession, request: Request
) -> TargetAuthOut:
    """Remove the target's credentials; scans go back to anonymous."""
    target = get_target_or_404(db, actor, target_id)
    target.auth_kind = TargetAuthKind.NONE
    target.auth_config = {}
    target.auth_secret_enc = None
    target.auth_updated_at = datetime.now(UTC)
    target.auth_updated_by = actor.id
    audit.record(
        db,
        actor=actor,
        action="target.auth.clear",
        entity_type="target",
        entity_id=target.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=client_ip(request),
        details={},
    )
    db.commit()
    return target_auth.auth_out(target)


@router.post(
    "/targets/{target_id}/auth/test",
    response_model=TargetAuthTestOut,
    dependencies=[require_feature(Feature.SCAN_AUTHENTICATED)],
)
def test_target_auth(
    target_id: uuid.UUID,
    actor: Runner,
    db: DbSession,
    request: Request,
    body: TargetAuthIn | None = None,
) -> TargetAuthTestOut:
    """Try credentials against the target now, through the same gate and egress
    boundary a scan uses. Sends real traffic, so the target must be actionable.

    Without a body the stored credentials are tried. With one (the same shape
    as saving) those values are tried *without* being stored, so an edit can be
    checked before it replaces what scans use; as when saving, an omitted
    ``secret`` falls back to the stored one. Trying unsaved values needs the
    right to manage the target as well."""
    from app.scanning import killswitch
    from app.scanning import settings as scan_settings

    if body is not None and not has_permission(actor.role, Permission.TARGETS_MANAGE):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, f"Missing permission: {Permission.TARGETS_MANAGE}"
        )
    # A test login is real traffic to the target, so the kill switch stops it too.
    if killswitch.is_halted():
        raise HTTPException(status.HTTP_409_CONFLICT, "Scanning is halted by the kill switch")
    target = get_target_or_404(db, actor, target_id)
    try:
        assert_actionable(target)
    except TargetNotActionable as e:
        raise HTTPException(
            status.HTTP_409_CONFLICT, {"message": "Target is not actionable", "reasons": e.reasons}
        ) from e

    spec = None
    if body is not None:
        from app.scanning.auth import build_auth_spec

        try:
            kind, config, secret = target_auth.to_storage(body, target)
            spec = build_auth_spec(kind=kind, config=config, secret=secret)
        except ValueError as e:
            raise HTTPException(422, str(e)) from e

    result = _run_auth_test(target, scan_settings.load(db), spec)
    audit.record(
        db,
        actor=actor,
        action="target.auth.test",
        entity_type="target",
        entity_id=target.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=client_ip(request),
        details={
            "kind": (spec.kind if spec is not None else target.auth_kind).value,
            "ok": result.ok,
            # Which credentials were tried: the stored ones, or an unsaved edit.
            "saved": spec is None,
        },
    )
    db.commit()
    return result


def _hold_login(project: Project, config: dict) -> None:
    """Refuse a login that signs in at a host the project's authorization on
    record does not name. A sign-in host is somewhere the scan's browser
    types a password: the client says which, in the document, and a draft
    says it at activation."""
    from app import authorization

    unnamed = authorization.login_beyond(project, config)
    if unnamed:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"The project's authorization on record does not name {', '.join(unnamed)} as a "
            f"sign-in host: {authorization.AMEND} to add it, then save this login",
        )


def _run_auth_test(target: Target, cfg=None, spec=None) -> TargetAuthTestOut:
    """Perform a one-shot login/credential probe and report the (scrubbed) outcome.
    ``spec`` is an unsaved configuration to try; None tries the stored one."""
    from app.scanning import killswitch, target_rate, target_settings
    from app.scanning import settings as scan_settings
    from app.scanning.auth import AuthError, AuthSession
    from app.scanning.runner import build_context
    from app.scanning.transport import EgressDenied, RequestFailed, ScanHalted, ScopedHttpClient

    if spec is None:
        try:
            spec = target_auth.spec_from_target(target)
        except ValueError as e:  # a stored config the scanner can no longer use
            return TargetAuthTestOut(
                ok=False, detail=f"The saved authentication cannot be used: {e}. Save it again."
            )
    if not spec.active:
        return TargetAuthTestOut(ok=False, detail="No authentication is configured for this target")
    session = AuthSession(spec, target.base_url)
    cfg = cfg or scan_settings.DEFAULTS
    # A test login honours the target's scan settings like a scan does.
    tsettings = target_settings.load(target)
    client = ScopedHttpClient(
        build_context(target, target.project),
        # On the target's own clock, with whatever else is sending to it.
        rate_limiter=target_rate.limiter(
            target.id, tsettings.cap_rate(cfg.rate_active), ceiling=tsettings.max_rate_per_second
        ),
        auth=session,
        halt_check=killswitch.is_halted,
        timeout=cfg.request_timeout_seconds,
        user_agent=cfg.user_agent,
        **tsettings.client_options(),
    )
    scrub = session.scrubber()
    try:
        # The form login happens here; so does the logged-in check, for every
        # kind of credential that has one. Either failing fails the test.
        client.prepare()
        check_url = spec.logged_in_url or target.base_url
        resp = client.get(check_url)
    except AuthError as e:
        return TargetAuthTestOut(ok=False, detail=scrub(str(e) + _browser_steps(session)))
    except EgressDenied as e:
        reasons = "; ".join(e.reasons)
        return TargetAuthTestOut(ok=False, detail=f"Blocked by egress policy: {reasons}")
    except RequestFailed as e:
        return TargetAuthTestOut(ok=False, detail=scrub(f"Request failed: {e.detail}"))
    except ScanHalted:
        return TargetAuthTestOut(ok=False, detail="Scanning is halted by the kill switch")
    ok = resp.status < 400
    # Captured cookies are secrets too; rebuild the scrubber before formatting.
    scrub = session.scrubber()
    opened = session.login_detail or "credentials applied"
    detail = f"{opened}; check {check_url} → HTTP {resp.status}"
    if ok and client.session_state == "unverified":
        # The request was answered, which is all that is known: without a
        # logged-in check, a public page answers an expired cookie just as well.
        detail += f" — {client.session_note}"
    return TargetAuthTestOut(ok=ok, detail=scrub(detail + _browser_steps(session)))


def _browser_steps(session) -> str:
    """What a browser login did, step by step, for whoever sets it up: where
    it typed what kind of thing — never what it typed."""
    steps = getattr(session, "browser_steps", [])
    if not steps:
        return ""
    return " — the browser: " + "; ".join(f"{n}. {step}" for n, step in enumerate(steps[:12], 1))


# ── Further accounts of a target ─────────────────────────────────────────────


def _identity_out(identity: TargetIdentity) -> TargetIdentityOut:
    return TargetIdentityOut(
        id=identity.id,
        label=identity.label,
        rank=identity.rank,
        kind=identity.auth_kind,
        config=identity.auth_config or {},
        secret_set=identity.auth_secret_enc is not None,
        updated_at=identity.auth_updated_at,
    )


def _identity_or_404(db: DbSession, target: Target, identity_id: uuid.UUID) -> TargetIdentity:
    identity = db.get(TargetIdentity, identity_id)
    if identity is None or identity.target_id != target.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such account of this target")
    return identity


@router.get("/targets/{target_id}/facts", response_model=list[TargetFactOut])
def list_target_facts(target_id: uuid.UUID, user: TReader, db: DbSession) -> list[TargetFactOut]:
    """What scans have learned about this target, the latest seen first: a
    technology, the database an error named, a filter in front, where a
    value is written back or run, where a credential stands (its kind and
    place, never its value)."""
    from app.scanning import facts

    target = get_target_or_404(db, user, target_id)
    return [TargetFactOut.model_validate(row) for row in facts.of_target(db, target.id)]


@router.get("/targets/{target_id}/identities", response_model=list[TargetIdentityOut])
def list_target_identities(
    target_id: uuid.UUID, user: TManager, db: DbSession
) -> list[TargetIdentityOut]:
    """The target's further accounts (app/target_identities.py), the highest
    first, with every secret withheld."""
    target = get_target_or_404(db, user, target_id)
    return [_identity_out(i) for i in target_identities.all_for(db, target.id)]


@router.post(
    "/targets/{target_id}/identities",
    response_model=TargetIdentityOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[require_feature(Feature.SCAN_AUTHENTICATED)],
)
def add_target_identity(
    target_id: uuid.UUID,
    body: TargetIdentityCreateIn,
    actor: TManager,
    db: DbSession,
    request: Request,
) -> TargetIdentityOut:
    """Add a further account: its label and rank. Its login is set next, as
    the target's own is (``PUT …/identities/{id}``)."""
    target = get_target_or_404(db, actor, target_id)
    _require_network_target(target)
    _refuse_range(target)
    existing = target_identities.all_for(db, target.id)
    if len(existing) >= target_identities.MAX_IDENTITIES:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"A target has at most {target_identities.MAX_IDENTITIES} further accounts: "
            "each is crawled as once a scan",
        )
    label = body.label.strip()
    taken = {i.label.lower() for i in existing} | {target_identities.PRIMARY_LABEL}
    if label.lower() in taken or label.lower() in target_identities.RESERVED_LABELS:
        raise HTTPException(
            status.HTTP_409_CONFLICT, f"An account of this target is already called '{label}'"
        )
    identity = TargetIdentity(
        project_id=target.project_id, target_id=target.id, label=label, rank=body.rank
    )
    db.add(identity)
    db.flush()
    audit.record(
        db,
        actor=actor,
        action="target.identity.add",
        entity_type="target",
        entity_id=target.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=client_ip(request),
        details={"identity": str(identity.id), "label": label, "rank": body.rank},
    )
    db.commit()
    return _identity_out(identity)


@router.get("/targets/{target_id}/identities/{identity_id}", response_model=TargetIdentityOut)
def get_target_identity(
    target_id: uuid.UUID, identity_id: uuid.UUID, user: TManager, db: DbSession
) -> TargetIdentityOut:
    target = get_target_or_404(db, user, target_id)
    return _identity_out(_identity_or_404(db, target, identity_id))


@router.put(
    "/targets/{target_id}/identities/{identity_id}",
    response_model=TargetIdentityOut,
    dependencies=[require_feature(Feature.SCAN_AUTHENTICATED)],
)
def set_target_identity(
    target_id: uuid.UUID,
    identity_id: uuid.UUID,
    body: TargetIdentityIn,
    actor: TManager,
    db: DbSession,
    request: Request,
) -> TargetIdentityOut:
    """Set or replace how this account signs in — the same shapes as the
    target's own login, the secret encrypted the same way — and, where they
    are given, its label and rank. Omit ``secret`` to keep the stored one."""
    target = get_target_or_404(db, actor, target_id)
    identity = _identity_or_404(db, target, identity_id)
    try:
        kind, config, secret = target_auth.to_storage(body, identity)
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    _hold_login(target.project, config)
    config.pop("rank", None)  # an account's rank is its column
    if body.label is not None and body.label.strip() != identity.label:
        label = body.label.strip()
        others = {
            i.label.lower() for i in target_identities.all_for(db, target.id) if i.id != identity.id
        }
        if (
            label.lower() in others
            or label.lower() == target_identities.PRIMARY_LABEL
            or label.lower() in target_identities.RESERVED_LABELS
        ):
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                f"An account of this target is already called '{label}'",
            )
        identity.label = label
    if body.rank is not None:
        identity.rank = body.rank
    identity.auth_kind = kind
    identity.auth_config = config
    identity.auth_secret_enc = encrypt_json(secret) if secret else None
    identity.auth_updated_at = datetime.now(UTC)
    identity.auth_updated_by = actor.id
    audit.record(
        db,
        actor=actor,
        action="target.identity.update",
        entity_type="target",
        entity_id=target.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=client_ip(request),
        # Never the secret: only its kind and which non-secret fields were set.
        details={
            "identity": str(identity.id),
            "label": identity.label,
            "rank": identity.rank,
            "kind": kind.value,
            "config_fields": sorted(config.keys()),
        },
    )
    db.commit()
    return _identity_out(identity)


@router.delete("/targets/{target_id}/identities/{identity_id}", status_code=204)
def remove_target_identity(
    target_id: uuid.UUID,
    identity_id: uuid.UUID,
    actor: TManager,
    db: DbSession,
    request: Request,
) -> Response:
    """Remove the account and its stored credentials."""
    target = get_target_or_404(db, actor, target_id)
    identity = _identity_or_404(db, target, identity_id)
    audit.record(
        db,
        actor=actor,
        action="target.identity.remove",
        entity_type="target",
        entity_id=target.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=client_ip(request),
        details={"identity": str(identity.id), "label": identity.label},
    )
    db.delete(identity)
    db.commit()
    return Response(status_code=204)


@router.post(
    "/targets/{target_id}/identities/{identity_id}/test",
    response_model=TargetAuthTestOut,
    dependencies=[require_feature(Feature.SCAN_AUTHENTICATED)],
)
def test_target_identity(
    target_id: uuid.UUID,
    identity_id: uuid.UUID,
    actor: Runner,
    db: DbSession,
    request: Request,
    body: TargetIdentityIn | None = None,
) -> TargetAuthTestOut:
    """Try this account's login against the target now, as ``…/auth/test``
    tries the target's own: through the gate and the egress boundary, stored
    values or — with a body — unsaved ones."""
    from app.scanning import killswitch
    from app.scanning import settings as scan_settings
    from app.scanning.auth import build_auth_spec

    if body is not None and not has_permission(actor.role, Permission.TARGETS_MANAGE):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, f"Missing permission: {Permission.TARGETS_MANAGE}"
        )
    if killswitch.is_halted():
        raise HTTPException(status.HTTP_409_CONFLICT, "Scanning is halted by the kill switch")
    target = get_target_or_404(db, actor, target_id)
    identity = _identity_or_404(db, target, identity_id)
    try:
        assert_actionable(target)
    except TargetNotActionable as e:
        raise HTTPException(
            status.HTTP_409_CONFLICT, {"message": "Target is not actionable", "reasons": e.reasons}
        ) from e
    try:
        if body is not None:
            kind, config, secret = target_auth.to_storage(body, identity)
            spec = build_auth_spec(kind=kind, config=config, secret=secret)
        else:
            spec = target_auth.spec_from_target(identity)
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    result = _run_auth_test(target, scan_settings.load(db), spec)
    audit.record(
        db,
        actor=actor,
        action="target.identity.test",
        entity_type="target",
        entity_id=target.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=client_ip(request),
        details={
            "identity": str(identity.id),
            "label": identity.label,
            "kind": spec.kind.value,
            "ok": result.ok,
            "saved": body is None,
        },
    )
    db.commit()
    return result


# ── Per-target scan settings ─────────────────────────────────────────────────


@router.put("/targets/{target_id}/scan-settings", response_model=TargetOut)
def set_target_scan_settings(
    target_id: uuid.UUID, body: dict, actor: TManager, db: DbSession, request: Request
) -> TargetOut:
    """Replace the target's scan settings: excluded path prefixes, a request-rate
    ceiling, extra request headers, and whether the scanner accepts the target's
    certificate without verifying it. Send every field (a missing one returns
    to its default). They apply to the next scan, retest and test login."""
    from pydantic import ValidationError

    from app.scanning import target_settings

    target = get_target_or_404(db, actor, target_id)
    _require_network_target(target)
    try:
        new = target_settings.TargetScanSettings(**body)
    except ValidationError as e:
        raise HTTPException(422, target_settings.validation_message(e)) from e
    old = target_settings.own(target).model_dump(mode="json")
    current = new.model_dump(mode="json")
    changed = {k: {"from": old[k], "to": v} for k, v in current.items() if old[k] != v}
    if changed:
        target.scan_settings = target_settings.changed_values(new)
        target.scan_settings_updated_at = datetime.now(UTC)
        audit.record(
            db,
            actor=actor,
            action="target.scan_settings.update",
            entity_type="target",
            entity_id=target.id,
            project_id=target.project_id,
            target_id=target.id,
            ip=client_ip(request),
            # Nothing here is secret (credentials are refused as extra headers),
            # so the audit entry shows exactly what changed — in particular when
            # certificate verification was switched off or back on, and by whom.
            details={"changed": changed},
        )
    db.commit()
    return target_out(target)


# ── Verification ─────────────────────────────────────────────────────────────


@router.get("/targets/{target_id}/verification", response_model=VerificationInstructionsOut)
def verification_instructions(
    target_id: uuid.UUID, user: TReader, db: DbSession
) -> VerificationInstructionsOut:
    target = get_target_or_404(db, user, target_id)
    token = target.verification_token or ""
    verifiers = [r for r in Role if has_permission(r, Permission.TARGETS_VERIFY)]
    others = db.scalar(
        select(func.count())
        .select_from(User)
        .where(User.is_active.is_(True), User.role.in_(verifiers), User.id != user.id)
    )
    return VerificationInstructionsOut(
        letter_second_approver=scan_settings.load(db).letter_second_approver,
        letter_other_reviewers=others or 0,
        method=VerificationMethod.DNS_TXT,
        token=token,
        dns_record_name=verification.dns_record_name(target.hostname),
        dns_record_value=token,
        well_known_url=verification.well_known_url(target.base_url),
        well_known_body=token,
    )


@router.get("/targets/{target_id}/attempts", response_model=list[VerificationAttemptOut])
def list_attempts(
    target_id: uuid.UUID, user: TReader, db: DbSession
) -> list[VerificationAttemptOut]:
    get_target_or_404(db, user, target_id)
    stmt = (
        select(VerificationAttempt)
        .where(VerificationAttempt.target_id == target_id)
        .order_by(VerificationAttempt.created_at.desc())
    )
    return [attempt_out(a) for a in db.scalars(stmt)]


def _log_attempt(
    db: Session, target: Target, method: VerificationMethod, outcome: str, detail: str, actor: User
) -> None:
    db.add(
        VerificationAttempt(
            target_id=target.id, method=method, outcome=outcome, detail=detail, actor_id=actor.id
        )
    )


def _mark_verified(target: Target, method: VerificationMethod, actor: User) -> None:
    target.verification_status = VerificationStatus.VERIFIED
    target.verification_method = method
    target.verified_at = datetime.now(UTC)
    target.verified_by = actor.id


def _ready_with_verification(db: Session, target: Target, actor: User, ip: str) -> None:
    """Mark a target just verified ready, as `POST /targets/{id}/ready` would.

    Only for someone who may mark targets ready, only from draft (a retired
    target stays retired), and recorded as an act of its own.
    """
    if (
        target.status != TargetStatus.DRAFT
        or target.type == TargetType.MOBILE_APP
        or not has_permission(actor.role, Permission.TARGETS_MANAGE)
    ):
        return
    target.status = TargetStatus.READY
    audit.record(
        db,
        actor=actor,
        action="target.ready",
        entity_type="target",
        entity_id=target.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=ip,
        details={"with": "verification"},
    )


def _run_check(
    target_id: uuid.UUID,
    method: VerificationMethod,
    actor: User,
    db: DbSession,
    request: Request,
    mark_ready: bool = True,
) -> TargetOut:
    target = get_target_or_404(db, actor, target_id)
    _require_network_target(target)
    _refuse_range(target, RANGE_VERIFICATION)
    if target.verification_status == VerificationStatus.VERIFIED:
        raise HTTPException(status.HTTP_409_CONFLICT, "Target is already verified")
    token = target.verification_token or ""

    if method == VerificationMethod.DNS_TXT:
        result = verification.check_dns_txt(target.hostname, token, verification.default_resolver)
    else:
        # The fetch obeys the project's address policy, like every scan request.
        project = target.project
        result = verification.check_well_known(
            target.base_url,
            token,
            verification.default_fetcher,
            verification.FetchPolicy(
                allow_private_ips=project.allow_private_ips,
                allow_metadata_ip=project.allow_metadata_ip,
            ),
        )

    outcome = "verified" if result.ok else "failed"
    if result.ok:
        _mark_verified(target, method, actor)
    elif target.verification_status != VerificationStatus.PENDING_REVIEW:
        # A failed DNS or well-known attempt says nothing about a signed letter
        # that is awaiting review: leave that target in the review queue rather
        # than silently discarding the submission.
        target.verification_status = VerificationStatus.PENDING
    _log_attempt(db, target, method, outcome, result.detail, actor)
    audit.record(
        db,
        actor=actor,
        action=f"target.verify.{method.value}",
        entity_type="target",
        entity_id=target.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=client_ip(request),
        details={"outcome": outcome, "detail": result.detail},
    )
    if result.ok and mark_ready:
        _ready_with_verification(db, target, actor, client_ip(request))
    db.commit()
    if not result.ok:
        raise HTTPException(422, result.detail)
    return target_out(target)


@router.delete("/targets/{target_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_target(target_id: uuid.UUID, actor: TManager, db: DbSession, request: Request) -> None:
    """Permanently delete a target with its scans, findings, specs and verification
    history. The audit log keeps the record of the target and of this deletion."""
    target = get_target_or_404(db, actor, target_id)
    if target.project.status == ProjectStatus.CLOSED:
        raise HTTPException(status.HTTP_409_CONFLICT, "Targets of a closed project are frozen")
    in_flight = db.scalar(
        select(func.count())
        .select_from(Scan)
        .where(
            Scan.target_id == target.id,
            Scan.status.in_([ScanStatus.APPROVED, ScanStatus.QUEUED, ScanStatus.RUNNING]),
        )
    )
    if in_flight:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "A scan is running or queued on this target; wait for it or stop it",
        )

    def _count(model) -> int:
        return (
            db.scalar(select(func.count()).select_from(model).where(model.target_id == target.id))
            or 0
        )

    removed = {
        "findings": _count(Finding),
        "scans": _count(Scan),
        "specs": _count(SpecDocument),
        "apk_analyses": _count(ApkAnalysis),
        "verification_attempts": _count(VerificationAttempt),
    }
    # Children first: findings point at scans and catalog functions, which point at specs.
    # Schedules too: deleting them here keeps row locks ahead of the audit lock.
    for model in (
        MethodologyMark,
        Finding,
        Scan,
        Pentest,
        TargetIdentity,
        ScanSchedule,
        CatalogFunction,
        SpecDocument,
        ApkAnalysis,
        VerificationAttempt,
        # What people asked a model on this target's page (app/ai/ask).
        AiConversation,
    ):
        db.execute(delete(model).where(model.target_id == target.id))
    letter_id = target.letter_document_id
    audit.record(
        db,
        actor=actor,
        action="target.delete",
        entity_type="target",
        entity_id=target.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=client_ip(request),
        details={"base_url": target.base_url, "label": target.label, "removed": removed},
    )
    db.delete(target)
    db.flush()
    # A letter can cover several targets; it goes only with the last one using it.
    if letter_id is not None and not db.scalar(
        select(func.count()).select_from(Target).where(Target.letter_document_id == letter_id)
    ):
        db.execute(delete(Document).where(Document.id == letter_id))
    db.commit()


@router.post("/targets/{target_id}/verify/dns", response_model=TargetOut)
def verify_dns(
    target_id: uuid.UUID,
    actor: TVerifier,
    db: DbSession,
    request: Request,
    body: VerifyIn | None = None,
) -> TargetOut:
    ready = body.mark_ready if body else True
    return _run_check(target_id, VerificationMethod.DNS_TXT, actor, db, request, ready)


@router.post("/targets/{target_id}/verify/well-known", response_model=TargetOut)
def verify_well_known(
    target_id: uuid.UUID,
    actor: TVerifier,
    db: DbSession,
    request: Request,
    body: VerifyIn | None = None,
) -> TargetOut:
    ready = body.mark_ready if body else True
    return _run_check(target_id, VerificationMethod.WELL_KNOWN, actor, db, request, ready)


@router.put("/targets/{target_id}/verify/letter", response_model=TargetOut)
async def upload_letter(
    target_id: uuid.UUID,
    actor: TVerifier,
    db: DbSession,
    request: Request,
    file: UploadFile = File(...),
) -> TargetOut:
    target = get_target_or_404(db, actor, target_id)
    _require_network_target(target)
    if target.verification_status == VerificationStatus.VERIFIED:
        raise HTTPException(status.HTTP_409_CONFLICT, "Target is already verified")
    doc = await store_upload(file, DocumentKind.AUTHORIZATION_LETTER, actor)
    db.add(doc)
    db.flush()
    target.letter_document_id = doc.id
    target.verification_status = VerificationStatus.PENDING_REVIEW
    _log_attempt(
        db,
        target,
        VerificationMethod.SIGNED_LETTER,
        "submitted",
        f"Letter uploaded: {doc.filename} ({doc.sha256[:12]}…)",
        actor,
    )
    audit.record(
        db,
        actor=actor,
        action="target.verify.letter_upload",
        entity_type="target",
        entity_id=target.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=client_ip(request),
        details={"document_id": str(doc.id), "sha256": doc.sha256},
    )
    db.commit()
    return target_out(target)


def _require_independent_reviewer(
    db: Session, actor: User, document_id: uuid.UUID | None, targets: Sequence[Target]
) -> bool:
    """Four-eyes for a signed letter, shared by both approval routes.

    The approver must be a second person: not whoever uploaded the letter, and
    not whoever registered any target it is being approved for. Otherwise one
    Lead could upload a letter for a colleague's target and approve it alone.

    The approval policy can switch that off ("Letters need a second
    approver"), for an installation with nobody else to ask. Then the approval
    goes through, and this returns True where it is the actor's own
    submission, so that it is recorded as such and never reads as reviewed.
    """
    doc = db.get(Document, document_id) if document_id is not None else None
    if doc is None:
        # Nothing to have reviewed: never approve on a missing letter.
        raise HTTPException(status.HTTP_409_CONFLICT, "No letter is awaiting review")
    own = own_letter(actor, doc.uploaded_by, targets)
    if own and scan_settings.load(db).letter_second_approver:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "A reviewer who neither uploaded the letter nor registered its targets must approve it",
        )
    return own


# How an approval of one's own submission is recorded: in the target's
# verification history, and so in the audit pack.
_OWN_LETTER = " by its uploader: no second approver, by the approval policy"


@router.post(
    "/targets/{target_id}/verify/letter/approve", response_model=TargetOut, dependencies=[HumanOnly]
)
def approve_letter(
    target_id: uuid.UUID,
    actor: TVerifier,
    db: DbSession,
    request: Request,
    body: VerifyIn | None = None,
) -> TargetOut:
    target = get_target_or_404(db, actor, target_id)
    if target.verification_status != VerificationStatus.PENDING_REVIEW:
        raise HTTPException(status.HTTP_409_CONFLICT, "No letter is awaiting review")
    own = _require_independent_reviewer(db, actor, target.letter_document_id, [target])
    _mark_verified(target, VerificationMethod.SIGNED_LETTER, actor)
    _log_attempt(
        db,
        target,
        VerificationMethod.SIGNED_LETTER,
        "verified",
        "Authorization letter approved" + (_OWN_LETTER if own else ""),
        actor,
    )
    audit.record(
        db,
        actor=actor,
        action="target.verify.letter_approve",
        entity_type="target",
        entity_id=target.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=client_ip(request),
        details={"document_id": str(target.letter_document_id), "second_approver": not own},
    )
    if body is None or body.mark_ready:
        _ready_with_verification(db, target, actor, client_ip(request))
    db.commit()
    return target_out(target)


# ── One letter, many targets ─────────────────────────────────────────────────


@router.put("/projects/{project_id}/verify/letter", response_model=list[TargetOut])
async def upload_shared_letter(
    project_id: uuid.UUID,
    actor: TVerifier,
    db: DbSession,
    request: Request,
    file: UploadFile = File(...),
    target_ids: Annotated[list[uuid.UUID], Form()] = [],  # noqa: B006 - FastAPI copies defaults
) -> list[TargetOut]:
    """Submit one signed authorization letter for several of the project's targets.
    Each goes to pending review, exactly as if the letter had been uploaded to it
    alone; approving the letter verifies them all."""
    project = get_project_or_404(db, actor, project_id)
    if project.status == ProjectStatus.CLOSED:
        raise HTTPException(status.HTTP_409_CONFLICT, "Targets of a closed project are frozen")
    ids = list(dict.fromkeys(target_ids))
    if not ids:
        raise HTTPException(422, "Choose at least one target for the letter")
    targets = db.scalars(
        select(Target)
        .where(Target.id.in_(ids), Target.project_id == project_id)
        .order_by(Target.created_at)
    ).all()
    if len(targets) != len(ids):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Some targets aren't in this project")
    for t in targets:
        _require_network_target(t)
    already = [t.hostname for t in targets if t.verification_status == VerificationStatus.VERIFIED]
    if already:
        raise HTTPException(status.HTTP_409_CONFLICT, f"Already verified: {', '.join(already)}")

    doc = await store_upload(file, DocumentKind.AUTHORIZATION_LETTER, actor)
    db.add(doc)
    db.flush()
    ip = client_ip(request)
    for target in targets:
        target.letter_document_id = doc.id
        target.verification_status = VerificationStatus.PENDING_REVIEW
        _log_attempt(
            db,
            target,
            VerificationMethod.SIGNED_LETTER,
            "submitted",
            f"Letter uploaded: {doc.filename} ({doc.sha256[:12]}…), "
            f"covering {len(targets)} target(s)",
            actor,
        )
        audit.record(
            db,
            actor=actor,
            action="target.verify.letter_upload",
            entity_type="target",
            entity_id=target.id,
            project_id=project_id,
            target_id=target.id,
            ip=ip,
            details={"document_id": str(doc.id), "sha256": doc.sha256, "covers": len(targets)},
        )
    db.commit()
    return [target_out(t) for t in targets]


@router.post(
    "/projects/{project_id}/verify/letter/{document_id}/approve",
    response_model=list[TargetOut],
    dependencies=[HumanOnly],
)
def approve_shared_letter(
    project_id: uuid.UUID,
    document_id: uuid.UUID,
    actor: TVerifier,
    db: DbSession,
    request: Request,
    body: VerifyIn | None = None,
) -> list[TargetOut]:
    """Approve a letter once for every target it covers that's awaiting review."""
    get_project_or_404(db, actor, project_id)
    targets = db.scalars(
        select(Target)
        .where(
            Target.project_id == project_id,
            Target.letter_document_id == document_id,
            Target.verification_status == VerificationStatus.PENDING_REVIEW,
        )
        .order_by(Target.created_at)
    ).all()
    if not targets:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "No targets are awaiting review on this letter"
        )
    own = _require_independent_reviewer(db, actor, document_id, targets)
    ip = client_ip(request)
    for target in targets:
        _mark_verified(target, VerificationMethod.SIGNED_LETTER, actor)
        _log_attempt(
            db,
            target,
            VerificationMethod.SIGNED_LETTER,
            "verified",
            f"Authorization letter approved (covers {len(targets)} target(s))"
            + (_OWN_LETTER if own else ""),
            actor,
        )
        audit.record(
            db,
            actor=actor,
            action="target.verify.letter_approve",
            entity_type="target",
            entity_id=target.id,
            project_id=project_id,
            target_id=target.id,
            ip=ip,
            details={
                "document_id": str(document_id),
                "covers": len(targets),
                "second_approver": not own,
            },
        )
        if body is None or body.mark_ready:
            _ready_with_verification(db, target, actor, ip)
    db.commit()
    return [target_out(t) for t in targets]


@router.post("/targets/{target_id}/verification/revoke", response_model=TargetOut)
def revoke_verification(
    target_id: uuid.UUID, actor: TVerifier, db: DbSession, request: Request
) -> TargetOut:
    target = get_target_or_404(db, actor, target_id)
    # Drop out of 'ready' first so the ready-requires-verified constraint holds.
    target.status = TargetStatus.DRAFT
    target.verification_status = VerificationStatus.REVOKED
    target.verification_method = None
    target.verified_at = None
    target.verified_by = None
    _log_attempt(
        db, target, VerificationMethod.SIGNED_LETTER, "revoked", "Verification revoked", actor
    )
    audit.record(
        db,
        actor=actor,
        action="target.verification_revoke",
        entity_type="target",
        entity_id=target.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=client_ip(request),
        details={},
    )
    db.commit()
    # Consent withdrawn: a scan running on this target stops at its next request.
    dispatch.enforce_gate(db)
    return target_out(target)


# ── Readiness & the gate ─────────────────────────────────────────────────────


@router.post("/targets/{target_id}/ready", response_model=TargetOut)
def mark_ready(target_id: uuid.UUID, actor: TManager, db: DbSession, request: Request) -> TargetOut:
    target = get_target_or_404(db, actor, target_id)
    _require_network_target(target)
    if target.verification_status != VerificationStatus.VERIFIED:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Ownership must be verified before a target is ready"
        )
    target.status = TargetStatus.READY
    audit.record(
        db,
        actor=actor,
        action="target.ready",
        entity_type="target",
        entity_id=target.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=client_ip(request),
        details={},
    )
    db.commit()
    return target_out(target)


@router.get("/targets/{target_id}/gate", response_model=GateDecisionOut)
def target_gate(target_id: uuid.UUID, user: TReader, db: DbSession) -> GateDecisionOut:
    target = get_target_or_404(db, user, target_id)
    decision = evaluate_target(target)
    return GateDecisionOut(actionable=decision.actionable, reasons=decision.reasons)


@router.post("/targets/{target_id}/preflight", response_model=GateDecisionOut)
def preflight(
    target_id: uuid.UUID, actor: Runner, db: DbSession, request: Request
) -> GateDecisionOut:
    """Representative downstream action. Everything the engine will ever do passes
    through assert_actionable first, so an unverified or out-of-window target is
    unreachable regardless of what the caller asks for."""
    target = get_target_or_404(db, actor, target_id)
    try:
        assert_actionable(target)
    except TargetNotActionable as e:
        audit.record(
            db,
            actor=actor,
            action="target.preflight.blocked",
            entity_type="target",
            entity_id=target.id,
            project_id=target.project_id,
            target_id=target.id,
            ip=client_ip(request),
            details={"reasons": e.reasons},
        )
        db.commit()
        raise HTTPException(
            status.HTTP_409_CONFLICT, {"message": "Target is not actionable", "reasons": e.reasons}
        ) from e
    audit.record(
        db,
        actor=actor,
        action="target.preflight.allowed",
        entity_type="target",
        entity_id=target.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=client_ip(request),
        details={},
    )
    db.commit()
    return GateDecisionOut(actionable=True, reasons=[])
