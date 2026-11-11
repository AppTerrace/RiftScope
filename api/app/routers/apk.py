"""APK static analysis: a mobile app is a target, added by uploading its APK.

Uploading an APK to a project (``POST /projects/{id}/apk``) creates a target of
type ``mobile_app`` named after the app's package, or — when the project
already has that app — analyses the upload as its next build. A build can also
be uploaded on the app's own target (``POST /targets/{id}/apk``).

Either request takes the APK as its ``file``, or names an upload that was sent
in pieces first (``POST /apk/uploads``, then ``PUT /apk/uploads/{id}``) — which
is how the web app sends it, so a large APK gets through a reverse proxy that
limits how long or how big one request may be (app/apk/staging.py).

Analysis reads the uploaded file and nothing else — it does not install or run
the app and sends no traffic anywhere — so it is not behind the scan gate, the
approval step or the kill switch, like the spec ingest next door. A mobile app
target is never scanned over the network (app/gate.py). What an analysis finds
lands in the target's findings, to be triaged like any other.

The file is not kept: once analysed, only its SHA-256 and the result remain.

Everything the feature serves is in this one router, so it can be switched on
or off as a unit.
"""

import hashlib
import logging
import os
import re
import threading
import uuid
from dataclasses import dataclass
from typing import Annotated

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
    status,
)
from fastapi.concurrency import run_in_threadpool
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from app import apk as apk_engine
from app import audit, notify
from app.apk import rules as apk_rules
from app.apk import service as apk_service
from app.apk import staging
from app.config import get_settings
from app.deps import DbSession, client_ip, require
from app.enums import NETWORK_TARGET_TYPES, ProjectStatus, TargetType
from app.models import ApkAnalysis, Finding, Project, Target, User
from app.offline import service as offline_service
from app.rbac import Permission, has_permission
from app.routers.findings import _rows as finding_rows
from app.scanning import cve_feed
from app.scanning import settings as scan_settings
from app.schemas import (
    ApkAnalysisDetailOut,
    ApkAnalysisOut,
    ApkRuleIn,
    ApkRuleOut,
    ApkUploadIn,
    ApkUploadOut,
    FindingRowOut,
)
from app.scoping import get_project_or_404, get_target_or_404, visible_projects
from app.serializers import apk_analysis_detail_out, apk_analysis_out
from app.specs.parsers import clean_text
from app.uploads import spool_bounded

log = logging.getLogger("riftscope.apk")

router = APIRouter(tags=["apk"])

Reader = Annotated[User, Depends(require(Permission.TARGETS_READ))]
FindingsReader = Annotated[User, Depends(require(Permission.FINDINGS_READ))]
Runner = Annotated[User, Depends(require(Permission.SCANS_RUN))]

MB = 1024 * 1024
MAX_LISTED = 200
MAX_LISTED_ALL = 500
# An analysis holds an inflated DEX file or native library in memory at a time
# and a CPU core for seconds; two at once is what one API process can carry.
MAX_CONCURRENT = 2
_SLOTS = threading.BoundedSemaphore(MAX_CONCURRENT)


# What Android accepts as an application id: dot-separated Java identifiers.
# The package becomes the target's name everywhere, so nothing else is let in.
_PACKAGE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$")
MAX_PACKAGE = 200


def mobile_base_url(package: str) -> str:
    """How a mobile app target is addressed: unique per project, like a URL."""
    return f"android://{package}"


@dataclass(frozen=True)
class _Inputs:
    """What an analysis needs from the database, read before the upload starts."""

    hosts: tuple[str, ...]  # the project's network targets: the app's own backends
    overrides: dict  # what the operator changed about the APK rules
    feed: cve_feed.CveFeed | None  # the imported CVE feed, if any


def _inputs(db: DbSession, project_id: uuid.UUID) -> _Inputs:
    return _Inputs(
        hosts=_backend_hosts(db, project_id),
        overrides=dict(scan_settings.load(db).apk_rules),
        feed=cve_feed.load_active(db),
    )


def _digest_and_analyse(
    path: str, inputs: _Inputs, seconds: float
) -> tuple[str, apk_engine.ApkReport]:
    sha = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(MB), b""):
            sha.update(chunk)
    limits = apk_engine.Limits(seconds=seconds)
    report = apk_engine.analyze(
        path,
        target_hosts=inputs.hosts,
        limits=limits,
        rule_overrides=inputs.overrides,
        cve_feed=inputs.feed,
    )
    return sha.hexdigest(), report


@dataclass
class _Upload:
    filename: str
    size: int
    sha256: str
    report: apk_engine.ApkReport


def _backend_hosts(db: DbSession, project_id: uuid.UUID) -> tuple[str, ...]:
    """The project's network targets: the servers an app of this project talks
    to, so a cleartext URL for one of them is recognised as its own."""
    return tuple(
        db.scalars(
            select(Target.hostname).where(
                Target.project_id == project_id, Target.type.in_(NETWORK_TARGET_TYPES)
            )
        )
    )


def _too_large() -> HTTPException:
    return HTTPException(
        status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
        f"APK exceeds {get_settings().apk_max_mb} MB",
    )


def _staged(upload_id: str, actor: User) -> staging.StagedUpload:
    try:
        return staging.get(upload_id, actor.id)
    except staging.UploadNotFound as e:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND, "This upload is not here any more. Upload the file again."
        ) from e


async def _receive(
    file: UploadFile | None, upload_id: str | None, actor: User, inputs: _Inputs
) -> _Upload:
    """Take the APK — the request's own file, or an upload sent in pieces
    before it — analyse it and delete it. The caller must not be holding a
    database connection: this takes a while."""
    settings = get_settings()
    if (file is None) == (upload_id is None):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "Send the APK as `file`, or name a finished upload as `upload` — one of the two",
        )
    staged = _staged(upload_id, actor) if upload_id is not None else None
    if staged is not None and not staged.complete:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"This upload is not finished: {staged.received} of {staged.size} bytes arrived",
        )
    name = staged.filename if staged is not None else (file.filename if file else "") or ""
    filename = clean_text(name).strip()[:255] or "app.apk"
    # An upload turned away here, because the analyser is busy, is left where
    # it is: the request can be made again without sending the file again.
    if not _SLOTS.acquire(blocking=False):
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Other APKs are being analysed right now. Try again in a minute.",
        )
    path = ""
    try:
        if staged is not None:
            path = staged.path
        elif file is not None:
            path = await spool_bounded(
                file, settings.apk_max_mb * MB, str(_too_large().detail), suffix=".apk"
            )
        size = os.path.getsize(path)
        if size == 0:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "The uploaded file is empty")
        sha256, report = await run_in_threadpool(
            _digest_and_analyse, path, inputs, settings.apk_analysis_seconds
        )
    except apk_engine.ApkError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, clean_text(str(e))[:500]) from e
    except HTTPException:
        raise
    except Exception as e:  # noqa: BLE001 — untrusted parsers; never 500 on bad input
        log.exception("APK analysis of %r failed", filename)
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            f"This file could not be analysed ({type(e).__name__})",
        ) from e
    finally:
        # The file is not kept, whatever came of it.
        if staged is not None:
            staging.discard(staged.id)
        elif path and os.path.exists(path):
            os.unlink(path)
        _SLOTS.release()
    return _Upload(filename, size, sha256, report)


def _store(
    db: DbSession, target: Target, actor: User, up: _Upload, request: Request
) -> ApkAnalysis:
    """File the analysis and its findings with ``target``, audit it and commit."""
    try:
        analysis, reopened = apk_service.store(
            db,
            target=target,
            actor=actor,
            filename=up.filename,
            size=up.size,
            sha256=up.sha256,
            report=up.report,
        )
    except SQLAlchemyError as e:
        # What the app's own files say goes into the findings; a value the
        # database refuses is a bad file, not a server error.
        db.rollback()
        log.exception("APK analysis of %r could not be stored", up.filename)
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "This APK contains values that cannot be stored",
        ) from e
    audit.record(
        db,
        actor=actor,
        action="apk.analyze",
        entity_type="apk_analysis",
        entity_id=analysis.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=client_ip(request),
        details={
            "filename": up.filename,
            "sha256": up.sha256,
            "size": up.size,
            "package": analysis.package,
            "version_name": analysis.version_name,
            "version_code": analysis.version_code,
            "findings_total": analysis.findings_total,
            "findings_new": analysis.findings_new,
            "findings_reopened": analysis.findings_reopened,
            "partial": bool(analysis.partial_reason),
        },
    )
    if reopened:
        notify.findings_reopened(db, reopened, source="apk")  # notification: a regression
    db.commit()
    return analysis


@router.post(
    "/projects/{project_id}/apk",
    response_model=ApkAnalysisDetailOut,
    status_code=status.HTTP_201_CREATED,
)
async def add_mobile_app(
    project_id: uuid.UUID,
    actor: Runner,
    db: DbSession,
    request: Request,
    file: UploadFile | None = File(None),
    upload: str | None = Form(None, max_length=64),
) -> ApkAnalysisDetailOut:
    """Add a mobile app to the project by uploading its APK — or, when the
    project already has this app, analyse the upload as its next build. The
    APK is the request's ``file``, or the finished upload named by ``upload``.

    The app becomes a target of type ``mobile_app`` named after its package.
    Creating that target is ``targets:manage``, as for any target; adding a
    build to one that exists is ``scans:run``."""
    project = get_project_or_404(db, actor, project_id)
    if project.status == ProjectStatus.CLOSED:
        raise HTTPException(status.HTTP_409_CONFLICT, "Cannot add targets to a closed project")
    offline_service.assert_mutations(db)
    inputs = _inputs(db, project_id)
    # The upload and the analysis take a while; do not hold a database
    # connection through them.
    db.commit()
    up = await _receive(file, upload, actor, inputs)

    package = up.report.package
    if len(package) > MAX_PACKAGE or not _PACKAGE.match(package):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "This APK's package name is not a valid Android application id",
        )
    project = get_project_or_404(db, actor, project_id)  # it may have gone meanwhile
    if project.status == ProjectStatus.CLOSED:
        raise HTTPException(status.HTTP_409_CONFLICT, "Cannot add targets to a closed project")
    target = db.scalar(
        select(Target).where(
            Target.project_id == project_id, Target.base_url == mobile_base_url(package)
        )
    )
    if target is None:
        if not has_permission(actor.role, Permission.TARGETS_MANAGE):
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                f"{package} is not a target of this project yet, and adding a target needs "
                f"{Permission.TARGETS_MANAGE.value}. Ask a lead to add the app first.",
            )
        offline_service.assert_capacity(db)  # the license's target cap counts apps too
        target = Target(
            project_id=project_id,
            type=TargetType.MOBILE_APP,
            label=(up.report.label or "")[:200],
            base_url=mobile_base_url(package),
            hostname=package,
            created_by=actor.id,
        )
        db.add(target)
        try:
            db.flush()
        except IntegrityError as e:  # someone added the same app in the meantime
            db.rollback()
            raise HTTPException(
                status.HTTP_409_CONFLICT, "This app was just added by someone else; upload again"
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
            details={"base_url": target.base_url, "type": target.type.value, "from": "apk"},
        )
    return apk_analysis_detail_out(_store(db, target, actor, up, request))


@router.post(
    "/targets/{target_id}/apk",
    response_model=ApkAnalysisDetailOut,
    status_code=status.HTTP_201_CREATED,
)
async def upload_apk(
    target_id: uuid.UUID,
    actor: Runner,
    db: DbSession,
    request: Request,
    file: UploadFile | None = File(None),
    upload: str | None = Form(None, max_length=64),
) -> ApkAnalysisDetailOut:
    """Analyse the next build of a mobile app target. The APK must be that app:
    another package is another target (add it to the project instead). It is
    the request's ``file``, or the finished upload named by ``upload``."""
    target = get_target_or_404(db, actor, target_id)
    if target.type != TargetType.MOBILE_APP:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "An APK is analysed as a mobile app target of its own. Add it to the project "
            "under Add targets → Mobile app.",
        )
    offline_service.assert_mutations(db)
    inputs = _inputs(db, target.project_id)
    db.commit()  # as above: no connection is held through the upload
    up = await _receive(file, upload, actor, inputs)

    # The target may have been deleted while the file was being read.
    target = get_target_or_404(db, actor, target_id)
    if up.report.package != target.hostname:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            f"This APK is {up.report.package[:200]}, not {target.hostname}. Add it to the "
            "project as its own mobile app.",
        )
    return apk_analysis_detail_out(_store(db, target, actor, up, request))


# ── An APK sent in pieces ────────────────────────────────────────────────────


def _upload_out(up: staging.StagedUpload) -> ApkUploadOut:
    return ApkUploadOut(
        id=up.id, size=up.size, received=up.received, chunk_bytes=staging.CHUNK_BYTES
    )


@router.post("/apk/uploads", response_model=ApkUploadOut, status_code=status.HTTP_201_CREATED)
def begin_apk_upload(body: ApkUploadIn, actor: Runner, db: DbSession) -> ApkUploadOut:
    """Start an upload that arrives in pieces. The size is checked against the
    APK limit here, before anything is sent."""
    offline_service.assert_mutations(db)  # refused now, not after the file was sent
    if body.size > get_settings().apk_max_mb * MB:
        raise _too_large()
    filename = clean_text(body.filename).strip()[:255] or "app.apk"
    return _upload_out(staging.begin(actor.id, filename, body.size))


@router.put("/apk/uploads/{upload_id}", response_model=ApkUploadOut)
async def send_apk_upload_piece(
    upload_id: str,
    request: Request,
    actor: Runner,
    db: DbSession,
    offset: int = Query(ge=0),
) -> ApkUploadOut:
    """The next piece of an upload: the request body is the bytes, ``offset``
    is where they go. A piece must start where the upload ends — when it does
    not (the answer to an earlier piece was lost, say) the 409 says how many
    bytes arrived, and the sender carries on from there."""
    staged = _staged(upload_id, actor)
    db.commit()  # no connection is held while the piece arrives
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > staging.MAX_CHUNK_BYTES:
        raise _piece_too_large()
    data = bytearray()
    async for part in request.stream():
        data += part
        if len(data) > staging.MAX_CHUNK_BYTES:
            raise _piece_too_large()
    if not data:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "This piece is empty")
    try:
        staging.append(staged, offset, bytes(data))
    except staging.OffsetMismatch as e:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            {
                "message": f"The upload has {e.received} bytes; this piece starts at {offset}",
                "received": e.received,
            },
        ) from e
    except staging.TooLarge as e:
        raise HTTPException(
            status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            f"This is more than the {staged.size} bytes the upload said it would be",
        ) from e
    except staging.UploadNotFound as e:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "This upload is not here any more") from e
    return _upload_out(_staged(upload_id, actor))


def _piece_too_large() -> HTTPException:
    return HTTPException(
        status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
        f"One piece may be at most {staging.MAX_CHUNK_BYTES // MB} MB",
    )


@router.delete("/apk/uploads/{upload_id}", status_code=status.HTTP_204_NO_CONTENT)
def cancel_apk_upload(upload_id: str, actor: Runner) -> Response:
    """Drop an upload that will not be finished."""
    staging.discard(_staged(upload_id, actor).id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/apk", response_model=list[ApkAnalysisOut])
def list_all_apk_analyses(user: Reader, db: DbSession) -> list[ApkAnalysisOut]:
    """Every APK analysis in the projects the user can see, newest first —
    what the Mobile apps page lists."""
    project_ids = select(visible_projects(select(Project.id), user).subquery().c.id)
    stmt = (
        select(ApkAnalysis)
        .where(ApkAnalysis.project_id.in_(project_ids))
        .order_by(ApkAnalysis.created_at.desc())
        .limit(MAX_LISTED_ALL)
    )
    return [apk_analysis_out(a) for a in db.scalars(stmt)]


@router.get("/targets/{target_id}/apk", response_model=list[ApkAnalysisOut])
def list_apk_analyses(target_id: uuid.UUID, user: Reader, db: DbSession) -> list[ApkAnalysisOut]:
    """The target's APK analyses, newest first."""
    get_target_or_404(db, user, target_id)
    stmt = (
        select(ApkAnalysis)
        .where(ApkAnalysis.target_id == target_id)
        .order_by(ApkAnalysis.created_at.desc())
        .limit(MAX_LISTED)
    )
    return [apk_analysis_out(a) for a in db.scalars(stmt)]


def _get_analysis(db: DbSession, user: User, analysis_id: uuid.UUID) -> ApkAnalysis:
    analysis = db.get(ApkAnalysis, analysis_id)
    if analysis is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "APK analysis not found")
    try:
        get_target_or_404(db, user, analysis.target_id)  # scope check
    except HTTPException as e:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "APK analysis not found") from e
    return analysis


@router.get("/apk/{analysis_id}", response_model=ApkAnalysisDetailOut)
def get_apk_analysis(analysis_id: uuid.UUID, user: Reader, db: DbSession) -> ApkAnalysisDetailOut:
    return apk_analysis_detail_out(_get_analysis(db, user, analysis_id))


@router.get("/apk/{analysis_id}/findings", response_model=list[FindingRowOut])
def list_apk_findings(
    analysis_id: uuid.UUID, user: FindingsReader, db: DbSession
) -> list[FindingRowOut]:
    """The findings one analysis produced or re-observed — that build's report."""
    analysis = _get_analysis(db, user, analysis_id)
    ids: list[uuid.UUID] = []
    for raw in analysis.finding_ids or []:
        try:
            ids.append(uuid.UUID(str(raw)))
        except ValueError:
            continue
    if not ids:
        return []
    return finding_rows(db, list(db.scalars(select(Finding).where(Finding.id.in_(ids)))))


# ── The rules: what each check reports, and how it is classified ─────────────
#
# Served under /system/, next to the other parts of the scan configuration.

Operator = Annotated[User, Depends(require(Permission.SCANS_RUN))]
Manager = Annotated[User, Depends(require(Permission.SYSTEM_MANAGE))]


def _rule_out(rule: apk_rules.ApkRule) -> ApkRuleOut:
    base = apk_rules.DEFAULT_BY_ID[rule.id]
    edited = (rule.cwe, rule.owasp) != (base.cwe, base.owasp)
    return ApkRuleOut(
        id=rule.id,
        check=rule.check,
        title=rule.title,
        cwe=rule.cwe,
        owasp=rule.owasp,
        enabled=rule.enabled,
        default_cwe=base.cwe,
        default_owasp=base.owasp,
        origin="disabled" if not rule.enabled else "overridden" if edited else "builtin",
    )


def _rules_out(db: DbSession) -> list[ApkRuleOut]:
    effective = apk_rules.effective(scan_settings.load(db).apk_rules)
    return [_rule_out(effective[r.id]) for r in apk_rules.DEFAULT_RULES]


def _known_rule(rule_id: str) -> apk_rules.ApkRule:
    base = apk_rules.DEFAULT_BY_ID.get(rule_id)
    if base is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such APK rule")
    return base


def _save_rule(
    db: DbSession,
    actor: User,
    request: Request,
    rule_id: str,
    override: apk_rules.ApkRuleOverride | None,
    action: str,
) -> ApkRuleOut:
    """Store (or, with None, remove) the override for one rule, audited."""
    settings = scan_settings.load(db)
    before = apk_rules.effective(settings.apk_rules)[rule_id]
    overrides = {k: v for k, v in settings.apk_rules.items() if k != rule_id}
    if override is not None:
        overrides[rule_id] = override
    new = settings.model_copy(update={"apk_rules": apk_rules.canonical(overrides)})
    after = apk_rules.effective(new.apk_rules)[rule_id]
    changed = {
        name: {"from": getattr(before, name), "to": getattr(after, name)}
        for name in ("cwe", "owasp", "enabled")
        if getattr(before, name) != getattr(after, name)
    }
    if changed:
        scan_settings.save(db, new, actor.id)
        audit.record(
            db,
            actor=actor,
            action=action,
            entity_type="system",
            entity_id=f"apk-rule:{rule_id}"[:64],
            ip=client_ip(request),
            details={"rule": rule_id, "changed": changed},
        )
        db.commit()
    return _rule_out(after)


@router.get("/system/apk-rules", response_model=list[ApkRuleOut])
def list_apk_rules(_: Operator, db: DbSession) -> list[ApkRuleOut]:
    """Every APK rule as it applies now, with its built-in classification."""
    return _rules_out(db)


@router.put("/system/apk-rules/{rule_id}", response_model=ApkRuleOut)
def put_apk_rule(
    rule_id: str, body: ApkRuleIn, actor: Manager, db: DbSession, request: Request
) -> ApkRuleOut:
    """Change a rule's CWE or OWASP category, or switch it off. It applies to
    the next APK analysed; a finding the rule already made keeps its history
    and takes the new classification when its app is analysed again."""
    _known_rule(rule_id)
    offline_service.assert_mutations(db)
    try:
        override = apk_rules.ApkRuleOverride(cwe=body.cwe, owasp=body.owasp, enabled=body.enabled)
    except ValidationError as e:
        message = "; ".join(str(err.get("msg", "invalid")) for err in e.errors())
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, message[:500]) from e
    return _save_rule(db, actor, request, rule_id, override, "scan_settings.apk_rule")


@router.delete("/system/apk-rules/{rule_id}", response_model=ApkRuleOut)
def reset_apk_rule(rule_id: str, actor: Manager, db: DbSession, request: Request) -> ApkRuleOut:
    """Return a rule to its built-in CWE and OWASP category, switched on."""
    _known_rule(rule_id)
    offline_service.assert_mutations(db)
    return _save_rule(db, actor, request, rule_id, None, "scan_settings.apk_rule_reset")
