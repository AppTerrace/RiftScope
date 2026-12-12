"""APK static analysis: a mobile app is a target, added by uploading its APK.

Uploading an APK to a project (``POST /projects/{id}/apk``) creates a target of
type ``mobile_app`` named after the app's package, or — when the project
already has that app — analyses the upload as its next build. A build can also
be uploaded on the app's own target (``POST /targets/{id}/apk``).

Either request takes the APK as its ``file``, or names an upload that was sent
in pieces first (app/routers/uploads.py) — which is how the web app sends it,
so a large APK gets through a reverse proxy that limits how long or how big
one request may be.

Analysis reads the uploaded file — it does not install or run the app and
sends no traffic to any target — so it is not behind the scan gate, the
approval step or the kill switch, like the spec ingest next door. A mobile app
target is never scanned over the network (app/gate.py). What an analysis finds
lands in the target's findings, to be triaged like any other.

The built-in checks run in the request and answer it. What takes minutes —
MobSF, decompiling, an AI review of the code — follows as a job on the scan
executor (app/apk/pipeline.py), and the analysis shows each stage as it goes.

The file is kept only until that job ends (or not at all when there is nothing
to run): after it, only its SHA-256 and the results remain.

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

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.concurrency import run_in_threadpool
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from app import apk as apk_engine
from app import audit, notify, practice, uploads
from app import cwe as cwe_list
from app.apk import endpoints as apk_endpoints
from app.apk import pipeline
from app.apk import rules as apk_rules
from app.apk import service as apk_service
from app.config import get_settings
from app.db import get_sessionmaker
from app.deps import DbSession, client_ip, require
from app.entitlements import Feature, Limit, assert_limit, require_feature
from app.enums import NETWORK_TARGET_TYPES, ProjectStatus, TargetType
from app.ipa import analyzer as ipa_engine
from app.models import ApkAnalysis, Finding, Project, Target, User
from app.rbac import Permission, has_permission
from app.routers.findings import _rows as finding_rows
from app.scanning import cve_feed
from app.scanning import dispatch as scan_dispatch
from app.scanning import settings as scan_settings
from app.schemas import (
    ApkAnalysisDetailOut,
    ApkAnalysisOut,
    ApkEndpointsImportIn,
    ApkRuleIn,
    ApkRuleOut,
    DefinitionSourceOut,
    FindingRowOut,
    SpecDocumentDetailOut,
)
from app.scoping import get_project_or_404, get_target_or_404, visible_projects
from app.serializers import apk_analysis_detail_out, apk_analysis_out
from app.specs.parsers import clean_text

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


# What iOS accepts as a bundle identifier: letters, digits, hyphens and dots.
_BUNDLE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9\-]*(\.[A-Za-z0-9][A-Za-z0-9\-]*)+$")
ANDROID, IOS = "android", "ios"


def platform_of(report: apk_engine.ApkReport) -> str:
    """Which platform an analysis is of: an IPA's says so itself."""
    return IOS if report.metadata.get("platform") == IOS else ANDROID


def mobile_base_url(package: str, platform: str = ANDROID) -> str:
    """How a mobile app target is addressed: unique per project, like a URL.
    An Android app and an iOS app of the same name are two targets."""
    return f"{platform}://{package}"


@dataclass(frozen=True)
class _Inputs:
    """What an analysis needs from the database, read before the upload starts."""

    hosts: tuple[str, ...]  # the project's network targets: the app's own backends
    overrides: dict  # what the operator changed about the APK rules
    vendor: dict | None  # how the installed apk-rules package classifies them
    feed: cve_feed.CveFeed | None  # the imported CVE feed, if any


def _inputs(db: DbSession, project_id: uuid.UUID) -> _Inputs:
    return _Inputs(
        hosts=_backend_hosts(db, project_id),
        overrides=dict(scan_settings.load(db).apk_rules),
        vendor=apk_rules.vendor_rules(db)[0],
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
    if ipa_engine.is_ipa(path):
        # An iOS app: read as an APK is, by its own analysis (app/ipa).
        return sha.hexdigest(), ipa_engine.analyze(path, target_hosts=inputs.hosts, limits=limits)
    report = apk_engine.analyze(
        path,
        target_hosts=inputs.hosts,
        limits=limits,
        rule_overrides=inputs.overrides,
        vendor_rules=inputs.vendor,
        cve_feed=inputs.feed,
    )
    return sha.hexdigest(), report


@dataclass
class _Upload:
    filename: str
    size: int
    sha256: str
    report: apk_engine.ApkReport
    # A copy of the APK put aside for the deep analysis, when there is one to run.
    kept: str | None = None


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


async def _receive(
    file: UploadFile | None, upload_id: str | None, actor: User, inputs: _Inputs
) -> _Upload:
    """Take the APK — the request's own file, or an upload sent in pieces
    before it — analyse it and delete it. The caller must not be holding a
    database connection: this takes a while."""
    settings = get_settings()
    apk = uploads.incoming(file, upload_id, actor, uploads.APK)
    filename = apk.filename or "app.apk"
    # An upload turned away here, because the analyser is busy, is left where
    # it is: the request can be made again without sending the file again.
    if not _SLOTS.acquire(blocking=False):
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Other APKs are being analysed right now. Try again in a minute.",
        )
    try:
        async with apk.on_disk(suffix=".apk") as path:  # the file is not kept
            size = os.path.getsize(path)
            if size == 0:
                raise HTTPException(status.HTTP_400_BAD_REQUEST, "The uploaded file is empty")
            sha256, report = await run_in_threadpool(
                _digest_and_analyse, path, inputs, settings.apk_analysis_seconds
            )
            # The request's copy goes with the request; the job needs its own.
            # Whether there is a job depends on the AI mode an administrator
            # saved: one read, and the connection is given back at once.
            with get_sessionmaker()() as s:
                has_job = pipeline.wanted(platform_of(report), s)
            kept = pipeline.keep(path) if has_job else None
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
        _SLOTS.release()
    return _Upload(filename, size, sha256, report, kept)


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
            "platform": analysis.platform,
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
    queued = pipeline.enqueue(db, analysis, up.kept)
    up.kept = None  # the job's now, or gone
    db.commit()
    if queued and not scan_dispatch.is_external():
        # This process runs the jobs: start now rather than at the next poll.
        pipeline.dispatch(get_sessionmaker(), scan_dispatch.EMBEDDED_OWNER)
    return analysis


@router.post(
    "/projects/{project_id}/apk",
    response_model=ApkAnalysisDetailOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[require_feature(Feature.MOBILE)],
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
    if project.is_sample:
        raise HTTPException(status.HTTP_409_CONFLICT, practice.NO_TARGETS)
    inputs = _inputs(db, project_id)
    # The upload and the analysis take a while; do not hold a database
    # connection through them.
    db.commit()
    up = await _receive(file, upload, actor, inputs)
    try:
        package = up.report.package
        platform = platform_of(up.report)
        valid = _BUNDLE_ID if platform == IOS else _PACKAGE
        if len(package) > MAX_PACKAGE or not valid.match(package):
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "This IPA's bundle identifier is not a valid one"
                if platform == IOS
                else "This APK's package name is not a valid Android application id",
            )
        project = get_project_or_404(db, actor, project_id)  # it may have gone meanwhile
        if project.status == ProjectStatus.CLOSED:
            raise HTTPException(status.HTTP_409_CONFLICT, "Cannot add targets to a closed project")
        target = db.scalar(
            select(Target).where(
                Target.project_id == project_id,
                Target.base_url == mobile_base_url(package, platform),
            )
        )
        if target is None:
            if not has_permission(actor.role, Permission.TARGETS_MANAGE):
                raise HTTPException(
                    status.HTTP_403_FORBIDDEN,
                    f"{package} is not a target of this project yet, and adding a target needs "
                    f"{Permission.TARGETS_MANAGE.value}. Ask a lead to add the app first.",
                )
            assert_limit(db, Limit.ACTIVE_TARGETS)  # an app is an active target too
            target = Target(
                project_id=project_id,
                type=TargetType.MOBILE_APP,
                label=(up.report.label or "")[:200],
                base_url=mobile_base_url(package, platform),
                hostname=package,
                created_by=actor.id,
            )
            db.add(target)
            try:
                db.flush()
            except IntegrityError as e:  # someone added the same app in the meantime
                db.rollback()
                raise HTTPException(
                    status.HTTP_409_CONFLICT,
                    "This app was just added by someone else; upload again",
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
                details={
                    "base_url": target.base_url,
                    "type": target.type.value,
                    "from": "ipa" if platform == IOS else "apk",
                },
            )
        return apk_analysis_detail_out(_store(db, target, actor, up, request))
    finally:
        pipeline.discard(up.kept)  # still ours only if no analysis was stored


def _refuse_closed(project: Project | None) -> None:
    """A closed project takes no new results: its findings and reports stand
    as they were when it was closed."""
    if project is not None and project.status == ProjectStatus.CLOSED:
        raise HTTPException(status.HTTP_409_CONFLICT, "Cannot analyse a build in a closed project")


@router.post(
    "/targets/{target_id}/apk",
    response_model=ApkAnalysisDetailOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[require_feature(Feature.MOBILE)],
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
    _refuse_closed(target.project)
    inputs = _inputs(db, target.project_id)
    db.commit()  # as above: no connection is held through the upload
    up = await _receive(file, upload, actor, inputs)
    try:
        # The target may have been deleted while the file was being read.
        target = get_target_or_404(db, actor, target_id)
        _refuse_closed(target.project)
        theirs = platform_of(up.report)
        uploaded = mobile_base_url(up.report.package, theirs)
        if up.report.package != target.hostname or uploaded != target.base_url:
            kind = "IPA" if theirs == IOS else "APK"
            same_platform = target.base_url.startswith(f"{theirs}://")
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                (
                    f"This {kind} is {up.report.package[:200]}, not {target.hostname}."
                    if same_platform
                    # The same name on the other platform is another app.
                    else f"This {kind} is {uploaded[:200]}, not {target.base_url}."
                )
                + " Add it to the project as its own mobile app.",
            )
        return apk_analysis_detail_out(_store(db, target, actor, up, request))
    finally:
        pipeline.discard(up.kept)  # still ours only if no analysis was stored


@router.get("/apk", response_model=list[ApkAnalysisOut])
def list_all_apk_analyses(user: Reader, db: DbSession) -> list[ApkAnalysisOut]:
    """Every APK analysis in the projects the user can see, newest first."""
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


# ── The app's endpoints, for the scans of its backend ────────────────────────


@router.post(
    "/apk/{analysis_id}/endpoints/import",
    response_model=SpecDocumentDetailOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[require_feature(Feature.FOCUS)],
)
def import_apk_endpoints(
    analysis_id: uuid.UUID,
    body: ApkEndpointsImportIn,
    actor: Runner,
    db: DbSession,
    request: Request,
) -> SpecDocumentDetailOut:
    """Send the paths the app names to the Function Catalog of one of the
    project's own targets — the app's backend — as an OpenAPI document.

    Nothing is scanned by this, and nothing becomes a target by it. The paths
    arrive in the catalog as *pending*, like any ingested spec; a person
    approves the ones to test, and those scope a Focus scan of that target and
    are handed to Nuclei and ZAP with it. Requests only ever go to the target's
    own address, whatever host the app wrote the path under: a staging build's
    paths can be tested on the target that was verified."""
    from app.routers.specs import _ingest
    from app.serializers import spec_detail_out

    analysis = _get_analysis(db, actor, analysis_id)
    target = get_target_or_404(db, actor, body.target_id)
    if target.project_id != analysis.project_id:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "That target belongs to another project than this app"
        )
    found = analysis.endpoints or {}
    hosts = [h for h in found.get("hosts") or [] if isinstance(h, dict)]
    wanted = (body.host or "").strip().lower()
    if not body.include_host:
        picked = []
    elif wanted:
        picked = [h for h in hosts if str(h.get("host", "")).lower() == wanted]
        if not picked:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "This analysis lists no such host")
    else:
        picked = [h for h in hosts if h.get("target_id") == str(target.id)]
    paths: list[dict] = [p for h in picked for p in (h.get("paths") or [])]
    if body.include_relative:
        # An API client's paths are appended to its base URL. Where the app
        # names exactly one for this host (https://api…/mobile/v2/), they are
        # imported below its path, as they are requested; otherwise as written.
        of_host = picked or [h for h in hosts if h.get("target_id") == str(target.id)]
        paths += apk_endpoints.under_base(
            [p for p in (found.get("relative") or []) if isinstance(p, dict)],
            apk_endpoints.base_path(of_host),
        )
    # The bare host root says nothing a scan of the target does not already cover.
    paths = [p for p in paths if str(p.get("path", "")) not in ("", "/")]
    if not paths:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "The app names no paths for this target. Choose the host its paths are under, "
            "or include the paths of its API client.",
        )
    version = analysis.version_name or analysis.version_code
    data = apk_endpoints.openapi_document(
        f"{analysis.app_label or analysis.package} — endpoints named by the app",
        version,
        paths,
        server=target.base_url,
    )
    name = f"{analysis.package}-{version or 'app'}-endpoints.openapi.json"
    spec = _ingest(db, actor, target, name, "application/json", data, request)
    return spec_detail_out(spec)


# ── The rules: what each check reports, and how it is classified ─────────────
#
# Served under /system/, next to the other parts of the scan configuration.

Operator = Annotated[User, Depends(require(Permission.SCANS_RUN))]
Manager = Annotated[User, Depends(require(Permission.SYSTEM_MANAGE))]


def _rule_out(rule: apk_rules.ApkRule, base: apk_rules.ApkRule, source) -> ApkRuleOut:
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
        source=DefinitionSourceOut(
            package=source.package, version=source.version, released_at=source.released_at
        )
        if source is not None
        else None,
    )


def _rules_out(db: DbSession) -> list[ApkRuleOut]:
    vendor, source = apk_rules.vendor_rules(db)
    base = apk_rules.base_rules(vendor)
    effective = apk_rules.effective(scan_settings.load(db).apk_rules, vendor)
    return [
        # The source is named on the rules the package classifies.
        _rule_out(effective[r.id], base[r.id], source if vendor and r.id in vendor else None)
        for r in apk_rules.DEFAULT_RULES
    ]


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
    vendor, source = apk_rules.vendor_rules(db)
    base = apk_rules.base_rules(vendor)
    before = apk_rules.effective(settings.apk_rules, vendor)[rule_id]
    overrides = {k: v for k, v in settings.apk_rules.items() if k != rule_id}
    if override is not None:
        # Kept only where it differs from what the vendor's package says now.
        overrides.update(apk_rules.canonical({rule_id: override}, base))
    new = settings.model_copy(update={"apk_rules": overrides})
    after = apk_rules.effective(new.apk_rules, vendor)[rule_id]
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
    return _rule_out(after, base[rule_id], source if vendor and rule_id in vendor else None)


@router.get("/system/apk-engines")
def get_apk_engines(_: Operator, db: DbSession) -> dict:
    """Which deep-analysis stages can run here (MobSF, the decompilers, the AI
    review), and why not."""
    return pipeline.availability(db)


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
    try:
        override = apk_rules.ApkRuleOverride(cwe=body.cwe, owasp=body.owasp, enabled=body.enabled)
    except ValidationError as e:
        message = "; ".join(str(err.get("msg", "invalid")) for err in e.errors())
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, message[:500]) from e
    settings = scan_settings.load(db)
    vendor, _source = apk_rules.vendor_rules(db)
    now = apk_rules.effective(settings.apk_rules, vendor)[rule_id]
    # A weakness typed here is read against the installed CWE list
    # (app/cwe.py); the one the rule already reports under is not refused.
    if override.cwe and override.cwe not in (now.cwe, apk_rules.base_rules(vendor)[rule_id].cwe):
        try:
            cwe_list.typed(override.cwe)
        except ValueError as e:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
    return _save_rule(db, actor, request, rule_id, override, "scan_settings.apk_rule")


@router.delete("/system/apk-rules/{rule_id}", response_model=ApkRuleOut)
def reset_apk_rule(rule_id: str, actor: Manager, db: DbSession, request: Request) -> ApkRuleOut:
    """Return a rule to its built-in CWE and OWASP category, switched on."""
    _known_rule(rule_id)
    return _save_rule(db, actor, request, rule_id, None, "scan_settings.apk_rule_reset")
