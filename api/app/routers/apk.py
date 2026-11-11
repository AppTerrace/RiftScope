"""APK static analysis: a mobile app is a target, added by uploading its APK.

Uploading an APK to a project (``POST /projects/{id}/apk``) creates a target of
type ``mobile_app`` named after the app's package, or — when the project
already has that app — analyses the upload as its next build. A build can also
be uploaded on the app's own target (``POST /targets/{id}/apk``).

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

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from app import apk as apk_engine
from app import audit, notify
from app.apk import service as apk_service
from app.config import get_settings
from app.deps import DbSession, client_ip, require
from app.enums import NETWORK_TARGET_TYPES, ProjectStatus, TargetType
from app.models import ApkAnalysis, Finding, Project, Target, User
from app.offline import service as offline_service
from app.rbac import Permission, has_permission
from app.routers.findings import _rows as finding_rows
from app.schemas import ApkAnalysisDetailOut, ApkAnalysisOut, FindingRowOut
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


def _digest_and_analyse(
    path: str, hosts: tuple[str, ...], seconds: float
) -> tuple[str, apk_engine.ApkReport]:
    sha = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(MB), b""):
            sha.update(chunk)
    limits = apk_engine.Limits(seconds=seconds)
    return sha.hexdigest(), apk_engine.analyze(path, target_hosts=hosts, limits=limits)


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


async def _receive(file: UploadFile, hosts: tuple[str, ...]) -> _Upload:
    """Spool the upload to a private file, analyse it and delete it. The caller
    must not be holding a database connection: this takes a while."""
    settings = get_settings()
    filename = clean_text(file.filename or "").strip()[:255] or "app.apk"
    if not _SLOTS.acquire(blocking=False):
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Other APKs are being analysed right now. Try again in a minute.",
        )
    try:
        limit = settings.apk_max_mb * MB
        path = await spool_bounded(
            file, limit, f"APK exceeds {settings.apk_max_mb} MB", suffix=".apk"
        )
        try:
            size = os.path.getsize(path)
            if size == 0:
                raise HTTPException(status.HTTP_400_BAD_REQUEST, "The uploaded file is empty")
            sha256, report = await run_in_threadpool(
                _digest_and_analyse, path, hosts, settings.apk_analysis_seconds
            )
        finally:
            if os.path.exists(path):
                os.unlink(path)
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
    file: UploadFile = File(...),
) -> ApkAnalysisDetailOut:
    """Add a mobile app to the project by uploading its APK — or, when the
    project already has this app, analyse the upload as its next build.

    The app becomes a target of type ``mobile_app`` named after its package.
    Creating that target is ``targets:manage``, as for any target; adding a
    build to one that exists is ``scans:run``."""
    project = get_project_or_404(db, actor, project_id)
    if project.status == ProjectStatus.CLOSED:
        raise HTTPException(status.HTTP_409_CONFLICT, "Cannot add targets to a closed project")
    offline_service.assert_mutations(db)
    hosts = _backend_hosts(db, project_id)
    # The upload and the analysis take a while; do not hold a database
    # connection through them.
    db.commit()
    up = await _receive(file, hosts)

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
    file: UploadFile = File(...),
) -> ApkAnalysisDetailOut:
    """Analyse the next build of a mobile app target. The APK must be that app:
    another package is another target (add it to the project instead)."""
    target = get_target_or_404(db, actor, target_id)
    if target.type != TargetType.MOBILE_APP:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "An APK is analysed as a mobile app target of its own. Add it to the project "
            "under Add targets → Mobile app.",
        )
    offline_service.assert_mutations(db)
    hosts = _backend_hosts(db, target.project_id)
    db.commit()  # as above: no connection is held through the upload
    up = await _receive(file, hosts)

    # The target may have been deleted while the file was being read.
    target = get_target_or_404(db, actor, target_id)
    if up.report.package != target.hostname:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            f"This APK is {up.report.package[:200]}, not {target.hostname}. Add it to the "
            "project as its own mobile app.",
        )
    return apk_analysis_detail_out(_store(db, target, actor, up, request))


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
