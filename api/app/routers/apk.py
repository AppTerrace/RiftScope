"""APK static analysis: upload an Android app for a target and get findings.

Everything the feature serves is in this one router, and the web app reaches
it from one page (Mobile apps), so the feature can be switched on or off as a
unit.

The app is the mobile client of the target it is uploaded to. Analysis reads
the uploaded file and nothing else — it does not install or run the app and
sends no traffic, to the target or anywhere — so it is not behind the scan
gate, the approval step or the kill switch, like the spec ingest next door.
What it finds lands in the target's findings, to be triaged like any other.

The file is not kept: once analysed, only its SHA-256 and the result remain.
"""

import hashlib
import logging
import os
import threading
import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from app import apk as apk_engine
from app import audit, notify
from app.apk import service as apk_service
from app.config import get_settings
from app.deps import DbSession, client_ip, require
from app.models import ApkAnalysis, Finding, Project, User
from app.offline import service as offline_service
from app.rbac import Permission
from app.routers.findings import _rows as finding_rows
from app.schemas import ApkAnalysisDetailOut, ApkAnalysisOut, FindingRowOut
from app.scoping import get_target_or_404, visible_projects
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


def _digest_and_analyse(
    path: str, target_host: str, seconds: float
) -> tuple[str, apk_engine.ApkReport]:
    sha = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(MB), b""):
            sha.update(chunk)
    limits = apk_engine.Limits(seconds=seconds)
    return sha.hexdigest(), apk_engine.analyze(path, target_host=target_host, limits=limits)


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
    """Analyse an APK for this target and store what it found."""
    settings = get_settings()
    target = get_target_or_404(db, actor, target_id)
    offline_service.assert_mutations(db)
    target_host = target.hostname
    filename = clean_text(file.filename or "").strip()[:255] or "app.apk"
    # The upload and the analysis take a while; do not hold a database
    # connection through them.
    db.commit()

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
                _digest_and_analyse, path, target_host, settings.apk_analysis_seconds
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

    # The target may have been deleted while the file was being read.
    target = get_target_or_404(db, actor, target_id)
    try:
        analysis, reopened = apk_service.store(
            db,
            target=target,
            actor=actor,
            filename=filename,
            size=size,
            sha256=sha256,
            report=report,
        )
    except SQLAlchemyError as e:
        # What the app's own files say goes into the findings; a value the
        # database refuses is a bad file, not a server error.
        db.rollback()
        log.exception("APK analysis of %r could not be stored", filename)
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
            "filename": filename,
            "sha256": sha256,
            "size": size,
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
    return apk_analysis_detail_out(analysis)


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
