import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select

from app import audit
from app.db import get_sessionmaker
from app.deps import DbSession, client_ip, require
from app.enums import ScanStatus
from app.gate import TargetNotActionable, assert_actionable
from app.models import Scan, User
from app.rbac import Permission
from app.scanning.runner import execute
from app.schemas import ScanOut, ScanRowOut, ScanStartIn
from app.scoping import get_engagement_or_404, get_target_or_404
from app.serializers import scan_out, scan_row_out

router = APIRouter(tags=["scans"])

Reader = Annotated[User, Depends(require(Permission.TARGETS_READ))]
Runner = Annotated[User, Depends(require(Permission.SCANS_RUN))]


def _run_scan_job(scan_id: uuid.UUID, actor_id: uuid.UUID, ip: str) -> None:
    """Run the scan in its own session, off the request path, and audit the result."""
    with get_sessionmaker()() as db:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return
        execute(db, scan)
        actor = db.get(User, actor_id)
        action = "scan.complete" if scan.status == ScanStatus.COMPLETED else "scan.failed"
        audit.record(
            db,
            actor=actor,
            action=action,
            entity_type="scan",
            entity_id=scan.id,
            engagement_id=scan.engagement_id,
            target_id=scan.target_id,
            ip=ip,
            details={
                "status": scan.status.value,
                "findings_new": scan.findings_new,
                "findings_total": scan.findings_total,
                "requests_made": scan.requests_made,
                "requests_blocked": scan.requests_blocked,
                "engines": scan.engines,
                "error": scan.error,
            },
        )
        db.commit()


@router.post(
    "/targets/{target_id}/scans", response_model=ScanOut, status_code=status.HTTP_201_CREATED
)
def start_scan(
    target_id: uuid.UUID,
    body: ScanStartIn,
    actor: Runner,
    db: DbSession,
    request: Request,
) -> ScanOut:
    target = get_target_or_404(db, actor, target_id)

    # The hard gate: the engine never acts on a target that is not authorized.
    try:
        assert_actionable(target)
    except TargetNotActionable as e:
        scan = Scan(
            engagement_id=target.engagement_id,
            target_id=target.id,
            requested_by=actor.id,
            status=ScanStatus.BLOCKED,
            intensity=body.intensity,
            test_classes=[t.value for t in body.test_classes],
            blocked_reasons=e.reasons,
            finished_at=datetime.now(UTC),
        )
        db.add(scan)
        db.flush()
        audit.record(
            db,
            actor=actor,
            action="scan.blocked",
            entity_type="scan",
            entity_id=scan.id,
            engagement_id=target.engagement_id,
            target_id=target.id,
            ip=client_ip(request),
            details={"reasons": e.reasons},
        )
        db.commit()
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            {"message": "Target is not actionable; scan refused", "reasons": e.reasons},
        ) from e

    scan = Scan(
        engagement_id=target.engagement_id,
        target_id=target.id,
        requested_by=actor.id,
        status=ScanStatus.QUEUED,
        intensity=body.intensity,
        test_classes=[t.value for t in body.test_classes],
    )
    db.add(scan)
    db.flush()
    audit.record(
        db,
        actor=actor,
        action="scan.start",
        entity_type="scan",
        entity_id=scan.id,
        engagement_id=target.engagement_id,
        target_id=target.id,
        ip=client_ip(request),
        details={"test_classes": scan.test_classes, "intensity": scan.intensity.value},
    )
    db.commit()

    # Run synchronously in a fresh session; fast for baseline checks. A real
    # deployment would hand this to Celery/Temporal — the entrypoint is the same.
    scan_id = scan.id
    _run_scan_job(scan_id, actor.id, client_ip(request))

    done = db.get(Scan, scan_id)
    if done is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
    db.refresh(done)
    return scan_out(done)


@router.get("/targets/{target_id}/scans", response_model=list[ScanOut])
def list_target_scans(target_id: uuid.UUID, user: Reader, db: DbSession) -> list[ScanOut]:
    get_target_or_404(db, user, target_id)
    stmt = select(Scan).where(Scan.target_id == target_id).order_by(Scan.created_at.desc())
    return [scan_out(s) for s in db.scalars(stmt)]


@router.get("/engagements/{engagement_id}/scans", response_model=list[ScanRowOut])
def list_engagement_scans(
    engagement_id: uuid.UUID, user: Reader, db: DbSession
) -> list[ScanRowOut]:
    get_engagement_or_404(db, user, engagement_id)
    stmt = select(Scan).where(Scan.engagement_id == engagement_id).order_by(Scan.created_at.desc())
    return [scan_row_out(s) for s in db.scalars(stmt)]


@router.get("/scans/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: uuid.UUID, user: Reader, db: DbSession) -> ScanOut:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
    get_target_or_404(db, user, scan.target_id)  # scope check
    return scan_out(scan)
