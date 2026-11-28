"""Retests on record, and retest rounds (app/retests.py).

- ``GET  /findings/{id}/retest-options``: how this finding is retested — by
  the engine, by a plan a person approves, or by a person — and why.
- ``GET  /findings/{id}/retests``: its retests on record, newest first.
- ``POST /findings/{id}/retests``: record a retest a person did by hand,
  with files as its evidence. Triage rights, and a person: never an API token.
- ``POST /findings/{id}/retest-plan``: plan the retest of a finding that was
  found by changing the target. The plan waits for approval like any plan.
- ``POST /projects/{id}/retest-rounds``, ``GET /projects/{id}/retest-rounds``,
  ``GET /retest-rounds/{id}``, ``POST /retest-rounds/{id}/resume``: a round.
"""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi import status as http
from sqlalchemy import func, select

from app import attachments, audit, retests, triage
from app.db import get_sessionmaker
from app.deps import DbSession, HumanOnly, client_ip, require
from app.enums import FindingStatus
from app.models import (
    Finding,
    FindingAttachment,
    FindingRetest,
    Project,
    RetestRound,
    RetestRoundItem,
    Scan,
    Target,
    User,
)
from app.rbac import Permission
from app.routers.findings import _get_finding
from app.scanning import retest_plans
from app.schemas import (
    FindingAttachmentOut,
    RetestOptionsOut,
    RetestOut,
    RetestRoundIn,
    RetestRoundItemOut,
    RetestRoundOut,
    RetestRoundRowOut,
    ScanOut,
)
from app.scoping import get_project_or_404, is_restricted
from app.serializers import scan_out

router = APIRouter(tags=["retests"])

Reader = Annotated[User, Depends(require(Permission.FINDINGS_READ))]
Triager = Annotated[User, Depends(require(Permission.FINDINGS_TRIAGE))]
Runner = Annotated[User, Depends(require(Permission.SCANS_RUN))]


def _refused(e: retests.Refused | retest_plans.Refused) -> HTTPException:
    return HTTPException(e.status_code, e.detail)


def _names(db: DbSession, viewer: User, ids: set[uuid.UUID | None]) -> dict[uuid.UUID, str]:
    """People by name, for the team: a client viewer is not told who."""
    people = {i for i in ids if i is not None}
    if not people or is_restricted(viewer):
        return {}
    return {
        uid: name or "A team member"
        for uid, name in db.execute(select(User.id, User.name).where(User.id.in_(people)))
    }


def _retests_out(db: DbSession, viewer: User, rows: list[FindingRetest]) -> list[RetestOut]:
    """Records as they are shown, each with the files that are its evidence."""
    if not rows:
        return []
    files = db.scalars(
        select(FindingAttachment)
        .where(FindingAttachment.retest_id.in_([r.id for r in rows]))
        .order_by(FindingAttachment.created_at, FindingAttachment.id)
    ).all()
    names = _names(db, viewer, {r.performed_by for r in rows} | {f.uploaded_by for f in files})
    of: dict[uuid.UUID, list[FindingAttachmentOut]] = {}
    for f in files:
        out = FindingAttachmentOut.model_validate(f)
        out.uploaded_by_name = names.get(f.uploaded_by, "") if f.uploaded_by else ""
        if f.retest_id is not None:
            of.setdefault(f.retest_id, []).append(out)
    return [
        RetestOut(
            id=r.id,
            finding_id=r.finding_id,
            kind=r.kind,
            outcome=r.outcome,
            note=r.note,
            performed_by_name=names.get(r.performed_by, "") if r.performed_by else "",
            round_id=r.round_id,
            scan_id=r.scan_id,
            status_before=r.status_before,
            status_after=r.status_after,
            created_at=r.created_at,
            finished_at=r.finished_at,
            attachments=of.get(r.id, []),
        )
        for r in rows
    ]


# ── One finding ──────────────────────────────────────────────────────────────


def _may(current: FindingStatus, outcome: str) -> bool:
    try:
        return retests._goal(current, outcome) is not None
    except retests.Refused:
        return False


@router.get("/findings/{finding_id}/retest-options", response_model=RetestOptionsOut)
def retest_options(finding_id: uuid.UUID, user: Reader, db: DbSession) -> RetestOptionsOut:
    """How this finding is retested, and — where only a person can — why."""
    finding = _get_finding(db, user, finding_id)
    kind, why = retests.how(finding)
    waiting = retest_plans.pending(db, finding.id)
    return RetestOptionsOut(
        kind=kind,
        reason=why,
        pending_scan_id=waiting.scan_id if waiting is not None else None,
        can_close=_may(finding.status, retests.FIXED),
        can_reopen=_may(finding.status, retests.STILL_THERE),
    )


@router.get("/findings/{finding_id}/retests", response_model=list[RetestOut])
def list_retests(finding_id: uuid.UUID, user: Reader, db: DbSession) -> list[RetestOut]:
    """The finding's retests on record, newest first: the engine's, a plan's
    and a person's, each with its outcome."""
    finding = _get_finding(db, user, finding_id)
    rows = list(
        db.scalars(
            select(FindingRetest)
            .where(FindingRetest.finding_id == finding.id)
            .order_by(FindingRetest.created_at.desc(), FindingRetest.id)
            .limit(200)
        )
    )
    return _retests_out(db, user, rows)


@router.post(
    "/findings/{finding_id}/retests",
    response_model=RetestOut,
    status_code=http.HTTP_201_CREATED,
    dependencies=[HumanOnly],
)
async def record_retest_by_hand(
    finding_id: uuid.UUID,
    actor: Triager,
    db: DbSession,
    request: Request,
    outcome: Annotated[str, Form(max_length=16)],
    note: Annotated[str, Form(max_length=retests.MAX_NOTE)],
    round_id: Annotated[uuid.UUID | None, Form()] = None,
    files: Annotated[list[UploadFile] | None, File()] = None,
) -> RetestOut:
    """Record a retest a person did by hand: its outcome (``fixed``,
    ``still_there``, ``inconclusive``), what was done, and files as its
    evidence — attached to the finding and marked as this retest's. Fixed
    closes the finding and still there reopens it, where a person may move it
    so. A person retested: an API token cannot record one."""
    uploads = files or []
    if len(uploads) > retests.MAX_FILES:
        raise HTTPException(
            http.HTTP_422_UNPROCESSABLE_ENTITY,
            f"A retest takes {retests.MAX_FILES} files as its evidence",
        )
    finding = _get_finding(db, actor, finding_id, to_change=True)
    have = db.scalar(
        select(func.count())
        .select_from(FindingAttachment)
        .where(FindingAttachment.finding_id == finding.id)
    )
    if (have or 0) + len(uploads) > attachments.MAX_PER_FINDING:
        raise HTTPException(
            http.HTTP_409_CONFLICT,
            f"A finding takes {attachments.MAX_PER_FINDING} attachments: remove one first",
        )
    rows = [await attachments.read(upload, "Retest evidence", actor) for upload in uploads]
    try:
        record = retests.record_by_hand(
            db, finding, actor, outcome, note, rows, ip=client_ip(request), round_id=round_id
        )
    except retests.Refused as e:
        raise _refused(e) from e
    db.commit()
    return _retests_out(db, actor, [record])[0]


@router.post(
    "/findings/{finding_id}/retest-plan",
    response_model=ScanOut,
    status_code=http.HTTP_201_CREATED,
)
def plan_retest(finding_id: uuid.UUID, actor: Runner, db: DbSession, request: Request) -> ScanOut:
    """Plan the retest of a finding that was found by sending what changes
    the target: a scan of the finding's class, aimed at the finding's place.
    It AWAITS HUMAN APPROVAL like any plan, and nothing is sent before. When
    the scan has ended, the finding's retest is on record as any retest is."""
    finding = _get_finding(db, actor, finding_id, to_change=True)
    try:
        scan = retest_plans.make(db, finding, actor, ip=client_ip(request))
    except retest_plans.Refused as e:
        raise _refused(e) from e
    db.commit()
    return scan_out(scan)


# ── A round ──────────────────────────────────────────────────────────────────


def _round_rows(db: DbSession, viewer: User, rounds: list[RetestRound]) -> list[RetestRoundRowOut]:
    if not rounds:
        return []
    ids = [r.id for r in rounds]
    items = db.execute(
        select(RetestRoundItem, Scan)
        .outerjoin(Scan, Scan.id == RetestRoundItem.scan_id)
        .where(RetestRoundItem.round_id.in_(ids))
    ).all()
    states: dict[uuid.UUID, list[str]] = {}
    for item, scan in items:
        states.setdefault(item.round_id, []).append(retests.shown_state(item, scan))
    names = _names(db, viewer, {r.started_by for r in rounds})
    labels = _target_labels(db, {r.target_id for r in rounds})
    out = []
    for r in rounds:
        mine = states.get(r.id, [])
        out.append(
            RetestRoundRowOut(
                id=r.id,
                project_id=r.project_id,
                target_id=r.target_id,
                target_label=labels.get(r.target_id, "") if r.target_id else "",
                name=r.name,
                scope=r.scope,
                statuses=list(r.statuses or []),
                started_by_name=names.get(r.started_by, "") if r.started_by else "",
                created_at=r.created_at,
                counts={s: mine.count(s) for s in retests.STATES if s in mine},
                total=len(mine),
                over=retests.is_over(mine),
            )
        )
    return out


def _target_labels(db: DbSession, ids: set[uuid.UUID | None]) -> dict[uuid.UUID, str]:
    wanted = {i for i in ids if i is not None}
    if not wanted:
        return {}
    return {
        tid: label or hostname
        for tid, label, hostname in db.execute(
            select(Target.id, Target.label, Target.hostname).where(Target.id.in_(wanted))
        )
    }


def _round_out(db: DbSession, viewer: User, round_: RetestRound) -> RetestRoundOut:
    """A round with everything a report of it needs: who started it and
    when, and per finding what it is, who retests it, where that stands and
    — once there is one — the record of its retest."""
    row = _round_rows(db, viewer, [round_])[0]
    rows = db.execute(
        select(RetestRoundItem, Finding, Scan)
        .join(Finding, Finding.id == RetestRoundItem.finding_id)
        .outerjoin(Scan, Scan.id == RetestRoundItem.scan_id)
        .where(RetestRoundItem.round_id == round_.id)
        .order_by(RetestRoundItem.position)
    ).all()
    records = {
        r.id: r
        for r in db.scalars(
            select(FindingRetest).where(
                FindingRetest.id.in_([item.retest_id for item, _f, _s in rows if item.retest_id])
            )
        )
    }
    shown = {r.id: r for r in _retests_out(db, viewer, list(records.values()))}
    labels = _target_labels(db, {finding.target_id for _i, finding, _s in rows})
    project = db.get(Project, round_.project_id)
    return RetestRoundOut(
        **row.model_dump(),
        project_name=project.name if project is not None else "",
        items=[
            RetestRoundItemOut(
                finding_id=finding.id,
                target_id=finding.target_id,
                target_label=labels.get(finding.target_id, ""),
                title=finding.shown_title,
                severity=finding.severity,
                cwe=finding.cwe,
                endpoint=finding.endpoint,
                param=finding.param,
                kind=item.kind,
                state=retests.shown_state(item, scan),
                reason=item.reason,
                status_before=item.status_before,
                status_now=finding.status.value,
                scan_id=item.scan_id,
                scan_status=scan.status.value if scan is not None else "",
                retest=shown.get(item.retest_id) if item.retest_id else None,
            )
            for item, finding, scan in rows
        ],
    )


def _get_round(db: DbSession, user: User, round_id: uuid.UUID) -> RetestRound:
    round_ = db.get(RetestRound, round_id)
    if round_ is None:
        raise HTTPException(http.HTTP_404_NOT_FOUND, "Retest round not found")
    try:
        get_project_or_404(db, user, round_.project_id)  # scope check
    except HTTPException as e:
        raise HTTPException(http.HTTP_404_NOT_FOUND, "Retest round not found") from e
    return round_


@router.post(
    "/projects/{project_id}/retest-rounds",
    response_model=RetestRoundOut,
    status_code=http.HTTP_201_CREATED,
)
def start_retest_round(
    project_id: uuid.UUID, body: RetestRoundIn, actor: Runner, db: DbSession, request: Request
) -> RetestRoundOut:
    """Start a retest round: the findings named, or those of the project (or
    of one target) in the states named — by default "fix claimed". The engine
    retests what it can by itself, one finding after the other; a finding
    that needs a plan gets its plan made, which waits for approval; one only
    a person can retest is listed as theirs to do."""
    project = get_project_or_404(db, actor, project_id)
    if any(not triage.is_active(s) for s in body.statuses) and not body.finding_ids:
        # A closed finding is not looked at again by a round of states.
        raise HTTPException(
            http.HTTP_422_UNPROCESSABLE_ENTITY,
            "A round is of open findings: name states that are still open",
        )
    try:
        round_ = retests.start_round(
            db,
            project,
            actor,
            name=body.name,
            target_id=body.target_id,
            finding_ids=body.finding_ids,
            statuses=body.statuses,
            ip=client_ip(request),
        )
    except retests.Refused as e:
        raise _refused(e) from e
    retests.launch_round(round_.id, get_sessionmaker(), actor.id)
    return _round_out(db, actor, round_)


@router.get("/projects/{project_id}/retest-rounds", response_model=list[RetestRoundRowOut])
def list_retest_rounds(
    project_id: uuid.UUID, user: Reader, db: DbSession
) -> list[RetestRoundRowOut]:
    """The project's retest rounds, newest first."""
    project = get_project_or_404(db, user, project_id)
    rounds = list(
        db.scalars(
            select(RetestRound)
            .where(RetestRound.project_id == project.id)
            .order_by(RetestRound.created_at.desc(), RetestRound.id)
            .limit(100)
        )
    )
    return _round_rows(db, user, rounds)


@router.get("/retest-rounds/{round_id}", response_model=RetestRoundOut)
def get_retest_round(round_id: uuid.UUID, user: Reader, db: DbSession) -> RetestRoundOut:
    """One round, with what became of each finding."""
    return _round_out(db, user, _get_round(db, user, round_id))


@router.post("/retest-rounds/{round_id}/resume", response_model=RetestRoundOut)
def resume_retest_round(
    round_id: uuid.UUID, actor: Runner, db: DbSession, request: Request
) -> RetestRoundOut:
    """Take a round up again where the service restarted in the middle of
    it: what the engine had not got to is retested now."""
    round_ = _get_round(db, actor, round_id)
    left = retests.resume_round(db, round_, get_sessionmaker(), actor)
    audit.record(
        db,
        actor=actor,
        action="retest_round.resume",
        entity_type="retest_round",
        entity_id=round_.id,
        project_id=round_.project_id,
        target_id=round_.target_id,
        ip=client_ip(request),
        details={"waiting": left},
    )
    db.commit()
    return _round_out(db, actor, round_)
