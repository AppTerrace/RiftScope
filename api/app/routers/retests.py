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

from app import api_tokens, attachments, audit, retest_view, retests, triage
from app.db import get_sessionmaker
from app.deps import DbSession, HumanOnly, client_ip, require
from app.enums import FindingStatus
from app.models import FindingAttachment, FindingRetest, RetestRound, User
from app.rbac import Permission
from app.routers.findings import _get_finding
from app.scanning import killswitch, retest_approval, retest_plans
from app.schemas import (
    RetestOptionsOut,
    RetestOut,
    RetestRoundIn,
    RetestRoundOut,
    RetestRoundRowOut,
    ScanOut,
)
from app.scoping import get_project_or_404
from app.serializers import scan_out

router = APIRouter(tags=["retests"])

Reader = Annotated[User, Depends(require(Permission.FINDINGS_READ))]
Triager = Annotated[User, Depends(require(Permission.FINDINGS_TRIAGE))]
Runner = Annotated[User, Depends(require(Permission.SCANS_RUN))]


def _refused(e: retests.Refused | retest_plans.Refused) -> HTTPException:
    return HTTPException(e.status_code, e.detail)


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
    asked = retest_approval.pending(db, finding) if kind == retests.ENGINE else None
    return RetestOptionsOut(
        kind=kind,
        reason=why,
        pending_scan_id=waiting.scan_id if waiting is not None else None,
        requested_at=asked.at if asked else None,
        requested_by_name=(
            retest_view.names(db, user, [asked.by]).get(asked.by, "") if asked and asked.by else ""
        ),
        requested_verify=bool(asked and asked.verify),
        waits_for=(
            ""
            if asked is None
            else retest_approval.SECOND_PERSON
            if retest_approval.second_person_asked(db)
            else "a person approves it: an API token asked"
        ),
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
    return retest_view.retests_out(db, user, rows)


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
            http.HTTP_422_UNPROCESSABLE_CONTENT,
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
    return retest_view.retests_out(db, actor, [record])[0]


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
    return scan_out(scan, viewer=actor)


# ── A round ──────────────────────────────────────────────────────────────────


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
    """Start a retest round: the findings named, or those of the project (of
    one target, of one report) in the states named — by default those whose
    fix is claimed, and over a report every finding of it still open. The
    engine retests what it can by itself, one finding after the other; a
    finding that needs a plan gets its plan made, which waits for approval;
    one only a person can retest is listed as theirs to do.

    The engine's part sends requests to the target, and runs under the
    approval a scan runs under (app/scanning/retest_approval.py). A person's
    start is that approval where the policy lets one person ask and approve.
    A round an API token starts, or one started where the policy asks for a
    second person, is made and waits: a person (the second) takes it up
    (``/resume``), and nothing is sent before."""
    project = get_project_or_404(db, actor, project_id)
    by_token = api_tokens.request_token(request) is not None
    named = body.statuses or []
    if any(not triage.is_active(s) for s in named) and not body.finding_ids:
        # A closed finding is not looked at again by a round of states.
        raise HTTPException(
            http.HTTP_422_UNPROCESSABLE_CONTENT,
            "A round is of open findings: name states that are still open",
        )
    try:
        round_ = retests.start_round(
            db,
            project,
            actor,
            name=body.name,
            target_id=body.target_id,
            report_id=body.report_id,
            finding_ids=body.finding_ids,
            statuses=body.statuses,
            ip=client_ip(request),
            by_token=by_token,
        )
    except retests.Refused as e:
        raise _refused(e) from e
    decision = retest_approval.round_decide(db, round_, actor, by_token=by_token)
    if decision.starts:
        _approve_round(db, round_, actor, request, at="start")
        retests.launch_round(round_.id, get_sessionmaker(), actor.id)
    return retest_view.round_out(db, actor, round_)


def _approve_round(
    db: DbSession, round_: RetestRound, actor: User, request: Request, *, at: str
) -> None:
    """Put the approval of a round's engine part on record. Commits."""
    audit.record(
        db,
        actor=actor,
        action=retest_approval.ROUND_APPROVE_ACTION,
        entity_type="retest_round",
        entity_id=round_.id,
        project_id=round_.project_id,
        target_id=round_.target_id,
        ip=client_ip(request),
        details={
            "at": at,
            "impact_classes": retest_approval.round_classes(db, round_),
            "approved_by": str(actor.id),
            "requested_by": str(round_.started_by or actor.id),
        },
    )
    db.commit()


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
    return retest_view.round_rows(db, user, rounds)


@router.get("/retest-rounds/{round_id}", response_model=RetestRoundOut)
def get_retest_round(round_id: uuid.UUID, user: Reader, db: DbSession) -> RetestRoundOut:
    """One round, with what became of each finding: everything a report of
    the round needs."""
    return retest_view.round_out(db, user, _get_round(db, user, round_id))


@router.post("/retest-rounds/{round_id}/resume", response_model=RetestRoundOut)
def resume_retest_round(
    round_id: uuid.UUID, actor: Runner, db: DbSession, request: Request
) -> RetestRoundOut:
    """Take a round up again where the engine stopped before its end (the
    service restarted, the kill switch halted it, a scan of a target ran too
    long): what the engine had not got to is retested now.

    Of a round whose engine part has not been approved yet, this is the
    approval: a person's, and somebody else's than the one who started it
    where the approval policy asks for a second person."""
    round_ = _get_round(db, actor, round_id)
    if not retest_approval.round_approved(db, round_):
        decision = retest_approval.round_decide(
            db, round_, actor, by_token=api_tokens.request_token(request) is not None
        )
        if not decision.starts:
            raise HTTPException(
                http.HTTP_403_FORBIDDEN,
                f"This round waits for its approval: {decision.why}.",
            )
        if killswitch.is_halted():
            raise HTTPException(http.HTTP_409_CONFLICT, "Scanning is halted by the kill switch")
        _approve_round(db, round_, actor, request, at="resume")
    try:
        left = retests.resume_round(db, round_, get_sessionmaker(), actor)
    except retests.Refused as e:
        raise _refused(e) from e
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
    return retest_view.round_out(db, actor, round_)
