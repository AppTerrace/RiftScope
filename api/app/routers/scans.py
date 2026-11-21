import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import func, select

from app import audit, entitlements, notify
from app.config import get_settings
from app.db import get_sessionmaker
from app.deps import DbSession, HumanOnly, client_ip, require
from app.entitlements import Feature
from app.enums import (
    TERMINAL_SCAN_STATUSES,
    ScanProfile,
    ScanStatus,
    TargetAuthKind,
    TargetType,
    TestClass,
)
from app.gate import TargetNotActionable, assert_actionable
from app.models import Scan, ScanRequest, User
from app.oast import tokens as oast_tokens
from app.rbac import Permission
from app.scan_schemas import ScanCompareOut
from app.scanning import changes as scan_changes
from app.scanning import (
    dispatch,
    engines,
    input_tests,
    killswitch,
    monitor,
    netscan,
    nuclei,
    plan_basis,
    render,
    runner,
    wordlists,
)
from app.scanning import inputs as inventory
from app.scanning import settings as scan_settings
from app.scanning.focus import focus_scope_endpoints
from app.scanning.planner import build_plan
from app.scanning.runner import launch_background
from app.schemas import (
    ScanDecisionIn,
    ScanInputsOut,
    ScanOut,
    ScanRequestOut,
    ScanRowOut,
    ScanStartIn,
)
from app.scoping import get_project_or_404, get_target_or_404, visible_projects
from app.serializers import scan_out, scan_row_out

router = APIRouter(tags=["scans"])

Reader = Annotated[User, Depends(require(Permission.TARGETS_READ))]
Runner = Annotated[User, Depends(require(Permission.SCANS_RUN))]


@router.post(
    "/targets/{target_id}/scans", response_model=ScanOut, status_code=status.HTTP_201_CREATED
)
def plan_scan(
    target_id: uuid.UUID, body: ScanStartIn, actor: Runner, db: DbSession, request: Request
) -> ScanOut:
    """Step 1: build a plan. It AWAITS HUMAN APPROVAL before anything runs."""
    if killswitch.is_halted():
        raise HTTPException(status.HTTP_409_CONFLICT, "Scanning is halted by the kill switch")
    # The license: what this request asks for, before anything is recorded.
    ent = entitlements.current(db)
    entitlements.assert_feature(ent, Feature.SCAN)
    if body.profile == ScanProfile.FOCUS:
        entitlements.assert_feature(ent, Feature.FOCUS)
    target = get_target_or_404(db, actor, target_id)
    entitlements.assert_feature(
        ent,
        *entitlements.plan_features(
            body.profile,
            [c for c, asked in (("nuclei", body.use_nuclei), ("zap", body.use_zap)) if asked],
            body.destructive,
            target,
        ),
    )

    # The hard gate: refuse to even plan a scan on an unauthorized target.
    try:
        assert_actionable(target)
    except TargetNotActionable as e:
        scan = Scan(
            project_id=target.project_id,
            target_id=target.id,
            requested_by=actor.id,
            status=ScanStatus.BLOCKED,
            profile=body.profile,
            intensity=body.intensity,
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
            project_id=target.project_id,
            target_id=target.id,
            ip=client_ip(request),
            details={"reasons": e.reasons},
        )
        db.commit()
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            {"message": "Target is not actionable; scan refused", "reasons": e.reasons},
        ) from e

    # Second-key check: a destructive scan requires the project to carry the
    # destructive grant (itself RoE-gated and manager-only). Without it, refuse.
    if body.destructive and not target.project.allow_destructive:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Destructive testing is not authorized for this project; grant it on the "
            "project (after the RoE authorizes destructive testing) before requesting it",
        )

    # And for a port scan: the project's Rules of Engagement must authorize
    # one. A target that is a network range is nothing but a port scan.
    is_range = target.type == TargetType.NETWORK_RANGE
    if (body.port_scan or is_range) and not target.project.allow_port_scan:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "A port scan is not authorized for this project; switch it on in the project "
            "(when the Rules of Engagement authorize scanning the hosts' ports) first",
        )
    if is_range and (body.destructive or body.profile == ScanProfile.FOCUS):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "A network range is scanned for its hosts and their services only: it has no "
            "application for a Focus or a destructive scan",
        )

    # The input tests of an earlier scan, run again: those and nothing else.
    input_plan: dict | None = None
    if body.input_tests_from is not None:
        earlier = db.get(Scan, body.input_tests_from)
        input_plan = (earlier.plan or {}).get("input_tests") if earlier is not None else None
        if earlier is None or earlier.target_id != target.id or not input_plan:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "That scan of this target carries no input tests to run again",
            )
    again = input_plan is not None
    scoped = _scoped_endpoints(db, target, body)
    plan = build_plan(
        body.profile,
        body.intensity,
        target,
        scoped,
        destructive=body.destructive,
        wordlists=wordlists.load(db),
        use_nuclei=body.use_nuclei and not again,
        nuclei_available=nuclei.availability(db)["available"],
        settings=scan_settings.load(db),
        only_checks=[] if again else body.checks,
        rate_per_second=body.rate_per_second,
        crawl=body.crawl and not again,
        use_zap=body.use_zap and not again,
        zap_available=engines.zap_available(),
        port_scan=body.port_scan and not again,
        ports=netscan.parse_ports(body.ports),
        oob_available=bool(oast_tokens.public_url()),
        render=body.render and not again,
        render_available=render.available(),
        input_test_plan=input_plan,
        # The destructive authorization of a run of input tests is for their
        # POST forms: it attacks nothing else.
        attack_classes=not again,
    )
    if again and TestClass.INPUT_VALIDATION not in plan.test_classes:
        left = "; ".join(
            dict.fromkeys(str(x.get("reason", "")) for x in plan.input_tests.get("left_out") or [])
        )
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "The input tests of that scan cannot run in this plan"
            + (f": {left}" if left else ": input validation is switched off"),
        )
    if not plan.test_classes and not plan.destructive_classes:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "This plan has nothing to run: every selected check is switched off in "
            "Scan configuration (or none was selected)",
        )
    scan = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=actor.id,
        status=ScanStatus.AWAITING_APPROVAL,
        profile=body.profile,
        intensity=body.intensity,
        severity_floor=plan.severity_floor,
        test_classes=[t.value for t in plan.test_classes],
        destructive=body.destructive,
        # With the fingerprint of what the plan does not freeze (the probe
        # lists, the target's settings and credentials, ...): asked again at
        # approval and at start.
        plan=plan_basis.stamp(plan.as_dict(), db, target),
    )
    db.add(scan)
    db.flush()
    audit.record(
        db,
        actor=actor,
        action="scan.plan",
        entity_type="scan",
        entity_id=scan.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=client_ip(request),
        details={
            "profile": body.profile.value,
            "intensity": body.intensity.value,
            "estimated_requests": plan.estimated_requests,
            "destructive": body.destructive,
            "checks": [t.value for t in plan.test_classes],
            "rate_per_second": plan.rate_per_second,
            "crawl": plan.crawl,
            **({"crawl_render": True} if plan.crawl_render else {}),
            **({"input_tests_from": str(body.input_tests_from)} if again else {}),
        },
    )
    notify.scan_awaiting_approval(db, scan)  # notification: a plan is waiting
    db.commit()
    return scan_out(scan)


def _scoped_endpoints(db: DbSession, target, body: ScanStartIn) -> list[dict]:
    """Resolve approved spec-function endpoints for a Focus scan (Phase 4)."""
    if not body.function_ids:
        return []
    return focus_scope_endpoints(db, target, body.function_ids)


def _get_scan(db: DbSession, user: User, scan_id: uuid.UUID) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
    get_target_or_404(db, user, scan.target_id)  # scope check
    return scan


def _lock_for_decision(db: DbSession, scan: Scan) -> None:
    """Two decisions on one plan that arrive together are taken one after the
    other: the second waits here, then finds the plan already decided. Without
    the lock both read "awaiting approval", and the later write could put
    "approved" (or "rejected") over a scan the dispatcher had already started."""
    db.execute(select(Scan.id).where(Scan.id == scan.id).with_for_update())
    db.refresh(scan)


@router.get("/scans/{scan_id}/requests", response_model=list[ScanRequestOut])
def list_scan_requests(
    scan_id: uuid.UUID,
    user: Reader,
    db: DbSession,
    after: int = Query(default=0, ge=0),
    limit: int = Query(default=500, ge=1, le=2000),
) -> list[ScanRequestOut]:
    """The scan's request log in send order. Poll with ``after`` = the last seq
    seen to follow a running scan."""
    scan = _get_scan(db, user, scan_id)
    rows = db.scalars(
        select(ScanRequest)
        .where(ScanRequest.scan_id == scan.id, ScanRequest.seq > after)
        .order_by(ScanRequest.seq)
        .limit(limit)
    )
    return [ScanRequestOut.model_validate(r) for r in rows]


@router.post("/scans/{scan_id}/approve", response_model=ScanOut, dependencies=[HumanOnly])
def approve_scan(
    scan_id: uuid.UUID, body: ScanDecisionIn, actor: Runner, db: DbSession, request: Request
) -> ScanOut:
    """Step 2: a human approves. Execution then starts in the background."""
    if killswitch.is_halted():
        raise HTTPException(status.HTTP_409_CONFLICT, "Scanning is halted by the kill switch")
    scan = _get_scan(db, actor, scan_id)
    _lock_for_decision(db, scan)
    if scan.status != ScanStatus.AWAITING_APPROVAL:
        raise HTTPException(status.HTTP_409_CONFLICT, "This scan is not awaiting approval")
    # Re-check the gate at approval time — the window may have closed since planning.
    try:
        assert_actionable(scan.target)
    except TargetNotActionable as e:
        scan.status = ScanStatus.BLOCKED
        scan.blocked_reasons = e.reasons
        scan.finished_at = datetime.now(UTC)
        audit.record(
            db,
            actor=actor,
            action="scan.blocked",
            entity_type="scan",
            entity_id=scan.id,
            project_id=scan.project_id,
            target_id=scan.target_id,
            ip=client_ip(request),
            details={"reasons": e.reasons, "at": "approval"},
        )
        db.commit()
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            {"message": "Target is no longer actionable", "reasons": e.reasons},
        ) from e
    # Is it still the plan on the screen? What a plan does not freeze — the
    # probe lists, the target's settings and credentials, the functions a Focus
    # plan is scoped to — may have changed since it was made. Then nobody has
    # seen what would run: the plan is made again, not approved.
    stale, changed = plan_basis.refusal(db, scan)
    if stale:
        scan.status = ScanStatus.BLOCKED
        scan.blocked_reasons = stale
        scan.finished_at = datetime.now(UTC)
        audit.record(
            db,
            actor=actor,
            action="scan.blocked",
            entity_type="scan",
            entity_id=scan.id,
            project_id=scan.project_id,
            target_id=scan.target_id,
            ip=client_ip(request),
            details={"reasons": stale, "at": "approval", **changed},
        )
        db.commit()
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            {"message": "This plan no longer says what would run", "reasons": stale},
        )
    # Re-check the license at approval: it may have expired or changed since planning.
    entitlements.assert_feature(entitlements.current(db), *entitlements.scan_features(scan))
    # Re-check the destructive grant at approval: it may have been revoked since
    # planning. A revoked grant turns an approved destructive scan into a no-op at
    # run time anyway (the two-key check in the runner), but refuse it up front.
    if scan.destructive and not scan.target.project.allow_destructive:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Destructive testing is no longer authorized for this project",
        )
    # Four eyes, when the approval policy asks for it: the person who planned a
    # scan cannot be the one who lets it run. Checked against the plan (what the
    # requester was told) and the current policy (it may have been tightened since).
    policy = scan_settings.load(db)
    if scan.requested_by == actor.id and (
        scan.plan.get("second_approver_required")
        or policy.needs_second_approver(destructive=scan.destructive)
    ):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "The approval policy requires a second person: a plan cannot be approved "
            "by the user who requested it",
        )
    if plan_basis.KEY not in scan.plan:
        # A plan that carries no fingerprint (made before they were taken, or
        # by something that does not take one) gets it now: there is nothing
        # to compare the approval with, but what starts is then at least what
        # stood when it was approved.
        scan.plan = plan_basis.stamp(dict(scan.plan), db, scan.target)
    scan.status = ScanStatus.APPROVED
    scan.approved_by = actor.id
    scan.approved_at = datetime.now(UTC)
    scan.decision_note = body.note
    audit.record(
        db,
        actor=actor,
        action="scan.approve",
        entity_type="scan",
        entity_id=scan.id,
        project_id=scan.project_id,
        target_id=scan.target_id,
        ip=client_ip(request),
        details={"note": body.note},
    )
    db.commit()

    actor_id, ip = actor.id, client_ip(request)

    def _audit_done(scan_id: uuid.UUID) -> None:
        with get_sessionmaker()() as adb:
            done = adb.get(Scan, scan_id)
            if done is None:
                return
            a = adb.get(User, actor_id)
            audit.record(
                adb,
                actor=a,
                action="scan.executed",
                entity_type="scan",
                entity_id=done.id,
                project_id=done.project_id,
                target_id=done.target_id,
                ip=ip,
                details={
                    "status": done.status.value,
                    "findings_total": done.findings_total,
                    "findings_new": done.findings_new,
                    "findings_reopened": done.findings_reopened,
                    "findings_suppressed": scan_changes.suppressed_by_rule(done),
                    "partial_reason": done.partial_reason,
                    "requests_made": done.requests_made,
                    "requests_blocked": done.requests_blocked,
                    "error": done.error,
                },
            )
            adb.commit()

    # Hands the scan to the dispatcher: it starts now if a slot is free, and is
    # queued otherwise (or when a separate worker executes scans).
    launch_background(scan.id, get_sessionmaker(), on_done=_audit_done)
    db.refresh(scan)  # running already, or queued with its place in line
    return scan_out(scan)


@router.post("/scans/{scan_id}/reject", response_model=ScanOut, dependencies=[HumanOnly])
def reject_scan(
    scan_id: uuid.UUID, body: ScanDecisionIn, actor: Runner, db: DbSession, request: Request
) -> ScanOut:
    scan = _get_scan(db, actor, scan_id)
    _lock_for_decision(db, scan)
    if scan.status != ScanStatus.AWAITING_APPROVAL:
        raise HTTPException(status.HTTP_409_CONFLICT, "This scan is not awaiting approval")
    scan.status = ScanStatus.REJECTED
    scan.decided_by = actor.id
    scan.decision_note = body.note
    scan.finished_at = datetime.now(UTC)
    audit.record(
        db,
        actor=actor,
        action="scan.reject",
        entity_type="scan",
        entity_id=scan.id,
        project_id=scan.project_id,
        target_id=scan.target_id,
        ip=client_ip(request),
        details={"note": body.note},
    )
    db.commit()
    return scan_out(scan)


@router.post("/scans/{scan_id}/stop", response_model=ScanOut)
def stop_scan(scan_id: uuid.UUID, actor: Runner, db: DbSession, request: Request) -> ScanOut:
    """Stop one scan; other scans carry on (the kill switch is the control that
    halts everything). A running scan ends at its next request and keeps what
    it found. A queued scan is cancelled without ever running."""
    scan = _get_scan(db, actor, scan_id)
    # Lock the row so this cannot interleave with the dispatcher starting the
    # scan: it is either still waiting (cancel it here) or already claimed.
    db.execute(select(Scan.id).where(Scan.id == scan.id).with_for_update(key_share=True))
    db.refresh(scan)
    if scan.status not in dispatch.IN_FLIGHT:
        raise HTTPException(status.HTTP_409_CONFLICT, "This scan is not running")
    was_queued = scan.status in dispatch.WAITING
    signalled = False
    # Persisted, so whichever process runs the scan sees it (a separate worker
    # polls for it); the in-process signal below is the fast path.
    scan.stop_requested = True
    if was_queued:
        scan.status = ScanStatus.CANCELLED
        scan.error = "Stopped while queued; it never ran"
        scan.finished_at = datetime.now(UTC)
        dispatch.forget(scan.id)
    else:
        signalled = runner.request_stop(scan.id)
        ours = scan.claimed_by in (None, dispatch.EMBEDDED_OWNER)
        if not signalled and ours and not dispatch.is_external():
            # This process should be running it and is not (the service restarted
            # mid-run), so there is no run to signal: close the row out directly.
            # A scan claimed by a worker is left to that worker, which sees the flag.
            scan.status = ScanStatus.CANCELLED
            scan.error = "Stopped; the run was no longer active"
            scan.finished_at = datetime.now(UTC)
        elif not signalled and monitor.is_gone(
            db, scan.claimed_by, get_settings().scan_executor_timeout_seconds
        ):
            # Claimed by an executor that has stopped or gone silent: nobody is
            # left to see the flag, so "left to that worker" would mean for
            # ever. Close the row out here.
            scan.status = ScanStatus.CANCELLED
            scan.error = "Stopped; the executor that was running it is no longer there"
            scan.finished_at = datetime.now(UTC)
            runner.forget_progress(db, scan.id)
    audit.record(
        db,
        actor=actor,
        action="scan.stop",
        entity_type="scan",
        entity_id=scan.id,
        project_id=scan.project_id,
        target_id=scan.target_id,
        ip=client_ip(request),
        details={"was_active": signalled, "was_queued": was_queued},
    )
    db.commit()
    return scan_out(scan)


# ── Lists ────────────────────────────────────────────────────────────────────
#
# Newest first, one page at a time. The body stays a plain list (so callers
# written before paging keep working) and the total is in X-Total-Count.

PageLimit = Annotated[int, Query(ge=1, le=1000)]
PageOffset = Annotated[int, Query(ge=0)]


def _scan_page(db: DbSession, response: Response, where, limit: int, offset: int):
    total = db.scalar(select(func.count()).select_from(Scan).where(where)) or 0
    response.headers["X-Total-Count"] = str(total)
    rows = list(
        db.scalars(
            select(Scan)
            .where(where)
            .order_by(Scan.created_at.desc(), Scan.id.desc())
            .limit(limit)
            .offset(offset)
        )
    )
    # One lookup for the page, and only when something on it is waiting.
    positions = (
        dispatch.queue_positions(db) if any(s.status in dispatch.WAITING for s in rows) else {}
    )
    return [scan_row_out(s, positions) for s in rows]


@router.get("/scans", response_model=list[ScanRowOut])
def list_all_scans(
    user: Reader,
    db: DbSession,
    response: Response,
    limit: PageLimit = 200,
    offset: PageOffset = 0,
) -> list[ScanRowOut]:
    """Dashboard: scans across visible projects, newest first."""
    from app.models import Project

    eng_ids = select(visible_projects(select(Project.id), user).subquery().c.id)
    return _scan_page(db, response, Scan.project_id.in_(eng_ids), limit, offset)


@router.get("/targets/{target_id}/scans", response_model=list[ScanRowOut])
def list_target_scans(
    target_id: uuid.UUID,
    user: Reader,
    db: DbSession,
    response: Response,
    limit: PageLimit = 200,
    offset: PageOffset = 0,
) -> list[ScanRowOut]:
    get_target_or_404(db, user, target_id)
    return _scan_page(db, response, Scan.target_id == target_id, limit, offset)


@router.get("/projects/{project_id}/scans", response_model=list[ScanRowOut])
def list_project_scans(
    project_id: uuid.UUID,
    user: Reader,
    db: DbSession,
    response: Response,
    limit: PageLimit = 200,
    offset: PageOffset = 0,
) -> list[ScanRowOut]:
    get_project_or_404(db, user, project_id)
    return _scan_page(db, response, Scan.project_id == project_id, limit, offset)


@router.get("/scans/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: uuid.UUID, user: Reader, db: DbSession) -> ScanOut:
    return scan_out(_get_scan(db, user, scan_id))


@router.get("/scans/{scan_id}/inputs", response_model=ScanInputsOut)
def get_scan_inputs(scan_id: uuid.UUID, user: Reader, db: DbSession) -> ScanInputsOut:
    """The scan's input inventory: every control its crawl saw a visitor asked
    to fill in, the rules each page states, and how each is sent. Kept apart
    from the scan itself, which every list of scans carries. Empty for a scan
    that did not crawl."""
    scan = _get_scan(db, user, scan_id)  # scope-checked
    entries = inventory.stored(scan)
    # A password is not tested on a target the scan signs in to: it would be
    # set for the account the scan itself uses.
    signed_in = scan.target.auth_kind not in (None, TargetAuthKind.NONE)
    tests = input_tests.testable(entries, signed_in)
    left = input_tests.forms_left_alone(entries)
    return ScanInputsOut(
        inputs=[e.as_dict() for e in entries],
        truncated=inventory.truncated(scan),
        tests=tests,
        untested={
            e.key: why
            for e in entries
            if e.key not in tests and (why := input_tests.why_untested(e, left, signed_in))
        },
    )


@router.get("/scans/{a_id}/compare/{b_id}", response_model=ScanCompareOut)
def compare_scans(a_id: uuid.UUID, b_id: uuid.UUID, user: Reader, db: DbSession) -> ScanCompareOut:
    """Two scans of the same target side by side: the findings only A reported,
    only B, and both, each with its current severity and status."""
    a = _get_scan(db, user, a_id)  # both scope-checked
    b = _get_scan(db, user, b_id)
    if a.id == b.id:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Pick two different scans")
    if a.target_id != b.target_id:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, "Scans of different targets cannot be compared"
        )
    return ScanCompareOut(a=scan_row_out(a), b=scan_row_out(b), **scan_changes.compare(db, a, b))


# Unused import guard for terminal statuses (referenced by the dashboard UI).
_ = TERMINAL_SCAN_STATUSES
