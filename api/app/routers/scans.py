import uuid
from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import ColumnElement, and_, func, select

from app import audit, entitlements, notify, request_log, request_log_views, target_identities
from app import flows as target_flows
from app.config import get_settings
from app.deps import DbSession, HumanOnly, client_ip, require
from app.design import rules as design_rules
from app.entitlements import Feature
from app.enums import (
    TERMINAL_SCAN_STATUSES,
    CatalogFunctionStatus,
    ScanProfile,
    ScanStatus,
    TargetAuthKind,
    TargetType,
    TestClass,
)
from app.gate import TargetNotActionable, assert_actionable
from app.models import CatalogFunction, Scan, Target, TargetFlow, User
from app.oast import tokens as oast_tokens
from app.rbac import Permission
from app.request_log import Scope
from app.request_log_views import FiltersDep, RequestLogOut, ScanFiltersDep
from app.scan_schemas import ScanCompareOut
from app.scanning import (
    api_properties,
    approval,
    code_wait,
    dispatch,
    engines,
    input_tests,
    killswitch,
    monitor,
    netscan,
    nuclei,
    plan_basis,
    profiles,
    render,
    runner,
    wordlists,
)
from app.scanning import changes as scan_changes
from app.scanning import inputs as inventory
from app.scanning import settings as scan_settings
from app.scanning.focus import focus_scope_endpoints
from app.scanning.planner import ScanPlan, build_plan
from app.schemas import (
    NextStepOut,
    ScanDecisionIn,
    ScanInputsOut,
    ScanLedgerOut,
    ScanNextStepsOut,
    ScanOut,
    ScanPageOut,
    ScanPlacesOut,
    ScanPlanIn,
    ScanPlanPreviewOut,
    ScanRequestOut,
    ScanRowOut,
    ScanSignInCodeIn,
    ScanStartIn,
)
from app.scoping import get_project_or_404, get_target_or_404, visible_projects
from app.serializers import scan_out, scan_row_out

router = APIRouter(tags=["scans"])

Reader = Annotated[User, Depends(require(Permission.TARGETS_READ))]
Runner = Annotated[User, Depends(require(Permission.SCANS_RUN))]


def _flow_plan(db: DbSession, target: Target, body: ScanStartIn) -> dict:
    """What a plan carries of the flow a scan was asked for; refuses a
    request that cannot be one."""
    flow = db.get(TargetFlow, body.flow_id)
    if flow is None or flow.target_id != target.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "This target has no such flow")
    if not body.destructive:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "Walking or testing a flow does what the flow does: it needs the destructive "
            "authorization — the scan's own and the project's",
        )
    if body.flow_mode == "learn":
        if not render.available():
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                "A flow is walked by the scan's browser, and none is installed on this scanner",
            )
        return target_flows.learn_plan(flow)
    if body.flow_mode != "test":
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, "Say what to do with the flow: learn or test"
        )
    if flow.status != target_flows.APPROVED:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "This flow is not approved for testing: it is learned by a scan that walks it, "
            "then reviewed and approved by a person",
        )
    try:
        return target_flows.test_plan(flow)
    except ValueError as e:
        raise HTTPException(status.HTTP_409_CONFLICT, str(e)) from e


def _admit(db: DbSession, actor: User, target_id: uuid.UUID, body: ScanStartIn) -> Target:
    """What a plan and its preview check before anything else: the kill
    switch, the license for what is asked, the target (scope-checked) and a
    request that cannot be one."""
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

    if body.zap_active and not (body.use_zap and body.destructive):
        # Asked for by name, an attack is not quietly turned into a reading.
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "ZAP's active scan sends attack requests: it needs ZAP in the plan and the "
            "destructive authorization — the scan's own and the project's",
        )
    return target


def _gate_refusal(e: TargetNotActionable) -> HTTPException:
    return HTTPException(
        status.HTTP_409_CONFLICT,
        {"message": "Target is not actionable; scan refused", "reasons": e.reasons},
    )


def _crawls(body: ScanStartIn) -> bool:
    """Whether the plan crawls: what the request says, and where it says
    nothing, what its profile does by itself — a Full scan crawls, so that a
    scan started with nothing chosen covers the application and not its
    first page alone."""
    if body.crawl is not None:
        return body.crawl
    return get_settings().scan_full_crawls and profiles.get(body.profile).crawls == "default"


def _renders(body: ScanStartIn) -> bool:
    """Whether the crawl's pages are drawn in a browser too: as asked. Left
    unsaid, a scan that crawls because its profile does also renders (the
    planner drops it where no browser is installed); one a person asked to
    crawl, saying nothing of a browser, crawls without one, as it always has."""
    if body.render is not None:
        return body.render
    return body.crawl is None and _crawls(body)


@router.post(
    "/targets/{target_id}/scans", response_model=ScanOut, status_code=status.HTTP_201_CREATED
)
def plan_scan(
    target_id: uuid.UUID, body: ScanPlanIn, actor: Runner, db: DbSession, request: Request
) -> ScanOut:
    """Step 1: build a plan. It AWAITS HUMAN APPROVAL before anything runs."""
    target = _admit(db, actor, target_id, body)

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
        raise _gate_refusal(e) from e

    plan = _build(db, target, body)
    # An earlier scan's input tests, or a flow: that and nothing else (_build).
    again = body.input_tests_from is not None or body.flow_id is not None
    document = plan_basis.stamp(plan.as_dict(), db, target)
    # What the person asking says to whoever approves it, kept with the plan.
    note = body.note.strip()
    if note:
        document["request_note"] = note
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
        plan=document,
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
            **({"note": note} if note else {}),
        },
    )
    notify.scan_awaiting_approval(db, scan)  # notification: a plan is waiting
    db.commit()
    return scan_out(scan, viewer=actor)


@router.post("/targets/{target_id}/scans/preview", response_model=ScanPlanPreviewOut)
def preview_scan(
    target_id: uuid.UUID, body: ScanStartIn, actor: Runner, db: DbSession
) -> ScanPlanPreviewOut:
    """The plan a scan of this target with these settings would get now — what
    whoever approves it will read — made the way ``POST /targets/{id}/scans``
    makes it and refused where that would be, but not saved: nothing waits for
    approval and nobody is told until the plan is asked for. A target the gate
    refuses is answered with the gate's reasons, and no attempt is recorded."""
    target = _admit(db, actor, target_id, body)
    try:
        assert_actionable(target)
    except TargetNotActionable as e:
        raise _gate_refusal(e) from e
    plan = _build(db, target, body)
    return ScanPlanPreviewOut(plan=plan.as_dict(), destructive=body.destructive)


def _build(db: DbSession, target: Target, body: ScanStartIn) -> ScanPlan:
    """The plan a scan of ``target`` with these settings gets, once the gate
    has let it through: the project's grants checked, an earlier scan's input
    tests or a flow resolved, and a plan with nothing to run refused."""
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
    # (With the destructive authorization a range's services are also tried
    # with the built-in default credentials, and nothing else of a
    # destructive scan applies: app/scanning/netcreds.py.)
    if is_range and body.profile == ScanProfile.FOCUS:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "A network range is scanned for its hosts and their services only: it has no "
            "application for a Focus scan",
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
    # A flow of this target, walked or tested: that and nothing else.
    flow_plan: dict | None = None
    if body.flow_id is not None:
        flow_plan = _flow_plan(db, target, body)
    again = input_plan is not None or flow_plan is not None
    scoped = [] if flow_plan is not None else _scoped_endpoints(db, target, body)
    plan = build_plan(
        body.profile,
        body.intensity,
        target,
        scoped,
        destructive=body.destructive,
        wordlists=wordlists.load(db),
        design_rules=design_rules.for_run(db, target.id),
        use_nuclei=body.use_nuclei and not again,
        nuclei_available=nuclei.availability(db)["available"],
        settings=scan_settings.load(db),
        only_checks=[] if again else body.checks,
        rate_per_second=body.rate_per_second,
        crawl=_crawls(body) and not again,
        focus_only=body.focus_only,
        use_zap=body.use_zap and not again,
        zap_available=engines.zap_available(),
        zap_active=body.zap_active and not again,
        port_scan=body.port_scan and not again,
        ports=netscan.parse_ports(body.ports),
        oob_available=bool(oast_tokens.public_url()),
        render=_renders(body) and not again,
        render_available=render.available(),
        input_test_plan=input_plan,
        # The destructive authorization of a run of input tests is for their
        # POST forms, and a flow's for the flow: neither attacks anything else.
        attack_classes=not again,
        # The target's further accounts: who the checks that ask as an
        # account ask as.
        accounts=target_identities.all_for(db, target.id),
        # What an earlier scan noted of the objects of the approved functions.
        unoffered=api_properties.noted_for(db, target.id) if scoped else None,
        flow=flow_plan,
    )
    if input_plan is not None and TestClass.INPUT_VALIDATION not in plan.test_classes:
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
    return plan


def _scoped_endpoints(db: DbSession, target, body: ScanStartIn) -> list[dict]:
    """Resolve approved spec-function endpoints for a Focus scan (Phase 4).

    A Focus scan is a scan of functions: one that names none a scan may use
    is refused, and says which of the ids it was given are not approved
    functions of this target. It used to be planned all the same — as a scan
    of the base address that called itself a Focus scan."""
    scoped = focus_scope_endpoints(db, target, body.function_ids) if body.function_ids else []
    if body.profile != ScanProfile.FOCUS:
        return scoped
    if not body.function_ids:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "A Focus scan is of approved functions: choose at least one from the target's "
            "Function Catalog",
        )
    usable = {
        str(fid)
        for fid in db.scalars(
            select(CatalogFunction.id).where(
                CatalogFunction.id.in_(body.function_ids),
                CatalogFunction.target_id == target.id,
                CatalogFunction.status == CatalogFunctionStatus.APPROVED,
            )
        )
    }
    dropped = [str(fid) for fid in body.function_ids if str(fid) not in usable]
    if not scoped:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            {
                "message": "None of the functions named is an approved function of this "
                "target: nothing would be tested",
                "not_usable": dropped[:50],
            },
        )
    return scoped


def _get_scan(db: DbSession, user: User, scan_id: uuid.UUID) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
    get_target_or_404(db, user, scan.target_id)  # scope check
    return scan


_lock_for_decision = approval.lock_for_decision


@router.get("/scans/{scan_id}/requests", response_model=list[ScanRequestOut])
def list_scan_requests(
    scan_id: uuid.UUID,
    user: Reader,
    db: DbSession,
    filters: ScanFiltersDep,
    after: int = Query(default=0, ge=0),
    limit: int = Query(default=500, ge=1, le=2000),
) -> list[ScanRequestOut]:
    """The scan's request log in send order. Poll with ``after`` = the last seq
    seen to follow a running scan. The filters of the request log
    (``check``, ``method``, ``band``, ``allowed``, ``path``) narrow it; the
    counts, and the same across scans, are on ``/targets/{id}/requests``.

    Each address is masked as it is read (app/request_log.py)."""
    scan = _get_scan(db, user, scan_id)
    rows: list[request_log.Row] = []
    cursor = f"{scan.id}.{after}"
    # The query's own page is smaller than this route's has always been.
    while len(rows) < limit:
        page = request_log.query(
            db,
            Scope.scan(scan.id),
            filters.as_filters(),
            cursor,
            min(limit - len(rows), request_log.MAX_LIMIT),
            newest_first=False,
            counts=False,
        )
        rows.extend(page.rows)
        if page.next_cursor is None:
            break
        cursor = page.next_cursor
    return [
        ScanRequestOut(
            seq=r.seq,
            check=r.check,
            method=r.method,
            url=r.url,
            allowed=r.allowed,
            status=r.status,
            reasons=list(r.raw_reasons),
            elapsed_ms=r.elapsed_ms,
            created_at=r.created_at,
        )
        for r in rows
    ]


RequestCursor = Annotated[str | None, Query(max_length=80)]
RequestLimit = Annotated[int, Query(ge=1, le=request_log.MAX_LIMIT)]
RequestOrder = Annotated[Literal["newest", "oldest"], Query()]


@router.get("/targets/{target_id}/requests", response_model=RequestLogOut)
def list_target_requests(
    target_id: uuid.UUID,
    user: Reader,
    db: DbSession,
    filters: FiltersDep,
    cursor: RequestCursor = None,
    limit: RequestLimit = request_log.DEFAULT_LIMIT,
    order: RequestOrder = "newest",
    counts: bool = True,
) -> RequestLogOut:
    """Every request the scans of this target sent, and every one that was
    refused: filtered, counted, a page at a time (app/request_log.py). Newest
    scan first, and within a scan the newest request; ``order=oldest`` turns
    it round. ``cursor`` is the ``next_cursor`` of the page before;
    ``counts=false`` leaves the counting out of a further page."""
    target = get_target_or_404(db, user, target_id)
    return request_log_views.answer(
        db,
        user,
        Scope.target(target.id),
        filters,
        cursor=cursor,
        limit=limit,
        newest_first=order == "newest",
        counts=counts,
    )


@router.get("/targets/{target_id}/requests.csv")
def export_target_requests(
    target_id: uuid.UUID, user: Reader, db: DbSession, request: Request, filters: FiltersDep
) -> Response:
    """The same filtered list as a CSV file, in the order it was sent: for
    the client who asks what was sent to their system. It holds the first
    ``X-Row-Cap`` rows; ``X-Total-Count`` says how many there are."""
    target = get_target_or_404(db, user, target_id)
    return request_log_views.export(db, user, request, Scope.target(target.id), filters, target)


@router.post("/scans/{scan_id}/approve", response_model=ScanOut, dependencies=[HumanOnly])
def approve_scan(
    scan_id: uuid.UUID, body: ScanDecisionIn, actor: Runner, db: DbSession, request: Request
) -> ScanOut:
    """Step 2: a human approves. Execution then starts in the background."""
    scan = _get_scan(db, actor, scan_id)
    try:
        approval.approve(db, scan, actor, note=body.note, ip=client_ip(request))
    except approval.Refused as e:
        raise HTTPException(e.status_code, e.detail) from e
    return scan_out(scan, viewer=actor)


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
    if (scan.plan or {}).get("retest_of"):
        # The retest of a finding, not run: said on the finding now.
        from app.scanning import retest_plans

        db.flush()
        retest_plans.settle(db, scan)
    db.commit()
    return scan_out(scan, viewer=actor)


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
    return scan_out(scan, viewer=actor)


@router.post(
    "/scans/{scan_id}/sign-in-code",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[HumanOnly],
)
def enter_sign_in_code(
    scan_id: uuid.UUID, body: ScanSignInCodeIn, actor: Runner, db: DbSession, request: Request
) -> Response:
    """Type the code a running scan waits for at its sign-in (one sent to a
    person by SMS or e-mail). A person's to do, with the right to run scans:
    never an API token's. Only for a scan that says it is waiting.

    The code goes to the run and nowhere else. It is handed over in memory
    where this process runs the scan; for a scan a worker runs it is left,
    encrypted, for that worker's next poll, which deletes it as it reads it
    (app/scanning/code_wait.py). The audit entry says that a code was
    entered, by whom and for which account — not the code."""
    scan = _get_scan(db, actor, scan_id)
    if scan.status != ScanStatus.RUNNING:
        raise HTTPException(status.HTTP_409_CONFLICT, "This scan is not running")
    live = runner.progress(scan.id) or runner.stored_progress(db, scan.id)
    if not code_wait.is_waiting(live):
        raise HTTPException(status.HTTP_409_CONFLICT, "This scan is not waiting for a code")
    # As people type them: "123 456", "123-456".
    code = "".join(c for c in body.code if not c.isspace() and c != "-")
    if not code_wait.valid(code):
        # (Said without repeating what was typed.)
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, "A code is 4 to 12 letters and digits"
        )
    in_this_process = code_wait.offer(scan.id, code)
    if not in_this_process:
        code_wait.leave(db, scan.id, code)
    audit.record(
        db,
        actor=actor,
        action="scan.sign_in_code",
        entity_type="scan",
        entity_id=scan.id,
        project_id=scan.project_id,
        target_id=scan.target_id,
        ip=client_ip(request),
        details={"account": str((live or {}).get("waiting_as") or "")[:80]},
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ── Lists ────────────────────────────────────────────────────────────────────
#
# Newest first, one page at a time. The body stays a plain list (so callers
# written before paging keep working) and the total is in X-Total-Count.

PageLimit = Annotated[int, Query(ge=1, le=1000)]
PageOffset = Annotated[int, Query(ge=0)]


def _scan_page(db: DbSession, response: Response, where, limit: int, offset: int, *, viewer: User):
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
    out = [scan_row_out(s, positions, viewer=viewer) for s in rows]
    asked = {s.requested_by for s in rows if s.requested_by}
    if asked:
        names = dict(db.execute(select(User.id, User.name).where(User.id.in_(asked))).all())
        for row in out:
            row.requested_by_name = names.get(row.requested_by) or ""
    # Who decided each plan, by name: whoever approved it, or rejected it.
    deciders = {s.approved_by or s.decided_by for s in rows} - {None}
    if deciders:
        decided = dict(db.execute(select(User.id, User.name).where(User.id.in_(deciders))).all())
        for scan, row in zip(rows, out, strict=True):
            row.decided_by = scan.approved_by or scan.decided_by
            row.decided_by_name = (decided.get(row.decided_by) or "") if row.decided_by else ""
    # A pentest's rounds are listed as one run: what they found between them.
    pentest_ids = {s.pentest_id for s in rows if s.pentest_id is not None}
    if pentest_ids:
        found: dict[uuid.UUID | None, set[str]] = {}
        for pid, ids in db.execute(
            select(Scan.pentest_id, Scan.finding_ids).where(Scan.pentest_id.in_(pentest_ids))
        ):
            found.setdefault(pid, set()).update(str(i) for i in ids or ())
        for row in out:
            if row.pentest_id is not None:
                row.pentest_findings = len(found.get(row.pentest_id, ()))
    return out


@router.get("/scans", response_model=list[ScanRowOut])
def list_all_scans(
    user: Reader,
    db: DbSession,
    response: Response,
    limit: PageLimit = 200,
    offset: PageOffset = 0,
    kind: Literal["scan", "pentest"] | None = None,
    scan_status: Annotated[list[ScanStatus] | None, Query(alias="status")] = None,
) -> list[ScanRowOut]:
    """Dashboard: scans across visible projects, newest first.

    ``kind`` keeps the scans that stand alone ("scan") or the rounds of
    pentests ("pentest"), so each has a list and a total of its own;
    ``status``, which may be given more than once, keeps those statuses
    (the runs under way, say). The total counts what is kept."""
    from app.models import Project

    eng_ids = select(visible_projects(select(Project.id), user).subquery().c.id)
    where: ColumnElement[bool] = Scan.project_id.in_(eng_ids)
    if kind == "scan":
        where = and_(where, Scan.pentest_id.is_(None))
    elif kind == "pentest":
        where = and_(where, Scan.pentest_id.is_not(None))
    if scan_status:
        where = and_(where, Scan.status.in_(scan_status))
    return _scan_page(db, response, where, limit, offset, viewer=user)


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
    return _scan_page(db, response, Scan.target_id == target_id, limit, offset, viewer=user)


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
    return _scan_page(db, response, Scan.project_id == project_id, limit, offset, viewer=user)


@router.get("/scans/{scan_id}", response_model=ScanPageOut)
def get_scan(scan_id: uuid.UUID, user: Reader, db: DbSession) -> ScanPageOut:
    """One scan, as its page shows it: its target, project and the people who
    asked for it and decided on it, by name."""
    scan = _get_scan(db, user, scan_id)
    target = scan.target
    project = target.project
    people = [p for p in (scan.requested_by, scan.approved_by, scan.decided_by) if p]
    names = {
        uid: name for uid, name in db.execute(select(User.id, User.name).where(User.id.in_(people)))
    }

    def name(user_id: uuid.UUID | None) -> str:
        return names.get(user_id, "") if user_id is not None else ""

    return ScanPageOut(
        **scan_out(scan, viewer=user).model_dump(),
        target_hostname=target.hostname,
        requested_by_name=name(scan.requested_by),
        target_label=target.label,
        target_base_url=target.base_url,
        project_name=project.name,
        organization_name=project.organization.name,
        approved_by_name=name(scan.approved_by),
        decided_by=scan.approved_by or scan.decided_by,
        decided_by_name=name(scan.approved_by or scan.decided_by),
    )


@router.get("/scans/{scan_id}/places", response_model=ScanPlacesOut)
def get_scan_places(scan_id: uuid.UUID, user: Reader, db: DbSession) -> ScanPlacesOut:
    """Every place of the target a value can be put in, as this scan knew
    them: where each is, how it was learned and what kind of value was seen
    there. No value is kept. Empty for a scan made before places were stored."""
    scan = _get_scan(db, user, scan_id)  # scope-checked
    held = scan.places if isinstance(scan.places, dict) else {}
    found = held.get("places")
    by_kind = held.get("by_kind")
    return ScanPlacesOut(
        places=[p for p in found if isinstance(p, dict)] if isinstance(found, list) else [],
        by_kind=by_kind if isinstance(by_kind, dict) else {},
        left_out=int(held.get("left_out") or 0),
    )


@router.get("/scans/{scan_id}/ledger", response_model=ScanLedgerOut)
def get_scan_ledger(scan_id: uuid.UUID, user: Reader, db: DbSession) -> ScanLedgerOut:
    """What became of every place this scan knew: how many a test got
    through at, how each family of tests ended place by place, and the places
    that were not tested, each with why — beyond a bound, under an excluded
    path, keys the scan did not hold, a run that ended first. Empty for a
    scan that knew no place, and for one made before the ledger."""
    scan = _get_scan(db, user, scan_id)  # scope-checked
    held = scan.ledger if isinstance(scan.ledger, dict) else {}
    families = held.get("families")
    why_not = held.get("why_not")
    gaps = held.get("gaps")
    return ScanLedgerOut(
        places=int(held.get("places") or 0),
        tested=int(held.get("tested") or 0),
        not_tested=int(held.get("not_tested") or 0),
        families=families if isinstance(families, dict) else {},
        why_not=why_not if isinstance(why_not, dict) else {},
        gaps=[g for g in gaps if isinstance(g, dict)] if isinstance(gaps, list) else [],
        gaps_left_out=int(held.get("gaps_left_out") or 0),
    )


@router.get("/scans/{scan_id}/next-steps", response_model=ScanNextStepsOut)
def get_scan_next_steps(scan_id: uuid.UUID, user: Reader, db: DbSession) -> ScanNextStepsOut:
    """What this scan's facts made due and the scan did not take: each with
    what it would need — both keys, a check that was not in the plan, a
    second account. What the next round of a pentest is offered."""
    scan = _get_scan(db, user, scan_id)  # scope-checked
    held = scan.next_steps if isinstance(scan.next_steps, list) else []
    return ScanNextStepsOut(steps=[NextStepOut(**s) for s in held if isinstance(s, dict)])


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
    # Forms a page's script sends are tested where the project authorizes
    # state-changing tests and the scanner has a browser.
    scripted = input_tests.scripted(scan.target)
    # …and rules only a page's script knows, where there is a browser to ask.
    tests = input_tests.testable(entries, signed_in, scripted, input_tests.asking())
    left = input_tests.forms_left_alone(entries, scripted)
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
    return ScanCompareOut(
        a=scan_row_out(a, viewer=user),
        b=scan_row_out(b, viewer=user),
        **scan_changes.compare(db, a, b),
    )


# Unused import guard for terminal statuses (referenced by the dashboard UI).
_ = TERMINAL_SCAN_STATUSES
