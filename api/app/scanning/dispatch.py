"""The scan queue: what stands between "approved" and "running".

An approved scan does not start by itself. The dispatcher starts it when

  - fewer than ``max_concurrent_scans`` (Scan configuration) scans are running,
  - no other scan is running on the same target,
  - the kill switch is not engaged, and
  - the target still passes the gate (and, for a destructive scan, the project
    still carries the destructive grant) *at that moment*.

Until then the scan is ``queued``; the queue is served oldest approval first.
A queued scan whose gate has closed becomes ``blocked`` with the reasons, and
engaging the kill switch ends every waiting scan as ``killed`` — nothing starts
later without a fresh human approval.

The same code runs in two places, chosen by ``RS_SCAN_WORKER``:

  - ``embedded`` (default): the API process dispatches when a scan is approved
    and when one finishes, and runs scans in its own threads;
  - ``external``: the API only marks scans queued; ``python -m app.worker``
    claims and runs them.

Everything the executor needs is in the database, so the two processes never
share memory: the queue itself (claimed with ``FOR UPDATE SKIP LOCKED`` under
one advisory lock, so two executors cannot both take the last slot), per-scan
stop requests (``scans.stop_requested``) and the kill switch
(``system_state``). :class:`ExecutorLoop` polls the last two every few seconds
and mirrors them into the in-process flags the scan transport checks before
each request. The same poll carries a code a person typed for a scan that
waits for one at its sign-in to the run (``scan_code_offers``,
app/scanning/code_wait.py).

The executor also keeps itself checkable (app/scanning/monitor.py). On every
poll it writes a heartbeat; on a slower beat (:meth:`ExecutorLoop.watch`) it
closes out scans whose executor is gone — another worker's, or one of its own
whose thread ended without managing to say so. A poll that keeps failing
trips the runner's dead-man's switch: scans nobody can stop any more end
themselves. And a shutdown is a drain (:func:`drain`): running scans are asked
to end, keep what they found and are closed out before the process goes.

Lock order, to stay deadlock-free: row locks first, the audit log's advisory
lock last. Every function here writes its audit entries at the end.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session, object_session, sessionmaker

from app import audit, authorization, entitlements
from app.config import SIGNAL_GRACE_POLLS, get_settings
from app.enums import ScanStatus
from app.gate import TargetNotActionable, assert_actionable
from app.models import Scan, ScanRequest, User
from app.offline import standards_package
from app.scanning import changes as scan_changes
from app.scanning import code_wait, killswitch, monitor, plan_basis, retest, runner
from app.scanning import settings as scan_settings
from app.scanning import stages as stage

log = logging.getLogger("riftscope.dispatch")

# Approved by a human (or a standing approval) and not started yet.
WAITING = (ScanStatus.APPROVED, ScanStatus.QUEUED)
# Not finished: holds a place in the queue or a slot.
IN_FLIGHT = (*WAITING, ScanStatus.RUNNING)

EMBEDDED_OWNER = "api"
# How often an executor looks for scans that are "running" with nobody running
# them. Its own cadence: the schedule tick can be set to an hour.
WATCH_SECONDS = 30.0
# A loop that broke is started again after this long (or one poll, if longer).
RESTART_PAUSE_SECONDS = 1.0
WORKER_OWNER = "worker"

# Serialises dispatch passes across processes (transaction-scoped).
_DISPATCH_LOCK_KEY = 0x52534451  # "RSDQ"

# Oldest approval first; creation time breaks ties.
_QUEUE_ORDER = (Scan.approved_at.asc().nulls_last(), Scan.created_at.asc(), Scan.id.asc())

# Completion callbacks registered by the request that approved a scan in this
# process (it knows the client IP for the audit entry). A scan run by another
# process, or one that outlived a restart in the queue, has none and gets the
# default audit entry instead.
_ON_DONE: dict[uuid.UUID, Callable[[uuid.UUID], None]] = {}


# Called with (db, scan) after every scan this process executed has ended and
# its results are committed — whoever approved it and however it was started
# (API approval, queue, schedule, worker). The place for notifications.
def _notify_finished(db: Session, scan: Scan) -> None:
    """Tell the notification channels a run ended (and about any regressions it
    found). Registered here rather than in the approval route so scheduled and
    worker-run scans are announced too."""
    from app import notify

    notify.scan_finished(db, scan)


def _settle_retest(db: Session, scan: Scan) -> None:
    """Where the run was the retest of a finding (a plan a person approved,
    app/scanning/retest_plans.py): write what it came to on the finding."""
    if (scan.plan or {}).get("retest_of"):
        from app.scanning import retest_plans

        retest_plans.settle(db, scan)


def _note_appeared(db: Session, scan: Scan) -> None:
    """Set what the run saw against what the target's earlier scans saw, keep
    what is new with its summary and tell the channels
    (app/scanning/appeared.py). Here and not in the runner: the open ports
    are read from the request log, whose last rows are written after the
    runner returns."""
    from app.scanning import appeared

    appeared.note(db, scan)


FINISH_HOOKS: list[Callable[[Session, Scan], None]] = [
    _settle_retest,
    _note_appeared,
    _notify_finished,
]

SessionFactory = sessionmaker[Session]


def is_external() -> bool:
    """True when a separate worker process executes scans (not this API)."""
    return get_settings().scan_worker == "external"


def owner_id(*, worker: bool = False) -> str:
    """The name this process claims scans under."""
    configured = get_settings().scan_worker_id.strip()
    if worker:
        return configured or WORKER_OWNER
    return EMBEDDED_OWNER


def queue_positions(db: Session) -> dict[uuid.UUID, int]:
    """1-based place in line of every waiting scan."""
    ids = db.scalars(select(Scan.id).where(Scan.status.in_(WAITING)).order_by(*_QUEUE_ORDER))
    return {sid: i for i, sid in enumerate(ids, start=1)}


def forget(scan_id: uuid.UUID) -> None:
    """A waiting scan ended without running: drop its completion callback."""
    _ON_DONE.pop(scan_id, None)


def _record(db: Session, events: list[dict[str, Any]]) -> None:
    for e in events:
        audit.record(db, **e)
        if e["action"] in ("scan.killed", "scan.blocked", "scan.cancelled"):
            forget(e["entity_id"])


def _scan_event(scan: Scan, action: str, details: dict[str, Any], **kw: Any) -> dict[str, Any]:
    return {
        "action": action,
        "entity_type": "scan",
        "entity_id": scan.id,
        "project_id": scan.project_id,
        "target_id": scan.target_id,
        "details": details,
        **kw,
    }


def halt_waiting(db: Session, actor: User | None = None, ip: str = "") -> int:
    """The kill switch reaches the queue too: every scan waiting to start ends
    as ``killed``. Rows another transaction holds are skipped (never waited on);
    the dispatcher repeats this on every pass while the switch is engaged.
    The caller commits."""
    ids = list(
        db.scalars(
            select(Scan.id)
            .where(Scan.status.in_(WAITING))
            .order_by(*_QUEUE_ORDER)
            .with_for_update(skip_locked=True)
        )
    )
    if not ids:
        return 0
    now = datetime.now(UTC)
    events = []
    for scan in db.scalars(
        select(Scan).where(Scan.id.in_(ids)).execution_options(populate_existing=True)
    ):
        scan.status = ScanStatus.KILLED
        scan.error = "Halted by the kill switch before it started"
        scan.partial_reason = "halted by the kill switch"
        scan.finished_at = now
        events.append(_scan_event(scan, "scan.killed", {"while": "queued"}, actor=actor, ip=ip))
    db.flush()
    _record(db, events)
    return len(ids)


def mark_queued(db: Session, scan: Scan, reason: str) -> dict[str, Any] | None:
    """approved -> queued. Returns the audit event to record (None if it was
    already queued)."""
    if scan.status != ScanStatus.APPROVED:
        return None
    scan.status = ScanStatus.QUEUED
    return _scan_event(scan, "scan.queued", {"reason": reason})


def _claim(db: Session, owner: str) -> list[uuid.UUID]:
    """One dispatch pass in one transaction: start what can start, queue what
    must wait, block what the gate now refuses. Returns the ids set running —
    they are in ``runner._ACTIVE`` already, so a stop cannot fall in the gap
    before their thread starts."""
    db.execute(select(func.pg_advisory_xact_lock(_DISPATCH_LOCK_KEY)))
    if killswitch.engaged(db):
        halt_waiting(db)
        db.commit()
        return []

    # The license holds Scan configuration's concurrency to its own limit, and
    # decides at the moment traffic would begin whether each scan may run.
    ent = entitlements.current(db)
    limit = entitlements.concurrency_cap(ent, scan_settings.load(db).max_concurrent_scans)
    running = db.execute(
        select(Scan.id, Scan.target_id).where(Scan.status == ScanStatus.RUNNING)
    ).all()
    busy_targets = {target_id for _, target_id in running}
    # A retest this process is sending right now has its target too. (One in
    # another process is not seen from here; it refuses to start during a scan.)
    retesting = retest.targets_in_flight()
    slots = limit - len(running)

    ids = list(
        db.scalars(
            select(Scan.id)
            .where(Scan.status.in_(WAITING))
            .order_by(*_QUEUE_ORDER)
            .with_for_update(skip_locked=True)
        )
    )
    if not ids:
        db.commit()
        return []
    by_id = {
        s.id: s
        for s in db.scalars(
            select(Scan).where(Scan.id.in_(ids)).execution_options(populate_existing=True)
        )
    }
    now = datetime.now(UTC)
    max_wait = approval_max_age()
    # What the waiting plans were approved on, read once for the whole pass.
    basis = plan_basis.Basis(db)
    started: list[uuid.UUID] = []
    events: list[dict[str, Any]] = []
    try:
        for sid in ids:
            scan = by_id.get(sid)
            if scan is None or scan.status not in WAITING:
                continue
            if scan.stop_requested:
                # Normally the stop request cancels a waiting scan itself; this
                # catches one flagged without that (never start it).
                scan.status = ScanStatus.CANCELLED
                scan.error = "Stopped while queued; it never ran"
                scan.finished_at = now
                events.append(_scan_event(scan, "scan.cancelled", {"while": "queued"}))
                continue
            stale = _approval_too_old(scan, now, max_wait)
            if stale:
                # Wherever it stands in line: an approval is for about now, not
                # for whenever an executor next appears or a slot comes free.
                scan.status = ScanStatus.BLOCKED
                scan.blocked_reasons = [stale]
                scan.finished_at = now
                since = scan.approved_at or scan.created_at
                events.append(
                    _scan_event(
                        scan,
                        "scan.blocked",
                        {
                            "reasons": [stale],
                            "at": "start",
                            "approval_expired": True,
                            "waited_seconds": max(0, int((now - since).total_seconds())),
                        },
                    )
                )
                continue
            if slots <= 0:
                event = mark_queued(db, scan, f"{limit} scan(s) already running")
            elif scan.target_id in busy_targets:
                event = mark_queued(db, scan, "another scan is running on this target")
            elif scan.target_id in retesting:
                event = mark_queued(db, scan, "a retest is running on this target")
            else:
                event = None
                refusal = _start_refusal(scan, ent)
                details: dict[str, Any] = {}
                record = scan.target.project.authorization if not refusal else None
                if record is not None and not authorization.stored_document_intact(db, record):
                    # The signed document is hashed again before the first
                    # request: it must be the file the record was made with.
                    refusal = [authorization.TAMPERED]
                    details = {"authorization_id": str(record.id)}
                if not refusal:
                    # The gate and the license let it start. Is it still the
                    # plan that was approved?
                    refusal, details = plan_basis.refusal(db, scan, basis)
                if refusal:
                    scan.status = ScanStatus.BLOCKED
                    scan.blocked_reasons = refusal
                    scan.finished_at = now
                    events.append(
                        _scan_event(
                            scan, "scan.blocked", {"reasons": refusal, "at": "start", **details}
                        )
                    )
                    continue
                waited = scan.status == ScanStatus.QUEUED
                scan.status = ScanStatus.RUNNING
                scan.started_at = now
                scan.claimed_by = owner
                runner._ACTIVE.add(scan.id)
                started.append(scan.id)
                slots -= 1
                busy_targets.add(scan.target_id)
                if waited:
                    since = scan.approved_at or scan.created_at
                    events.append(
                        _scan_event(
                            scan,
                            "scan.start",
                            {
                                "from": "queue",
                                "runner": owner,
                                "waited_seconds": max(0, int((now - since).total_seconds())),
                            },
                        )
                    )
            if event is not None:
                events.append(event)
        db.flush()
        _record(db, events)
        db.commit()
    except Exception:
        for sid in started:
            runner._ACTIVE.discard(sid)
        raise
    return started


def approval_max_age() -> timedelta | None:
    """How long an approved scan may wait for its turn (None = as long as it takes)."""
    hours = get_settings().scan_approval_max_age_hours
    return timedelta(hours=hours) if hours > 0 else None


def _approval_too_old(scan: Scan, now: datetime, max_wait: timedelta | None) -> str:
    """Why this approval no longer lets the scan start ("" = it does). Someone
    approved traffic for about then: when the executor was away for a day, or
    the queue was that long, it is asked for again rather than sent at whatever
    hour the scan's turn happens to come."""
    if max_wait is None:
        return ""
    since = scan.approved_at or scan.created_at
    if since is None or now - since <= max_wait:
        return ""
    hours = max_wait.total_seconds() / 3600
    return (
        f"Approved too long ago: it was approved {since.astimezone(UTC):%Y-%m-%d %H:%M} UTC "
        f"and did not start within {hours:g} hour(s); plan and approve the scan again"
    )


NO_LONGER_DESTRUCTIVE = "Destructive testing is no longer authorized for this project"


def _start_refusal(scan: Scan, ent: entitlements.Entitlements | None = None) -> list[str]:
    """Why this approved scan may not start right now ([] = it may). The gate and
    the license are the authority at the moment traffic would begin, not at approval."""
    try:
        assert_actionable(scan.target)
    except TargetNotActionable as e:
        return list(e.reasons)
    if scan.destructive and not scan.target.project.allow_destructive:
        return [NO_LONGER_DESTRUCTIVE]
    if ent is None:
        db = object_session(scan)
        ent = entitlements.current(db) if db is not None else None
    if ent is not None:
        return entitlements.plan_refusal(ent, entitlements.scan_features(scan))
    return []


def _gate_refusal(scan: Scan) -> list[str]:
    """Why a scan that is already running may not go on ([] = it may): the
    gate, and — for a scan that sends state-changing requests — the project's
    destructive authorization, which is one of the two keys such a scan runs
    under. A key that is taken back is not one a run keeps: whoever withdraws
    it means the requests to stop, the ones under way included."""
    try:
        assert_actionable(scan.target)
    except TargetNotActionable as e:
        return list(e.reasons)
    if scan.destructive and not scan.target.project.allow_destructive:
        return [NO_LONGER_DESTRUCTIVE]
    return []


def enforce_gate(db: Session) -> list[uuid.UUID]:
    """Ask the gate again for every scan this process is running, and end the
    ones it now refuses: ownership revoked, the project closed, its window
    moved or run out, the destructive authorization of a scan that needs it
    withdrawn. The gate is the authority for as long as traffic is sent, not
    only at the moment it starts. Returns the scans it ended."""
    active = list(runner._ACTIVE)
    if not active:
        return []
    ended: list[uuid.UUID] = []
    for scan in db.scalars(
        select(Scan).where(Scan.id.in_(active)).execution_options(populate_existing=True)
    ):
        reasons = _gate_refusal(scan)
        if reasons and runner.withdraw(scan.id, reasons):
            ended.append(scan.id)
    return ended


def dispatch(sm: SessionFactory, owner: str) -> list[uuid.UUID]:
    """Start every waiting scan that can start now, each in its own thread."""
    if runner.shutting_down():
        return []  # this process is leaving: what waits is for the next one
    with sm() as db:
        started = _claim(db, owner)
    for scan_id in started:
        thread = threading.Thread(
            target=_run, args=(scan_id, sm, owner), daemon=True, name=f"scan-{scan_id}"
        )
        _THREADS.add(thread)
        thread.start()
    return started


# Scan threads of this process that have not returned yet.
_THREADS: set[threading.Thread] = set()
# Scans whose thread in this process has ended. Each should have left its row
# closed; one that could not (the database was away at that very moment) is
# closed out by the next watch pass, rather than at the next restart.
_ENDED_HERE: set[uuid.UUID] = set()


def wait_idle(timeout: float = 10.0) -> bool:
    """Block until every scan thread of this process has ended (including its
    audit entry and the dispatch that follows), or ``timeout`` passes. For an
    orderly shutdown and for tests; returns whether it went idle."""
    deadline = time.monotonic() + timeout
    while True:
        threads = [t for t in list(_THREADS) if t is not threading.current_thread()]
        if not threads:
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        threads[0].join(remaining)


def kick(sm: SessionFactory) -> None:
    """Something changed that may let a waiting scan start (an approval, a
    scheduled run, a freed slot). In external mode the worker's own loop picks
    it up; embedded, dispatch here and now."""
    if not is_external():
        dispatch(sm, EMBEDDED_OWNER)


def submit(
    scan_id: uuid.UUID, sm: SessionFactory, on_done: Callable[[uuid.UUID], None] | None = None
) -> None:
    """Hand an approved scan to the queue. Embedded, it starts at once when a
    slot is free; otherwise (or with an external worker) it is ``queued``."""
    if is_external():
        with sm() as db:
            # Under the row lock: the worker may be claiming this very scan, and
            # writing "queued" over its "running" would let it be claimed twice.
            scan = db.scalar(select(Scan).where(Scan.id == scan_id).with_for_update(of=Scan))
            if scan is not None:
                event = mark_queued(db, scan, "waiting for the scan worker")
                db.flush()
                if event is not None:
                    audit.record(db, **event)
            db.commit()
        return
    if on_done is not None:
        _ON_DONE[scan_id] = on_done
    dispatch(sm, EMBEDDED_OWNER)
    with sm() as db:
        scan = db.get(Scan, scan_id)
        # Blocked or killed at the door: it never runs, so nothing will call
        # on_done. (A scan that did start keeps it, however fast it finished.)
        if scan is None or (scan.status not in IN_FLIGHT and scan.started_at is None):
            _ON_DONE.pop(scan_id, None)


def _run(scan_id: uuid.UUID, sm: SessionFactory, owner: str) -> None:
    """Thread body: execute one claimed scan, then report and free the slot."""
    # The run's own account of its stages, picked up as soon as it has one:
    # the runner drops it when the run ends, however it ends, and a run that
    # ends in the handler below still owes the scan what it had got to.
    seen: dict[str, Any] = {}

    def note_stages() -> None:
        if "stages" not in seen and (stages := runner._STAGES.get(scan_id)) is not None:
            seen["stages"] = stages

    try:
        with sm() as db:
            scan = db.get(Scan, scan_id)
            if scan is None or scan.status != ScanStatus.RUNNING:
                return
            if scan.stop_requested:
                # Asked to stop between the claim and this thread's first line.
                runner._STOP_REQUESTED.add(scan_id)
            # The writer itself goes to the run, which has it write what it
            # holds as each stage ends; the live stages are kept as rows come.
            write, close = runner.live_request_writer(sm, before=note_stages)
            try:
                # Detached: the run holds no transaction, and no pooled
                # connection, while it is out on the network.
                runner.execute(db, scan, write, detach=True)
            finally:
                close()
            db.commit()
    except Exception:
        log.exception("scan %s crashed outside the engine", scan_id)
        _fail(scan_id, sm, "The scan stopped on an internal error", stages=seen.get("stages"))
    finally:
        runner._ACTIVE.discard(scan_id)
        runner._STOP_REQUESTED.discard(scan_id)
        runner._WITHDRAWN.pop(scan_id, None)
        runner._INTERRUPTED.pop(scan_id, None)
        runner._PROGRESS.pop(scan_id, None)
        runner._STAGES.pop(scan_id, None)
        try:
            with sm() as db:
                runner.forget_progress(db, scan_id)
                # A code typed for it that no wait took goes with the run.
                code_wait.forget(db, scan_id)
                db.commit()
        except Exception:
            log.exception("could not clear the progress of scan %s", scan_id)
        try:
            _finished(scan_id, sm, owner)
        finally:
            _ENDED_HERE.add(scan_id)
            _THREADS.discard(threading.current_thread())


_INTERNAL_ERROR = "the run ended on an internal error"


def _fail(
    scan_id: uuid.UUID,
    sm: SessionFactory,
    message: str,
    *,
    stages: stage.RunStages | None = None,
) -> None:
    """Record a run that ended outside the runner's own handling as failed —
    with what is known of it. The requests it sent are in its request log,
    written as they went out, and the stages it had been through are in
    ``stages`` (or in the progress it last published): a scan that sent 400
    requests and broke while storing must not read "0 requests, no stages"."""
    try:
        with sm() as db:
            # A session of its own, and it starts clean: whatever the run's
            # session was left holding (a failed flush, a transaction that
            # must be rolled back first) stays there.
            db.rollback()
            scan = db.scalar(select(Scan).where(Scan.id == scan_id).with_for_update(of=Scan))
            if scan is None or scan.status != ScanStatus.RUNNING:
                return
            scan.status = ScanStatus.FAILED
            scan.error = message
            scan.finished_at = datetime.now(UTC)
            sent, refused = db.execute(
                select(func.count(), func.count().filter(ScanRequest.allowed.is_(False))).where(
                    ScanRequest.scan_id == scan_id
                )
            ).one()
            if sent:
                scan.requests_made = int(sent)
                scan.requests_blocked = int(refused)
            if not scan.timeline:
                if stages is not None:
                    stages.close(stage.FAILED, _INTERNAL_ERROR)
                    scan.timeline = stages.as_list()
                else:
                    scan.timeline = monitor._salvaged_timeline(db, scan_id, _INTERNAL_ERROR)
            if scan.timeline and not scan.partial_reason:
                scan.partial_reason = _INTERNAL_ERROR
            # What its stages had written down before it broke is stored now.
            runner.salvage(db, scan)
            db.commit()
    except Exception:
        log.exception("could not mark scan %s failed", scan_id)


def _run_finish_hooks(sm: SessionFactory, scan_id: uuid.UUID) -> None:
    if not FINISH_HOOKS:
        return
    try:
        with sm() as db:
            scan = db.get(Scan, scan_id)
            for hook in list(FINISH_HOOKS):
                if scan is None:
                    break
                try:
                    hook(db, scan)
                    db.commit()
                except Exception:
                    db.rollback()
                    log.exception("finish hook failed for scan %s", scan_id)
    except Exception:
        log.exception("finish hooks could not run for scan %s", scan_id)


def close_ended(sm: SessionFactory, owner: str) -> list[uuid.UUID]:
    """Close out the scans this process ran whose thread has ended and whose
    row still says "running": the run could not write its end (the database
    was away just then, and the fallback with it). Without this the row waits
    for the next restart, with its slot and its target."""
    ids = list(_ENDED_HERE)
    if not ids:
        return []
    closed: list[uuid.UUID] = []
    with sm() as db:
        status = dict(db.execute(select(Scan.id, Scan.status).where(Scan.id.in_(ids))).all())
        stuck = [i for i in ids if status.get(i) == ScanStatus.RUNNING]
        locked = (
            list(
                db.scalars(
                    select(Scan.id)
                    .where(Scan.id.in_(stuck), Scan.status == ScanStatus.RUNNING)
                    .with_for_update(skip_locked=True)
                )
            )
            if stuck
            else []
        )
        events = []
        now = datetime.now(UTC)
        for scan in (
            db.scalars(
                select(Scan).where(Scan.id.in_(locked)).execution_options(populate_existing=True)
            )
            if locked
            else ()
        ):
            scan.status = ScanStatus.FAILED
            scan.error = (
                "Interrupted: the run ended on an internal error and could not be "
                "closed out at the time. Plan the scan again."
            )
            scan.partial_reason = "the run could not record how it ended"
            scan.finished_at = now
            runner.salvage(db, scan)
            closed.append(scan.id)
            events.append(
                _scan_event(scan, "scan.interrupted", {"reason": "not_closed", "runner": owner})
            )
        db.flush()
        _record(db, events)
        db.commit()
    # Settled either way — except a row somebody else held: that one is looked
    # at again next time.
    _ENDED_HERE.difference_update(i for i in ids if i not in stuck or i in closed)
    for scan_id in closed:
        log.warning("scan %s closed out: its run had ended without recording it", scan_id)
        _run_finish_hooks(sm, scan_id)
    return closed


def reap(sm: SessionFactory) -> list[uuid.UUID]:
    """Close out the running scans of executors that are gone (see
    app/scanning/monitor.py), and announce each like any run that ended."""
    with sm() as db:
        ended = monitor.reap_lost(db, timeout=get_settings().scan_executor_timeout_seconds)
        db.commit()
    for scan_id in ended:
        _run_finish_hooks(sm, scan_id)
    return ended


def drain(timeout: float) -> bool:
    """Shutdown, in order: start nothing more, ask every running scan to end
    at its next request, and wait up to ``timeout`` for them to store what
    they found and close their rows. Returns whether all of them did. What
    does not make it is found "running" by the reaper or at the next start."""
    runner.begin_shutdown()
    return wait_idle(timeout)


def record_executed(db: Session, scan: Scan, owner: str) -> None:
    """The audit entry for a finished run, attributed to whoever approved it."""
    details: dict[str, Any] = {
        "status": scan.status.value,
        "findings_total": scan.findings_total,
        "findings_new": scan.findings_new,
        "findings_reopened": scan.findings_reopened,
        "findings_suppressed": scan_changes.suppressed_by_rule(scan),
        "partial_reason": scan.partial_reason,
        "requests_made": scan.requests_made,
        "requests_blocked": scan.requests_blocked,
        "error": scan.error,
        "runner": owner,
    }
    if scan.schedule_id is not None:
        details["schedule_id"] = str(scan.schedule_id)
    approver = db.get(User, scan.approved_by) if scan.approved_by is not None else None
    audit.record(db, **_scan_event(scan, "scan.executed", details, actor=approver))


def _finished(scan_id: uuid.UUID, sm: SessionFactory, owner: str) -> None:
    """After a run: audit it, run the finish hooks, start whatever was waiting
    for the slot. Nothing here may raise — the thread is ending."""
    on_done = _ON_DONE.pop(scan_id, None)
    try:
        if on_done is not None:
            on_done(scan_id)
        else:
            with sm() as db:
                scan = db.get(Scan, scan_id)
                if scan is not None:
                    record_executed(db, scan, owner)
                    db.commit()
    except Exception:
        log.exception("could not record the end of scan %s", scan_id)
    _run_finish_hooks(sm, scan_id)
    try:
        dispatch(sm, owner)
    except Exception:
        log.exception("dispatch after scan %s failed", scan_id)


def sync_signals(sm: SessionFactory, *, follow_resume: bool = True) -> None:
    """Mirror the database's kill switch and per-scan stop requests into this
    process, where the scan transport checks them before every request, and
    end the running scans whose target the gate no longer opens for.

    ``follow_resume=False`` is for the API process, which changes the switch
    itself: there a halt is picked up from the database but a resume is not
    (see killswitch.mirror_from_db)."""
    active = list(runner._ACTIVE)
    with sm() as db:
        killswitch.mirror_from_db(db, follow_resume=follow_resume)
        # A standards package another process imported is read here too.
        standards_package.keep_in_step(db)
        stops = (
            list(db.scalars(select(Scan.id).where(Scan.id.in_(active), Scan.stop_requested)))
            if active
            else []
        )
        # The gate, again, for what is running: an authorization withdrawn in
        # the API (or by another process) reaches the run within one poll.
        enforce_gate(db)
        db.commit()
        # A code a person typed for a scan of ours that waits for one at its
        # sign-in: handed to the run, and gone from the database with that.
        try:
            code_wait.collect(db, active)
            db.commit()
        except Exception:
            db.rollback()
            log.exception("could not read the codes typed for waiting scans")
        # The other way: what the running scans are doing, for an API that runs
        # in another process. Never at the cost of the signals above.
        try:
            runner.publish_progress(db)
            db.commit()
        except Exception:
            db.rollback()
            log.exception("could not publish scan progress")
    for scan_id in stops:
        runner.request_stop(scan_id)


class ExecutorLoop:
    """The background loop of whichever process executes scans.

    Every ``poll_seconds``: sync the kill switch and stop requests from the
    database, then dispatch. Every ``tick_seconds``: fire due schedules, and
    start the automatic check for definitions when one is due. Each step is
    also a plain method, so tests drive them without sleeping."""

    def __init__(
        self,
        sm: SessionFactory,
        owner: str,
        *,
        poll_seconds: float | None = None,
        tick_seconds: float | None = None,
    ) -> None:
        cfg = get_settings()
        self.sm = sm
        self.owner = owner
        self.poll_seconds = poll_seconds if poll_seconds is not None else cfg.scan_poll_seconds
        self.tick_seconds = tick_seconds if tick_seconds is not None else cfg.schedule_tick_seconds
        self.started_at = datetime.now(UTC)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        # What this process found of its host (app/system_check.py), looked
        # at once by :meth:`look_around`, and whether it has been written.
        self._environment: dict | None = None
        self._environment_written = False
        # How often the loop broke and was started again (embedded only).
        self.restarts = 0

    @property
    def kind(self) -> str:
        return monitor.EMBEDDED if self.owner == EMBEDDED_OWNER else monitor.WORKER

    def poll_once(self) -> list[uuid.UUID]:
        # The embedded API engages and resumes the switch in its own requests;
        # only a separate worker has to learn of a resume from the database.
        sync_signals(self.sm, follow_resume=self.owner != EMBEDDED_OWNER)
        # The signals were read: the scans this process runs can still be
        # stopped. (When this line is not reached for long enough, they end
        # themselves — runner.signals_silent_for.)
        runner.signals_synced()
        self.beat()
        try:
            started = dispatch(self.sm, self.owner)
        finally:
            # Whatever became of the scans' pass, the APK jobs get theirs,
            # and the design documents waiting to be read.
            self.poll_apk_jobs()
            self.poll_design_jobs()
        return started

    def beat(self, *, stopped: bool = False) -> bool:
        """Report this executor as present (or, with ``stopped``, as leaving).
        Never at the cost of the pass it is part of."""
        try:
            with self.sm() as db:
                monitor.beat(
                    db,
                    self.owner,
                    kind=self.kind,
                    started_at=self.started_at,
                    poll_seconds=self.poll_seconds,
                    running=len(runner._ACTIVE),
                    stopped=stopped,
                )
                if self._environment is not None and not self._environment_written:
                    self._environment_written = monitor.note_environment(
                        db, self.owner, self._environment
                    )
                db.commit()
            return True
        except Exception:
            log.exception("could not write the heartbeat of executor %s", self.owner)
            return False

    def watch(self) -> list[uuid.UUID]:
        """Close out scans that are "running" with nobody running them: this
        process's own that ended without recording it, and those of executors
        that are gone. A slot freed this way is filled at once."""
        closed: list[uuid.UUID] = []
        for step in (lambda: close_ended(self.sm, self.owner), lambda: reap(self.sm)):
            try:
                closed += step()
            except Exception:
                log.exception("scan watch pass failed")
        if closed:
            # Like the two steps above: this is housekeeping, and a failure in
            # it (the database went away between the two) must not be the end
            # of the loop that carries the kill switch to the running scans.
            try:
                dispatch(self.sm, self.owner)
            except Exception:
                log.exception("dispatch after the scan watch pass failed")
        return closed

    def poll_apk_jobs(self) -> list[uuid.UUID]:
        """Start the deep analysis of an uploaded APK that is waiting for this
        executor (app/apk/pipeline.py). It sends nothing to a target, so the
        kill switch does not hold it back."""
        from app.apk import pipeline

        try:
            return pipeline.dispatch(self.sm, self.owner)
        except Exception:
            log.exception("could not dispatch APK deep-analysis jobs")
            return []

    def poll_design_jobs(self) -> list[uuid.UUID]:
        """Start reading a design document that is waiting for this executor
        (app/design/reader.py). It sends nothing to a target, so the kill
        switch does not hold it back."""
        from app.design import reader

        try:
            return reader.dispatch(self.sm, self.owner)
        except Exception:
            log.exception("could not dispatch design document readings")
            return []

    def tick_schedules(self) -> list[Any]:
        from app.scanning import schedules

        results = schedules.tick(self.sm)
        if any(r.scan_id is not None for r in results):
            dispatch(self.sm, self.owner)
        return results

    def tick_engagements(self) -> list[str]:
        """Take every approved engagement one step (app/engagements.py): the
        next round of its pentest is designed and started inside its limits,
        or it ends or pauses."""
        from app import engagements

        done = engagements.tick(self.sm)
        if any("started" in said for said in done):
            dispatch(self.sm, self.owner)
        return done

    def tick_updates(self) -> threading.Thread | None:
        """Start the automatic check for definitions when one is due and no
        other process has taken it (app/offline/agent.py). It runs in a thread
        of its own: a check may download for minutes, and this loop is what
        carries the kill switch and Stop to the running scans."""
        from app.offline import agent

        return agent.tick_in_background(self.sm)

    def signal_grace(self) -> float:
        """How long the signals may go unread before running scans end
        themselves: the configured grace, and never so short that a couple of
        slow polls would trip it. 0 = off."""
        grace = get_settings().scan_signal_grace_seconds
        return max(grace, SIGNAL_GRACE_POLLS * self.poll_seconds) if grace > 0 else 0.0

    def _step(self, what: str, step: Callable[[], object]) -> None:
        """One step of the loop. Whatever it raises is logged and the loop goes
        on to the next: no step is worth the loop, which is what reads the
        kill switch, writes the heartbeat and serves the queue."""
        try:
            step()
        except Exception:
            log.exception("%s failed", what)

    def _loop(self) -> None:
        next_tick = next_watch = 0.0
        while not self._stop.is_set():
            self._step("scan dispatch pass", self.poll_once)
            if time.monotonic() >= next_tick:
                next_tick = time.monotonic() + self.tick_seconds
                self._step("schedule tick", self.tick_schedules)
                self._step("engagement tick", self.tick_engagements)
                self._step("definition update tick", self.tick_updates)
            if time.monotonic() >= next_watch:
                next_watch = time.monotonic() + WATCH_SECONDS
                self._step("scan watch pass", self.watch)
            self._stop.wait(self.poll_seconds)

    def run_forever(self) -> None:
        """Serve until :meth:`stop`. Returns only for an orderly stop; when the
        loop itself breaks, the exception is the caller's to act on — and the
        dead-man's switch stays armed, because from that moment nobody reads
        the kill switch for the scans this process is running."""
        runner.arm_signal_watch(self.signal_grace())
        self._loop()
        # Nobody polls any more: what happens to the running scans is the
        # shutdown's business (drain), not the watch's.
        runner.disarm_signal_watch()

    def _supervised(self) -> None:
        """The loop, in a process that has other work and cannot simply exit
        (the API): if it breaks it is started again, loudly. The dead-man's
        switch is armed once and then left as it is — counting from the last
        time the signals really were read — so a loop that keeps breaking does
        not keep its scans alive by being restarted."""
        armed = False
        while True:
            try:
                if armed:
                    self._loop()
                    runner.disarm_signal_watch()
                else:
                    armed = True
                    self.run_forever()
                return
            except Exception:
                self.restarts += 1
                log.critical(
                    "the scan executor loop of %s ended on an error; starting it again "
                    "(restart %d)",
                    self.owner,
                    self.restarts,
                    exc_info=True,
                )
            if self._stop.wait(max(self.poll_seconds, RESTART_PAUSE_SECONDS)):
                # Asked to stop meanwhile: the shutdown's drain takes it from here.
                runner.disarm_signal_watch()
                return

    def look_around(self) -> None:
        """Find out, once, what a scan would find of this host — does its
        browser start, and with its sandbox; which engines are here — for the
        system check. The next heartbeat writes it. A worker does this beside
        its loop when it starts (app/worker.py); the API, asked for the system
        check, looks at its own host then. A failure is only logged."""
        try:
            from app import system_check

            self._environment = system_check.executor_environment()
        except Exception:
            log.exception("executor %s could not look at its host", self.owner)

    def start(self) -> threading.Thread:
        if problem := get_settings().scan_executor_problem:
            raise RuntimeError(problem)
        self._thread = threading.Thread(target=self._supervised, daemon=True, name="scan-executor")
        self._thread.start()
        return self._thread

    def stop(self, wait: float = 0.0) -> None:
        """Ask the loop to end; with ``wait``, give its current pass that long."""
        self._stop.set()
        if wait and self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(wait)

    def shutdown(self, grace: float | None = None) -> bool:
        """End in order: stop the loop, let the running scans finish their
        current request and store what they found (:func:`drain`), and say
        goodbye, so what is left behind is closed out at once rather than
        after the executor timeout. Returns whether every scan ended in time."""
        self.stop(wait=5)
        if grace is None:
            grace = get_settings().scan_shutdown_grace_seconds
        idle = drain(grace)
        if not idle:
            log.warning("executor %s is stopping with scans still running", self.owner)
        self.beat(stopped=True)
        return idle
