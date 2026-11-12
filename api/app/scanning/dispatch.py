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
each request.

Lock order, to stay deadlock-free: row locks first, the audit log's advisory
lock last. Every function here writes its audit entries at the end.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session, object_session, sessionmaker

from app import audit, entitlements
from app.config import get_settings
from app.enums import ScanStatus
from app.gate import TargetNotActionable, assert_actionable
from app.models import Scan, User
from app.scanning import killswitch, runner
from app.scanning import settings as scan_settings

log = logging.getLogger("riftscope.dispatch")

# Approved by a human (or a standing approval) and not started yet.
WAITING = (ScanStatus.APPROVED, ScanStatus.QUEUED)
# Not finished: holds a place in the queue or a slot.
IN_FLIGHT = (*WAITING, ScanStatus.RUNNING)

EMBEDDED_OWNER = "api"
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


FINISH_HOOKS: list[Callable[[Session, Scan], None]] = [_notify_finished]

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
            if slots <= 0:
                event = mark_queued(db, scan, f"{limit} scan(s) already running")
            elif scan.target_id in busy_targets:
                event = mark_queued(db, scan, "another scan is running on this target")
            else:
                event = None
                refusal = _start_refusal(scan, ent)
                if refusal:
                    scan.status = ScanStatus.BLOCKED
                    scan.blocked_reasons = refusal
                    scan.finished_at = now
                    events.append(
                        _scan_event(scan, "scan.blocked", {"reasons": refusal, "at": "start"})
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


def _start_refusal(scan: Scan, ent: entitlements.Entitlements | None = None) -> list[str]:
    """Why this approved scan may not start right now ([] = it may). The gate and
    the license are the authority at the moment traffic would begin, not at approval."""
    try:
        assert_actionable(scan.target)
    except TargetNotActionable as e:
        return list(e.reasons)
    if scan.destructive and not scan.target.project.allow_destructive:
        return ["Destructive testing is no longer authorized for this project"]
    if ent is None:
        db = object_session(scan)
        ent = entitlements.current(db) if db is not None else None
    if ent is not None:
        return entitlements.plan_refusal(ent, entitlements.scan_features(scan))
    return []


def _gate_refusal(scan: Scan) -> list[str]:
    """Why a scan that is already running may not go on ([] = it may): the gate
    alone. The destructive grant is not asked again — a run keeps the grant it
    started with (see ``revoke_destructive``)."""
    try:
        assert_actionable(scan.target)
    except TargetNotActionable as e:
        return list(e.reasons)
    return []


def enforce_gate(db: Session) -> list[uuid.UUID]:
    """Ask the gate again for every scan this process is running, and end the
    ones it now refuses: ownership revoked, the project closed, its window
    moved or run out. The gate is the authority for as long as traffic is
    sent, not only at the moment it starts. Returns the scans it ended."""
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
    try:
        with sm() as db:
            scan = db.get(Scan, scan_id)
            if scan is None or scan.status != ScanStatus.RUNNING:
                return
            if scan.stop_requested:
                # Asked to stop between the claim and this thread's first line.
                runner._STOP_REQUESTED.add(scan_id)
            write, close = runner.live_request_writer(sm)
            try:
                runner.execute(db, scan, write)
            finally:
                close()
            db.commit()
    except Exception:
        log.exception("scan %s crashed outside the engine", scan_id)
        _fail(scan_id, sm, "The scan stopped on an internal error")
    finally:
        runner._ACTIVE.discard(scan_id)
        runner._STOP_REQUESTED.discard(scan_id)
        runner._WITHDRAWN.pop(scan_id, None)
        try:
            with sm() as db:
                runner.forget_progress(db, scan_id)
                db.commit()
        except Exception:
            log.exception("could not clear the progress of scan %s", scan_id)
        try:
            _finished(scan_id, sm, owner)
        finally:
            _THREADS.discard(threading.current_thread())


def _fail(scan_id: uuid.UUID, sm: SessionFactory, message: str) -> None:
    try:
        with sm() as db:
            scan = db.get(Scan, scan_id)
            if scan is not None and scan.status == ScanStatus.RUNNING:
                scan.status = ScanStatus.FAILED
                scan.error = message
                scan.finished_at = datetime.now(UTC)
                db.commit()
    except Exception:
        log.exception("could not mark scan %s failed", scan_id)


def record_executed(db: Session, scan: Scan, owner: str) -> None:
    """The audit entry for a finished run, attributed to whoever approved it."""
    details: dict[str, Any] = {
        "status": scan.status.value,
        "findings_total": scan.findings_total,
        "findings_new": scan.findings_new,
        "findings_reopened": scan.findings_reopened,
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
    if FINISH_HOOKS:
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
        stops = (
            list(db.scalars(select(Scan.id).where(Scan.id.in_(active), Scan.stop_requested)))
            if active
            else []
        )
        # The gate, again, for what is running: an authorization withdrawn in
        # the API (or by another process) reaches the run within one poll.
        enforce_gate(db)
        db.commit()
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
    database, then dispatch. Every ``tick_seconds``: fire due schedules. Each
    step is also a plain method, so tests drive them without sleeping."""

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
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def poll_once(self) -> list[uuid.UUID]:
        # The embedded API engages and resumes the switch in its own requests;
        # only a separate worker has to learn of a resume from the database.
        sync_signals(self.sm, follow_resume=self.owner != EMBEDDED_OWNER)
        started = dispatch(self.sm, self.owner)
        self.poll_apk_jobs()
        return started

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

    def tick_schedules(self) -> list[Any]:
        from app.scanning import schedules

        results = schedules.tick(self.sm)
        if any(r.scan_id is not None for r in results):
            dispatch(self.sm, self.owner)
        return results

    def run_forever(self) -> None:
        next_tick = 0.0
        while not self._stop.is_set():
            try:
                self.poll_once()
            except Exception:
                log.exception("scan dispatch pass failed")
            if time.monotonic() >= next_tick:
                next_tick = time.monotonic() + self.tick_seconds
                try:
                    self.tick_schedules()
                except Exception:
                    log.exception("schedule tick failed")
            self._stop.wait(self.poll_seconds)

    def start(self) -> threading.Thread:
        self._thread = threading.Thread(target=self.run_forever, daemon=True, name="scan-executor")
        self._thread.start()
        return self._thread

    def stop(self, wait: float = 0.0) -> None:
        """Ask the loop to end; with ``wait``, give its current pass that long."""
        self._stop.set()
        if wait and self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(wait)
