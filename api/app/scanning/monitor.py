"""Watching the scan executors, and the scans they run, from outside.

A scan row that says "running" is a claim, not a fact: it was true when the
executor wrote it. Nothing used to check it again, so a worker that died (or
was removed, or renamed) left its scans "running" for ever — holding a slot
and their targets, and not stoppable from the API, which left them to a
worker that was no longer there.

Three things here make the claim checkable:

  - **The heartbeat.** Every process that executes scans writes one row to
    ``scan_executors`` on each poll (:func:`beat`), stamped with the database's
    clock, and says goodbye when it shuts down in order.
  - **The reaper.** :func:`reap_lost` closes out, as *interrupted*, the running
    scans of an executor that has been silent past
    ``RS_SCAN_EXECUTOR_TIMEOUT_SECONDS`` (or that said goodbye and left some
    behind). Any executor runs it, and so does the API's housekeeping thread,
    so it works when the only worker is the one that is gone. An executor is
    only declared lost on the second look, a while after the first: a reader
    coming back from a database outage must not act on what it sees in the
    first instant, before a healthy executor has had its chance to report.
  - **The snapshot.** :func:`snapshot` is the answer to "is scanning healthy
    right now": executors and how recently each reported, the queue and how
    long its head has waited, every running scan with the stage it is in and
    when it last did anything, and the alerts that follow from those.

An executor that never reported (a scan claimed by a build that had no
heartbeat) is unknown rather than lost, and is left alone.
"""

from __future__ import annotations

import logging
import os
import socket
import time
import uuid
from collections.abc import Collection
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app import audit
from app.enums import ScanStatus
from app.models import Scan, ScanCodeOffer, ScanExecutor, ScanLiveProgress, SystemState
from app.scanning import killswitch, runner
from app.scanning import settings as scan_settings
from app.scanning import stages as stage

log = logging.getLogger("riftscope.monitor")

EMBEDDED = "embedded"
WORKER = "worker"

# How an executor stands, by how long ago it last reported.
ALIVE = "alive"
LATE = "late"  # missed a few polls; not yet given up on
LOST = "lost"  # silent past the timeout: its scans are closed out
STOPPED = "stopped"  # said it was shutting down

# An executor is late once it has missed this many of its own polls (and at
# least this many seconds have passed).
_LATE_POLLS = 3
_LATE_FLOOR_SECONDS = 15.0
# The second look that confirms an executor is lost comes at least this long
# after the first.
CONFIRM_SECONDS = 20.0
# A row nobody has refreshed for this long is forgotten.
_FORGET_AFTER = timedelta(days=7)
# A scan in a built-in stage sends a request every few seconds at the slowest
# rate, each held to a wall-clock limit. Silence this long is not that.
STALL_SECONDS = 180.0
# Engines that say nothing while they work: their silence means nothing.
_QUIET_ENGINES = frozenset({"zap"})
# The head of the queue waiting this long, with scanning not halted, is worth
# a look even when every executor reports.
QUEUE_WAIT_WARN_SECONDS = 900.0

# A gone executor stays in the snapshot this long (longer while it still has
# scans in its name).
_HISTORY_SECONDS = 3600.0

# Executors this process has seen silent, and when it first did (monotonic).
_SUSPECTS: dict[str, float] = {}


@dataclass
class ExecutorView:
    owner: str
    kind: str
    hostname: str
    pid: int
    started_at: datetime
    last_seen_at: datetime
    silent_seconds: float
    poll_seconds: float
    running: int
    state: str
    environment: dict | None = None

    @property
    def gone(self) -> bool:
        return self.state in (LOST, STOPPED)


def beat(
    db: Session,
    owner: str,
    *,
    kind: str,
    started_at: datetime,
    poll_seconds: float,
    running: int,
    stopped: bool = False,
) -> None:
    """This executor is here (or, with ``stopped``, is leaving). The caller commits."""
    values = {
        "kind": kind,
        "hostname": socket.gethostname()[:255],
        "pid": os.getpid(),
        "started_at": started_at,
        "last_seen_at": func.now(),
        "poll_seconds": poll_seconds,
        "running": running,
        "stopped": stopped,
    }
    db.execute(
        insert(ScanExecutor)
        .values(owner=owner, **values)
        .on_conflict_do_update(index_elements=[ScanExecutor.owner], set_=values)
    )


def _state(silent: float, poll: float, timeout: float, stopped: bool) -> str:
    if stopped:
        return STOPPED
    if silent > timeout:
        return LOST
    if silent > max(_LATE_POLLS * poll, _LATE_FLOOR_SECONDS):
        return LATE
    return ALIVE


def executors(db: Session, timeout: float) -> list[ExecutorView]:
    """Every executor that has reported, judged against the database's clock
    (the one its heartbeat was written with, whatever the hosts' own say)."""
    silent = func.extract("epoch", func.now() - ScanExecutor.last_seen_at)
    rows = db.execute(select(ScanExecutor, silent).order_by(ScanExecutor.owner)).all()
    return [
        ExecutorView(
            owner=e.owner,
            kind=e.kind,
            hostname=e.hostname,
            pid=e.pid,
            started_at=e.started_at,
            last_seen_at=e.last_seen_at,
            silent_seconds=max(0.0, float(s or 0.0)),
            poll_seconds=e.poll_seconds,
            running=e.running,
            state=_state(float(s or 0.0), e.poll_seconds, timeout, e.stopped),
            environment=e.environment if isinstance(e.environment, dict) else None,
        )
        for e, s in rows
    ]


def note_environment(db: Session, owner: str, environment: dict[str, Any]) -> bool:
    """What ``owner`` found of its host. False where it has no row yet (it
    has not reported once). The caller commits."""
    done = db.execute(
        update(ScanExecutor)
        .where(ScanExecutor.owner == owner)
        .values(environment=environment)
        .returning(ScanExecutor.owner)
    )
    return done.first() is not None


def held_by_another(db: Session, owner: str, timeout: float) -> ExecutorView | None:
    """The executor that reported under ``owner`` a moment ago from another
    process (another host, or another pid on this one) — or None when the
    name is free, was given up in order, or was last used by this very
    process. Somebody who reported lately may still be dead; see
    :func:`still_reporting`."""
    for view in executors(db, timeout):
        if view.owner != owner:
            continue
        if view.state != ALIVE:
            return None
        if view.hostname == socket.gethostname()[:255] and view.pid == os.getpid():
            return None
        return view
    return None


def still_reporting(db: Session, seen: ExecutorView) -> bool:
    """Whether the executor in ``seen`` has reported again since it was read."""
    last = db.scalar(select(ScanExecutor.last_seen_at).where(ScanExecutor.owner == seen.owner))
    return last is not None and last > seen.last_seen_at


def is_gone(db: Session, owner: str | None, timeout: float) -> bool:
    """Whether the executor a scan is claimed by has stopped or been lost.
    False for one that never reported: that is unknown, not gone."""
    if not owner:
        return False
    return any(e.owner == owner and e.gone for e in executors(db, timeout))


def _salvaged_timeline(db: Session, scan_id: uuid.UUID, why: str) -> list[dict[str, Any]]:
    """The stages of a scan whose executor is gone, from the last progress it
    published: what had ended stays as it was, the stage it was in is where it
    broke off, and the rest never ran."""
    row = db.get(ScanLiveProgress, scan_id)
    saved = (row.progress or {}).get("stages") if row is not None else None
    if not isinstance(saved, list):
        return []
    out: list[dict[str, Any]] = []
    for item in saved:
        if not isinstance(item, dict):
            continue
        entry = dict(item)
        if entry.get("state") == stage.RUNNING:
            entry["state"] = stage.FAILED
            entry["detail"] = why
        elif entry.get("state") == stage.PENDING:
            entry["state"] = stage.SKIPPED
            entry["detail"] = f"not run — {why}"
        out.append(entry)
    return out


def _ago(seconds: float) -> str:
    seconds = int(seconds)
    if seconds < 120:
        return f"{seconds}s"
    if seconds < 7200:
        return f"{seconds // 60} min"
    return f"{seconds // 3600} h"


def reap_lost(db: Session, *, timeout: float, confirm: float = CONFIRM_SECONDS) -> list[uuid.UUID]:
    """Close out the running scans of executors that are gone. Returns the
    scans it closed. The caller commits (row locks first, the audit entries
    last, as everywhere in the queue)."""
    views = executors(db, timeout)
    gone = {e.owner: e for e in views if e.gone}
    for owner in [o for o in _SUSPECTS if o not in gone]:
        del _SUSPECTS[owner]  # it reported again
    now = time.monotonic()
    confirmed: dict[str, ExecutorView] = {}
    for owner, view in gone.items():
        first = _SUSPECTS.setdefault(owner, now)
        # One that said goodbye is not a guess; silence is, until seen twice.
        if view.state == STOPPED or now - first >= confirm:
            confirmed[owner] = view
    # Rows nobody will refresh again, long after their scans were closed out.
    db.execute(delete(ScanExecutor).where(ScanExecutor.last_seen_at < func.now() - _FORGET_AFTER))
    if not confirmed:
        return []
    ids = [
        scan_id
        for scan_id in db.scalars(
            select(Scan.id)
            .where(Scan.status == ScanStatus.RUNNING, Scan.claimed_by.in_(list(confirmed)))
            .order_by(Scan.started_at)
            .with_for_update(skip_locked=True)
        )
        # A scan this very process is running is not lost, whatever its
        # executor's heartbeat says (its loop is stuck; the dead-man's switch
        # deals with that from the inside).
        if not runner.is_active(scan_id)
    ]
    if not ids:
        return []
    finished = datetime.now(UTC)
    events: list[dict[str, Any]] = []
    for scan in db.scalars(
        select(Scan).where(Scan.id.in_(ids)).execution_options(populate_existing=True)
    ):
        view = confirmed[scan.claimed_by or ""]
        if view.state == STOPPED:
            why = f"the scan executor '{view.owner}' was stopped during this run"
            reason = "executor_stopped"
        else:
            why = (
                f"the scan executor '{view.owner}' stopped responding "
                f"(last heard from {_ago(view.silent_seconds)} ago)"
            )
            reason = "executor_lost"
        scan.status = ScanStatus.FAILED
        scan.error = f"Interrupted: {why}. Plan the scan again."
        scan.partial_reason = why
        scan.finished_at = finished
        scan.timeline = _salvaged_timeline(db, scan.id, why) or scan.timeline
        # What its stages had written down before the executor went
        # (app/scanning/checkpoints.py) is stored now.
        kept = runner.salvage(db, scan)
        events.append(
            {
                "action": "scan.interrupted",
                "entity_type": "scan",
                "entity_id": scan.id,
                "project_id": scan.project_id,
                "target_id": scan.target_id,
                "details": {
                    "reason": reason,
                    "runner": view.owner,
                    "silent_seconds": int(view.silent_seconds),
                    **({"findings_kept": kept} if kept else {}),
                },
            }
        )
        log.warning("scan %s closed out: %s", scan.id, why)
    db.execute(delete(ScanLiveProgress).where(ScanLiveProgress.scan_id.in_(ids)))
    # A code typed for one of them that its executor never took goes too.
    db.execute(delete(ScanCodeOffer).where(ScanCodeOffer.scan_id.in_(ids)))
    db.flush()
    for event in events:
        audit.record(db, **event)
    return ids


# ── The snapshot ─────────────────────────────────────────────────────────────


def _alert(level: str, code: str, message: str, **extra: Any) -> dict[str, Any]:
    return {"level": level, "code": code, "message": message, **extra}


def _seconds_since(stamp: object, now: datetime) -> float | None:
    if not isinstance(stamp, str):
        return None
    try:
        then = datetime.fromisoformat(stamp)
    except ValueError:
        return None
    if then.tzinfo is None:
        then = then.replace(tzinfo=UTC)
    return max(0.0, (now - then).total_seconds())


def _running_view(db: Session, scan: Scan, now: datetime, states: dict[str, str]) -> dict[str, Any]:
    live = runner.progress(scan.id)
    if live is None:
        live = runner.stored_progress(db, scan.id)
    live = dict(live or {})
    phase = str(live.get("phase") or "")
    # Progress read back from the database says how long the run had been
    # quiet in seconds, counted on clocks that agree with themselves (see
    # runner.publish_progress). Its timestamp is the worker's: against this
    # process's clock it would call a busy scan stalled, or a stalled one
    # busy, by however far the two hosts' clocks are apart.
    idle = live.get("idle_seconds")
    silent = (
        max(0.0, float(idle))
        if isinstance(idle, int | float)
        else _seconds_since(live.get("active_at"), now)
    )
    stalled = silent is not None and silent > STALL_SECONDS and phase not in _QUIET_ENGINES
    current = next((s for s in live.get("stages") or [] if s.get("state") == stage.RUNNING), None)
    return {
        "id": scan.id,
        "project_id": scan.project_id,
        "target_id": scan.target_id,
        "target_hostname": scan.target.hostname,
        "profile": scan.profile.value,
        "intensity": scan.intensity.value,
        "claimed_by": scan.claimed_by,
        # None: claimed by an executor that never reported.
        "executor_state": states.get(scan.claimed_by or ""),
        "started_at": scan.started_at,
        "running_seconds": (
            max(0.0, (now - scan.started_at).total_seconds()) if scan.started_at else None
        ),
        "stop_requested": scan.stop_requested,
        # False: nothing has been published about this run (lately).
        "reporting": bool(live),
        "phase": phase or None,
        "stage": current.get("key") if current else None,
        "step": live.get("step"),
        "steps": live.get("steps"),
        "sent": live.get("sent"),
        "budget": live.get("budget"),
        "silent_seconds": silent,
        "stalled": stalled,
    }


def snapshot(
    db: Session,
    *,
    external: bool,
    timeout: float,
    hours: int = 24,
    closed: Collection[uuid.UUID] = (),
) -> dict[str, Any]:
    """Whether scanning is healthy right now, and what it is doing.

    ``closed``: the projects whoever asks may not open (app/scoping.py). The
    counts and the alerts are the installation's, whoever asks; a running
    scan of such a project is counted and not shown, and an alert about it
    does not say where it runs."""
    now = datetime.now(UTC)
    running = list(
        db.scalars(select(Scan).where(Scan.status == ScanStatus.RUNNING).order_by(Scan.started_at))
    )
    holding = {s.claimed_by for s in running}
    # An executor that left long ago with nothing in its hands (a worker that
    # was retired) is history, not health.
    views = [
        e
        for e in executors(db, timeout)
        if not (e.gone and e.silent_seconds > _HISTORY_SECONDS and e.owner not in holding)
    ]
    states = {e.owner: e.state for e in views}
    state = db.get(SystemState, 1)  # read only: this never creates the row
    halted = bool(state is not None and state.scanning_halted) or killswitch.is_halted()
    halt_reason = state.halt_reason if state is not None else ""
    limit = scan_settings.load(db).max_concurrent_scans

    waiting = db.execute(
        select(func.count(), func.min(func.coalesce(Scan.approved_at, Scan.created_at))).where(
            Scan.status.in_((ScanStatus.APPROVED, ScanStatus.QUEUED))
        )
    ).one()
    waiting_count = int(waiting[0] or 0)
    oldest_wait = max(0.0, (now - waiting[1]).total_seconds()) if waiting[1] else None
    awaiting = (
        db.scalar(
            select(func.count())
            .select_from(Scan)
            .where(Scan.status == ScanStatus.AWAITING_APPROVAL)
        )
        or 0
    )
    since = now - timedelta(hours=hours)
    ended = db.execute(
        select(Scan.status, func.count(), func.count().filter(Scan.partial_reason != ""))
        .where(Scan.finished_at >= since)
        .group_by(Scan.status)
    ).all()
    recent: dict[str, int] = {"hours": hours, "partial": 0}
    for status, count, partial in ended:
        recent[ScanStatus(status).value] = int(count)
        if ScanStatus(status) == ScanStatus.COMPLETED:
            recent["partial"] = int(partial)

    running_views = [_running_view(db, s, now, states) for s in running]
    for r in running_views:
        if r["project_id"] in closed:
            r["withheld"], r["target_hostname"] = True, "a restricted project"

    alerts: list[dict[str, Any]] = []
    if halted:
        alerts.append(
            _alert(
                "warning",
                "kill_switch",
                "Scanning is halted by the kill switch"
                + (f": {halt_reason}" if halt_reason else ""),
            )
        )
    working = [e for e in views if e.state in (ALIVE, LATE)]
    if not working:
        what = "scan worker" if external else "scan executor"
        if waiting_count or running:
            alerts.append(
                _alert(
                    "danger",
                    "no_executor",
                    f"No {what} is reporting: {waiting_count} approved scan(s) are waiting "
                    "and will not start until one is running",
                )
            )
        elif external:
            alerts.append(
                _alert(
                    "warning",
                    "no_executor",
                    f"No {what} is reporting: an approved scan will wait in the queue "
                    "until one is running",
                )
            )
    for e in views:
        mine = [r for r in running_views if r["claimed_by"] == e.owner]
        if e.state == LOST and mine:
            alerts.append(
                _alert(
                    "danger",
                    "executor_lost",
                    f"Executor '{e.owner}' stopped responding {_ago(e.silent_seconds)} ago; "
                    f"its {len(mine)} running scan(s) are being closed out as interrupted",
                    executor=e.owner,
                )
            )
        elif e.state == LATE:
            alerts.append(
                _alert(
                    "warning",
                    "executor_late",
                    f"Executor '{e.owner}' last reported {_ago(e.silent_seconds)} ago",
                    executor=e.owner,
                )
            )
    for r in running_views:
        if r["stalled"]:
            alerts.append(
                _alert(
                    "warning",
                    "scan_stalled",
                    f"The scan of {r['target_hostname']} has done nothing for "
                    f"{_ago(r['silent_seconds'] or 0)}"
                    + (f" (in {r['stage']})" if r["stage"] else ""),
                    scan_id=None if r.get("withheld") else str(r["id"]),
                )
            )
    if not halted and working and oldest_wait is not None and oldest_wait > QUEUE_WAIT_WARN_SECONDS:
        alerts.append(
            _alert(
                "warning",
                "queue_waiting",
                f"The oldest approved scan has waited {_ago(oldest_wait)} for a free slot "
                f"({len(running)} of {limit} running)",
            )
        )

    return {
        "generated_at": now,
        "ok": not any(a["level"] == "danger" for a in alerts),
        "mode": "external" if external else EMBEDDED,
        "halted": halted,
        "concurrency": {"limit": limit, "running": len(running)},
        "executors": [asdict(e) for e in views],
        "queue": {
            "waiting": waiting_count,
            "oldest_wait_seconds": oldest_wait,
            "awaiting_approval": int(awaiting),
        },
        "running": [r for r in running_views if not r.get("withheld")],
        "running_withheld": sum(1 for r in running_views if r.get("withheld")),
        "recent": recent,
        "alerts": alerts,
    }
