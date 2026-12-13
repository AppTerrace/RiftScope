"""The periodic sweep: housekeeping that has to happen whether or not anyone
is looking.

Once an hour (``JOBS``):
  - old session records are removed across all accounts;
  - risk acceptances past their date return to ``open``, and the ones about to
    expire are announced (``app/risk_acceptance.py``);
  - findings a false-positive rule marked return to ``open`` once the rule has
    expired (``app/suppressions.py``);
  - findings linked to an external issue are synced with their tracker
    (``app/trackers/service.py``);
  - the audit chain is verified and, where the log has grown or a day has
    passed, a checkpoint of it is signed (``app/audit_checkpoints.py``).
  - proof, reports, findings and AI logs past the retention period set for
    their class are removed, and what was removed is written to the audit
    log (``app/retention.py``); nothing where no period is set.

Once a minute (``MINUTE_JOBS``), because it is cheap and worth doing promptly:
  - a finding closed in RiftScope gets its "closed" comment on the external issue;
  - scans left "running" by an executor that is gone are closed out as
    interrupted (``app/scanning/monitor.py``). Every executor does this for the
    others; the API does it too, because the executor that is gone may be the
    only one there was;
  - a callback that arrived for a probe after its scan had ended is filed
    with the place the probe went to (``app/oast/late.py``);
  - the audit log's new entries are pushed to the operator's collector, where
    one is configured (``app/audit_forward.py``);
  - a retest that is a plan whose scan has ended has its outcome written to
    its finding (``app/scanning/retest_plans.py``);
  - a CVE feed that has not been passed over the versions on record is, a
    slice a minute, with no request to any target (``app/scanning/rematch.py``).

A daemon thread does this, started only from the app's startup hook (the test
client never runs startup, so no thread leaks into tests). Each job is an
ordinary function that can be called synchronously, and :func:`run_once` runs
them exactly as the thread does. One job failing does not stop the others.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from typing import Any

from sqlalchemy.orm import Session

log = logging.getLogger("riftscope.sweep")

INTERVAL_SECONDS = 3600.0
TICK_SECONDS = 60.0


def _risk_acceptance(db: Session) -> dict[str, int]:
    from app import risk_acceptance

    return risk_acceptance.sweep(db)


def _suppression_expiry(db: Session) -> dict[str, int]:
    from app import suppressions

    return suppressions.sweep(db)


def _tracker_sync(db: Session) -> dict[str, int]:
    from app.trackers import service

    return service.sync_all(db)


def _tracker_close_comments(db: Session) -> int:
    from app.trackers import service

    return service.post_close_comments(db)


def _scan_watch(db: Session) -> int:
    from app.db import get_sessionmaker
    from app.scanning import dispatch

    # Its own sessions: it commits what it closes, then announces each scan.
    return len(dispatch.reap(get_sessionmaker()))


def _retest_plans(db: Session) -> int:
    """The retests that are plans (app/scanning/retest_plans.py) whose scan
    ended without this process having run it — rejected, stopped before it
    started, run by the worker, closed out by the reaper: what each came to
    is written to its finding."""
    from app.scanning import retest_plans

    return retest_plans.settle_ended(db)


# Rows of the request log removed in one pass, so that a first run on an old
# installation does not hold a lock for minutes.
_PRUNE_ROWS = 50_000


def _request_log_retention(db: Session) -> dict[str, int]:
    """Remove the request log of scans that ended more than
    ``RS_SCAN_REQUEST_LOG_DAYS`` ago. The scan, its coverage, its timeline
    and its findings' proof stay: only the row a request is gone."""
    from datetime import UTC, datetime, timedelta

    from sqlalchemy import delete, select

    from app.config import get_settings
    from app.models import Scan, ScanRequest

    days = get_settings().scan_request_log_days
    if days <= 0:
        return {"removed": 0}
    before = datetime.now(UTC) - timedelta(days=days)
    old = (
        select(ScanRequest.id)
        .join(Scan, Scan.id == ScanRequest.scan_id)
        .where(Scan.finished_at.is_not(None), Scan.finished_at < before)
        .limit(_PRUNE_ROWS)
    )
    ids = list(db.scalars(old))
    if ids:
        db.execute(delete(ScanRequest).where(ScanRequest.id.in_(ids)))
    db.commit()
    return {"removed": len(ids)}


def _late_callbacks(db: Session) -> dict[str, int]:
    from app.oast import late

    return late.sweep(db)


def _audit_checkpoint(db: Session) -> dict[str, Any]:
    from app import audit_checkpoints

    return audit_checkpoints.sweep(db)


def _session_retention(db: Session) -> dict[str, int]:
    from app import sessions

    removed = sessions.prune_expired(db)
    db.commit()
    return {"removed": removed}


def _retention(db: Session) -> dict[str, int]:
    """Remove what is past the retention period an administrator set for
    its class (app/retention.py). Nothing where none is set."""
    from app import retention

    return retention.sweep(db)


Job = Callable[[Session], Any]
JOBS: dict[str, Job] = {
    "audit_checkpoint": _audit_checkpoint,
    "request_log_retention": _request_log_retention,
    "retention": _retention,
    "session_retention": _session_retention,
    "risk_acceptance": _risk_acceptance,
    "suppression_expiry": _suppression_expiry,
    "tracker_sync": _tracker_sync,
}


def _audit_forward(db: Session) -> dict[str, Any]:
    from app import audit_forward

    return audit_forward.forward(db)


def _cve_feed_rematch(db: Session) -> dict[str, Any]:
    """Last of the minute's jobs: it may work for seconds, and nothing waits
    behind it."""
    from app.scanning import rematch

    return rematch.tick(db)


MINUTE_JOBS: dict[str, Job] = {
    "tracker_close_comments": _tracker_close_comments,
    "scan_watch": _scan_watch,
    "late_callbacks": _late_callbacks,
    "audit_forward": _audit_forward,
    "retest_plans": _retest_plans,
    "cve_feed_rematch": _cve_feed_rematch,
}


def run_once(
    sessionmaker: Callable[[], Session], jobs: dict[str, Job] | None = None
) -> dict[str, Any]:
    """Run every job once (the hourly ones unless ``jobs`` is given), each in
    its own session. Returns each job's result (or ``{"error": "..."}``)."""
    results: dict[str, Any] = {}
    for name, job in (JOBS if jobs is None else jobs).items():
        try:
            with sessionmaker() as db:
                results[name] = job(db)
        except Exception as e:  # one job must not take the others down
            log.exception("sweep job %s failed", name)
            results[name] = {"error": f"{type(e).__name__}: {e}"[:300]}
    return results


_started = False
_thread: threading.Thread | None = None
_lock = threading.Lock()
_stop = threading.Event()


def start(sessionmaker: Callable[[], Session]) -> bool:
    """Start the sweep thread (once per process). App startup only."""
    global _started, _thread
    with _lock:
        if _started:
            return False
        _started = True
        _stop.clear()

    def _loop() -> None:
        # The first hourly run happens on the first tick, not an hour after startup.
        next_hourly = time.monotonic()
        while not _stop.wait(TICK_SECONDS):
            run_once(sessionmaker, MINUTE_JOBS)
            if time.monotonic() >= next_hourly:
                next_hourly = time.monotonic() + INTERVAL_SECONDS
                log.info("sweep: %s", run_once(sessionmaker))

    _thread = threading.Thread(target=_loop, name="riftscope-sweep", daemon=True)
    _thread.start()
    return True


def stop(wait: float = 5.0) -> None:
    """End the sweep thread at shutdown, giving a job in progress ``wait``
    seconds to finish. A process that has stopped serving must not go on
    reading and writing the database from a thread nobody is waiting for."""
    global _started, _thread
    with _lock:
        thread, _thread = _thread, None
        _started = False
        _stop.set()
    if thread is not None and thread is not threading.current_thread():
        thread.join(wait)
