"""The scan worker: ``python -m app.worker``.

Run next to an API started with ``RS_SCAN_WORKER=external``. The API then only
queues approved scans; this process claims them from the database, runs them,
fires due schedules, and runs the deep analysis of uploaded APKs (MobSF,
decompiling, AI review — app/apk/pipeline.py). Once an administrator has
switched automatic updates on, it also makes the scheduled check for
definitions (app/offline/agent.py), so it needs the API's
``RS_UPDATE_SERVER_URL`` and a way to that server. It shares nothing with the
API but the database:

  - the queue is claimed with ``SELECT … FOR UPDATE SKIP LOCKED``;
  - the kill switch and per-scan stop requests are read from the database
    every ``RS_SCAN_POLL_SECONDS`` and applied to the running scans;
  - at startup it fails only the scans *this* worker (``RS_SCAN_WORKER_ID``)
    left running when it last stopped. Queued scans are kept and run.

Stopping the worker (SIGTERM, SIGINT) is a drain: it starts nothing more, asks
the scans it is running to end at their next request, and waits up to
``RS_SCAN_SHUTDOWN_GRACE_SECONDS`` for each to store what it found and close
its row. A scan that does not make it — or a worker that is killed outright —
leaves a row that says "running"; it is closed out as interrupted when a
worker with the same id starts, or by any other executor (or the API) once
this one has been silent for ``RS_SCAN_EXECUTOR_TIMEOUT_SECONDS``.

While it runs it reports itself on every poll (``scan_executors``), which is
what ``GET /api/system/scan-monitor`` shows.

It refuses to start on settings under which a scan could go on after its row
was closed (``Settings.scan_executor_problem``), and under a worker id that
another worker is reporting under right now: two workers with one id close
out each other's scans as "interrupted" every time one of them starts.

Its loop is not allowed to die quietly. If it ends on an error the worker
drains like on a signal and exits with status 1, for whatever supervises it
(compose's ``restart:``, systemd) to start it again.
"""

from __future__ import annotations

import logging
import signal
import threading
import time

from app import keys, workdirs
from app.apk import pipeline
from app.config import get_settings
from app.db import get_sessionmaker
from app.design import reader as design_reader
from app.logquiet import quiet_http_libraries
from app.offline import standards_package
from app.scanning import dispatch, killswitch, monitor, runner

log = logging.getLogger("riftscope.worker")

# How long a start waits to learn whether a worker that reported under this
# id a moment ago is still there: a few of its polls, and never longer than this.
_OTHER_WORKER_WAIT_MAX = 20.0


def other_worker_problem(owner: str, *, wait_max: float = _OTHER_WORKER_WAIT_MAX) -> str | None:
    """Why this worker must not start as ``owner`` (None = it may): another
    process is reporting under that id now.

    A heartbeat from another process a few seconds ago is either that — or
    this worker's own previous life, killed and restarted. They are told apart
    by waiting a few polls: a live worker reports again, a dead one does not."""
    timeout = get_settings().scan_executor_timeout_seconds
    with get_sessionmaker()() as db:
        seen = monitor.held_by_another(db, owner, timeout)
        db.rollback()
        if seen is None:
            return None
        deadline = time.monotonic() + min(wait_max, 3 * seen.poll_seconds + 1.0)
        while time.monotonic() < deadline:
            time.sleep(min(0.5, max(0.05, seen.poll_seconds / 2)))
            alive = monitor.still_reporting(db, seen)
            db.rollback()
            if alive:
                return (
                    f"Another scan worker is running as '{owner}' (host {seen.hostname}, pid "
                    f"{seen.pid}). Two workers under one id close out each other's scans: "
                    "give each its own RS_SCAN_WORKER_ID"
                )
    return None


def startup(owner: str) -> int:
    """Sync the kill switch and close out the scans this worker had claimed
    when it last stopped. Returns how many were marked interrupted."""
    # Working directories of engine runs a killed worker never removed (a ZAP
    # plan holds an authenticated scan's session).
    workdirs.sweep_stale()
    with get_sessionmaker()() as db:
        killswitch.sync_from_db(db)
        # The standards a signed package delivered, from the release in use.
        standards_package.sync(db)
        interrupted = runner.recover_interrupted(db, owner=owner)
        # The deep analysis of APKs this worker had claimed: started again
        # once if the file is still there, closed out otherwise.
        pipeline.recover(db, owner)
        pipeline.sweep_files(db)
        # The design documents this worker was reading are queued again; a
        # section that was read stays read.
        design_reader.recover(db, owner)
        db.commit()
    return interrupted


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    # …which would have the HTTP library log every request's address, a
    # credential in it included (app/logquiet.py).
    quiet_http_libraries()
    # The scanner reads the stored target credentials with the data key, and
    # signs callback tokens. It needs no session key (app/keys.py).
    if problem := keys.scanner_problem():
        raise SystemExit(f"{problem}. Generate one with: openssl rand -hex 32")
    if keys.scanner_holds_session_key():
        logging.getLogger("riftscope").warning(
            "The scanner was given RS_SECRET_KEY, which signs sessions. It runs a browser on "
            "pages a target wrote and does not need that key: give it RS_DATA_KEY (and "
            "RS_OAST_KEY for callbacks) instead, and remove RS_SECRET_KEY from its environment"
        )
    if problem := get_settings().scan_executor_problem:
        raise SystemExit(problem)
    if warning := get_settings().database_password_warning:
        logging.getLogger("riftscope").warning("%s", warning)
    from app import system_check

    for warning in system_check.egress_warnings():
        logging.getLogger("riftscope").warning("%s", warning)
    owner = dispatch.owner_id(worker=True)
    # Before startup(): that closes out the scans "this" worker left running,
    # which are the other one's if somebody else is using the id.
    if problem := other_worker_problem(owner):
        raise SystemExit(problem)
    interrupted = startup(owner)
    if interrupted:
        log.warning("marked %d scan(s) interrupted by the last shutdown as failed", interrupted)
    loop = dispatch.ExecutorLoop(get_sessionmaker(), owner)

    def _stop(signum: int, _frame: object) -> None:
        log.info("signal %d: stopping the scan worker", signum)
        loop.stop()

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)
    log.info(
        "scan worker '%s' started (poll %.1fs, schedules every %.0fs)",
        owner,
        loop.poll_seconds,
        loop.tick_seconds,
    )
    # Beside the loop: whether the scan's browser starts here, for the system
    # check. It takes a few seconds and the queue does not wait for it.
    threading.Thread(target=loop.look_around, daemon=True, name="scan-worker-look").start()
    failed = False
    try:
        loop.run_forever()
    except Exception:
        # The loop is what reads the kill switch and serves the queue: a
        # worker without it is not one. Drain as for a signal, then leave
        # with an error so that it is started again.
        failed = True
        log.critical("the scan worker's loop ended on an error; draining", exc_info=True)
    # In order: the running scans end at their next request and keep what
    # they found, then the worker says it is leaving.
    drained = loop.shutdown()
    pipeline.shutdown()  # the decompilers of a running APK job do not outlive the worker
    design_reader.shutdown()  # and no further design document is begun
    log.info("scan worker '%s' stopped%s", owner, "" if drained else " with scans still running")
    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
