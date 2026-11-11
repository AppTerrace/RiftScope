"""The periodic sweep: housekeeping that has to happen whether or not anyone
is looking.

Once an hour:
  - risk acceptances past their date return to ``open``, and the ones about to
    expire are announced (``app/risk_acceptance.py``).

A daemon thread does this, started only from the app's startup hook (the test
client never runs startup, so no thread leaks into tests). Each job is an
ordinary function that can be called synchronously, and :func:`run_once` runs
them all exactly as the thread does. One job failing does not stop the others.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from typing import Any

from sqlalchemy.orm import Session

log = logging.getLogger("riftscope.sweep")

INTERVAL_SECONDS = 3600.0
# The first run happens shortly after startup rather than an hour later.
FIRST_RUN_DELAY_SECONDS = 30.0


def _risk_acceptance(db: Session) -> dict[str, int]:
    from app import risk_acceptance

    return risk_acceptance.sweep(db)


JOBS: dict[str, Callable[[Session], Any]] = {
    "risk_acceptance": _risk_acceptance,
}


def run_once(sessionmaker: Callable[[], Session]) -> dict[str, Any]:
    """Run every job once, each in its own session. Returns each job's result
    (or ``{"error": "..."}``)."""
    results: dict[str, Any] = {}
    for name, job in JOBS.items():
        try:
            with sessionmaker() as db:
                results[name] = job(db)
        except Exception as e:  # one job must not take the others down
            log.exception("sweep job %s failed", name)
            results[name] = {"error": f"{type(e).__name__}: {e}"[:300]}
    return results


_started = False
_lock = threading.Lock()
_stop = threading.Event()


def start(sessionmaker: Callable[[], Session]) -> bool:
    """Start the hourly sweep thread (once per process). App startup only."""
    global _started
    with _lock:
        if _started:
            return False
        _started = True

    def _loop() -> None:
        delay = FIRST_RUN_DELAY_SECONDS
        while not _stop.wait(delay):
            delay = INTERVAL_SECONDS
            results = run_once(sessionmaker)
            log.info("sweep: %s", results)

    threading.Thread(target=_loop, name="riftscope-sweep", daemon=True).start()
    return True
