"""Global scanning kill switch.

Halting stops traffic two ways: a process-global event the in-flight scan
transport checks before every request (so running scans abort within one
request), and a persisted SystemState row that is the source of truth, blocks
new scans, and is shown on the dashboard. On startup the event is synced from
the row, and the process that executes scans re-syncs it every few seconds
(app/scanning/dispatch.py), so a separate worker process sees a halt that was
engaged through the API.
"""

from __future__ import annotations

import threading
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from app.models import SystemState, User

_HALT = threading.Event()


def _row(db: Session) -> SystemState:
    state = db.get(SystemState, 1)
    if state is None:
        state = SystemState(id=1, scanning_halted=False)
        db.add(state)
        db.flush()
    return state


def sync_from_db(db: Session) -> None:
    if _row(db).scanning_halted:
        _HALT.set()
    else:
        _HALT.clear()


def is_halted() -> bool:
    return _HALT.is_set()


def halted_in_db(db: Session) -> bool:
    """The persisted state, read without touching the in-process event. The
    process that engaged the switch may not be this one (API vs. worker)."""
    state = db.get(SystemState, 1)
    return bool(state is not None and state.scanning_halted)


def mirror_from_db(db: Session, *, follow_resume: bool) -> bool:
    """Bring this process's event in line with the persisted state; returns
    whether scanning is halted.

    A halt in the database always sets the event. A resume clears it only with
    ``follow_resume`` — for a process that never engages or resumes the switch
    itself (the worker). The API process sets and clears its own event in the
    request that changes the row, and that request's row is not visible here
    until it commits: following a "not halted" read there could un-halt the
    process in the instant after someone pressed the switch."""
    halted = halted_in_db(db)
    if halted:
        _HALT.set()
    elif follow_resume:
        _HALT.clear()
    return halted


def engaged(db: Session) -> bool:
    """Halted according to this process or the database — either is enough to
    refuse to start anything."""
    return is_halted() or halted_in_db(db)


def halt(db: Session, user: User, reason: str) -> SystemState:
    state = _row(db)
    state.scanning_halted = True
    state.halted_by = user.id
    state.halted_at = datetime.now(UTC)
    state.halt_reason = reason
    db.flush()
    _HALT.set()
    return state


def resume(db: Session, user: User) -> SystemState:
    state = _row(db)
    state.scanning_halted = False
    state.halt_reason = ""
    state.halted_by = user.id
    state.halted_at = datetime.now(UTC)
    db.flush()
    _HALT.clear()
    return state


def get_state(db: Session) -> SystemState:
    return _row(db)
