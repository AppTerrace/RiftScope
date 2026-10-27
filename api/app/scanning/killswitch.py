"""Global scanning kill switch.

Halting stops traffic two ways: a process-global event the in-flight scan
transport checks before every request (so running scans abort within one
request), and a persisted SystemState row that is the source of truth, blocks
new scans, and is shown on the dashboard. On startup the event is synced from
the row.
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
