"""One request rate per target across processes.

:mod:`app.scanning.target_rate` keeps everything one process sends to a
target on one clock. The API (retests, test logins) and a separate scan
worker are two processes, each with a clock of its own: a retest during a
scan added its rate to the scan's, and together they went above the ceiling
the client agreed to.

What the two share is the database. Before a request goes out its sender
takes a PostgreSQL advisory lock named after the target and the host, and
the process keeps the lock for the gap the ceiling asks for (a ceiling of
four requests a second: a quarter of a second) and then lets go. The next
sender, in whichever process, waits for the lock. So two requests to one
host of one target are never closer together than the gap, whoever sends
them.

No table and no row: an advisory lock lives in the database server's memory
and goes with the connection that holds it, so a process that dies holds
nobody back. The lock is asked for on a small pool of connections of its
own, never on a request's session.

When the database cannot be asked (not PostgreSQL, no connection to spare,
an error), the sender goes on with the process's own clock, and the turn is
tried again some seconds later. Pacing is not what keeps a scan in scope;
the policy and the gate are, and they do not depend on this module.

Not covered: an external engine that sends through an HTTPS tunnel paces
itself, at the rate it is told (the plan's, under the same ceiling).
"""

from __future__ import annotations

import contextlib
import hashlib
import heapq
import logging
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import DBAPIError, SQLAlchemyError
from sqlalchemy.exc import TimeoutError as PoolTimeout

from app.config import get_settings

log = logging.getLogger("riftscope.rate")

# The first half of every lock's name ("RSrt"): the two-number form of an
# advisory lock is a key space of its own, apart from the one-number locks
# the dispatcher and the report numbering take.
_LOCK_CLASS = 0x52537274
# How long one attempt at the lock waits before asking whether to give up.
_LOCK_SLICE_MS = 250
# After an error the database is left alone for this long.
_RETRY_AFTER = 30.0
# Connections: one per lock held or waited for. Held locks last one gap.
_POOL_SIZE = 4
_POOL_OVERFLOW = 12


@dataclass
class _Held:
    conn: Connection
    release_at: float


_STATE = threading.Condition()
_HELD: dict[int, _Held] = {}
_DUE: list[tuple[float, int]] = []
_ENGINE: Engine | None = None
_OFF_UNTIL = 0.0
_RELEASER: threading.Thread | None = None
# Senders of this process waiting for one name, so that one of them at a
# time asks the database.
_NAME_LOCKS: dict[int, threading.Lock] = {}


def lock_name(target_id: uuid.UUID, key: str) -> int:
    """The second half of the lock's name: 31 bits of a hash of the target
    and the host. Two names that collide share a pace and nothing else."""
    digest = hashlib.sha256(f"{target_id}|{key}".encode()).digest()
    return int.from_bytes(digest[:4], "big") & 0x7FFFFFFF


def _engine() -> Engine | None:
    global _ENGINE
    if _ENGINE is None:
        url = get_settings().database_url
        if not url.startswith("postgresql"):
            return None
        _ENGINE = create_engine(
            url,
            pool_size=_POOL_SIZE,
            max_overflow=_POOL_OVERFLOW,
            pool_timeout=1,
            isolation_level="AUTOCOMMIT",
        )
    return _ENGINE


def _switch_off(why: object) -> None:
    global _OFF_UNTIL
    if time.monotonic() >= _OFF_UNTIL:
        log.warning(
            "The request clock shared between processes cannot be asked (%s); "
            "each process paces itself for the next %d seconds",
            why,
            int(_RETRY_AFTER),
        )
    _OFF_UNTIL = time.monotonic() + _RETRY_AFTER


def _lock_not_available(e: DBAPIError) -> bool:
    return getattr(e.orig, "sqlstate", None) == "55P03"


def _let_go(held: _Held, name: int) -> None:
    try:
        held.conn.execute(text("SELECT pg_advisory_unlock(:c, :n)"), {"c": _LOCK_CLASS, "n": name})
        held.conn.close()
    except SQLAlchemyError:
        # A connection that cannot say so has lost the lock with itself.
        with contextlib.suppress(SQLAlchemyError):
            held.conn.invalidate()


def _release_loop() -> None:
    while True:
        with _STATE:
            while not _DUE:
                _STATE.wait()
            at, name = _DUE[0]
            now = time.monotonic()
            if at > now:
                _STATE.wait(at - now)
                continue
            heapq.heappop(_DUE)
            held = _HELD.get(name)
            if held is None or held.release_at > now:
                # Let go already, or kept longer (a wait the target asked for).
                if held is not None:
                    heapq.heappush(_DUE, (held.release_at, name))
                continue
            del _HELD[name]
            _let_go(held, name)
            _STATE.notify_all()


def _keep(name: int, conn: Connection, seconds: float) -> None:
    """Hold the lock just taken for ``seconds``, then let it go."""
    global _RELEASER
    with _STATE:
        release_at = time.monotonic() + seconds
        _HELD[name] = _Held(conn, release_at)
        heapq.heappush(_DUE, (release_at, name))
        if _RELEASER is None or not _RELEASER.is_alive():
            _RELEASER = threading.Thread(
                target=_release_loop, name="shared-rate-release", daemon=True
            )
            _RELEASER.start()
        _STATE.notify_all()


def _take(name: int, interrupt: Callable[[], bool] | None) -> Connection | None:
    """A connection that holds the lock, or None when the wait was given up
    or the database could not be asked."""
    engine = _engine()
    if engine is None:
        return None
    conn: Connection | None = None
    try:
        conn = engine.connect()
        conn.execute(text(f"SET lock_timeout = '{_LOCK_SLICE_MS}ms'"))
        while True:
            try:
                conn.execute(text("SELECT pg_advisory_lock(:c, :n)"), {"c": _LOCK_CLASS, "n": name})
                return conn
            except DBAPIError as e:
                if not _lock_not_available(e):
                    raise
                if interrupt is not None and interrupt():
                    conn.close()
                    return None
    except (SQLAlchemyError, PoolTimeout) as e:
        _switch_off(type(e).__name__)
        if conn is not None:
            with contextlib.suppress(SQLAlchemyError):
                conn.invalidate()
        return None


def _name_lock(name: int) -> threading.Lock:
    with _STATE:
        lock = _NAME_LOCKS.get(name)
        if lock is None:
            if len(_NAME_LOCKS) > 4096:
                _NAME_LOCKS.clear()
            lock = _NAME_LOCKS[name] = threading.Lock()
        return lock


def turn(
    target_id: uuid.UUID,
    key: str,
    gap: float,
    *,
    interrupt: Callable[[], bool] | None = None,
) -> float:
    """Wait until no process has sent to ``key`` of the target within its gap,
    and mark this moment as a send: the next turn, anywhere, is ``gap``
    seconds from now at the soonest. Returns the seconds waited."""
    if gap <= 0 or time.monotonic() < _OFF_UNTIL:
        return 0.0
    name = lock_name(target_id, key)
    started = time.monotonic()
    with _name_lock(name):
        # This process's own last send to the name: wait out what is left of
        # its gap (its own clock has usually done so already).
        with _STATE:
            while name in _HELD:
                if interrupt is not None and interrupt():
                    return time.monotonic() - started
                _STATE.wait(_LOCK_SLICE_MS / 1000)
        conn = _take(name, interrupt)
        if conn is not None:
            _keep(name, conn, gap)
    return time.monotonic() - started


def hold(target_id: uuid.UUID, key: str, seconds: float) -> None:
    """Nothing to ``key`` of the target for ``seconds`` from now, from any
    process: the wait a target asked for is not one process's alone."""
    if seconds <= 0 or time.monotonic() < _OFF_UNTIL:
        return
    name = lock_name(target_id, key)
    with _STATE:
        held = _HELD.get(name)
        if held is not None:
            held.release_at = max(held.release_at, time.monotonic() + seconds)
            return
    with _name_lock(name):
        conn = _take(name, lambda: True)  # one attempt: whoever holds it is sending
        if conn is not None:
            _keep(name, conn, seconds)


def reset() -> None:
    """Let go of everything and forget the engine (tests, and a process that
    forks)."""
    global _ENGINE, _OFF_UNTIL
    with _STATE:
        for name, held in list(_HELD.items()):
            _let_go(held, name)
        _HELD.clear()
        _DUE.clear()
        _OFF_UNTIL = 0.0
        engine, _ENGINE = _ENGINE, None
        _STATE.notify_all()
    if engine is not None:
        engine.dispose()


def state() -> dict[str, Any]:
    """What the system check shows."""
    return {"shared": _engine() is not None and time.monotonic() >= _OFF_UNTIL}
