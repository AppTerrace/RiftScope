"""The request clock shared between processes (matrix row A3).

One process cannot see another's clock, so the turn is taken from a lock in
the database. The tests that matter here run a second process.
"""

from __future__ import annotations

import logging
import os
import subprocess
import sys
import time
import uuid

import pytest

from app.scanning import shared_rate, target_rate
from app.scanning.settings import MAX_RATE

_SENDER = """
import sys, time, uuid
from app.scanning import shared_rate
target, key, gap, turns = uuid.UUID(sys.argv[1]), sys.argv[2], float(sys.argv[3]), int(sys.argv[4])
print("ready", flush=True)
sys.stdin.readline()
for _ in range(turns):
    shared_rate.turn(target, key, gap)
    print(repr(time.time()), flush=True)
if len(sys.argv) > 5:
    time.sleep(float(sys.argv[5]))
"""


def _other_process(target, key, gap, turns, linger: float | None = None) -> subprocess.Popen:
    args = [sys.executable, "-c", _SENDER, str(target), key, str(gap), str(turns)]
    if linger is not None:
        args.append(str(linger))
    proc = subprocess.Popen(  # noqa: S603  (this interpreter, a script written here)
        args,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        env=dict(os.environ),
        cwd=os.path.dirname(os.path.dirname(__file__)),
    )
    assert proc.stdout is not None
    assert proc.stdout.readline().strip() == "ready"
    return proc


def _go(proc: subprocess.Popen) -> None:
    assert proc.stdin is not None
    proc.stdin.write("go\n")
    proc.stdin.flush()


@pytest.fixture(autouse=True)
def _fresh():
    shared_rate.reset()
    yield
    shared_rate.reset()


def test_the_name_of_a_lock_is_the_targets_and_the_hosts() -> None:
    a, b = uuid.uuid4(), uuid.uuid4()
    assert shared_rate.lock_name(a, "shop.example") == shared_rate.lock_name(a, "shop.example")
    assert shared_rate.lock_name(a, "shop.example") != shared_rate.lock_name(b, "shop.example")
    assert shared_rate.lock_name(a, "shop.example") != shared_rate.lock_name(a, "pay.example")
    assert 0 <= shared_rate.lock_name(a, "shop.example") < 2**31


def test_two_processes_together_keep_the_gap() -> None:
    target, gap, turns = uuid.uuid4(), 0.2, 5
    other = _other_process(target, "shop.example", gap, turns)
    try:
        _go(other)
        mine = []
        for _ in range(turns):
            shared_rate.turn(target, "shop.example", gap)
            mine.append(time.time())
        out, _ = other.communicate(timeout=30)
    finally:
        other.kill()
    theirs = [float(line) for line in out.split()]
    assert len(theirs) == turns
    sent = sorted(mine + theirs)
    gaps = [b - a for a, b in zip(sent, sent[1:], strict=False)]
    # Never closer than the gap (the stamp is taken a moment after the turn).
    assert min(gaps) >= gap - 0.03, gaps
    # And they did take turns: ten requests need nine gaps, not four.
    assert sent[-1] - sent[0] >= 9 * gap - 0.1
    # Each process alone would have been done in four gaps.
    assert sent[-1] - sent[0] < 9 * gap + 3


def test_another_host_or_target_is_not_held_up() -> None:
    target = uuid.uuid4()
    shared_rate.turn(target, "shop.example", 5.0)
    started = time.monotonic()
    shared_rate.turn(target, "pay.example", 5.0)
    shared_rate.turn(uuid.uuid4(), "shop.example", 5.0)
    assert time.monotonic() - started < 1.0


def test_a_process_that_dies_holds_nobody_back() -> None:
    target = uuid.uuid4()
    other = _other_process(target, "shop.example", 60.0, 1)
    _go(other)
    assert other.stdout is not None and other.stdout.readline().strip()
    other.kill()  # with the lock held for a minute
    other.wait(timeout=10)
    started = time.monotonic()
    shared_rate.turn(target, "shop.example", 0.05)
    assert time.monotonic() - started < 3.0


def test_a_stop_ends_the_wait_for_another_processs_gap() -> None:
    target = uuid.uuid4()
    other = _other_process(target, "shop.example", 20.0, 1, linger=20.0)
    try:
        _go(other)
        assert other.stdout is not None and other.stdout.readline().strip()
        started = time.monotonic()
        stop_at = started + 0.4
        shared_rate.turn(target, "shop.example", 0.05, interrupt=lambda: time.monotonic() > stop_at)
        assert 0.3 < time.monotonic() - started < 2.5
    finally:
        other.kill()
        other.wait(timeout=10)


def test_a_wait_the_target_asked_for_holds_other_processes_too() -> None:
    target = uuid.uuid4()
    shared_rate.turn(target, "shop.example", 0.05)
    other = _other_process(target, "shop.example", 0.05, 1)
    try:
        shared_rate.hold(target, "shop.example", 1.0)
        held_at = time.time()
        _go(other)
        out, _ = other.communicate(timeout=30)
    finally:
        other.kill()
    assert float(out.split()[0]) - held_at >= 0.95


def test_without_the_database_each_process_paces_itself(monkeypatch, caplog) -> None:
    # Alembic's logging setup, run once for the test database, switches off
    # the loggers that existed before it.
    monkeypatch.setattr(logging.getLogger("riftscope.rate"), "disabled", False)

    def broken():
        from sqlalchemy.exc import OperationalError

        raise OperationalError("connect", {}, Exception("down"))

    class Engine:
        connect = staticmethod(broken)

    monkeypatch.setattr(shared_rate, "_engine", lambda: Engine())
    target = uuid.uuid4()
    with caplog.at_level(logging.WARNING, logger="riftscope"):
        assert shared_rate.turn(target, "shop.example", 0.5) < 0.2
        # Left alone for a while: no second attempt, no second warning.
        assert shared_rate.turn(target, "shop.example", 0.5) < 0.05
    assert len([r for r in caplog.records if "shared between processes" in r.message]) == 1
    shared_rate.hold(target, "shop.example", 5.0)  # nothing to do, and no error


def test_a_targets_limiter_takes_its_turn_at_the_gap_of_the_ceiling(monkeypatch) -> None:
    turns: list[tuple[uuid.UUID, str, float]] = []
    held: list[tuple[uuid.UUID, str, float]] = []
    monkeypatch.setattr(
        shared_rate, "turn", lambda t, key, gap, interrupt=None: turns.append((t, key, gap)) or 0.0
    )
    monkeypatch.setattr(shared_rate, "hold", lambda t, key, s: held.append((t, key, s)))
    target = uuid.uuid4()
    target_rate.limiter(target, 4.0, ceiling=4.0).acquire("shop.example")
    target_rate.limiter(target, 1000.0).acquire("pay.example")
    # A ceiling above the installation's hard limit is the hard limit.
    target_rate.limiter(target, 1000.0, ceiling=500).acquire("cdn.example")
    assert turns == [
        (target, "shop.example", 0.25),
        (target, "pay.example", 1 / MAX_RATE),
        (target, "cdn.example", 1 / MAX_RATE),
    ]
    target_rate.limiter(target, 4.0).hold("shop.example", 7.0)
    assert held == [(target, "shop.example", 7.0)]
    # A stop during the process's own wait sends nothing, and takes no turn.
    turns.clear()
    slow = target_rate.limiter(target, 0.1, ceiling=4.0)
    slow.acquire("slow.example")
    slow.acquire("slow.example", interrupt=lambda: True)
    assert [t[1] for t in turns] == ["slow.example"]
