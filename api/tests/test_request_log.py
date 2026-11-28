"""The request log: written a few rows at a time, and not kept for ever.

Each request a scan sent was one INSERT and one COMMIT, in step with the
scan, and no row was ever removed (REL-10).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select

from app import sweeps
from app.config import get_settings
from app.db import get_sessionmaker
from app.models import ScanRequest
from app.scanning import runner
from tests.test_scan_changes import _scan


def _row(scan, seq: int) -> ScanRequest:
    return ScanRequest(
        scan_id=scan.id,
        seq=seq,
        check="x",
        method="GET",
        url=f"http://t.test/{seq}",
        allowed=True,
        status=200,
        reasons=[],
        elapsed_ms=1,
    )


def _count(db, scan) -> int:
    db.expire_all()
    return db.scalar(
        select(func.count()).select_from(ScanRequest).where(ScanRequest.scan_id == scan.id)
    )


def test_rows_are_written_in_batches_and_none_is_left_behind(db, make_target, monkeypatch) -> None:
    monkeypatch.setattr(runner, "REQUEST_LOG_SECONDS", 3600.0)  # only the count decides here
    scan = _scan(db, make_target(ready=True), finished_minutes_ago=0, checks=[])
    db.commit()
    write, close = runner.live_request_writer(get_sessionmaker())
    for seq in range(1, runner.REQUEST_LOG_BATCH):
        write(_row(scan, seq))
    assert _count(db, scan) == 0  # gathered, not yet written
    write(_row(scan, runner.REQUEST_LOG_BATCH))
    assert _count(db, scan) == runner.REQUEST_LOG_BATCH
    for seq in range(runner.REQUEST_LOG_BATCH + 1, runner.REQUEST_LOG_BATCH + 4):
        write(_row(scan, seq))
    close()  # what is left is written when the run ends
    assert _count(db, scan) == runner.REQUEST_LOG_BATCH + 3


def test_a_quiet_moment_writes_what_has_gathered(db, make_target, monkeypatch) -> None:
    monkeypatch.setattr(runner, "REQUEST_LOG_SECONDS", 0.0)
    scan = _scan(db, make_target(ready=True), finished_minutes_ago=0, checks=[])
    db.commit()
    write, close = runner.live_request_writer(get_sessionmaker())
    write(_row(scan, 1))
    assert _count(db, scan) == 1  # a second has "passed": it is there to watch
    close()


def test_a_row_the_database_refuses_does_not_break_the_scan(db, make_target, monkeypatch) -> None:
    monkeypatch.setattr(runner, "REQUEST_LOG_SECONDS", 0.0)
    scan = _scan(db, make_target(ready=True), finished_minutes_ago=0, checks=[])
    db.commit()
    write, close = runner.live_request_writer(get_sessionmaker())
    write(_row(scan, 1))
    write(_row(scan, 1))  # the same number twice: refused, logged, and the writer goes on
    write(_row(scan, 2))
    close()
    assert _count(db, scan) == 2


def test_one_refused_row_does_not_cost_its_batch(db, make_target, monkeypatch) -> None:
    monkeypatch.setattr(runner, "REQUEST_LOG_SECONDS", 3600.0)
    scan = _scan(db, make_target(ready=True), finished_minutes_ago=0, checks=[])
    db.commit()
    write, close = runner.live_request_writer(get_sessionmaker())
    for seq in (1, 2, 2, 3):  # one number twice, in one batch
        write(_row(scan, seq))
    close()
    assert _count(db, scan) == 3


def test_old_logs_are_removed_and_recent_ones_kept(db, make_target, monkeypatch) -> None:
    target = make_target(ready=True)
    old = _scan(db, target, finished_minutes_ago=0, checks=[])
    old.finished_at = datetime.now(UTC) - timedelta(days=400)
    recent = _scan(db, target, finished_minutes_ago=5, checks=[])
    db.add_all([_row(old, 1), _row(old, 2), _row(recent, 1)])
    db.commit()

    out = sweeps.run_once(get_sessionmaker(), {"r": sweeps._request_log_retention})
    assert out["r"] == {"removed": 2}
    assert _count(db, old) == 0 and _count(db, recent) == 1

    # Told to keep them for good, it removes nothing.
    db.add(_row(old, 3))
    db.commit()
    monkeypatch.setenv("RS_SCAN_REQUEST_LOG_DAYS", "0")
    get_settings.cache_clear()
    try:
        assert sweeps.run_once(get_sessionmaker(), {"r": sweeps._request_log_retention})["r"] == {
            "removed": 0
        }
    finally:
        get_settings.cache_clear()
    assert _count(db, old) == 1


def test_what_the_log_holds_is_written_when_a_stage_ends(db, make_target, monkeypatch) -> None:
    """A worker killed mid-run keeps the requests of its finished stages: the
    runner has the writer write what it holds as each stage ends, without
    waiting for a batch to fill or a second to pass."""
    monkeypatch.setattr(runner, "REQUEST_LOG_SECONDS", 3600.0)
    scan = _scan(db, make_target(ready=True), finished_minutes_ago=0, checks=[])
    db.commit()
    write, close = runner.live_request_writer(get_sessionmaker())
    for seq in range(1, 4):
        write(_row(scan, seq))
    assert _count(db, scan) == 0  # held: no batch filled, no second passed
    write.flush()
    assert _count(db, scan) == 3
    close()
