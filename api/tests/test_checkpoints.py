"""What a run's stages found is written down as each ends, and a run that
never stores its own findings is closed out with it.

Before: a scan worker killed at about 150 requests left a scan that read
"failed, 0 findings" — everything it had found was in its memory.
"""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import func, select

from app.db import get_sessionmaker
from app.enums import Confidence, ScanIntensity, ScanProfile, ScanStatus, Severity
from app.models import AuditLog, Finding, FindingExchange, Scan, ScanCheckpoint
from app.scanning import checkpoints, dispatch, monitor, runner
from app.scanning import settings as scan_settings
from app.scanning.normalize import RawFinding, normalize
from app.scanning.planner import build_plan

from .test_scan_engine import _approved_scan
from .test_scan_monitor import TIMEOUT, _running_scan, _silence
from .test_scans import _ready_scannable_target

SM = get_sessionmaker()
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def _finding(target_id, endpoint="/search", param="q", severity=Severity.HIGH, **kw):
    raw = RawFinding(
        title=kw.pop("title", f"Parameter '{param}' causes a database error"),
        description="A quote in the value reached a query.",
        severity=severity,
        confidence=kw.pop("confidence", Confidence.MEDIUM),
        cwe="CWE-89",
        owasp_category="A03:2021",
        cvss_vector=VECTOR,
        endpoint=endpoint,
        param=param,
        evidence='near "\'": syntax error',
        test_class=kw.pop("test_class", "input_reflection"),
        **kw,
    )
    return normalize(raw, str(target_id))


def _rows(db, scan_id) -> list[ScanCheckpoint]:
    db.expire_all()
    return list(
        db.scalars(
            select(ScanCheckpoint)
            .where(ScanCheckpoint.scan_id == scan_id)
            .order_by(ScanCheckpoint.seq)
        )
    )


# ── A finding there and back ─────────────────────────────────────────────────


def test_a_finding_reads_back_from_a_checkpoint_as_it_was_written() -> None:
    target, function = uuid.uuid4(), uuid.uuid4()
    n = _finding(target, references=["https://example.test/advisory"], cve="CVE-2024-0001")
    n.extra["catalog_function_id"] = function
    n.proof = [
        {"position": 0, "role": "proof", "method": "GET", "url": "/search?q='", "status": 500}
    ]
    back = checkpoints.from_json(checkpoints.to_json(n))
    assert back.fingerprint == n.fingerprint and back.title == n.title
    assert back.severity is Severity.HIGH and back.confidence is Confidence.MEDIUM
    assert back.engine is n.engine and back.cvss_score == n.cvss_score
    assert back.references == ["https://example.test/advisory"] and back.cve == "CVE-2024-0001"
    assert back.extra == {"catalog_function_id": function}
    assert back.proof == n.proof
    assert back.screenshot is None  # a picture is not kept in a checkpoint
    with pytest.raises((KeyError, ValueError)):
        checkpoints.from_json({"title": "not a finding"})


def test_a_writer_that_cannot_write_does_not_break_the_run() -> None:
    def refuses(row) -> None:
        raise OSError("the database is away")

    write = checkpoints.Writer(uuid.uuid4(), refuses)
    write("security_headers", [_finding(uuid.uuid4())])  # logged, and no more
    assert write.kept == 0
    write("nothing_found", [])
    assert write.seq == 1  # a stage that found nothing writes nothing


# ── A whole run ──────────────────────────────────────────────────────────────


def _plan(target):
    return build_plan(
        ScanProfile.FULL,
        ScanIntensity.ACTIVE,
        target,
        settings=scan_settings.ScanSettings(rate_active=50),
    )


def test_a_run_writes_down_each_stage_and_takes_it_away_when_it_stores(
    db, make_project, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
    scan = _approved_scan(db, target, _plan(target))
    write, close = checkpoints.live_writer(SM)
    seen: list[tuple[str, int]] = []

    def noting(row: ScanCheckpoint) -> None:
        seen.append((row.stage, len(row.findings)))
        write(row)
        # There while the run is still out: another session can read it.
        with SM() as other:
            assert other.scalar(
                select(func.count())
                .select_from(ScanCheckpoint)
                .where(ScanCheckpoint.scan_id == scan.id)
            ) == len(seen)

    try:
        runner._execute(db, scan, None, detach=False, write_checkpoint=noting)
        db.commit()
    finally:
        close()
    assert scan.status == ScanStatus.COMPLETED, scan.error
    # Each stage that found something wrote it down as it ended…
    assert len(seen) >= 3 and all(n > 0 for _stage, n in seen)
    assert {stage for stage, _n in seen} <= {e for e in scan.engines}
    # …and together they held at least what the run stored (the store folds).
    assert sum(n for _stage, n in seen) >= scan.findings_total > 0
    # The findings are stored: the checkpoints are gone.
    assert _rows(db, scan.id) == []


def test_a_run_whose_own_store_fails_keeps_what_its_stages_wrote_down(
    db, make_project, vuln_server, monkeypatch
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
    scan = _approved_scan(db, target, _plan(target))
    real, calls = runner._persist, []

    def fails_once(*args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("the store broke")
        return real(*args, **kwargs)

    monkeypatch.setattr(runner, "_persist", fails_once)
    write, close = checkpoints.live_writer(SM)
    try:
        runner._execute(db, scan, None, detach=False, write_checkpoint=write)
        db.commit()
    finally:
        close()
    db.refresh(scan)
    assert scan.status == ScanStatus.FAILED
    assert scan.error == f"the store broke; {runner.KEPT_NOTE}"
    assert runner.KEPT_NOTE in scan.partial_reason
    assert scan.findings_total > 0 and len(scan.finding_ids) == scan.findings_total
    stored = db.scalars(select(Finding).where(Finding.target_id == target.id)).all()
    assert len(stored) == scan.findings_total
    assert all(f.last_scan_id == scan.id for f in stored)
    # With their proof, as a run's own findings have it.
    assert db.scalar(select(func.count()).select_from(FindingExchange)) > 0
    assert _rows(db, scan.id) == []


# ── A run nobody is running any more ─────────────────────────────────────────


def _left_behind(db, scan, target) -> None:
    """Two stages' checkpoints of ``scan``, as a run that then died left them:
    three findings, one of them found by both stages at different weights."""
    write, close = checkpoints.live_writer(SM)
    save = checkpoints.Writer(scan.id, write, authenticated=True)
    try:
        save(
            "input_reflection",
            [
                _finding(target.id, "/search", "q", Severity.HIGH),
                _finding(target.id, "/items", "id", Severity.HIGH),
            ],
        )
        save(
            "active_sql_injection",
            [
                # The same place and weakness, proven: the one that showed more.
                _finding(
                    target.id,
                    "/search",
                    "q",
                    Severity.CRITICAL,
                    title="SQL injection in parameter 'q'",
                    confidence=Confidence.HIGH,
                    test_class="active_sql_injection",
                ),
                _finding(target.id, "/login", "email", Severity.HIGH),
            ],
        )
    finally:
        close()


def test_a_lost_executors_scan_is_closed_out_with_what_its_stages_found(
    db, make_project, vuln_server
) -> None:
    dead = dispatch.ExecutorLoop(SM, "worker-dead")
    dead.poll_once()
    scan = _running_scan(db, make_project, vuln_server, "worker-dead")
    target = scan.target
    _left_behind(db, scan, target)
    assert len(_rows(db, scan.id)) == 2

    _silence("worker-dead", TIMEOUT + 60)
    assert monitor.reap_lost(db, timeout=TIMEOUT, confirm=0) == [scan.id]
    db.commit()
    db.refresh(scan)

    assert scan.status == ScanStatus.FAILED
    assert scan.error.startswith("Interrupted: the scan executor 'worker-dead' stopped responding")
    assert scan.error.endswith(f"; {runner.KEPT_NOTE}. Plan the scan again.")
    assert "3 finding(s) of 2 stage(s)" in scan.partial_reason
    assert scan.findings_total == 3 and scan.findings_new == 3
    found = {
        (f.endpoint, f.param): f
        for f in db.scalars(select(Finding).where(Finding.target_id == target.id))
    }
    assert set(found) == {("/search", "q"), ("/items", "id"), ("/login", "email")}
    # Folded as a run's own store folds: the proven one stands for both.
    assert found[("/search", "q")].severity is Severity.CRITICAL
    assert found[("/search", "q")].title == "SQL injection in parameter 'q'"
    assert sorted(scan.finding_ids) == sorted(str(f.id) for f in found.values())
    entry = db.scalar(select(AuditLog).where(AuditLog.action == "scan.interrupted"))
    assert entry.details["findings_kept"] == 3
    assert _rows(db, scan.id) == []
    # A scan that failed decides nothing about what is "no longer observed".
    assert scan.status != ScanStatus.COMPLETED


def test_a_worker_that_starts_again_keeps_what_its_last_run_found(
    db, make_project, vuln_server
) -> None:
    scan = _running_scan(db, make_project, vuln_server, "worker-1")
    _left_behind(db, scan, scan.target)
    assert runner.recover_interrupted(db, owner="worker-1") == 1
    db.commit()
    db.refresh(scan)
    assert scan.status == ScanStatus.FAILED and scan.findings_total == 3
    assert scan.error == (
        "Interrupted: the service restarted during this run; "
        f"{runner.KEPT_NOTE}. Plan the scan again."
    )
    assert _rows(db, scan.id) == []


def test_a_scan_with_nothing_written_down_is_closed_out_as_before(
    db, make_project, vuln_server
) -> None:
    scan = _running_scan(db, make_project, vuln_server, "worker-1")
    assert runner.salvage(db, scan) == 0
    assert runner.recover_interrupted(db, owner="worker-1") == 1
    db.commit()
    db.refresh(scan)
    assert scan.error == "Interrupted: the service restarted during this run. Plan the scan again."
    assert scan.findings_total == 0 and not scan.partial_reason


def test_a_row_that_cannot_be_read_costs_that_finding_alone(db, make_project, vuln_server) -> None:
    scan = _running_scan(db, make_project, vuln_server, "worker-1")
    good = checkpoints.to_json(_finding(scan.target_id, "/a", "x"))
    db.add(
        ScanCheckpoint(
            scan_id=scan.id,
            seq=1,
            stage="input_reflection",
            findings=[good, {"title": "half a finding"}],
        )
    )
    db.commit()
    kept = checkpoints.load(db, scan.id)
    assert len(kept.findings) == 1 and kept.unreadable == 1
    assert runner.salvage(db, scan) == 1


def test_the_default_timeout_for_a_lost_executor_stays_above_the_scans_own_grace() -> None:
    from app.config import Settings

    cfg = Settings()
    assert cfg.scan_executor_timeout_seconds == 90
    assert cfg.scan_signal_grace_effective < cfg.scan_executor_timeout_seconds
    assert cfg.scan_executor_problem is None
    # The two clocks the other way round are refused, as before.
    assert Settings(scan_signal_grace_seconds=120).scan_executor_problem is not None


@pytest.fixture
def external(monkeypatch):
    """This process is an API in front of a separate worker."""
    monkeypatch.setattr(dispatch, "is_external", lambda: True)


def test_a_worker_killed_in_the_middle_costs_the_stage_it_was_in_not_the_run(
    client, make_user, login, make_project, db, vuln_server, external
) -> None:
    """The real thing, as the review found it: a separate worker process is
    killed (SIGKILL — no handler runs) while it scans. What its finished
    stages had found is in the database already, and the reaper that closes
    the scan out stores it."""
    import os
    import subprocess
    import sys
    import time

    from app.rbac import Role

    from .test_scan_queue import approve, plan

    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    scan = plan(client, target)
    assert approve(client, scan)["status"] == "queued"
    scan_id = uuid.UUID(scan["id"])
    env = {
        **os.environ,
        "RS_SCAN_WORKER": "external",
        "RS_SCAN_WORKER_ID": "worker-killed",
        "RS_SCAN_POLL_SECONDS": "0.3",
    }
    proc = subprocess.Popen(  # noqa: S603
        [sys.executable, "-m", "app.worker"],
        cwd=os.path.join(os.path.dirname(__file__), ".."),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        # Until two stages have written down what they found, mid-run.
        deadline = time.time() + 40
        written = 0
        while time.time() < deadline:
            written = len(_rows(db, scan_id))
            status = db.scalar(select(Scan.status).where(Scan.id == scan_id))
            if written >= 2 or status != ScanStatus.RUNNING and status != ScanStatus.QUEUED:
                break
            time.sleep(0.1)
        assert written >= 2, f"the run wrote {written} checkpoint(s) before it ended"
        assert db.scalar(select(Scan.status).where(Scan.id == scan_id)) == ScanStatus.RUNNING
    finally:
        proc.kill()
        proc.wait(timeout=15)

    held = sum(len(row.findings) for row in _rows(db, scan_id))
    assert held > 0
    # Nothing of it is a finding yet: the run never got to its store.
    assert db.scalar(select(func.count()).select_from(Finding)) == 0

    _silence("worker-killed", TIMEOUT + 60)
    assert monitor.reap_lost(db, timeout=TIMEOUT, confirm=0) == [scan_id]
    db.commit()
    row = db.get(Scan, scan_id)
    db.refresh(row)
    assert row.status == ScanStatus.FAILED
    assert row.error.endswith(f"; {runner.KEPT_NOTE}. Plan the scan again.")
    assert 0 < row.findings_total <= held
    assert db.scalar(select(func.count()).select_from(Finding)) == row.findings_total
    assert _rows(db, scan_id) == []
    # What it sent before it was killed is on the scan as well.
    assert client.get(f"/api/scans/{scan_id}/requests").json()
