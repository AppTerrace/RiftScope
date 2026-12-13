"""External worker mode (RS_SCAN_WORKER=external): the API only queues; the
worker claims from the database and observes stop requests and the kill switch
there. The worker's loop steps are called directly; one test at the end runs
the real ``python -m app.worker`` process against the test database."""

import os
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.db import get_sessionmaker
from app.enums import ScanStatus
from app.main import create_app
from app.models import AuditLog, Scan, SystemState
from app.rbac import Role
from app.scanning import checks, dispatch, killswitch, runner
from tests.stored_diagnostics import stored_diagnostics
from tests.test_scan_queue import approve, plan, wait_for
from tests.test_scans import _ready_scannable_target

SM = get_sessionmaker()


@pytest.fixture
def external(monkeypatch):
    """This process is an API in front of a separate worker."""
    monkeypatch.setattr(dispatch, "is_external", lambda: True)


@pytest.fixture
def hold(monkeypatch):
    from app.enums import TestClass  # imported here: pytest would try to collect it

    entered, release = threading.Event(), threading.Event()
    real = checks.CHECKS[TestClass.SECURITY_HEADERS]

    def held(c, base_url, ctx):
        entered.set()
        release.wait(15)
        yield from real(c, base_url, ctx)

    monkeypatch.setitem(checks.CHECKS, TestClass.SECURITY_HEADERS, held)
    yield entered, release
    release.set()


def test_worker_mode_setting(monkeypatch) -> None:
    from app.config import Settings

    assert Settings().scan_worker == "embedded"  # the single-process default
    monkeypatch.setenv("RS_SCAN_WORKER", "external")
    monkeypatch.setenv("RS_SCAN_WORKER_ID", "worker-eu-1")
    assert Settings().scan_worker == "external"
    monkeypatch.setattr("app.scanning.dispatch.get_settings", Settings)
    assert dispatch.is_external()
    assert dispatch.owner_id(worker=True) == "worker-eu-1"
    assert dispatch.owner_id() == "api"
    monkeypatch.setenv("RS_SCAN_WORKER", "sideways")
    with pytest.raises(ValueError):
        Settings()


def test_the_api_queues_and_the_worker_claims_and_runs(
    client, make_user, login, make_project, db, vuln_server, external
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
    tester = make_user(Role.TESTER)
    login(tester)
    scan = plan(client, target)
    queued = approve(client, scan)
    # The API did not execute it: queued, no thread, nothing sent.
    assert queued["status"] == "queued" and queued["queue_position"] == 1
    assert not runner.is_active(db.get(Scan, scan["id"]).id)
    time.sleep(0.3)
    assert client.get(f"/api/scans/{scan['id']}").json()["status"] == "queued"

    worker = dispatch.ExecutorLoop(SM, "worker-1")
    started = worker.poll_once()
    assert [str(s) for s in started] == [scan["id"]]
    assert worker.poll_once() == []  # claimed once
    done = wait_for(client, scan["id"])
    assert done["status"] == "completed" and done["findings_total"] > 0
    assert dispatch.wait_idle(10)
    row = db.get(Scan, scan["id"])
    db.refresh(row)
    assert row.claimed_by == "worker-1"
    executed = db.scalar(select(AuditLog).where(AuditLog.action == "scan.executed"))
    assert executed.details["runner"] == "worker-1" and executed.actor_id == tester.id
    actions = [
        a.action
        for a in db.scalars(
            select(AuditLog).where(AuditLog.entity_id == scan["id"]).order_by(AuditLog.id)
        )
    ]
    assert actions == ["scan.plan", "scan.approve", "scan.queued", "scan.start", "scan.executed"]


def test_the_worker_observes_a_stop_request_from_the_database(
    client, make_user, login, make_project, db, vuln_server, external, hold
) -> None:
    entered, release = hold
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    scan = plan(client, target)
    approve(client, scan)
    worker = dispatch.ExecutorLoop(SM, "worker-1")
    worker.poll_once()
    assert entered.wait(5)

    # "Another process" asks for the stop: forget this process's in-memory view
    # so only the database row can carry it.
    sid = db.get(Scan, scan["id"]).id
    real_request_stop = runner.request_stop
    runner_calls: list = []

    def api_side_request_stop(scan_id):
        runner_calls.append(scan_id)
        return False  # the API process is not running it

    runner.request_stop = api_side_request_stop
    try:
        r = client.post(f"/api/scans/{scan['id']}/stop")
    finally:
        runner.request_stop = real_request_stop
    assert r.status_code == 200, r.text
    # Not closed out by the API (it is the worker's scan); only flagged.
    assert r.json()["status"] == "running" and r.json()["stop_requested"] is True
    assert sid not in runner._STOP_REQUESTED

    dispatch.sync_signals(SM)  # the worker's next poll
    assert sid in runner._STOP_REQUESTED
    release.set()
    final = wait_for(client, scan["id"])
    assert final["status"] == "cancelled" and "Stopped" in stored_diagnostics(db, final).error
    assert not killswitch.is_halted()


def test_the_api_shows_what_a_worker_run_scan_is_doing(
    client, make_user, login, make_project, db, vuln_server, external, hold, monkeypatch
) -> None:
    """Live progress lives in the memory of the process running the scan. With
    a separate worker the API saw none, and the scan read "Scanning..." with
    no check, and no Nuclei counters, for its whole run."""
    from app.models import ScanLiveProgress

    entered, release = hold
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    scan = plan(client, target)
    approve(client, scan)
    worker = dispatch.ExecutorLoop(SM, "worker-1")
    worker.poll_once()
    assert entered.wait(5)
    sid = db.get(Scan, scan["id"]).id
    live = runner.progress(sid)
    assert (live["phase"], live["check"]) == ("checks", "security_headers")

    # The API is another process: it cannot see the worker's memory.
    monkeypatch.setattr(runner, "progress", lambda scan_id: None)
    assert client.get(f"/api/scans/{scan['id']}").json()["progress"] is None

    dispatch.sync_signals(SM)  # the worker's next poll publishes it
    shown = client.get(f"/api/scans/{scan['id']}").json()["progress"]
    assert (shown["phase"], shown["check"]) == ("checks", "security_headers")
    # The whole run rides along: every stage, and the one at work.
    assert [s["key"] for s in shown["stages"] if s["state"] == "running"] == ["security_headers"]
    assert shown["stages"][-1] == {
        "key": "store",
        "kind": "store",
        "state": "pending",
        "started_at": None,
        "seconds": None,
        "requests": 0,
        "detail": "",
    }
    assert shown["step"] == 1 and shown["steps"] == len(shown["stages"])

    # A row from a worker that stopped writing says nothing about the scan now.
    with SM() as other:
        row = other.get(ScanLiveProgress, sid)
        row.updated_at = datetime.now(UTC) - runner.STORED_PROGRESS_TTL * 2
        other.commit()
    assert client.get(f"/api/scans/{scan['id']}").json()["progress"] is None

    release.set()
    final = wait_for(client, scan["id"])
    assert final["status"] == "completed", final
    with SM() as other:
        assert other.get(ScanLiveProgress, sid) is None


def test_the_worker_observes_the_kill_switch_from_the_database(
    client, make_user, login, make_project, db, vuln_server, external, hold
) -> None:
    entered, release = hold
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    scan = plan(client, target)
    approve(client, scan)
    worker = dispatch.ExecutorLoop(SM, "worker-1")
    worker.poll_once()
    assert entered.wait(5)
    try:
        # Engaged by the API process: only the row changes, not this process's event.
        db.merge(SystemState(id=1, scanning_halted=True, halt_reason="incident"))
        db.commit()
        assert not killswitch.is_halted()
        worker.poll_once()
        assert killswitch.is_halted()
        release.set()
        assert wait_for(client, scan["id"])["status"] == "killed"
        assert dispatch.wait_idle(10)
        # Resumed in the database: the worker follows on its next poll.
        db.merge(SystemState(id=1, scanning_halted=False))
        db.commit()
        worker.poll_once()
        assert not killswitch.is_halted()
    finally:
        killswitch._HALT.clear()


def test_the_embedded_loop_never_un_halts_the_api_process(db) -> None:
    """In the API the request that engages the switch sets the in-process flag
    before its transaction commits. A poll landing in that instant reads "not
    halted" from the database; it must not clear the flag."""
    embedded = dispatch.ExecutorLoop(SM, dispatch.EMBEDDED_OWNER)
    try:
        killswitch._HALT.set()  # the kill-switch request, not yet committed
        embedded.poll_once()
        assert killswitch.is_halted()
        # A halt that is only in the database (another API replica) is still picked up.
        killswitch._HALT.clear()
        db.merge(SystemState(id=1, scanning_halted=True))
        db.commit()
        embedded.poll_once()
        assert killswitch.is_halted()
    finally:
        killswitch._HALT.clear()


def _scan_row(db, target, status, claimed_by=None) -> Scan:
    scan = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=target.created_by,
        status=status,
        claimed_by=claimed_by,
        approved_at=datetime.now(UTC),
    )
    db.add(scan)
    db.commit()
    return scan


def test_queueing_never_overwrites_a_worker_claim(db, make_target, external) -> None:
    """The worker may claim an approved scan before the API gets to mark it
    queued; the API must then leave it running, or it would be claimed twice."""
    target = make_target(ready=True)
    scan = _scan_row(db, target, ScanStatus.APPROVED)
    with SM() as worker_db:
        assert dispatch._claim(worker_db, "worker-1") == [scan.id]
    try:
        dispatch.submit(scan.id, SM)  # the API's "mark it queued", arriving late
        db.refresh(scan)
        assert scan.status == ScanStatus.RUNNING and scan.claimed_by == "worker-1"
        with SM() as worker_db:
            assert dispatch._claim(worker_db, "worker-2") == []
    finally:
        runner._ACTIVE.discard(scan.id)


def test_recovery_only_fails_the_scans_an_executor_owned(db, make_target) -> None:
    target = make_target(ready=True)
    mine = _scan_row(db, target, ScanStatus.RUNNING, "worker-1")
    theirs = _scan_row(db, target, ScanStatus.RUNNING, "worker-2")
    embedded = _scan_row(db, target, ScanStatus.RUNNING, "api")
    legacy = _scan_row(db, target, ScanStatus.RUNNING, None)  # from before executors were named
    queued = _scan_row(db, target, ScanStatus.QUEUED)
    approved = _scan_row(db, target, ScanStatus.APPROVED)

    assert runner.recover_interrupted(db, owner="worker-1") == 1
    db.commit()
    assert mine.status == ScanStatus.FAILED and "restarted" in mine.error
    assert theirs.status == embedded.status == legacy.status == ScanStatus.RUNNING

    assert runner.recover_interrupted(db, owner="api") == 2
    db.commit()
    assert embedded.status == legacy.status == ScanStatus.FAILED
    assert theirs.status == ScanStatus.RUNNING
    # Waiting scans survive a restart: they are still in the queue.
    assert queued.status == ScanStatus.QUEUED and approved.status == ScanStatus.APPROVED


def test_worker_startup_recovers_its_own_scans(db, make_target) -> None:
    from app import worker

    target = make_target(ready=True)
    mine = _scan_row(db, target, ScanStatus.RUNNING, "worker-1")
    theirs = _scan_row(db, target, ScanStatus.RUNNING, "worker-2")
    assert worker.startup("worker-1") == 1
    db.refresh(mine)
    db.refresh(theirs)
    assert mine.status == ScanStatus.FAILED and theirs.status == ScanStatus.RUNNING


def test_api_startup_in_external_mode_leaves_running_scans_alone(
    db, make_target, monkeypatch
) -> None:
    target = make_target(ready=True)
    by_worker = _scan_row(db, target, ScanStatus.RUNNING, "worker")
    by_api = _scan_row(db, target, ScanStatus.RUNNING, "api")
    monkeypatch.setattr(dispatch, "is_external", lambda: True)
    app = create_app()
    with TestClient(app):  # runs the startup and shutdown events
        assert getattr(app.state, "scan_executor", None) is None  # no loop in the API
    db.refresh(by_worker)
    db.refresh(by_api)
    assert by_worker.status == by_api.status == ScanStatus.RUNNING


def test_api_startup_in_embedded_mode_recovers_only_its_own(db, make_target) -> None:
    target = make_target(verified=True)  # not ready: a queued scan here will not start
    by_worker = _scan_row(db, target, ScanStatus.RUNNING, "worker")
    by_api = _scan_row(db, target, ScanStatus.RUNNING, "api")
    app = create_app()
    with TestClient(app):
        assert app.state.scan_executor is not None  # the API serves the queue itself
    db.refresh(by_worker)
    db.refresh(by_api)
    assert by_api.status == ScanStatus.FAILED and by_worker.status == ScanStatus.RUNNING


def test_the_worker_process_end_to_end(
    client, make_user, login, make_project, db, vuln_server, external
) -> None:
    """The real thing: a separate ``python -m app.worker`` process claims a
    scan this (API) process queued, runs it against the local test server and
    writes the result, with nothing shared but the database."""
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    scan = plan(client, target)
    assert approve(client, scan)["status"] == "queued"

    env = {
        **os.environ,
        "RS_SCAN_WORKER": "external",
        "RS_SCAN_WORKER_ID": "worker-e2e",
        "RS_SCAN_POLL_SECONDS": "0.3",
    }
    api_dir = os.path.join(os.path.dirname(__file__), "..")
    proc = subprocess.Popen(  # noqa: S603
        [sys.executable, "-m", "app.worker"],
        cwd=api_dir,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        done = wait_for(client, scan["id"], timeout=45)
        assert done["status"] == "completed", done
        assert done["findings_total"] > 0 and done["requests_made"] > 0
        assert done["summary"]["counts"]["new"] == done["findings_total"]
        row = db.get(Scan, scan["id"])
        db.refresh(row)
        assert row.claimed_by == "worker-e2e"
        # The worker wrote the audit entry for the run it executed.
        deadline = time.time() + 10
        while time.time() < deadline:
            db.expire_all()
            entry = db.scalar(select(AuditLog).where(AuditLog.action == "scan.executed"))
            if entry is not None:
                break
            time.sleep(0.1)
        assert entry is not None and entry.details["runner"] == "worker-e2e"
    finally:
        proc.terminate()
        try:
            output, _ = proc.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            output, _ = proc.communicate()
    assert "scan worker 'worker-e2e' started" in output, output
    assert "scan worker 'worker-e2e' stopped" in output, output  # SIGTERM: a clean stop
    assert proc.returncode == 0, output


def test_the_housekeeping_threads_end_with_the_service(db) -> None:
    """They used to outlive it: started once per process and never stopped, they
    went on querying the database after shutdown."""
    import threading

    def running() -> set[str]:
        names = {"riftscope-sweep", "riftscope-notify", "scan-executor"}
        return {t.name for t in threading.enumerate() if t.is_alive()} & names

    assert running() == set()
    app = create_app()
    with TestClient(app):
        assert running() == {"riftscope-sweep", "riftscope-notify", "scan-executor"}
    assert running() == set()
    # And they start again with the next start of the service.
    with TestClient(app):
        assert {"riftscope-sweep", "riftscope-notify"} <= running()
    assert running() == set()
