"""A scan can be watched, and a scan nobody is running is not left "running".

- every run records its stages, live and when it ends;
- executors report themselves, and the scans of one that is gone are closed
  out (by another executor, by the API, or by Stop);
- an executor that can no longer be told to stop ends its own scans;
- a shutdown drains instead of dropping;
- one broken engine does not cost the run what the checks found;
- a running scan does not hold a database connection while it is out on the
  network;
- ``/api/system/scan-monitor`` says whether all of that is healthy.
"""

import threading
import time
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, update

from app.db import get_engine, get_sessionmaker
from app.enums import ScanEngine, ScanIntensity, ScanProfile, ScanStatus
from app.models import AuditLog, Finding, Scan, ScanExecutor
from app.rbac import Role
from app.scanning import checks, dispatch, killswitch, monitor, runner
from app.scanning import settings as scan_settings
from app.scanning import stages as stage
from app.scanning.planner import build_plan
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.stages import RunStages
from app.scanning.transport import ScanHalted, ScopedHttpClient
from tests.test_scan_engine import _approved_scan
from tests.test_scan_queue import approve, plan, wait_for
from tests.test_scans import _ready_scannable_target

SM = get_sessionmaker()
TIMEOUT = 180.0


@pytest.fixture
def hold(monkeypatch):
    """Scans pause inside their first check until ``release`` is set."""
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


@pytest.fixture
def external(monkeypatch):
    """This process is an API in front of a separate worker."""
    monkeypatch.setattr(dispatch, "is_external", lambda: True)


def _silence(owner: str, seconds: float, *, stopped: bool = False) -> None:
    """Make an executor's last report ``seconds`` old."""
    with SM() as db:
        db.execute(
            update(ScanExecutor)
            .where(ScanExecutor.owner == owner)
            .values(last_seen_at=datetime.now(UTC) - timedelta(seconds=seconds), stopped=stopped)
        )
        db.commit()


# ── Stages ───────────────────────────────────────────────────────────────────


def test_stages_record_what_became_of_each() -> None:
    clock = iter([0.0, 1.5, 10.0, 10.25]).__next__
    run = RunStages(
        [("auth.login", stage.AUTH), ("security_headers", stage.CHECK), ("store", stage.STORE)],
        clock=clock,
    )
    assert run.total == 3 and run.step == 0 and run.current is None
    run.begin("auth.login")
    assert run.current == "auth.login" and run.step == 1
    run.end("auth.login", stage.DONE, requests=2)
    run.begin("security_headers")
    # The run is cut short here: the stage at work is where it broke off, and
    # the one that never began is marked as never run.
    run.close(stage.STOPPED, "halted by the kill switch")
    login, headers, store = run.as_list()
    assert (login["state"], login["seconds"], login["requests"]) == ("done", 1.5, 2)
    assert (headers["state"], headers["seconds"]) == ("stopped", 0.25)
    assert headers["detail"] == "halted by the kill switch"
    assert (store["state"], store["started_at"], store["seconds"]) == ("skipped", None, None)
    assert store["detail"] == "not run — halted by the kill switch"
    # Closing again changes nothing that already ended.
    run.close(stage.FAILED, "later")
    assert run.as_list() == [login, headers, store]


def test_how_a_check_and_an_engine_stage_ended() -> None:
    assert stage.check_state(failed=False, detail="") == stage.DONE
    assert stage.check_state(failed=False, detail="Incomplete — 2 of 9 got no answer") == (
        stage.PARTIAL
    )
    assert stage.check_state(failed=True, detail="Check did not finish (ValueError: x)") == (
        stage.FAILED
    )
    assert stage.check_state(failed=False, detail="stopped before it finished") == stage.STOPPED
    assert stage.check_state(failed=False, detail="not run — the request budget was reached") == (
        stage.SKIPPED
    )
    assert stage.engine_state({"available": False}, False) == stage.SKIPPED
    assert stage.engine_state({"available": True, "detail": "80 templates run"}, True) == stage.DONE
    assert stage.engine_state({"available": True, "partial": True}, False) == stage.PARTIAL
    assert stage.engine_state({"available": True, "failed": True}, False) == stage.FAILED
    assert stage.engine_state(
        {"available": True, "detail": "stopped by the kill switch"}, False
    ) == (stage.STOPPED)


def test_a_finished_scan_says_what_it_went_through(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    scan = plan(client, target)
    approve(client, scan)
    done = wait_for(client, scan["id"])
    assert done["status"] == "completed", done

    timeline = done["timeline"]
    # One stage per planned check, in the plan's order, then storing.
    assert [s["key"] for s in timeline] == [*done["plan"]["test_classes"], "store"]
    assert {s["state"] for s in timeline} <= {"done", "partial"}
    assert all(s["started_at"] and s["seconds"] is not None for s in timeline)
    # The stages account for every request the run sent.
    assert sum(s["requests"] for s in timeline) == done["requests_made"] > 0
    assert timeline[-1]["detail"].startswith(f"{done['findings_total']} finding(s) stored")
    assert done["claimed_by"] == "api"
    # A list of scans does not carry every run's stages; the detail does.
    [row] = client.get("/api/scans").json()
    assert row["id"] == scan["id"] and row["timeline"] == []
    # Nothing of the run is left in this process.
    sid = db.get(Scan, scan["id"]).id
    assert runner.progress(sid) is None and sid not in runner._STAGES


def test_a_running_scan_shows_the_whole_run(
    client, make_user, login, make_project, db, vuln_server, hold
) -> None:
    entered, release = hold
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    scan = plan(client, target)
    approve(client, scan)
    assert entered.wait(5)
    live = client.get(f"/api/scans/{scan['id']}").json()["progress"]
    states = [s["state"] for s in live["stages"]]
    assert states[0] == "running" and set(states[1:]) == {"pending"}
    assert (live["step"], live["steps"]) == (1, len(states))
    assert live["sent"] == 0 and live["budget"] == scan["plan"]["max_requests"]
    assert live["active_at"]
    release.set()
    assert wait_for(client, scan["id"])["status"] == "completed"


# ── One broken engine ────────────────────────────────────────────────────────


class _BrokenEngine:
    engine = ScanEngine.NUCLEI

    def is_available(self) -> bool:
        return True

    def run(self, *args, **kwargs):
        raise OSError("no space left on device")


def test_an_engine_that_raises_does_not_cost_the_run_its_findings(
    db, make_project, vuln_server, monkeypatch
) -> None:
    """The built-in checks were protected from each other, the engines were
    not: an adapter that raised failed the whole scan, and everything the
    checks had found went with it."""
    monkeypatch.setitem(runner.ENGINES, ScanEngine.NUCLEI, _BrokenEngine())
    target = _ready_scannable_target(db, make_project, vuln_server)
    scan = _approved_scan(
        db,
        target,
        build_plan(
            ScanProfile.FULL,
            ScanIntensity.PASSIVE,
            target,
            use_nuclei=True,
            nuclei_available=True,
            settings=scan_settings.ScanSettings(rate_passive=50),
        ),
    )
    runner.execute(db, scan)
    db.commit()

    assert scan.status == ScanStatus.COMPLETED, scan.error
    assert scan.findings_total > 0
    assert db.scalar(select(Finding).where(Finding.last_scan_id == scan.id)) is not None
    assert scan.partial_reason == "the nuclei engine did not finish"
    nuclei = scan.engines["nuclei"]
    assert nuclei["failed"] is True and nuclei["complete"] is False
    assert "OSError: no space left on device" in nuclei["detail"]
    by_key = {s["key"]: s for s in scan.timeline}
    assert by_key["nuclei"]["state"] == "failed" and by_key["store"]["state"] == "done"


# ── Nuclei runs last ─────────────────────────────────────────────────────────


class _QuietEngine:
    """An engine that finds nothing, and says when it ran."""

    def __init__(self, engine: ScanEngine, ran: list[str]) -> None:
        self.engine, self.ran = engine, ran

    def is_available(self) -> bool:
        return True

    def run(self, *args, **kwargs):
        from app.scanning.engines import EngineResult

        self.ran.append(self.engine.value)
        return EngineResult(self.engine, True, [])


def test_nuclei_is_the_last_thing_to_test_the_target(
    db, make_project, vuln_server, monkeypatch
) -> None:
    """Nuclei ran between the built-in checks and everything else. It closes
    the run now: after ZAP and after the destructive classes — and a plan that
    still lists it first (made before this) runs in the same order."""
    from app.enums import DESTRUCTIVE_TEST_CLASSES
    from tests.test_destructive import _destructive_target

    ran: list[str] = []
    for engine in (ScanEngine.NUCLEI, ScanEngine.ZAP):
        monkeypatch.setitem(runner.ENGINES, engine, _QuietEngine(engine, ran))
    real = runner.destructive.run_destructive_check

    def destructive_check(dc, *args, **kwargs):
        ran.append(dc.value)
        return real(dc, *args, **kwargs)

    monkeypatch.setattr(runner.destructive, "run_destructive_check", destructive_check)
    target = _destructive_target(db, make_project, vuln_server, granted=True)
    planned = build_plan(
        ScanProfile.FULL,
        ScanIntensity.PASSIVE,
        target,
        destructive=True,
        use_nuclei=True,
        nuclei_available=True,
        use_zap=True,
        zap_available=True,
        settings=scan_settings.ScanSettings(rate_passive=50),
    )
    # The plan lists the engines in the order they run.
    assert [t.value for t in planned.test_classes][-2:] == ["zap", "nuclei"]
    destructive = [d.value for d in DESTRUCTIVE_TEST_CLASSES]
    builtin = [t.value for t in planned.test_classes][:-2]

    for listed in (["zap", "nuclei"], ["nuclei", "zap"]):
        ran.clear()
        scan = _approved_scan(db, target, planned)
        scan.test_classes = [*builtin, *listed]
        scan.destructive = True
        db.commit()
        runner.execute(db, scan)
        db.commit()

        assert scan.status == ScanStatus.COMPLETED, scan.error
        assert ran == ["zap", *destructive, "nuclei"]
        assert [s["key"] for s in scan.timeline] == [
            *builtin,
            "zap",
            *destructive,
            "nuclei",
            "store",
        ]


# ── The rate limiter gives way ───────────────────────────────────────────────


def test_a_wait_for_the_next_request_gives_way_to_a_halt() -> None:
    slept: list[float] = []
    halted = {"now": False}

    def sleep(seconds: float) -> None:
        slept.append(seconds)
        halted["now"] = True  # the kill switch is engaged during the first slice

    clock = iter([0.0, 0.0]).__next__
    limiter = RateLimiter(0.1, clock=clock, sleep=sleep)  # one request every 10 s
    sent: list[str] = []
    client = ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"app.example"}),
            window_start=datetime.now(UTC) - timedelta(hours=1),
            window_end=datetime.now(UTC) + timedelta(hours=1),
        ),
        rate_limiter=limiter,
        resolver=lambda host: ["93.184.216.34"],
        sender=lambda method, url, timeout, headers, body: (sent.append(url), (200, {}, ""))[1],
        halt_check=lambda: halted["now"],
    )
    client.get("https://app.example/")  # the first request has nothing to wait for
    with pytest.raises(ScanHalted):
        client.get("https://app.example/next")
    # The ten-second wait ended at its first slice, and the request it was for
    # never left: not sent, not logged as sent, not counted against the budget.
    assert slept == [0.25]
    assert sent == ["https://app.example/"]
    assert client.request_count == 1 and client.sent == 1


# ── Executors report themselves ──────────────────────────────────────────────


def test_an_executor_reports_itself_on_every_poll(db) -> None:
    worker = dispatch.ExecutorLoop(SM, "worker-1", poll_seconds=2.0)
    worker.poll_once()
    [seen] = monitor.executors(db, TIMEOUT)
    assert (seen.owner, seen.kind, seen.state, seen.running) == ("worker-1", "worker", "alive", 0)
    assert seen.pid > 0 and seen.silent_seconds < 5

    _silence("worker-1", 20)
    assert monitor.executors(db, TIMEOUT)[0].state == "late"
    assert not monitor.is_gone(db, "worker-1", TIMEOUT)
    _silence("worker-1", TIMEOUT + 5)
    assert monitor.executors(db, TIMEOUT)[0].state == "lost"
    assert monitor.is_gone(db, "worker-1", TIMEOUT)
    # It is back: the next poll says so.
    worker.poll_once()
    assert monitor.executors(db, TIMEOUT)[0].state == "alive"
    # A goodbye is a stop, at once, however recent.
    worker.beat(stopped=True)
    assert monitor.executors(db, TIMEOUT)[0].state == "stopped"
    # One that never reported is unknown, not gone.
    assert not monitor.is_gone(db, "worker-9", TIMEOUT)
    assert dispatch.ExecutorLoop(SM, dispatch.EMBEDDED_OWNER).kind == "embedded"


def _running_scan(db, make_project, vuln_server, owner: str) -> Scan:
    """A scan the database calls running, claimed by ``owner`` — which is not
    running it (its process is gone)."""
    target = _ready_scannable_target(db, make_project, vuln_server)
    scan = _approved_scan(db, target, build_plan(ScanProfile.FULL, ScanIntensity.PASSIVE, target))
    scan.status = ScanStatus.RUNNING
    scan.started_at = datetime.now(UTC) - timedelta(minutes=10)
    scan.claimed_by = owner
    db.commit()
    return scan


def test_the_scans_of_a_lost_executor_are_closed_out(db, make_project, vuln_server) -> None:
    """A worker that died left its scans "running" for ever: a slot and a
    target held, until a worker with the same id happened to start again."""
    from app.models import ScanLiveProgress

    dead = dispatch.ExecutorLoop(SM, "worker-dead")
    dead.poll_once()
    scan = _running_scan(db, make_project, vuln_server, "worker-dead")
    db.add(
        ScanLiveProgress(
            scan_id=scan.id,
            updated_at=datetime.now(UTC),
            progress={
                "phase": "checks",
                "stages": [
                    {"key": "security_headers", "kind": "check", "state": "done", "requests": 1},
                    {"key": "cors_misconfig", "kind": "check", "state": "running"},
                    {"key": "store", "kind": "store", "state": "pending"},
                ],
            },
        )
    )
    db.commit()

    # Reporting: nothing to do.
    assert dispatch.reap(SM) == []
    _silence("worker-dead", TIMEOUT + 60)
    # Silent — but a first look is not acted on (a reader back from a database
    # outage sees every executor silent for an instant).
    assert monitor.reap_lost(db, timeout=TIMEOUT) == []
    db.rollback()
    assert db.get(Scan, scan.id).status == ScanStatus.RUNNING
    # Still silent on the second look: closed out.
    assert monitor.reap_lost(db, timeout=TIMEOUT, confirm=0) == [scan.id]
    db.commit()

    db.refresh(scan)
    assert scan.status == ScanStatus.FAILED and scan.finished_at is not None
    assert scan.error.startswith(
        "Interrupted: the scan executor 'worker-dead' stopped responding (last heard from 4 min"
    )
    # Where it broke off, from the last progress the executor published.
    assert [(s["key"], s["state"]) for s in scan.timeline] == [
        ("security_headers", "done"),
        ("cors_misconfig", "failed"),
        ("store", "skipped"),
    ]
    assert db.get(ScanLiveProgress, scan.id) is None
    entry = db.scalar(select(AuditLog).where(AuditLog.action == "scan.interrupted"))
    assert entry.entity_id == str(scan.id)
    assert entry.details["reason"] == "executor_lost" and entry.details["runner"] == "worker-dead"
    # Its slot and its target are free again: the next scan of the target starts.
    assert db.scalar(select(Scan).where(Scan.status == ScanStatus.RUNNING)) is None


def test_an_executor_that_came_back_keeps_its_scans(db, make_project, vuln_server) -> None:
    worker = dispatch.ExecutorLoop(SM, "worker-1")
    worker.poll_once()
    scan = _running_scan(db, make_project, vuln_server, "worker-1")
    _silence("worker-1", TIMEOUT + 60)
    assert monitor.reap_lost(db, timeout=TIMEOUT) == []  # suspected
    db.rollback()
    worker.beat()  # …and heard from again before the second look
    assert monitor.reap_lost(db, timeout=TIMEOUT, confirm=0) == []
    db.rollback()
    assert monitor._SUSPECTS == {}
    assert db.get(Scan, scan.id).status == ScanStatus.RUNNING
    # A scan claimed by an executor that never reported is not anyone's to close.
    other = _running_scan(db, make_project, vuln_server, "worker-from-an-older-build")
    assert monitor.reap_lost(db, timeout=TIMEOUT, confirm=0) == []
    db.rollback()
    assert db.get(Scan, other.id).status == ScanStatus.RUNNING


def test_a_run_that_was_taken_for_lost_and_finishes_has_the_last_word(
    client, make_user, login, make_project, db, vuln_server, hold
) -> None:
    """An executor whose loop is stuck stops reporting while its scans go on.
    This process does not take its own running scan for lost; and when a row
    was closed out by somebody else and the run then ends, the row is the
    run's account, whole — not its status over the other's error."""
    entered, release = hold
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    dispatch.ExecutorLoop(SM, dispatch.EMBEDDED_OWNER).beat()
    scan = plan(client, target)
    approve(client, scan)
    assert entered.wait(5)

    _silence("api", TIMEOUT + 60)
    assert monitor.reap_lost(db, timeout=TIMEOUT, confirm=0) == []  # it is running right here
    db.rollback()
    assert client.get(f"/api/scans/{scan['id']}").json()["status"] == "running"

    # Another process had no way to know, and closed it out.
    with SM() as other:
        other.execute(
            update(Scan)
            .where(Scan.id == scan["id"])
            .values(
                status=ScanStatus.FAILED,
                error="Interrupted: the scan executor 'api' stopped responding",
                finished_at=datetime.now(UTC),
            )
        )
        other.commit()
    release.set()
    assert dispatch.wait_idle(15)
    done = client.get(f"/api/scans/{scan['id']}").json()
    assert (done["status"], done["error"]) == ("completed", "")
    assert done["findings_total"] > 0 and done["timeline"][-1]["state"] == "done"


def test_an_executor_that_said_goodbye_is_not_waited_for(db, make_project, vuln_server) -> None:
    worker = dispatch.ExecutorLoop(SM, "worker-1")
    worker.poll_once()
    scan = _running_scan(db, make_project, vuln_server, "worker-1")
    worker.beat(stopped=True)
    assert dispatch.reap(SM) == [scan.id]  # no timeout, no second look
    db.refresh(scan)
    assert scan.status == ScanStatus.FAILED
    assert "the scan executor 'worker-1' was stopped during this run" in scan.error


def test_stop_closes_a_scan_whose_executor_is_gone(
    client, make_user, login, make_project, db, vuln_server, external
) -> None:
    """Stop left a worker's scan to that worker. With the worker gone, that
    meant it could not be stopped at all."""
    worker = dispatch.ExecutorLoop(SM, "worker-1")
    worker.poll_once()
    login(make_user(Role.TESTER))
    scan = _running_scan(db, make_project, vuln_server, "worker-1")

    # The worker is reporting: the stop is its to act on.
    r = client.post(f"/api/scans/{scan.id}/stop")
    assert r.status_code == 200 and r.json()["status"] == "running"
    with SM() as other:
        other.execute(update(Scan).where(Scan.id == scan.id).values(stop_requested=False))
        other.commit()

    _silence("worker-1", TIMEOUT + 30)
    r = client.post(f"/api/scans/{scan.id}/stop")
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "cancelled"
    assert r.json()["error"] == "Stopped; the executor that was running it is no longer there"


def test_a_run_that_could_not_record_its_end_is_closed_out(db, make_project, vuln_server) -> None:
    scan = _running_scan(db, make_project, vuln_server, "api")
    # Its thread in this process is over, and the row still says running.
    dispatch._ENDED_HERE.add(scan.id)
    assert dispatch.close_ended(SM, "api") == [scan.id]
    db.refresh(scan)
    assert scan.status == ScanStatus.FAILED and scan.error.startswith("Interrupted: the run ended")
    assert not dispatch._ENDED_HERE
    # A run that did record its end is simply forgotten.
    dispatch._ENDED_HERE.add(scan.id)
    assert dispatch.close_ended(SM, "api") == []
    assert not dispatch._ENDED_HERE


# ── The dead-man's switch, and shutdown ──────────────────────────────────────


def test_a_scan_nobody_can_stop_any_more_stops_itself(
    client, make_user, login, make_project, db, vuln_server, hold
) -> None:
    """The kill switch reaches a worker's scans through its poll of the
    database. With the database out of reach the switch could be engaged and
    the scan would go on sending."""
    entered, release = hold
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    scan = plan(client, target)
    approve(client, scan)
    assert entered.wait(5)
    assert runner.signals_silent_for() is None  # nothing is watching yet

    runner.arm_signal_watch(0.05)  # an executor loop is running…
    runner.signals_synced()
    assert runner.signals_silent_for() is None
    time.sleep(0.15)  # …and has not read the signals since
    assert runner.signals_silent_for() > 0.05
    release.set()
    done = wait_for(client, scan["id"])
    runner.disarm_signal_watch()

    assert done["status"] == "failed"
    assert done["error"].startswith(
        "Interrupted: the executor could not read the kill switch or stop requests for"
    )
    assert "what it had found is kept" in done["error"]
    assert done["partial_reason"] == done["error"][len("Interrupted: ") :].split(";")[0]
    states = {s["key"]: s["state"] for s in done["timeline"]}
    assert states["security_headers"] == "stopped" and states["store"] == "done"
    assert "skipped" in states.values()
    assert not killswitch.is_halted()


def test_an_executor_loop_arms_and_feeds_the_switch(monkeypatch) -> None:
    from app.config import Settings

    loop = dispatch.ExecutorLoop(SM, "worker-1", poll_seconds=30.0, tick_seconds=3600.0)
    # Never so short that two slow polls trip it; off when configured off.
    monkeypatch.setattr(dispatch, "get_settings", lambda: Settings(scan_signal_grace_seconds=60))
    assert loop.signal_grace() == 150.0
    monkeypatch.setattr(dispatch, "get_settings", lambda: Settings(scan_signal_grace_seconds=0))
    assert loop.signal_grace() == 0.0
    monkeypatch.setattr(dispatch, "get_settings", lambda: Settings(scan_signal_grace_seconds=600))

    polled = threading.Event()
    real = loop.poll_once

    def poll_once():
        out = real()
        polled.set()
        return out

    loop.poll_once = poll_once
    loop.start()
    assert polled.wait(10)
    assert runner._SIGNAL_WATCH["grace"] == 600.0 and runner.signals_silent_for() is None
    loop.stop(wait=5)
    assert runner._SIGNAL_WATCH["grace"] == 0.0  # nobody polls any more


def test_a_shutdown_drains_instead_of_dropping(
    client, make_user, login, make_project, db, vuln_server, hold
) -> None:
    """Stopping the process used to end its scans without a trace: the row
    said "running" until the next start, and what the run had found was gone."""
    entered, release = hold
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    first, second = plan(client, target), plan(client, target)
    approve(client, first)
    assert approve(client, second)["status"] == "queued"  # one scan per target
    assert entered.wait(5)

    loop = dispatch.ExecutorLoop(SM, dispatch.EMBEDDED_OWNER)
    drained: list[bool] = []
    stopping = threading.Thread(target=lambda: drained.append(loop.shutdown(grace=15)))
    stopping.start()
    time.sleep(0.2)
    assert runner.shutting_down()
    release.set()
    stopping.join(20)
    assert drained == [True]

    done = client.get(f"/api/scans/{first['id']}").json()
    assert done["status"] == "failed"
    assert done["error"] == (
        "Interrupted: the scan executor was shut down; what it had found is kept. "
        "Plan the scan again."
    )
    assert done["partial_reason"] == "the scan executor was shut down"
    assert done["timeline"][-1]["key"] == "store" and done["timeline"][-1]["state"] == "done"
    # Nothing new starts in a process that is leaving: the queue is the next one's.
    assert client.get(f"/api/scans/{second['id']}").json()["status"] == "queued"
    assert dispatch.dispatch(SM, dispatch.EMBEDDED_OWNER) == []
    assert monitor.executors(db, TIMEOUT)[0].state == "stopped"
    # (The next process, or this one going on after all.)
    runner.cancel_shutdown()
    dispatch.dispatch(SM, dispatch.EMBEDDED_OWNER)
    assert wait_for(client, second["id"])["status"] == "completed"


# ── No connection held while a scan is out on the network ────────────────────


def test_a_running_scan_holds_no_database_connection(
    client, make_user, login, make_project, db, vuln_server, hold
) -> None:
    """Each running scan sat idle in a transaction for its whole run and kept
    one pooled connection: at the highest concurrency Scan configuration
    allows, more than the pool has."""
    entered, release = hold
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    scan = plan(client, target)
    db.rollback()  # this test's own session holds none either
    pool = get_engine().pool
    before = pool.checkedout()
    approve(client, scan)
    assert entered.wait(5)
    time.sleep(0.1)
    assert pool.checkedout() == before
    release.set()
    done = wait_for(client, scan["id"])
    assert done["status"] == "completed" and done["findings_total"] > 0


# ── The monitor ──────────────────────────────────────────────────────────────


def test_the_monitor_says_what_scanning_is_doing(
    client, make_user, login, make_project, db, vuln_server, hold
) -> None:
    entered, release = hold
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    loop = dispatch.ExecutorLoop(SM, dispatch.EMBEDDED_OWNER)
    loop.poll_once()
    first, second = plan(client, target), plan(client, target)
    approve(client, first)
    approve(client, second)
    assert entered.wait(5)
    loop.beat()

    r = client.get("/api/system/scan-monitor?strict=true")
    assert r.status_code == 200, r.text
    snap = r.json()
    assert snap["ok"] is True and snap["alerts"] == []
    assert snap["mode"] == "embedded" and snap["halted"] is False
    assert snap["concurrency"] == {"limit": 2, "running": 1}
    [executor] = snap["executors"]
    assert (executor["owner"], executor["state"], executor["running"]) == ("api", "alive", 1)
    assert snap["queue"]["waiting"] == 1 and snap["queue"]["oldest_wait_seconds"] < 30
    assert snap["queue"]["awaiting_approval"] == 0
    [running] = snap["running"]
    assert running["id"] == first["id"] and running["target_hostname"] == "localhost"
    assert (running["claimed_by"], running["executor_state"]) == ("api", "alive")
    assert (running["stage"], running["step"]) == ("security_headers", 1)
    assert running["reporting"] is True and running["stalled"] is False

    # A built-in stage that has done nothing for minutes is not waiting on a
    # slow request (each has a wall-clock limit): say so.
    sid = db.get(Scan, first["id"]).id
    runner._PROGRESS[sid]["active_at"] = (datetime.now(UTC) - timedelta(minutes=5)).isoformat()
    snap = client.get("/api/system/scan-monitor").json()
    assert snap["running"][0]["stalled"] is True
    [alert] = snap["alerts"]
    assert (alert["level"], alert["code"], alert["scan_id"]) == (
        "warning",
        "scan_stalled",
        first["id"],
    )
    assert (
        alert["message"] == "The scan of localhost has done nothing for 5 min (in security_headers)"
    )
    assert snap["ok"] is True  # worth a look, not an outage

    release.set()
    assert wait_for(client, first["id"])["status"] == "completed"
    assert wait_for(client, second["id"])["status"] == "completed"
    snap = client.get("/api/system/scan-monitor").json()
    assert snap["running"] == [] and snap["queue"]["waiting"] == 0
    assert snap["recent"] == {"hours": 24, "partial": 0, "completed": 2}


def test_the_monitor_raises_what_needs_attention(
    client, make_user, login, make_project, db, vuln_server, external
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    # An API in front of a worker that is not there.
    snap = client.get("/api/system/scan-monitor?strict=true")
    assert snap.status_code == 200  # nothing waits: worth knowing, not an outage
    [alert] = snap.json()["alerts"]
    assert (alert["level"], alert["code"]) == ("warning", "no_executor")

    scan = plan(client, target)
    assert approve(client, scan)["status"] == "queued"
    r = client.get("/api/system/scan-monitor?strict=true")
    assert r.status_code == 503  # a plain HTTP check can page on this
    snap = r.json()
    assert snap["ok"] is False and snap["mode"] == "external"
    [alert] = snap["alerts"]
    assert (alert["level"], alert["code"]) == ("danger", "no_executor")
    assert "1 approved scan(s) are waiting" in alert["message"]
    assert client.get("/api/system/scan-monitor").status_code == 200  # the same body, unjudged

    # A worker arrives and takes it; then goes silent with the scan in its hands.
    worker = dispatch.ExecutorLoop(SM, "worker-1")
    worker.beat()
    assert client.get("/api/system/scan-monitor?strict=true").status_code == 200
    with SM() as other:
        other.execute(
            update(Scan)
            .where(Scan.id == scan["id"])
            .values(status=ScanStatus.RUNNING, claimed_by="worker-1", started_at=datetime.now(UTC))
        )
        other.commit()
    _silence("worker-1", TIMEOUT + 240)
    r = client.get("/api/system/scan-monitor?strict=true")
    assert r.status_code == 503
    codes = {a["code"]: a for a in r.json()["alerts"]}
    assert set(codes) == {"no_executor", "executor_lost"}
    assert codes["executor_lost"]["executor"] == "worker-1"
    assert "stopped responding 7 min ago" in codes["executor_lost"]["message"]
    [running] = r.json()["running"]
    assert running["executor_state"] == "lost" and running["reporting"] is False

    # The API's own housekeeping closes it out (the worker was the only one).
    monitor._SUSPECTS["worker-1"] = time.monotonic() - 60  # seen silent a minute ago
    from app import sweeps

    assert sweeps.run_once(SM, sweeps.MINUTE_JOBS)["scan_watch"] == 1
    assert client.get(f"/api/scans/{scan['id']}").json()["status"] == "failed"

    # A worker retired long ago, with nothing in its name, is history, not health.
    _silence("worker-1", 2 * 3600)
    snap = client.get("/api/system/scan-monitor").json()
    assert snap["executors"] == [] and {a["code"] for a in snap["alerts"]} == {"no_executor"}

    killswitch_on = client.post("/api/system/kill-switch", json={"reason": "drill"})
    assert killswitch_on.status_code == 200, killswitch_on.text
    try:
        codes = {a["code"] for a in client.get("/api/system/scan-monitor").json()["alerts"]}
        assert "kill_switch" in codes
    finally:
        login(make_user(Role.ADMIN, email="admin@example.test"))
        assert client.post("/api/system/resume").status_code == 200


def test_the_monitor_is_for_those_who_run_scans(client, make_user, login) -> None:
    assert client.get("/api/system/scan-monitor").status_code == 401
    login(make_user(Role.DEVELOPER))
    assert client.get("/api/system/scan-monitor").status_code == 403
