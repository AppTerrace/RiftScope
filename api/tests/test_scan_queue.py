"""The scan queue: concurrency limits, one scan per target, the checks repeated
when a queued scan actually starts, and stopping a scan that never ran."""

import threading
import time
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app.db import get_sessionmaker
from app.enums import ScanStatus
from app.models import AuditLog, Project, Scan
from app.rbac import Role
from app.scanning import checks, dispatch, killswitch, runner
from tests.test_scans import _ready_scannable_target

DONE = ("completed", "failed", "killed", "blocked", "cancelled")


@pytest.fixture
def hold(monkeypatch):
    """Scans pause inside their first check until ``release`` is set, so a test
    can look at the queue while one is running."""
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


def set_limit(client, n: int) -> None:
    defaults = client.get("/api/system/scan-settings").json()["defaults"]
    r = client.put("/api/system/scan-settings", json={**defaults, "max_concurrent_scans": n})
    assert r.status_code == 200, r.text


def plan(client, target, **body) -> dict:
    r = client.post(f"/api/targets/{target.id}/scans", json={"intensity": "passive", **body})
    assert r.status_code == 201, r.text
    return r.json()


def approve(client, scan: dict) -> dict:
    r = client.post(f"/api/scans/{scan['id']}/approve", json={})
    assert r.status_code == 200, r.text
    return r.json()


def wait_for(client, scan_id: str, statuses=DONE, timeout: float = 20.0) -> dict:
    deadline = time.time() + timeout
    while True:
        s = client.get(f"/api/scans/{scan_id}").json()
        if s["status"] in statuses:
            return s
        assert time.time() < deadline, f"scan stayed {s['status']}"
        time.sleep(0.1)


def audit_actions(db, scan_id: str) -> list[str]:
    db.expire_all()
    rows = db.scalars(
        select(AuditLog).where(AuditLog.entity_id == str(scan_id)).order_by(AuditLog.id)
    )
    return [r.action for r in rows]


def test_engine_setting_max_concurrent_scans(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    body = client.get("/api/system/scan-settings").json()
    assert body["defaults"]["max_concurrent_scans"] == 2
    for bad in (0, 21):
        r = client.put(
            "/api/system/scan-settings", json={**body["defaults"], "max_concurrent_scans": bad}
        )
        assert r.status_code == 422
    set_limit(client, 5)
    assert client.get("/api/system/scan-settings").json()["settings"]["max_concurrent_scans"] == 5


def test_a_scan_waits_for_a_free_slot_and_starts_when_one_frees(
    client, make_user, login, make_project, db, vuln_server, hold
) -> None:
    entered, release = hold
    login(make_user(Role.ADMIN))
    set_limit(client, 1)
    first = plan(client, _ready_scannable_target(db, make_project, vuln_server))
    second = plan(client, _ready_scannable_target(db, make_project, vuln_server))
    third = plan(client, _ready_scannable_target(db, make_project, vuln_server))

    assert approve(client, first)["status"] == "running"  # a free slot: starts at once
    assert entered.wait(5)
    queued = approve(client, second)
    assert queued["status"] == "queued" and queued["queue_position"] == 1
    assert approve(client, third)["queue_position"] == 2
    rows = {r["id"]: r for r in client.get("/api/scans").json()}
    assert rows[second["id"]]["queue_position"] == 1
    assert rows[third["id"]]["queue_position"] == 2
    assert rows[first["id"]]["queue_position"] is None
    assert client.get(f"/api/scans/{second['id']}").json()["requests_made"] == 0

    release.set()
    a = wait_for(client, first["id"])
    b = wait_for(client, second["id"])
    c = wait_for(client, third["id"])
    assert [a["status"], b["status"], c["status"]] == ["completed"] * 3
    # Oldest approval first, and never two at once under a limit of one.
    assert a["finished_at"] <= b["started_at"] <= b["finished_at"] <= c["started_at"]
    assert b["queue_position"] is None
    dispatch.wait_idle()
    actions = audit_actions(db, second["id"])
    assert actions == ["scan.plan", "scan.approve", "scan.queued", "scan.start", "scan.executed"]


def test_only_one_scan_runs_on_a_target_at_a_time(
    client, make_user, login, make_project, db, vuln_server, hold
) -> None:
    entered, release = hold
    login(make_user(Role.ADMIN))
    target = _ready_scannable_target(db, make_project, vuln_server)
    first, second = plan(client, target), plan(client, target)
    assert approve(client, first)["status"] == "running"
    assert entered.wait(5)
    # Two slots by default, but the target is busy.
    assert approve(client, second)["status"] == "queued"
    entry = db.scalar(
        select(AuditLog).where(AuditLog.action == "scan.queued", AuditLog.entity_id == second["id"])
    )
    assert "this target" in entry.details["reason"]
    release.set()
    a, b = wait_for(client, first["id"]), wait_for(client, second["id"])
    assert a["status"] == b["status"] == "completed"
    assert a["finished_at"] <= b["started_at"]


def test_stopping_a_queued_scan_cancels_it_without_running(
    client, make_user, login, make_project, db, vuln_server, hold
) -> None:
    entered, release = hold
    login(make_user(Role.ADMIN))
    set_limit(client, 1)
    first = plan(client, _ready_scannable_target(db, make_project, vuln_server))
    second = plan(client, _ready_scannable_target(db, make_project, vuln_server))
    approve(client, first)
    assert entered.wait(5)
    assert approve(client, second)["status"] == "queued"

    r = client.post(f"/api/scans/{second['id']}/stop")
    assert r.status_code == 200, r.text
    stopped = r.json()
    assert stopped["status"] == "cancelled" and "never ran" in stopped["error"]
    assert client.post(f"/api/scans/{second['id']}/stop").status_code == 409  # already ended

    release.set()
    assert wait_for(client, first["id"])["status"] == "completed"
    dispatch.wait_idle()
    final = client.get(f"/api/scans/{second['id']}").json()
    assert final["status"] == "cancelled"
    assert final["started_at"] is None and final["requests_made"] == 0
    assert client.get(f"/api/scans/{second['id']}/requests").json() == []
    assert audit_actions(db, second["id"])[-1] == "scan.stop"


def test_a_queued_scan_is_blocked_if_the_gate_fails_when_it_starts(
    client, make_user, login, make_project, db, vuln_server, hold
) -> None:
    entered, release = hold
    login(make_user(Role.ADMIN))
    set_limit(client, 1)
    first = plan(client, _ready_scannable_target(db, make_project, vuln_server))
    later_target = _ready_scannable_target(db, make_project, vuln_server)
    second = plan(client, later_target)
    approve(client, first)
    assert entered.wait(5)
    assert approve(client, second)["status"] == "queued"  # the gate passed at approval

    # While it waits, the project's authorization window closes.
    project = db.get(Project, later_target.project_id)
    project.window_end = datetime.now(UTC) - timedelta(minutes=1)
    db.commit()

    release.set()
    assert wait_for(client, first["id"])["status"] == "completed"
    blocked = wait_for(client, second["id"])
    assert blocked["status"] == "blocked"
    assert any("window" in r for r in blocked["blocked_reasons"])
    assert blocked["requests_made"] == 0 and blocked["started_at"] is None
    dispatch.wait_idle()
    assert audit_actions(db, second["id"])[-1] == "scan.blocked"


def test_the_kill_switch_ends_queued_scans_too(
    client, make_user, login, make_project, db, vuln_server, hold
) -> None:
    entered, release = hold
    login(make_user(Role.ADMIN))
    set_limit(client, 1)
    first = plan(client, _ready_scannable_target(db, make_project, vuln_server))
    second = plan(client, _ready_scannable_target(db, make_project, vuln_server))
    approve(client, first)
    assert entered.wait(5)
    assert approve(client, second)["status"] == "queued"
    try:
        assert client.post("/api/system/kill-switch", json={"reason": "drill"}).status_code == 200
        killed = client.get(f"/api/scans/{second['id']}").json()
        assert killed["status"] == "killed" and "before it started" in killed["error"]
        release.set()
        assert wait_for(client, first["id"])["status"] == "killed"
        dispatch.wait_idle()
        # Resuming does not bring the queued scan back: it needs a new approval.
        assert client.post("/api/system/resume").status_code == 200
        assert dispatch.dispatch(get_sessionmaker(), dispatch.EMBEDDED_OWNER) == []
        assert client.get(f"/api/scans/{second['id']}").json()["status"] == "killed"
        assert "scan.killed" in audit_actions(db, second["id"])
    finally:
        killswitch._HALT.clear()


def _waiting_scan(db, target, **kw) -> Scan:
    scan = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=target.created_by,
        approved_by=target.created_by,
        approved_at=datetime.now(UTC),
        status=ScanStatus.APPROVED,
        **kw,
    )
    db.add(scan)
    db.commit()
    return scan


def test_destructive_grant_is_rechecked_when_the_scan_starts(db, make_target) -> None:
    target = make_target(ready=True)
    assert target.project.allow_destructive is False  # revoked since approval
    scan = _waiting_scan(db, target, destructive=True)
    with get_sessionmaker()() as other:
        assert dispatch._claim(other, "test") == []
    db.refresh(scan)
    assert scan.status == ScanStatus.BLOCKED
    assert scan.blocked_reasons == ["Destructive testing is no longer authorized for this project"]


def test_nothing_starts_while_the_kill_switch_is_engaged_in_the_database(db, make_target) -> None:
    """The switch may have been engaged by another process: the database row,
    not only this process's flag, stops the dispatcher."""
    from app.models import SystemState

    target = make_target(ready=True)
    scan = _waiting_scan(db, target)
    db.merge(SystemState(id=1, scanning_halted=True))
    db.commit()
    assert not killswitch.is_halted()
    with get_sessionmaker()() as other:
        assert dispatch._claim(other, "test") == []
    db.refresh(scan)
    assert scan.status == ScanStatus.KILLED


def test_a_claim_skips_rows_another_transaction_holds(db, make_target) -> None:
    """Two executors cannot take the same scan: a row one of them has locked is
    skipped by the other (SKIP LOCKED), not waited on and not started twice."""
    target = make_target(ready=True)
    scan = _waiting_scan(db, target)
    sm = get_sessionmaker()
    with sm() as holder, sm() as other:
        holder.execute(select(Scan.id).where(Scan.id == scan.id).with_for_update())
        began = time.monotonic()
        assert dispatch._claim(other, "worker-b") == []
        assert time.monotonic() - began < 2  # did not wait for the lock
        holder.rollback()
        try:
            assert dispatch._claim(other, "worker-b") == [scan.id]
            assert dispatch._claim(other, "worker-c") == []  # already running
        finally:
            runner._ACTIVE.discard(scan.id)
    db.refresh(scan)
    assert scan.status == ScanStatus.RUNNING and scan.claimed_by == "worker-b"


def test_delete_target_refused_while_a_scan_is_queued(
    client, make_user, login, db, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.LEAD, email="lead2@example.test"))
    scan = _waiting_scan(db, target)
    scan.status = ScanStatus.QUEUED
    db.commit()
    assert client.delete(f"/api/targets/{target.id}").status_code == 409


# ── The gate while a scan runs ───────────────────────────────────────────────
# The gate is asked when a scan starts; these are about what happens when the
# authorization it gave is withdrawn after that.


def _running_scan(client, db, make_project, vuln_server, hold):
    entered, release = hold
    target = _ready_scannable_target(db, make_project, vuln_server)
    scan = plan(client, target, intensity="thorough")
    approve(client, scan)
    assert entered.wait(5)
    return target, scan, release


def _ended_as_withdrawn(client, db, scan: dict, reason: str) -> dict:
    ended = wait_for(client, scan["id"])
    assert ended["status"] == "cancelled", ended
    assert ended["partial_reason"].startswith("authorization withdrawn: ")
    assert any(reason in r for r in ended["blocked_reasons"]), ended["blocked_reasons"]
    assert "authorization" in ended["error"]
    # It stopped at its next request: the held check never got an answer, and
    # nothing after it ran.
    coverage = ended["engines"]
    assert coverage["security_headers"]["complete"] is False
    assert all(not c["complete"] for name, c in coverage.items() if name != "crawl")
    dispatch.wait_idle()
    assert audit_actions(db, scan["id"])[-1] == "scan.executed"
    return ended


def test_revoking_verification_ends_the_scan_running_on_that_target(
    client, make_user, login, make_project, db, vuln_server, hold
) -> None:
    login(make_user(Role.ADMIN))
    target, scan, release = _running_scan(client, db, make_project, vuln_server, hold)
    r = client.post(f"/api/targets/{target.id}/verification/revoke")
    assert r.status_code == 200, r.text
    release.set()
    _ended_as_withdrawn(client, db, scan, "not verified")


def test_closing_the_project_ends_its_running_scans(
    client, make_user, login, make_project, db, vuln_server, hold
) -> None:
    login(make_user(Role.ADMIN))
    target, scan, release = _running_scan(client, db, make_project, vuln_server, hold)
    assert client.post(f"/api/projects/{target.project_id}/close").status_code == 200
    release.set()
    _ended_as_withdrawn(client, db, scan, "not active")


def test_moving_the_window_to_exclude_now_ends_the_running_scan(
    client, make_user, login, make_project, db, vuln_server, hold
) -> None:
    login(make_user(Role.ADMIN))
    target, scan, release = _running_scan(client, db, make_project, vuln_server, hold)
    ended_at = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
    r = client.patch(f"/api/projects/{target.project_id}", json={"window_end": ended_at})
    assert r.status_code == 200, r.text
    release.set()
    _ended_as_withdrawn(client, db, scan, "window has closed")


def test_the_executor_learns_of_a_withdrawal_made_by_another_process(
    client, make_user, login, make_project, db, vuln_server, hold
) -> None:
    """With a separate worker the API's request cannot reach the run: the
    worker's own poll asks the gate again."""
    login(make_user(Role.ADMIN))
    target, scan, release = _running_scan(client, db, make_project, vuln_server, hold)
    project = db.get(Project, target.project_id)
    project.status = "closed"  # as the API process would have committed it
    db.commit()
    assert runner.withdrawn_reasons(uuid.UUID(scan["id"])) == []
    dispatch.sync_signals(get_sessionmaker())
    assert runner.withdrawn_reasons(uuid.UUID(scan["id"])) == ["Project is not active"]
    release.set()
    _ended_as_withdrawn(client, db, scan, "not active")


def test_a_scan_ends_when_its_window_runs_out(
    client, make_user, login, make_project, db, vuln_server, hold
) -> None:
    """Nobody changes anything: the clock passes the end of the window."""
    login(make_user(Role.ADMIN))
    target = _ready_scannable_target(db, make_project, vuln_server)
    project = db.get(Project, target.project_id)
    project.window_end = datetime.now(UTC) + timedelta(seconds=2)
    db.commit()
    entered, release = hold
    scan = plan(client, target, intensity="thorough")
    approve(client, scan)
    assert entered.wait(5)
    time.sleep(2.2)
    release.set()
    _ended_as_withdrawn(client, db, scan, "window has closed")


def test_withdrawing_the_destructive_grant_ends_a_destructive_scan_that_is_running(
    client, make_user, login, make_project, db, vuln_server, hold, permit
) -> None:
    """A destructive scan runs under two keys. Taking the project's back used
    to stop the next one and leave the one that was sending: "a run keeps the
    grant it started with"."""
    login(make_user(Role.ADMIN))
    entered, release = hold
    target = _ready_scannable_target(db, make_project, vuln_server)
    permit(target.project, "destructive")
    grant = f"/api/projects/{target.project_id}/destructive-authorization"
    assert client.post(grant).status_code == 200
    scan = plan(client, target, intensity="thorough", destructive=True)
    assert scan["destructive"] is True
    approve(client, scan)
    assert entered.wait(5)
    assert client.delete(grant).status_code == 200
    release.set()
    _ended_as_withdrawn(client, db, scan, "Destructive testing is no longer authorized")


def test_withdrawing_the_destructive_grant_leaves_a_scan_that_never_needed_it(
    client, make_user, login, make_project, db, vuln_server, hold, permit
) -> None:
    login(make_user(Role.ADMIN))
    entered, release = hold
    target = _ready_scannable_target(db, make_project, vuln_server)
    permit(target.project, "destructive")
    grant = f"/api/projects/{target.project_id}/destructive-authorization"
    assert client.post(grant).status_code == 200
    scan = plan(client, target, intensity="passive")
    approve(client, scan)
    assert entered.wait(5)
    assert client.delete(grant).status_code == 200
    release.set()
    assert wait_for(client, scan["id"])["status"] == "completed"


def test_the_kill_switch_outranks_a_withdrawn_authorization(
    client, make_user, login, make_project, db, vuln_server, hold
) -> None:
    login(make_user(Role.ADMIN))
    target, scan, release = _running_scan(client, db, make_project, vuln_server, hold)
    assert client.post(f"/api/projects/{target.project_id}/close").status_code == 200
    assert client.post("/api/system/kill-switch", json={"reason": "test"}).status_code == 200
    release.set()
    try:
        assert wait_for(client, scan["id"])["status"] == "killed"
        dispatch.wait_idle()
        assert client.post("/api/system/resume").status_code == 200
    finally:
        killswitch._HALT.clear()


def test_two_decisions_on_one_plan_are_taken_one_after_the_other(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    """A second approver's click that lands with a rejection must wait for it,
    then find the plan decided — not write "approved" over it."""
    login(make_user(Role.ADMIN))
    scan = plan(client, _ready_scannable_target(db, make_project, vuln_server))
    sid = uuid.UUID(scan["id"])
    answers: list[int] = []
    with get_sessionmaker()() as other:
        # Another request, mid-decision: it holds the row and has not committed.
        row = other.scalar(select(Scan).where(Scan.id == sid).with_for_update(of=Scan))
        row.status = ScanStatus.REJECTED
        other.flush()
        t = threading.Thread(
            target=lambda: answers.append(
                client.post(f"/api/scans/{sid}/approve", json={}).status_code
            )
        )
        t.start()
        t.join(0.6)
        assert t.is_alive(), "the approval did not wait for the decision in progress"
        other.commit()
    t.join(10)
    assert answers == [409]
    assert client.get(f"/api/scans/{sid}").json()["status"] == "rejected"
