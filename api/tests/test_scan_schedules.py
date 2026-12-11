"""Scheduled scans: cadence, standing approval, firing through the queue and
the gate, the reasons a run is skipped, and double-fire protection. The
scheduler is driven by calling its tick directly — nothing here sleeps."""

import time
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app.db import get_sessionmaker
from app.enums import ScanStatus
from app.models import AuditLog, Project, Scan, ScanSchedule, User
from app.rbac import Role
from app.scanning import dispatch, killswitch, schedules
from tests.conftest import PASSWORD
from tests.test_scans import _ready_scannable_target

SM = get_sessionmaker()
DAILY = {"name": "Nightly", "intensity": "passive", "cadence": "daily", "time_of_day": "02:30"}


def utc(*args) -> datetime:
    return datetime(*args, tzinfo=UTC)


# ── Cadence ──────────────────────────────────────────────────────────────────


def test_next_run_for_each_cadence() -> None:
    monday_10 = utc(2026, 1, 5, 10, 0)  # a Monday
    assert monday_10.weekday() == 0
    nxt = schedules.next_run
    # Every N hours: from now, or keeping the rhythm of the run just served.
    assert nxt("interval", after=monday_10, interval_hours=6) == utc(2026, 1, 5, 16, 0)
    served = utc(2026, 1, 5, 9, 59, 30)
    assert nxt("interval", after=monday_10, interval_hours=6, previous=served) == utc(
        2026, 1, 5, 15, 59, 30
    )
    # A long outage: missed runs are not replayed.
    stale = utc(2026, 1, 1, 0, 0)
    assert nxt("interval", after=monday_10, interval_hours=6, previous=stale) == utc(
        2026, 1, 5, 16, 0
    )
    # Daily at HH:MM UTC: today if still ahead, else tomorrow (never "now").
    assert nxt("daily", after=monday_10, time_of_day="22:15") == utc(2026, 1, 5, 22, 15)
    assert nxt("daily", after=monday_10, time_of_day="10:00") == utc(2026, 1, 6, 10, 0)
    assert nxt("daily", after=monday_10, time_of_day="02:30") == utc(2026, 1, 6, 2, 30)
    # Weekly on Monday and Thursday at 02:00.
    weekly = {"time_of_day": "02:00", "weekdays": [0, 3]}
    assert nxt("weekly", after=monday_10, **weekly) == utc(2026, 1, 8, 2, 0)
    assert nxt("weekly", after=utc(2026, 1, 8, 2, 0), **weekly) == utc(2026, 1, 12, 2, 0)
    assert nxt("weekly", after=utc(2026, 1, 4, 23, 0), **weekly) == utc(2026, 1, 5, 2, 0)
    # A single weekday, asked at that exact minute: a full week ahead.
    only_monday = {"time_of_day": "10:00", "weekdays": [0]}
    assert nxt("weekly", after=monday_10, **only_monday) == utc(2026, 1, 12, 10, 0)


# ── API: create, validate, permissions ───────────────────────────────────────


def _create(client, target, **body) -> dict:
    r = client.post(f"/api/targets/{target.id}/schedules", json={**DAILY, **body})
    assert r.status_code == 201, r.text
    return r.json()


def _second_client(user):
    from fastapi.testclient import TestClient

    from app.main import create_app

    c = TestClient(create_app())
    c.headers["X-RiftScope-CSRF"] = "1"
    assert (
        c.post("/api/auth/login", json={"email": user.email, "password": PASSWORD}).status_code
        == 200
    )
    return c


def _policy(client, value: str) -> None:
    defaults = client.get("/api/system/scan-settings").json()["defaults"]
    r = client.put("/api/system/scan-settings", json={**defaults, "second_approver": value})
    assert r.status_code == 200, r.text


def _make_due(db, schedule_id: str) -> None:
    sched = db.get(ScanSchedule, schedule_id)
    db.refresh(sched)
    sched.next_run_at = datetime.now(UTC) - timedelta(minutes=1)
    db.commit()


def _scans_of(db, schedule_id: str) -> list[Scan]:
    db.expire_all()
    return list(
        db.scalars(select(Scan).where(Scan.schedule_id == schedule_id).order_by(Scan.created_at))
    )


def _actions(db, entity_id) -> list[str]:
    db.expire_all()
    rows = db.scalars(
        select(AuditLog).where(AuditLog.entity_id == str(entity_id)).order_by(AuditLog.id)
    )
    return [r.action for r in rows]


def test_create_list_and_permissions(client, make_user, login, make_target) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    created = _create(client, target, checks=["security_headers"], rate_per_second=1.5)
    assert created["cadence_label"] == "daily at 02:30 UTC"
    assert created["enabled"] is True and created["approved_by"] is None
    assert created["approval_problem"]  # it will not run until approved
    assert created["next_run_at"] > datetime.now(UTC).isoformat()[:19]
    assert created["checks"] == ["security_headers"] and created["rate_per_second"] == 1.5
    weekly = _create(
        client, target, name="Weekly", cadence="weekly", weekdays=[3, 0, 3], time_of_day="02:00"
    )
    assert weekly["weekdays"] == [0, 3]
    assert weekly["cadence_label"] == "weekly on Mon, Thu at 02:00 UTC"
    hourly = _create(client, target, name="Often", cadence="interval", interval_hours=6)
    assert hourly["cadence_label"] == "every 6 hours" and hourly["time_of_day"] is None

    names = [s["name"] for s in client.get(f"/api/targets/{target.id}/schedules").json()]
    assert names == ["Nightly", "Weekly", "Often"]
    assert client.get(f"/api/schedules/{created['id']}").json()["name"] == "Nightly"

    # A Developer can see a target's schedules but not create or change them.
    dev = _second_client(make_user(Role.DEVELOPER))
    assert len(dev.get(f"/api/targets/{target.id}/schedules").json()) == 3
    assert dev.post(f"/api/targets/{target.id}/schedules", json=DAILY).status_code == 403
    for verb, path in (
        ("put", ""),
        ("post", "/approve"),
        ("post", "/enable"),
        ("post", "/disable"),
        ("post", "/run"),
        ("delete", ""),
    ):
        call = getattr(dev, verb)
        r = call(
            f"/api/schedules/{created['id']}{path}", **({"json": DAILY} if verb == "put" else {})
        )
        assert r.status_code == 403, (verb, path)


@pytest.mark.parametrize(
    "body",
    [
        {"destructive": True},  # never automated
        {"options": {"destructive": True}},
        {"profile": "focus"},
        {"cadence": "weekly", "weekdays": []},
        {"cadence": "weekly", "weekdays": [7]},
        {"cadence": "interval"},  # no interval_hours
        {"cadence": "interval", "interval_hours": 0},
        {"cadence": "hourly"},
        {"time_of_day": "24:00"},
        {"time_of_day": None},
        {"checks": ["nuclei"]},  # not a built-in check
        {"rate_per_second": 500},
        {"name": "   "},
    ],
)
def test_invalid_schedules_are_rejected(client, make_user, login, make_target, db, body) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    r = client.post(f"/api/targets/{target.id}/schedules", json={**DAILY, **body})
    assert r.status_code == 422, r.text
    assert db.query(ScanSchedule).count() == 0


def test_a_schedule_cannot_be_enabled_after_the_window_closed(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    project = db.get(Project, target.project_id)
    project.window_end = datetime.now(UTC) - timedelta(hours=1)
    db.commit()
    login(make_user(Role.TESTER))
    assert client.post(f"/api/targets/{target.id}/schedules", json=DAILY).status_code == 409
    off = _create(client, target, enabled=False)
    assert off["next_run_at"] is None
    assert client.post(f"/api/schedules/{off['id']}/enable").status_code == 409


# ── Standing approval ────────────────────────────────────────────────────────


def test_standing_approval_and_what_clears_it(client, make_user, login, make_target, db) -> None:
    target = make_target(ready=True)
    admin = make_user(Role.ADMIN)
    login(admin)
    sched = _create(client, target)
    approved = client.post(f"/api/schedules/{sched['id']}/approve")
    assert approved.status_code == 200, approved.text
    body = approved.json()
    assert body["approved_by"] == str(admin.id) and body["approved_at"]
    assert body["approval_problem"] == "" and body["approved_by_name"] == admin.name

    # Renaming or pausing is not a change to what or when it runs.
    renamed = client.put(
        f"/api/schedules/{sched['id']}", json={**DAILY, "name": "Night run"}
    ).json()
    assert renamed["name"] == "Night run" and renamed["approved_by"] == str(admin.id)
    assert client.post(f"/api/schedules/{sched['id']}/disable").json()["approved_by"]
    resumed = client.post(f"/api/schedules/{sched['id']}/enable").json()
    assert resumed["approved_by"] and resumed["next_run_at"]

    # Changing when (or what) it runs clears the approval.
    for change in ({"time_of_day": "03:00"}, {"intensity": "active"}, {"use_nuclei": True}):
        client.post(f"/api/schedules/{sched['id']}/approve")
        changed = client.put(f"/api/schedules/{sched['id']}", json={**DAILY, **change}).json()
        assert changed["approved_by"] is None and changed["approved_at"] is None, change
        assert changed["approval_problem"]
    entry = db.scalars(
        select(AuditLog).where(AuditLog.action == "schedule.update").order_by(AuditLog.id.desc())
    ).first()
    assert entry.details["approval_cleared"] is True and "use_nuclei" in entry.details["changed"]
    # Destructive is rejected on update too.
    r = client.put(f"/api/schedules/{sched['id']}", json={**DAILY, "destructive": True})
    assert r.status_code == 422


def test_second_approver_policy_applies_to_schedules(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    admin = make_user(Role.ADMIN)
    lead = make_user(Role.LEAD, email="lead-b@example.test")
    login(admin)
    _policy(client, "always")
    sched = _create(client, target)
    assert sched["second_approver_required"] is True and sched["changed_by"] == str(admin.id)

    r = client.post(f"/api/schedules/{sched['id']}/approve")
    assert r.status_code == 403 and "second person" in r.json()["detail"]
    assert client.get(f"/api/schedules/{sched['id']}").json()["approved_by"] is None

    other = _second_client(lead)
    ok = other.post(f"/api/schedules/{sched['id']}/approve")
    assert ok.status_code == 200 and ok.json()["approved_by"] == str(lead.id)

    # The approver changes it: now they are the requester, and cannot approve it.
    changed = other.put(f"/api/schedules/{sched['id']}", json={**DAILY, "time_of_day": "04:00"})
    assert changed.json()["approved_by"] is None and changed.json()["changed_by"] == str(lead.id)
    assert other.post(f"/api/schedules/{sched['id']}/approve").status_code == 403
    assert client.post(f"/api/schedules/{sched['id']}/approve").status_code == 200  # the admin can


def test_an_unapproved_schedule_never_fires(client, make_user, login, make_target, db) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    sched = _create(client, target)
    _make_due(db, sched["id"])
    assert schedules.tick(SM) == []
    assert _scans_of(db, sched["id"]) == []
    r = client.post(f"/api/schedules/{sched['id']}/run")
    assert r.status_code == 409 and "standing approval" in r.json()["detail"]
    assert _scans_of(db, sched["id"]) == []


# ── Firing ───────────────────────────────────────────────────────────────────


def _approved_schedule(client, target, **body) -> dict:
    sched = _create(client, target, **body)
    r = client.post(f"/api/schedules/{sched['id']}/approve")
    assert r.status_code == 200, r.text
    return r.json()


def test_a_due_schedule_creates_an_approved_scan_that_runs_through_the_queue(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
    tester = make_user(Role.TESTER)
    login(tester)
    sched = _approved_schedule(client, target, checks=["security_headers", "insecure_cookies"])
    _make_due(db, sched["id"])

    [result] = schedules.tick(SM)
    assert result.outcome == "started" and result.scan_id is not None
    [scan] = _scans_of(db, sched["id"])
    assert scan.id == result.scan_id
    # An ordinary scan row, marked with the schedule and approved under the
    # standing approval — the approver is on the row.
    assert scan.status == ScanStatus.QUEUED
    assert scan.approved_by == tester.id and scan.approved_at is not None
    assert scan.requested_by == tester.id
    assert scan.destructive is False and scan.plan["destructive_classes"] == []
    assert scan.test_classes == ["security_headers", "insecure_cookies"]
    assert scan.plan["schedule"] == {"id": sched["id"], "name": "Nightly", "trigger": "schedule"}
    after = client.get(f"/api/schedules/{sched['id']}").json()
    assert after["last_result"] == "started" and after["last_scan"]["status"] == "queued"
    assert after["next_run_at"] > datetime.now(UTC).isoformat()[:19]  # moved on
    # Not due any more: a second tick (this process or another) fires nothing.
    assert schedules.tick(SM) == []
    assert len(_scans_of(db, sched["id"])) == 1

    # The queue starts it (the gate is checked again there) and it runs.
    assert dispatch.dispatch(SM, dispatch.EMBEDDED_OWNER) == [scan.id]
    assert dispatch.wait_idle(20)
    db.refresh(scan)
    assert scan.status == ScanStatus.COMPLETED and scan.findings_total > 0
    done = client.get(f"/api/schedules/{sched['id']}").json()
    assert done["last_scan"]["status"] == "completed"
    assert done["last_scan"]["schedule_id"] == sched["id"]
    assert _actions(db, scan.id) == ["scan.scheduled", "scan.start", "scan.executed"]
    entry = db.scalar(select(AuditLog).where(AuditLog.action == "scan.scheduled"))
    assert entry.details["standing_approval_by"] == str(tester.id)
    assert entry.actor_id is None  # the scheduler, not a person, started it


def test_the_executor_loop_fires_schedules_and_dispatches(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    sched = _approved_schedule(client, target, checks=["security_headers"])
    _make_due(db, sched["id"])
    loop = dispatch.ExecutorLoop(SM, dispatch.EMBEDDED_OWNER)
    [result] = loop.tick_schedules()
    assert result.outcome == "started"
    assert dispatch.wait_idle(20)
    assert _scans_of(db, sched["id"])[0].status == ScanStatus.COMPLETED


def test_run_now_uses_the_standing_approval_and_keeps_the_timetable(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    sched = _approved_schedule(client, target, checks=["security_headers"])
    r = client.post(f"/api/schedules/{sched['id']}/run")
    assert r.status_code == 200, r.text
    assert r.json()["next_run_at"] == sched["next_run_at"]
    assert dispatch.wait_idle(20)
    [scan] = _scans_of(db, sched["id"])
    assert scan.status == ScanStatus.COMPLETED and scan.plan["schedule"]["trigger"] == "manual"


def test_a_run_is_skipped_while_the_previous_one_is_active(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    sched = _approved_schedule(client, target)
    _make_due(db, sched["id"])
    assert schedules.tick(SM)[0].outcome == "started"  # queued, not dispatched here
    _make_due(db, sched["id"])
    [second] = schedules.tick(SM)
    assert second.outcome == "skipped" and "previous run" in second.detail
    assert len(_scans_of(db, sched["id"])) == 1
    body = client.get(f"/api/schedules/{sched['id']}").json()
    assert body["last_result"] == "skipped" and "previous run" in body["last_detail"]
    assert body["approved_by"] is not None and body["enabled"] is True
    skip = db.scalar(select(AuditLog).where(AuditLog.action == "schedule.skip"))
    assert "previous run" in skip.details["reason"] and skip.entity_id == sched["id"]
    r = client.post(f"/api/schedules/{sched['id']}/run")
    assert r.status_code == 409 and "previous run" in r.json()["detail"]


def test_a_run_is_skipped_when_the_gate_fails(client, make_user, login, make_target, db) -> None:
    target = make_target(verified=True)  # verified but not marked ready
    login(make_user(Role.TESTER))
    sched = _approved_schedule(client, target)
    _make_due(db, sched["id"])
    [result] = schedules.tick(SM)
    assert result.outcome == "skipped" and "not marked ready" in result.detail
    assert _scans_of(db, sched["id"]) == []
    body = client.get(f"/api/schedules/{sched['id']}").json()
    assert body["enabled"] is True and "gate" in body["last_detail"]
    assert "schedule.skip" in _actions(db, sched["id"])


def test_a_run_is_skipped_while_the_kill_switch_is_engaged(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.LEAD, email="lead-k@example.test"))
    sched = _approved_schedule(client, target)
    try:
        assert client.post("/api/system/kill-switch", json={"reason": "drill"}).status_code == 200
        _make_due(db, sched["id"])
        [result] = schedules.tick(SM)
        assert result.outcome == "skipped" and "kill switch" in result.detail
        assert _scans_of(db, sched["id"]) == []
        assert client.post(f"/api/schedules/{sched['id']}/run").status_code == 409
    finally:
        client.post("/api/system/resume")
        killswitch._HALT.clear()


def test_a_schedule_disables_itself_when_the_window_has_closed(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    sched = _approved_schedule(client, target)
    project = db.get(Project, target.project_id)
    project.window_end = datetime.now(UTC) - timedelta(minutes=5)
    db.commit()
    _make_due(db, sched["id"])
    [result] = schedules.tick(SM)
    assert result.outcome == "disabled" and "window has closed" in result.detail
    body = client.get(f"/api/schedules/{sched['id']}").json()
    assert body["enabled"] is False and body["next_run_at"] is None
    assert body["last_result"] == "disabled"
    assert _scans_of(db, sched["id"]) == []
    entry = db.scalar(select(AuditLog).where(AuditLog.action == "schedule.disable"))
    assert entry.details["automatic"] is True and entry.actor_id is None
    assert schedules.tick(SM) == []  # and it stays quiet


def test_a_tightened_policy_or_a_departed_approver_voids_the_approval(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    admin = make_user(Role.ADMIN)
    login(admin)
    own = _approved_schedule(client, target)  # self-approved while the policy allowed it
    _policy(client, "always")
    _make_due(db, own["id"])
    [result] = schedules.tick(SM)
    assert result.outcome == "skipped" and "second person" in result.detail
    cleared = client.get(f"/api/schedules/{own['id']}").json()
    assert cleared["approved_by"] is None
    assert _scans_of(db, own["id"]) == []

    _policy(client, "off")
    other = _approved_schedule(client, target, name="Second")
    approver = db.get(User, admin.id)
    # The approver leaves (a second admin keeps the system administrable).
    make_user(Role.ADMIN, email="admin-2@example.test")
    approver.is_active = False
    db.commit()
    _make_due(db, other["id"])
    [result] = schedules.tick(SM)
    assert result.outcome == "skipped" and "no longer run scans" in result.detail
    db.expire_all()
    assert db.get(ScanSchedule, other["id"]).approved_by is None


def test_two_schedulers_cannot_fire_the_same_schedule(
    client, make_user, login, make_target, db
) -> None:
    """A due row held by one scheduler is skipped by the other (SKIP LOCKED),
    and once the first has moved next_run_at on, it is no longer due."""
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    sched = _approved_schedule(client, target)
    _make_due(db, sched["id"])
    with SM() as first:
        # Scheduler A has claimed the row and is about to fire it …
        row = first.scalar(
            select(ScanSchedule).where(ScanSchedule.id == sched["id"]).with_for_update()
        )
        began = time.monotonic()
        # … so scheduler B sees nothing to do, without waiting for A.
        assert schedules.tick(SM) == []
        assert time.monotonic() - began < 2
        now = datetime.now(UTC)
        row.next_run_at = schedules.schedule_next(row, now)
        assert schedules.fire(first, row, now).outcome == "started"
        first.commit()
    assert schedules.tick(SM) == []  # A's commit moved it on
    assert len(_scans_of(db, sched["id"])) == 1


def test_deleting_a_schedule_keeps_its_scans_and_a_target_takes_its_schedules(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.LEAD, email="lead-d@example.test"))
    sched = _approved_schedule(client, target)
    keep = _create(client, target, name="Other")
    _make_due(db, sched["id"])
    [result] = schedules.tick(SM)
    assert client.delete(f"/api/schedules/{sched['id']}").status_code == 204
    assert client.get(f"/api/schedules/{sched['id']}").status_code == 404
    db.expire_all()
    scan = db.get(Scan, result.scan_id)
    assert scan is not None and scan.schedule_id is None
    assert "schedule.delete" in _actions(db, sched["id"])

    # The queued scan must end before the target can go; then its schedules go too.
    assert client.post(f"/api/scans/{scan.id}/stop").json()["status"] == "cancelled"
    assert client.delete(f"/api/targets/{target.id}").status_code == 204
    db.expire_all()
    assert db.get(ScanSchedule, keep["id"]) is None
