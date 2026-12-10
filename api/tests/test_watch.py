"""Watch: one switch that makes a target's schedules from a recipe.

It is a front on the schedules: what it makes are ordinary schedules that run
only under a person's standing approval, through the queue and the gate. What
is held here is what the switch adds — which schedules, that it removes
exactly those, what it asks of whoever flips it, and that a watched target
says so in its project's list."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.db import get_sessionmaker
from app.enums import ScanStatus
from app.models import AuditLog, NotificationDelivery, Organization, Project, ScanSchedule
from app.rbac import Role
from app.scanning import dispatch, schedules, watch
from tests.test_scan_schedules import DAILY, _make_due, _policy, _scans_of, _second_client
from tests.test_scans import _ready_scannable_target

SM = get_sessionmaker()


def _watch(client, target, **body) -> dict:
    r = client.post(f"/api/targets/{target.id}/watch", json=body or None)
    assert r.status_code == 200, r.text
    return r.json()


def _approve_all(client, state: dict) -> None:
    for sched in state["schedules"]:
        r = client.post(f"/api/schedules/{sched['id']}/approve")
        assert r.status_code == 200, r.text


# ── What the switch makes ────────────────────────────────────────────────────


def test_watch_makes_the_recipes_schedules_and_approves_nothing(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    tester = make_user(Role.TESTER)
    login(tester)
    off = client.get(f"/api/targets/{target.id}/watch").json()
    assert off["state"] == "off" and off["recipe"] is None and off["schedules"] == []
    assert off["recipe_label"] == "Passive weekly · Active monthly" and off["unavailable"] == ""

    on = _watch(client, target, timezone="Asia/Jakarta")
    assert on["recipe"] == "default"
    weekly, monthly = on["schedules"]
    assert (weekly["name"], weekly["profile"], weekly["intensity"]) == (
        "Watch: passive, weekly",
        "full",
        "passive",
    )
    assert weekly["cadence_label"] == "weekly on Mon at 02:00 Asia/Jakarta"
    assert (monthly["name"], monthly["profile"], monthly["intensity"]) == (
        "Watch: active, monthly",
        "full",
        "active",
    )
    # A schedule has no calendar month: every 720 hours, said in days.
    assert monthly["interval_hours"] == 720 and monthly["cadence_label"] == "every 30 days"
    for sched in (weekly, monthly):
        assert sched["watch"] == "default" and sched["enabled"] is True
        # Read-only, as every schedule: nothing destructive can be stored on one.
        assert "destructive" not in sched["options"]
        # It crawls where a Full scan planned by hand does (off in the tests).
        assert sched["options"] == {}
        # Made, not approved: it runs when a person has approved it.
        assert sched["approved_by"] is None and sched["approval_problem"]
        assert sched["created_by"] == sched["changed_by"] == str(tester.id)
    assert on["state"] == "awaiting_approval"
    # They are the target's schedules, listed with any other.
    listed = client.get(f"/api/targets/{target.id}/schedules").json()
    assert [s["watch"] for s in listed] == ["default", "default"]
    # And nothing fires while they wait.
    for sched in on["schedules"]:
        _make_due(db, sched["id"])
    assert schedules.tick(SM) == []

    actions = [
        (e.action, e.details)
        for e in db.scalars(select(AuditLog).order_by(AuditLog.id))
        if e.action in ("schedule.create", "target.watch")
    ]
    assert [a for a, _ in actions] == ["schedule.create", "schedule.create", "target.watch"]
    assert actions[0][1]["watch"] == "default" and actions[0][1]["intensity"] == "passive"
    assert actions[2][1]["on"] is True and actions[2][1]["recipe"] == "default"
    assert [s["name"] for s in actions[2][1]["schedules"]] == [weekly["name"], monthly["name"]]


def test_a_watch_crawls_where_a_full_scan_planned_by_hand_does(
    client, make_user, login, make_target, monkeypatch
) -> None:
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "scan_full_crawls", True)
    login(make_user(Role.TESTER))
    on = _watch(client, make_target(ready=True))
    assert [s["options"] for s in on["schedules"]] == [{"crawl": True}, {"crawl": True}]


def test_approved_the_watch_is_active_and_its_run_is_an_ordinary_scheduled_scan(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    """Each run is still a plan checked at the gate when it starts, and what
    it found is announced as any scan's is: there is no second notification
    path."""
    target = _ready_scannable_target(db, make_project, vuln_server)
    admin = make_user(Role.ADMIN)
    login(admin)
    r = client.post(
        "/api/notifications/channels",
        json={
            "name": "Ops",
            "kind": "webhook",
            "url": "https://hooks.example.test/x",
            "events": ["scan.finished", "finding.reopened"],
        },
    )
    assert r.status_code in (201, 422)  # 422 where the test host has no public DNS
    on = _watch(client, target)
    _approve_all(client, on)
    state = client.get(f"/api/targets/{target.id}/watch").json()
    assert state["state"] == "active"
    assert all(s["approved_by"] == str(admin.id) for s in state["schedules"])

    weekly = state["schedules"][0]
    _make_due(db, weekly["id"])
    [result] = schedules.tick(SM)
    assert result.outcome == "started"
    [scan] = _scans_of(db, weekly["id"])
    assert scan.status == ScanStatus.QUEUED and scan.destructive is False
    assert scan.plan["schedule"]["name"] == "Watch: passive, weekly"
    assert dispatch.dispatch(SM, dispatch.EMBEDDED_OWNER) == [scan.id]
    assert dispatch.wait_idle(30)
    db.refresh(scan)
    assert scan.status == ScanStatus.COMPLETED
    if r.status_code == 201:
        # The watched target's run told the channel what any scan tells it.
        assert state["notifies"] is True
        events = [d.event for d in db.scalars(select(NotificationDelivery))]
        assert "scan.finished" in events

    # A gate that no longer passes stops a watch's run like any schedule's.
    target = db.get(type(target), target.id)
    target.status = "draft"
    db.commit()
    _make_due(db, weekly["id"])
    [refused] = schedules.tick(SM)
    assert refused.outcome == "skipped" and "gate" in refused.detail


def test_notifies_says_whether_anyone_is_told(client, make_user, login, make_target, db) -> None:
    from app.models import NotificationChannel

    target = make_target(ready=True)
    admin = make_user(Role.ADMIN)
    login(admin)
    assert _watch(client, target)["notifies"] is False
    channel = NotificationChannel(
        name="Ops",
        kind="webhook",
        url="https://hooks.example.test/x",
        events=["finding.reopened"],
        created_by=admin.id,
    )
    db.add(channel)
    db.commit()
    assert client.get(f"/api/targets/{target.id}/watch").json()["notifies"] is True
    channel.enabled = False
    db.commit()
    assert client.get(f"/api/targets/{target.id}/watch").json()["notifies"] is False


# ── Switching off ────────────────────────────────────────────────────────────


def test_switching_off_removes_exactly_what_watch_made(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    own = client.post(f"/api/targets/{target.id}/schedules", json=DAILY).json()
    on = _watch(client, target)
    made = [s["id"] for s in on["schedules"]]
    assert len(client.get(f"/api/targets/{target.id}/schedules").json()) == 3

    r = client.delete(f"/api/targets/{target.id}/watch")
    assert r.status_code == 200 and r.json()["state"] == "off" and r.json()["schedules"] == []
    left = client.get(f"/api/targets/{target.id}/schedules").json()
    assert [s["id"] for s in left] == [own["id"]] and left[0]["watch"] is None
    removed = [
        e
        for e in db.scalars(select(AuditLog).order_by(AuditLog.id))
        if e.action == "schedule.delete"
    ]
    assert sorted(e.entity_id for e in removed) == sorted(made)
    last = db.scalar(
        select(AuditLog).where(AuditLog.action == "target.watch").order_by(AuditLog.id.desc())
    )
    assert last.details["on"] is False and len(last.details["schedules"]) == 2
    # Off again: nothing to remove, nothing recorded, no error.
    before = db.scalar(select(AuditLog.id).order_by(AuditLog.id.desc()).limit(1))
    assert client.delete(f"/api/targets/{target.id}/watch").status_code == 200
    assert db.scalar(select(AuditLog.id).order_by(AuditLog.id.desc()).limit(1)) == before


def test_switching_on_twice_makes_nothing_twice_and_resumes_what_was_paused(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    first = _watch(client, target)
    _approve_all(client, first)
    weekly = first["schedules"][0]
    assert client.post(f"/api/schedules/{weekly['id']}/disable").status_code == 200
    # One paused by hand, one running: the watch is still on.
    assert client.get(f"/api/targets/{target.id}/watch").json()["state"] == "active"
    monthly = first["schedules"][1]
    assert client.post(f"/api/schedules/{monthly['id']}/disable").status_code == 200
    assert client.get(f"/api/targets/{target.id}/watch").json()["state"] == "paused"

    again = _watch(client, target)
    assert [s["id"] for s in again["schedules"]] == [s["id"] for s in first["schedules"]]
    # Pausing does not clear a standing approval; neither does this.
    assert again["state"] == "active" and all(s["enabled"] for s in again["schedules"])
    assert db.query(ScanSchedule).count() == 2
    # A third time changes nothing and records nothing.
    before = db.scalar(select(AuditLog.id).order_by(AuditLog.id.desc()).limit(1))
    _watch(client, target)
    assert db.scalar(select(AuditLog.id).order_by(AuditLog.id.desc()).limit(1)) == before


def test_a_schedule_watch_made_can_be_deleted_by_hand(
    client, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    on = _watch(client, target)
    for sched in on["schedules"]:
        assert client.delete(f"/api/schedules/{sched['id']}").status_code == 204
    assert client.get(f"/api/targets/{target.id}/watch").json()["state"] == "off"


# ── What it asks of whoever flips it ─────────────────────────────────────────


def test_watch_needs_what_creating_a_schedule_needs(
    client, make_user, login, make_target, db, org
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    _watch(client, target)

    # Seeing a target is seeing whether it is watched; switching needs scans:run.
    dev = _second_client(make_user(Role.DEVELOPER))
    assert dev.get(f"/api/targets/{target.id}/watch").json()["state"] == "awaiting_approval"
    assert dev.post(f"/api/targets/{target.id}/watch").status_code == 403
    assert dev.delete(f"/api/targets/{target.id}/watch").status_code == 403

    # Somebody pinned to another organization does not see the target at all,
    # whatever the role allows.
    other = Organization(name="Other Inc")
    db.add(other)
    db.commit()
    pinned = _second_client(make_user(Role.TESTER, email="t@other.test", organization_id=other.id))
    assert pinned.get(f"/api/targets/{target.id}/watch").status_code == 404
    assert pinned.post(f"/api/targets/{target.id}/watch").status_code == 404
    assert pinned.delete(f"/api/targets/{target.id}/watch").status_code == 404
    assert pinned.get("/api/targets").json() == []
    # Pinned to the target's own organization, it is theirs to watch.
    own = _second_client(make_user(Role.TESTER, email="t@client.test", organization_id=org.id))
    assert own.get(f"/api/targets/{target.id}/watch").json()["state"] == "awaiting_approval"
    assert [t["watch"] for t in own.get("/api/targets").json()] == ["awaiting_approval"]
    # A client viewer reads no targets, so nothing of a watch either.
    viewer = _second_client(
        make_user(Role.CLIENT_VIEWER, email="v@client.test", organization_id=org.id)
    )
    assert viewer.get(f"/api/targets/{target.id}/watch").status_code == 403
    assert viewer.delete(f"/api/targets/{target.id}/watch").status_code == 403
    assert db.query(ScanSchedule).count() == 2


def test_the_second_approver_policy_holds_for_a_watch(
    client, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    lead = make_user(Role.LEAD)
    login(make_user(Role.ADMIN))
    _policy(client, "always")
    on = _watch(client, target)
    # Whoever switched it on cannot be the one who approves what it made.
    r = client.post(f"/api/schedules/{on['schedules'][0]['id']}/approve")
    assert r.status_code == 403 and "second person" in r.json()["detail"]
    other = _second_client(lead)
    _approve_all(other, on)
    assert other.get(f"/api/targets/{target.id}/watch").json()["state"] == "active"


def test_an_api_token_may_switch_watch_on_and_may_not_approve_it(
    client, make_user, login, make_target
) -> None:
    """As with a schedule made by hand: a token with scans:run can make one,
    and the standing approval is a person's."""
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    token = client.post("/api/tokens", json={"name": "pipeline"}).json()["token"]
    client.cookies.clear()
    bearer = {"Authorization": f"Bearer {token}"}
    r = client.post(f"/api/targets/{target.id}/watch", headers=bearer)
    assert r.status_code == 200, r.text
    made = r.json()["schedules"]
    r = client.post(f"/api/schedules/{made[0]['id']}/approve", headers=bearer)
    assert r.status_code == 403


def test_without_the_edition_watch_cannot_be_switched_on_and_can_be_switched_off(
    client, make_user, login, make_target, db, community
) -> None:
    target = make_target(ready=True)
    tester = make_user(Role.TESTER)
    login(tester)
    r = client.post(f"/api/targets/{target.id}/watch")
    assert r.status_code == 403, r.text
    assert "scan.schedules" in str(r.json())
    assert db.query(ScanSchedule).count() == 0
    # Schedules a watch made under an earlier licence are kept, and can go.
    sched = ScanSchedule(
        project_id=target.project_id,
        target_id=target.id,
        name="Watch: passive, weekly",
        cadence="weekly",
        time_of_day="02:00",
        weekdays=[0],
        created_by=tester.id,
        changed_by=tester.id,
        watch="default",
    )
    db.add(sched)
    db.commit()
    assert client.get(f"/api/targets/{target.id}/watch").json()["state"] == "awaiting_approval"
    assert client.delete(f"/api/targets/{target.id}/watch").json()["state"] == "off"


def test_watch_is_refused_where_there_is_nothing_to_schedule(
    client, make_user, login, make_target, db
) -> None:
    login(make_user(Role.TESTER))
    app_target = make_target(ready=True)
    app_target.type = "mobile_app"
    db.commit()
    state = client.get(f"/api/targets/{app_target.id}/watch").json()
    assert "mobile app" in state["unavailable"] and state["recipe_label"] == ""
    r = client.post(f"/api/targets/{app_target.id}/watch")
    assert r.status_code == 409 and "mobile app" in r.json()["detail"]

    # After the project's window has closed nothing can be scheduled.
    closed = make_target(ready=True)
    project = db.get(Project, closed.project_id)
    project.window_end = datetime.now(UTC) - timedelta(minutes=1)
    db.commit()
    r = client.post(f"/api/targets/{closed.id}/watch")
    assert r.status_code == 409 and "window has closed" in r.json()["detail"]
    assert db.query(ScanSchedule).count() == 0

    assert (
        client.post(f"/api/targets/{closed.id}/watch", json={"timezone": "Mars/Base"}).status_code
        == 422
    )


def test_a_network_range_is_watched_for_its_hosts_and_services(
    client, make_user, login, make_target, db
) -> None:
    login(make_user(Role.TESTER))
    target = make_target(ready=True)
    target.type = "network_range"
    db.commit()
    on = _watch(client, target)
    assert on["recipe"] == "range" and on["recipe_label"] == "Hosts and services weekly"
    [weekly] = on["schedules"]
    assert weekly["options"] == {"port_scan": True, "ports": "common"}
    assert weekly["cadence_label"] == "weekly on Mon at 02:00 UTC"


# ── The project's list says which targets are watched ────────────────────────


def test_the_target_list_says_where_each_watch_stands(
    client, make_user, login, make_project, make_target, db
) -> None:
    project = make_project(status="active")
    watched = make_target(project=project, ready=True)
    watched.base_url, watched.hostname = "https://www.example.test", "www.example.test"
    db.commit()
    plain = make_target(project=project, ready=True)
    login(make_user(Role.TESTER))
    # A schedule a person made is not a watch.
    assert client.post(f"/api/targets/{plain.id}/schedules", json=DAILY).status_code == 201
    on = _watch(client, watched)

    def listed() -> dict:
        rows = client.get(f"/api/projects/{project.id}/targets").json()
        return {r["id"]: r["watch"] for r in rows}

    assert listed() == {str(watched.id): "awaiting_approval", str(plain.id): None}
    _approve_all(client, on)
    assert listed()[str(watched.id)] == "active"
    everywhere = {r["id"]: r["watch"] for r in client.get("/api/targets").json()}
    assert everywhere[str(watched.id)] == "active" and everywhere[str(plain.id)] is None
    for sched in on["schedules"]:
        client.post(f"/api/schedules/{sched['id']}/disable")
    assert listed()[str(watched.id)] == "paused"
    client.delete(f"/api/targets/{watched.id}/watch")
    assert listed()[str(watched.id)] is None


def test_the_state_of_a_watch() -> None:
    """``state_of`` is asked with the approval policy read once."""

    class Sched:
        def __init__(self, enabled: bool, approved: bool) -> None:
            self.enabled = enabled
            self.approved_by = self.approved_at = None if not approved else object()

    assert watch.state_of(None, [], second_approver=False) == "off"
    paused = [Sched(False, True), Sched(False, False)]
    assert watch.state_of(None, paused, second_approver=False) == "paused"
    waiting = [Sched(True, False), Sched(False, True)]
    assert watch.state_of(None, waiting, second_approver=False) == "awaiting_approval"
