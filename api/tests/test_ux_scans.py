"""The Scans area of the second UX review.

- Every schedule the reader may see is listed across targets, named, and can
  be narrowed to the ones that wait for an approval (the Approvals page reads
  that list).
- A scan's plan can be read before it is made: the same plan, refused where
  making it would be, and nothing saved.
- The person asking for a plan can leave a note for whoever approves it.
- One scan, read on its own, names its target, project and people.
"""

from __future__ import annotations

from sqlalchemy import func, select

from app.enums import ProjectStatus
from app.models import AuditLog, Scan
from app.rbac import Role
from tests.test_suppressions import _other_org_target

DAILY = {"name": "Nightly", "intensity": "passive", "cadence": "daily", "time_of_day": "02:30"}


def _schedule(client, target_id, **body) -> dict:
    r = client.post(f"/api/targets/{target_id}/schedules", json={**DAILY, **body})
    assert r.status_code == 201, r.text
    return r.json()


def _scan_count(db) -> int:
    db.expire_all()
    return db.scalar(select(func.count()).select_from(Scan)) or 0


# ── Every schedule, across targets ───────────────────────────────────────────


def test_every_schedule_is_listed_with_its_target_project_and_client(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    target.label = "Shop web"
    db.commit()
    login(make_user(Role.TESTER))
    made = _schedule(client, target.id)

    r = client.get("/api/schedules")
    assert r.status_code == 200, r.text
    [row] = r.json()
    assert row["id"] == made["id"]
    assert row["target_label"] == "Shop web"
    assert row["target_hostname"] == "api.example.test"
    assert row["project_id"] == str(target.project_id)
    assert row["project_name"] == "Q4 External Assessment"
    assert row["organization_name"] == "Acme Corp"
    # Everything a schedule says of itself comes along.
    assert row["cadence_label"] == "daily at 02:30 UTC"
    assert row["approval_problem"] and row["approved_by"] is None


def test_waiting_for_approval_means_switched_on_without_an_approval_that_holds(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    tester = make_user(Role.TESTER)
    lead = make_user(Role.LEAD)

    login(tester)
    waiting = _schedule(client, target.id, name="Waiting")
    approved = _schedule(client, target.id, name="Approved")
    paused = _schedule(client, target.id, name="Paused", enabled=False)
    changed = _schedule(client, target.id, name="Changed")
    client.post("/api/auth/logout")

    login(lead)
    for s in (approved, changed):
        assert client.post(f"/api/schedules/{s['id']}/approve").status_code == 200
    # Changing what it runs clears the standing approval: it waits again.
    body = {**DAILY, "name": "Changed", "intensity": "active"}
    assert client.put(f"/api/schedules/{changed['id']}", json=body).status_code == 200

    every = {s["name"] for s in client.get("/api/schedules").json()}
    assert every == {"Waiting", "Approved", "Paused", "Changed"}
    r = client.get("/api/schedules?state=awaiting_approval")
    assert r.status_code == 200
    assert {s["id"] for s in r.json()} == {waiting["id"], changed["id"]}
    assert paused["id"] not in {s["id"] for s in r.json()}
    # Nothing else is a state the list knows.
    assert client.get("/api/schedules?state=approved").status_code == 422


def test_the_list_is_scoped_like_every_other_list(
    client, db, make_user, login, make_target, org
) -> None:
    own = make_target(ready=True)
    foreign = _other_org_target(db)
    login(make_user(Role.LEAD))
    _schedule(client, own.id, name="Ours")
    _schedule(client, foreign.id, name="Theirs")
    assert {s["name"] for s in client.get("/api/schedules").json()} == {"Ours", "Theirs"}
    client.post("/api/auth/logout")

    # A developer pinned to one client sees that client's schedules only.
    login(make_user(Role.DEVELOPER, organization_id=org.id))
    rows = client.get("/api/schedules").json()
    assert [s["name"] for s in rows] == ["Ours"]
    assert rows[0]["organization_name"] == "Acme Corp"
    client.post("/api/auth/logout")

    # Someone who may not read targets may not read their schedules.
    login(make_user(Role.CLIENT_VIEWER, organization_id=org.id))
    assert client.get("/api/schedules").status_code == 403


# ── A plan read before it is made ────────────────────────────────────────────


def test_a_preview_is_the_plan_and_saves_nothing(client, db, make_user, login, make_target) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    body = {"profile": "full", "intensity": "passive"}
    before = _scan_count(db)

    r = client.post(f"/api/targets/{target.id}/scans/preview", json=body)
    assert r.status_code == 200, r.text
    preview = r.json()
    assert preview["destructive"] is False
    assert preview["plan"]["estimated_requests"] > 0
    assert "security_headers" in preview["plan"]["test_classes"]
    # Nothing waits for approval, nothing is on record.
    assert _scan_count(db) == before
    db.expire_all()
    planned = db.scalar(
        select(func.count()).select_from(AuditLog).where(AuditLog.action == "scan.plan")
    )
    assert planned == 0

    # Made for real, it is the same plan.
    made = client.post(f"/api/targets/{target.id}/scans", json=body).json()
    for key in ("test_classes", "estimated_requests", "max_requests", "rate_per_second"):
        assert made["plan"][key] == preview["plan"][key]


def test_a_preview_is_refused_where_the_plan_would_be(
    client, db, make_user, login, make_target, make_project
) -> None:
    ready = make_target(ready=True)
    login(make_user(Role.TESTER))
    # The project has not authorized a port scan.
    r = client.post(f"/api/targets/{ready.id}/scans/preview", json={"port_scan": True})
    assert r.status_code == 409
    assert "port scan" in r.json()["detail"].lower()

    # The gate refuses an unverified target with its reasons, and no blocked
    # attempt is recorded: a preview is not an attempt.
    project = make_project(status=ProjectStatus.ACTIVE)
    unverified = make_target(project=project)
    before = _scan_count(db)
    r = client.post(f"/api/targets/{unverified.id}/scans/preview", json={})
    assert r.status_code == 409
    assert r.json()["detail"]["reasons"]
    assert _scan_count(db) == before

    # Someone who may not run scans may not read a plan either.
    client.post("/api/auth/logout")
    login(make_user(Role.DEVELOPER))
    assert client.post(f"/api/targets/{ready.id}/scans/preview", json={}).status_code == 403


# ── A note for the approver ──────────────────────────────────────────────────


def test_the_note_for_the_approver_is_kept_with_the_plan(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    r = client.post(
        f"/api/targets/{target.id}/scans",
        json={"intensity": "passive", "note": "  Client asked for a passive run first  "},
    )
    assert r.status_code == 201, r.text
    assert r.json()["plan"]["request_note"] == "Client asked for a passive run first"
    db.expire_all()
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "scan.plan")).one()
    assert entry.details["note"] == "Client asked for a passive run first"

    # Without one, the plan carries none.
    plain = client.post(f"/api/targets/{target.id}/scans", json={"intensity": "passive"}).json()
    assert "request_note" not in plain["plan"]


# ── One scan, named ──────────────────────────────────────────────────────────


def test_one_scan_names_its_target_project_and_people(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    target.label = "Shop web"
    db.commit()
    tester = make_user(Role.TESTER)
    tester.name = "Priya Raman"
    lead = make_user(Role.LEAD)
    lead.name = "Daniel Reyes"
    db.commit()

    login(tester)
    asked = client.post(f"/api/targets/{target.id}/scans", json={"intensity": "passive"}).json()
    rejected = client.post(f"/api/targets/{target.id}/scans", json={"intensity": "passive"}).json()
    page = client.get(f"/api/scans/{asked['id']}").json()
    assert page["target_label"] == "Shop web"
    assert page["target_hostname"] == "api.example.test"
    assert page["target_base_url"] == "https://api.example.test"
    assert page["project_name"] == "Q4 External Assessment"
    assert page["organization_name"] == "Acme Corp"
    assert page["requested_by_name"] == "Priya Raman"
    assert page["approved_by_name"] == "" and page["decided_by_name"] == ""
    client.post("/api/auth/logout")

    login(lead)
    r = client.post(f"/api/scans/{rejected['id']}/reject", json={"note": "Wait for the window"})
    assert r.status_code == 200, r.text
    page = client.get(f"/api/scans/{rejected['id']}").json()
    assert page["decided_by_name"] == "Daniel Reyes"
    assert page["decision_note"] == "Wait for the window"

    # The approver, by name (recorded here directly: approving would start the run).
    scan = db.get(Scan, asked["id"])
    scan.approved_by = lead.id
    db.commit()
    assert client.get(f"/api/scans/{asked['id']}").json()["approved_by_name"] == "Daniel Reyes"
