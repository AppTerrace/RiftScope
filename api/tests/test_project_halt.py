"""Halting the testing of one project, and lifting the halt (matrix row A4).

The kill switch stops every scan of the installation and Stop ends one. The
halt is for the call that comes during an engagement: stop testing this
client, now, and go on when they say so.
"""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.enums import ProjectStatus
from app.gate import evaluate_target
from app.main import create_app
from app.models import AuditLog
from app.rbac import Role
from app.scanning import dispatch
from tests.test_scan_queue import (
    _ended_as_withdrawn,
    _running_scan,
    approve,
    hold,  # noqa: F401  (a fixture)
    plan,
    wait_for,
)
from tests.test_scans import _ready_scannable_target


def _halt(client, project_id, reason="The client reports an outage of the portal"):
    return client.post(f"/api/projects/{project_id}/halt", json={"reason": reason})


def test_a_halt_closes_the_gate_for_the_projects_targets_and_says_why(
    client, db, make_user, login, make_target
) -> None:
    tester = make_user(Role.TESTER)
    target = make_target(ready=True)
    other = make_target(project=None, ready=True)  # its own project
    login(tester)
    assert evaluate_target(target).actionable
    done = _halt(client, target.project_id)
    assert done.status_code == 200, done.text
    body = done.json()
    assert body["halted_at"] and body["halted_by_name"] == tester.name
    assert body["halt_reason"] == "The client reports an outage of the portal"
    db.expire_all()
    reasons = evaluate_target(target).reasons
    assert reasons == [
        f"Testing of this project is halted by {tester.name}: "
        "The client reports an outage of the portal"
    ]
    # One project's halt is not another's.
    assert evaluate_target(other).actionable
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "project.halt")).one()
    assert entry.details == {"reason": "The client reports an outage of the portal"}
    assert entry.project_id == target.project_id


def test_a_halt_needs_a_reason_and_an_active_project(
    client, make_user, login, make_project
) -> None:
    login(make_user(Role.LEAD))
    active = make_project(status=ProjectStatus.ACTIVE)
    draft = make_project(status=ProjectStatus.DRAFT)
    assert client.post(f"/api/projects/{active.id}/halt", json={"reason": " "}).status_code == 422
    assert client.post(f"/api/projects/{active.id}/halt", json={}).status_code == 422
    refused = _halt(client, draft.id)
    assert refused.status_code == 409 and "active" in refused.json()["detail"]


def test_a_second_halt_keeps_the_first(client, db, make_user, login, make_project) -> None:
    lead = make_user(Role.LEAD)
    login(lead)
    project = make_project(status=ProjectStatus.ACTIVE)
    first = _halt(client, project.id, "First call").json()
    again = _halt(client, project.id, "Second call").json()
    assert again["halt_reason"] == "First call" and again["halted_at"] == first["halted_at"]
    assert len(db.scalars(select(AuditLog).where(AuditLog.action == "project.halt")).all()) == 1


def test_whoever_halted_or_a_lead_lifts_it_and_nobody_else(
    client, db, make_user, login, make_target
) -> None:
    tester = make_user(Role.TESTER, email="first@example.test")
    second = make_user(Role.TESTER, email="second@example.test")
    lead = make_user(Role.LEAD)
    target = make_target(ready=True)
    pid = target.project_id

    login(tester)
    assert _halt(client, pid).status_code == 200
    login(second)
    refused = client.delete(f"/api/projects/{pid}/halt")
    assert refused.status_code == 403 and "who halted" in refused.json()["detail"]
    login(tester)
    lifted = client.delete(f"/api/projects/{pid}/halt")
    assert lifted.status_code == 200 and lifted.json()["halted_at"] is None
    db.expire_all()
    assert evaluate_target(target).actionable

    assert _halt(client, pid, "Again").status_code == 200
    login(lead)
    assert client.delete(f"/api/projects/{pid}/halt").json()["halted_at"] is None
    resumed = db.scalars(
        select(AuditLog).where(AuditLog.action == "project.resume").order_by(AuditLog.id)
    ).all()
    assert [r.details["reason"] for r in resumed] == [
        "The client reports an outage of the portal",
        "Again",
    ]
    assert resumed[0].details["halted_by"] == tester.name
    # Lifting what is not halted changes nothing and records nothing.
    assert client.delete(f"/api/projects/{pid}/halt").status_code == 200
    assert len(db.scalars(select(AuditLog).where(AuditLog.action == "project.resume")).all()) == 2


def test_an_api_token_halts_and_cannot_lift(client, make_user, login, make_project) -> None:
    login(make_user(Role.LEAD))
    project = make_project(status=ProjectStatus.ACTIVE)
    token = client.post("/api/tokens", json={"name": "soc"}).json()["token"]
    soc = TestClient(create_app())
    soc.headers["Authorization"] = f"Bearer {token}"
    assert _halt(soc, project.id, "Alert from the SOC").status_code == 200
    assert soc.delete(f"/api/projects/{project.id}/halt").status_code == 403
    assert client.get(f"/api/projects/{project.id}").json()["halt_reason"] == "Alert from the SOC"


def test_a_reader_cannot_halt(client, make_user, login, make_project) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    login(make_user(Role.CLIENT_VIEWER))
    assert _halt(client, project.id).status_code == 403


def test_a_halt_ends_the_running_scan_and_nothing_waiting_starts(
    client,
    make_user,
    login,
    make_project,
    db,
    vuln_server,
    hold,  # noqa: F811
) -> None:
    login(make_user(Role.ADMIN))
    target, scan, release = _running_scan(client, db, make_project, vuln_server, hold)
    assert _halt(client, target.project_id, "Stop: incident at the client").status_code == 200
    release.set()
    _ended_as_withdrawn(client, db, scan, "Testing of this project is halted")
    # A plan made while it is halted is refused, and says why.
    refused = client.post(f"/api/targets/{target.id}/scans", json={"intensity": "passive"})
    assert refused.status_code == 409
    assert "halted" in str(refused.json()["detail"])


def test_lifting_the_halt_lets_a_new_scan_run_and_leaves_the_ended_one_ended(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    login(make_user(Role.ADMIN))
    target = _ready_scannable_target(db, make_project, vuln_server)
    waiting = plan(client, target)
    assert _halt(client, target.project_id).status_code == 200
    # A scan that waited for approval is not started by approving it now.
    refused = client.post(f"/api/scans/{waiting['id']}/approve", json={})
    assert refused.status_code == 409, refused.text
    assert "halted" in str(refused.json()["detail"])
    assert client.delete(f"/api/projects/{target.project_id}/halt").status_code == 200
    fresh = plan(client, target)
    approve(client, fresh)
    assert wait_for(client, fresh["id"])["status"] == "completed"
    dispatch.wait_idle()
