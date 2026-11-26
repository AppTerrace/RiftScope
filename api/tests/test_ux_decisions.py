"""Who may see and do what, as decided in the second UX review.

- A developer may be pinned to one client organization and then sees only it,
  AI proposals included.
- Resuming scanning after the kill switch is for a Lead, an Admin, or whoever
  pressed the switch.
"""

from __future__ import annotations

from sqlalchemy import select

from app.ai.types import AgentKind, ProposalStatus
from app.enums import ProjectStatus
from app.models import AiProposal, User
from app.rbac import Role
from tests.test_suppressions import _finding, _other_org_target, _target


def _proposal(db, finding) -> AiProposal:
    asker = db.scalars(select(User)).first()
    p = AiProposal(
        created_by=asker.id,
        agent=AgentKind.REMEDIATION,
        status=ProposalStatus.PENDING,
        subject_type="finding",
        subject_id=finding.id,
        project_id=finding.project_id,
        title=f"Remediation for {finding.title}",
    )
    db.add(p)
    db.commit()
    return p


def test_a_pinned_developer_sees_one_client(
    client, db, make_user, login, make_project, org
) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    own = _finding(db, _target(db, project, "own.example.test"))
    foreign = _finding(db, _other_org_target(db), title="Verbose error")
    own_p, foreign_p = _proposal(db, own), _proposal(db, foreign)

    login(make_user(Role.DEVELOPER, organization_id=org.id))
    projects = {p["id"] for p in client.get("/api/projects").json()}
    assert projects == {str(project.id)}
    assert client.get(f"/api/findings/{foreign.id}").status_code == 404

    listed = {p["id"] for p in client.get("/api/ai/proposals").json()}
    assert listed == {str(own_p.id)}
    assert client.get(f"/api/ai/proposals/{own_p.id}").status_code == 200
    assert client.get(f"/api/ai/proposals/{foreign_p.id}").status_code == 404
    r = client.get(f"/api/ai/preview?agent=remediation&subject_id={foreign.id}")
    assert r.status_code == 404


def test_an_unpinned_developer_still_sees_every_client(
    client, db, make_user, login, make_project
) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    own = _finding(db, _target(db, project, "own.example.test"))
    foreign = _finding(db, _other_org_target(db), title="Verbose error")
    _proposal(db, own)
    _proposal(db, foreign)

    login(make_user(Role.DEVELOPER))
    assert len(client.get("/api/ai/proposals").json()) == 2


def test_who_may_resume_scanning(client, db, make_user, login) -> None:
    halter = make_user(Role.TESTER, email="halter@example.test")
    halter.name = "Hana Halter"
    db.commit()
    other = make_user(Role.TESTER, email="other@example.test")
    lead = make_user(Role.LEAD)

    login(halter)
    r = client.post("/api/system/kill-switch", json={"reason": "client outage"})
    assert r.status_code == 200 and r.json()["can_resume"] is True
    client.post("/api/auth/logout")

    login(other)
    state = client.get("/api/system/scan-state").json()
    assert state["scanning_halted"] is True
    assert state["halted_by_name"] == "Hana Halter" and state["can_resume"] is False
    assert client.post("/api/system/resume").status_code == 403
    client.post("/api/auth/logout")

    login(halter)
    assert client.post("/api/system/resume").json()["scanning_halted"] is False
    assert client.post("/api/system/kill-switch", json={"reason": "again"}).status_code == 200
    client.post("/api/auth/logout")

    login(lead)
    assert client.get("/api/system/scan-state").json()["can_resume"] is True
    assert client.post("/api/system/resume").json()["scanning_halted"] is False
