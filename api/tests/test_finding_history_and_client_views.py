"""What the second UX review's Findings pages read from the API:

- a finding's history, for anyone who may read the finding, with people named
  and never given by address;
- the client viewer's views of the queue (being fixed, fixed, accepted risk);
- the findings one false-positive rule holds;
- the AI proposals made about one finding.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.ai.types import AgentKind, ProposalStatus
from app.enums import FindingStatus, ProjectStatus
from app.models import AiProposal, User
from app.rbac import Role
from tests.test_suppressions import _finding, _other_org_target, _target


def _titles(r) -> list[str]:
    assert r.status_code == 200, r.text
    return sorted(f["title"] for f in r.json())


def test_whoever_reads_a_finding_reads_who_moved_it(
    client, db, make_user, login, make_project, org
) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    target = _target(db, project, "portal.example.test")
    # With something behind it: a finding with nothing on record is not
    # confirmed (app/signoff.py).
    finding = _finding(db, target, evidence="Order 8 came back to customer 7's session")
    other = _finding(db, target, title="Something else", evidence="The header is not sent")
    tester = make_user(Role.TESTER, email="priya@example.test")
    tester.name = "Priya Raman"
    developer = make_user(Role.DEVELOPER, email="tom@example.test")
    developer.name = "Tom Lindqvist"
    db.commit()

    login(tester)
    r = client.patch(
        f"/api/findings/{finding.id}", json={"status": "confirmed", "triage_note": "Seen by hand"}
    )
    assert r.status_code == 200, r.text
    r = client.patch(
        f"/api/findings/{finding.id}", json={"assignee_id": str(developer.id), "status": "assigned"}
    )
    assert r.status_code == 200, r.text
    assert (
        client.patch(f"/api/findings/{other.id}", json={"status": "confirmed"}).status_code == 200
    )
    client.post("/api/auth/logout")

    # A client viewer of the organization reads the finding, not the audit log.
    viewer = make_user(Role.CLIENT_VIEWER, email="elena@client.test", organization_id=org.id)
    login(viewer)
    assert client.get("/api/audit").status_code == 403
    r = client.get(f"/api/findings/{finding.id}/history")
    assert r.status_code == 200, r.text
    entries = r.json()
    # Newest first, and only this finding's.
    assert [(e["action"], e["details"]["to"]) for e in entries] == [
        ("finding.update", "assigned"),
        ("finding.update", "confirmed"),
    ]
    assigned, confirmed = entries
    assert assigned["actor_name"] == "Priya Raman"
    assert assigned["details"]["assignee"] == "Tom Lindqvist"
    assert confirmed["details"] == {
        "from": "open",
        "to": "confirmed",
        "changed": ["status", "triage_note"],
    }
    # Never an address, nor the id the audit entry keeps.
    text = r.text
    assert "@example.test" not in text and str(developer.id) not in text


def test_history_keeps_what_riftscope_did_and_hides_what_only_the_team_reads(
    client, db, make_user, login, make_project
) -> None:
    from app import audit

    project = make_project(status=ProjectStatus.ACTIVE)
    finding = _finding(db, _target(db, project, "portal.example.test"))
    audit.record(
        db,
        action="finding.retest_done",
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        details={"reproduced": False, "status": "closed", "via_token": "rs_abc"},
    )
    audit.record(
        db,
        action="finding.issue_create",
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        actor=db.scalars(select(User)).first(),
        details={"provider": "jira", "key": "SEC-12", "url": "https://jira.internal/SEC-12"},
    )
    db.commit()
    login(make_user(Role.DEVELOPER, email="dev@example.test"))

    entries = client.get(f"/api/findings/{finding.id}/history").json()
    issue, retest = entries
    assert retest["actor_name"] == "" and retest["details"] == {
        "reproduced": False,
        "status": "closed",
    }
    assert issue["details"] == {"provider": "jira", "key": "SEC-12"}


def test_history_is_as_private_as_the_finding(
    client, db, make_user, login, make_project, org
) -> None:
    make_project(status=ProjectStatus.ACTIVE)
    foreign = _finding(db, _other_org_target(db))
    login(make_user(Role.CLIENT_VIEWER, email="elena@client.test", organization_id=org.id))
    assert client.get(f"/api/findings/{foreign.id}/history").status_code == 404


def test_a_client_viewer_reads_being_fixed_fixed_and_accepted_risk(
    client, db, make_user, login, make_project, org
) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    target = _target(db, project, "portal.example.test")
    for status in FindingStatus:
        _finding(db, target, status=status, title=status.value)
    login(make_user(Role.CLIENT_VIEWER, email="elena@client.test", organization_id=org.id))

    assert _titles(client.get("/api/findings", params={"view": "being_fixed"})) == [
        "assigned",
        "fix_claimed",
        "in_progress",
        "retest",
    ]
    assert _titles(client.get("/api/findings", params={"view": "fixed"})) == [
        "closed",
        "remediated",
    ]
    assert _titles(client.get("/api/findings", params={"view": "accepted_risk"})) == [
        "risk_accepted"
    ]
    summary = client.get("/api/findings/summary", params={"view": "being_fixed"}).json()
    assert summary["total"] == 4


def test_the_findings_a_rule_holds_can_be_listed(
    client, db, make_user, login, make_project
) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    target = _target(db, project, "portal.example.test")
    source = _finding(db, target, endpoint="/a")
    same = _finding(db, target, endpoint="/b")
    _finding(db, target, title="Something else")
    login(make_user(Role.LEAD))
    r = client.post(
        f"/api/findings/{source.id}/false-positive-rule",
        json={"reason": "The CDN blocks framing", "scope": "target"},
    )
    assert r.status_code == 201, r.text
    rule = r.json()["rule"]["id"]

    r = client.get("/api/findings", params={"rule": rule})
    # The rule holds what it marked; the finding it was made from was judged by hand.
    assert [f["id"] for f in r.json()] == [str(same.id)] and r.headers["X-Total-Count"] == "1"
    assert client.get("/api/findings/summary", params={"rule": rule}).json()["total"] == 1


def test_proposals_can_be_listed_for_one_finding(
    client, db, make_user, login, make_project
) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    target = _target(db, project, "portal.example.test")
    one, two = _finding(db, target), _finding(db, target, title="Another")
    asker = make_user(Role.TESTER, email="t@example.test")
    now = datetime.now(UTC)
    for i, (finding, agent) in enumerate(
        ((one, AgentKind.TRIAGE), (one, AgentKind.REMEDIATION), (two, AgentKind.TRIAGE))
    ):
        db.add(
            AiProposal(
                created_by=asker.id,
                agent=agent,
                status=ProposalStatus.PENDING,
                subject_type="finding",
                subject_id=finding.id,
                project_id=finding.project_id,
                title=f"{agent.value} {i}",
                created_at=now - timedelta(minutes=i),
            )
        )
    db.commit()
    login(asker)

    about_one = client.get("/api/ai/proposals", params={"subject_id": str(one.id)}).json()
    assert [p["agent"] for p in about_one] == ["triage", "remediation"]
    assert {p["subject_id"] for p in about_one} == {str(one.id)}
    assert len(client.get("/api/ai/proposals").json()) == 3
