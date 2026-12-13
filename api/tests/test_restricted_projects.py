"""A project restricted to its named members (roadmap P0-12, decision 5).

ASVS 5.0.0 V8.2.2: "data-specific access is restricted to consumers with
explicit permissions to specific data items". tests/test_route_walk.py asks
every route as an outsider; here is the rule itself: who may restrict, who
can be named, what an outsider is told, and what the places that only name
a project (the audit log, the scan monitor, the AI figures) hold back.
"""

from __future__ import annotations

import json
import uuid

from sqlalchemy import select

from app import audit
from app.ai.types import AgentKind
from app.enums import ScanStatus
from app.models import AiProposal, AuditLog, Organization, ProjectMember, Scan
from app.rbac import Role
from tests.test_route_walk import _client_for


def _access(client, project, restricted: bool, *members) -> object:
    return client.put(
        f"/api/projects/{project.id}/access",
        json={"restricted": restricted, "member_ids": [str(m.id) for m in members]},
    )


def test_a_project_is_open_until_someone_restricts_it(db, make_user, make_target) -> None:
    project = make_target().project
    lead = _client_for(make_user(Role.LEAD))
    tester = _client_for(make_user(Role.TESTER))
    assert project.restricted is False
    assert lead.get(f"/api/projects/{project.id}").json()["restricted"] is False
    assert tester.get(f"/api/projects/{project.id}").status_code == 200
    seen = lead.get(f"/api/projects/{project.id}/access").json()
    assert seen["restricted"] is False and seen["members"] == []
    assert len(seen["candidates"]) >= 2


def test_a_restricted_project_is_opened_by_its_members_and_administrators(
    db, make_user, make_target
) -> None:
    project = make_target().project
    lead, tester = make_user(Role.LEAD), make_user(Role.TESTER)
    other_lead = make_user(Role.LEAD, email="other-lead@example.test")
    admin = make_user(Role.ADMIN)
    r = _access(_client_for(lead), project, True, lead, tester)
    assert r.status_code == 200, r.text
    assert r.json()["restricted"] is True
    assert {m["id"] for m in r.json()["members"]} == {str(lead.id), str(tester.id)}

    for member in (lead, tester, admin):
        c = _client_for(member)
        assert c.get(f"/api/projects/{project.id}").status_code == 200
        assert str(project.id) in {p["id"] for p in c.get("/api/projects").json()}
    out = _client_for(other_lead)
    assert out.get(f"/api/projects/{project.id}").status_code == 404
    assert str(project.id) not in {p["id"] for p in out.get("/api/projects").json()}
    # Nor may the outsider read or change who is in it.
    assert out.get(f"/api/projects/{project.id}/access").status_code == 404
    assert _access(out, project, False).status_code == 404
    db.expire_all()
    assert project.restricted is True


def test_opening_it_again_keeps_the_list(db, make_user, make_target) -> None:
    project = make_target().project
    lead, tester = make_user(Role.LEAD), make_user(Role.TESTER)
    outsider = _client_for(make_user(Role.TESTER, email="t2@example.test"))
    c = _client_for(lead)
    assert _access(c, project, True, lead, tester).status_code == 200
    assert outsider.get(f"/api/projects/{project.id}").status_code == 404
    r = _access(c, project, False, lead, tester)
    assert r.status_code == 200 and r.json()["restricted"] is False
    assert len(r.json()["members"]) == 2
    assert outsider.get(f"/api/projects/{project.id}").status_code == 200


def test_whoever_restricts_is_on_the_list_unless_an_administrator(
    db, make_user, make_target
) -> None:
    project = make_target().project
    lead, tester = make_user(Role.LEAD), make_user(Role.TESTER)
    r = _access(_client_for(lead), project, True, tester)
    assert r.status_code == 409
    assert "add yourself" in r.json()["detail"]
    db.expire_all()
    assert project.restricted is False
    assert db.scalars(select(ProjectMember)).all() == []
    # An administrator opens it whoever is named.
    assert _access(_client_for(make_user(Role.ADMIN)), project, True, tester).status_code == 200


def test_a_member_is_an_active_account_that_passes_the_organization_rule(
    db, make_user, make_target
) -> None:
    project = make_target().project
    elsewhere = Organization(name="Elsewhere Ltd", notes="")
    db.add(elsewhere)
    db.commit()
    lead = make_user(Role.LEAD)
    here = make_user(
        Role.DEVELOPER, email="dev-here@example.test", organization_id=project.organization_id
    )
    there = make_user(Role.DEVELOPER, email="dev-there@example.test", organization_id=elsewhere.id)
    gone = make_user(Role.TESTER, email="gone@example.test", is_active=False)
    c = _client_for(lead)
    for bad in (there, gone):
        r = _access(c, project, True, lead, bad)
        assert r.status_code == 422, r.text
    r = c.put(
        f"/api/projects/{project.id}/access",
        json={"restricted": True, "member_ids": [str(lead.id), str(uuid.uuid4())]},
    )
    assert r.status_code == 422
    db.expire_all()
    assert project.restricted is False
    listed = {p["id"] for p in c.get(f"/api/projects/{project.id}/access").json()["candidates"]}
    assert str(here.id) in listed and str(there.id) not in listed and str(gone.id) not in listed

    # The client's own developer is held to the restriction like anyone.
    assert _access(c, project, True, lead).status_code == 200
    assert _client_for(here).get(f"/api/projects/{project.id}").status_code == 404
    assert _access(c, project, True, lead, here).status_code == 200
    assert _client_for(here).get(f"/api/projects/{project.id}").status_code == 200


def test_being_named_does_not_pass_the_organization_rule(db, make_user, make_target) -> None:
    """A row left from before someone was pinned to another client."""
    project = make_target().project
    elsewhere = Organization(name="Elsewhere Ltd", notes="")
    db.add(elsewhere)
    db.commit()
    dev = make_user(Role.DEVELOPER, email="dev@example.test", organization_id=elsewhere.id)
    db.add(ProjectMember(project_id=project.id, user_id=dev.id))
    project.restricted = True
    db.commit()
    assert _client_for(dev).get(f"/api/projects/{project.id}").status_code == 404


def test_only_who_manages_projects_reads_or_sets_access(db, make_user, make_target) -> None:
    project = make_target().project
    tester = make_user(Role.TESTER)
    c = _client_for(tester)
    assert c.get(f"/api/projects/{project.id}/access").status_code == 403
    assert _access(c, project, True, tester).status_code == 403


def test_the_audit_entry_names_people_by_account_id(db, make_user, make_target) -> None:
    project = make_target().project
    lead, tester = make_user(Role.LEAD), make_user(Role.TESTER)
    c = _client_for(lead)
    assert _access(c, project, True, lead, tester).status_code == 200
    assert _access(c, project, True, lead, tester).status_code == 200  # nothing changed
    assert _access(c, project, True, lead).status_code == 200
    entries = db.scalars(
        select(AuditLog).where(AuditLog.action == "project.access").order_by(AuditLog.id)
    ).all()
    assert [e.details["restricted"] for e in entries] == [
        {"from": False, "to": True},
        {"from": True, "to": True},
    ]
    assert sorted(entries[0].details["added"]) == sorted([str(lead.id), str(tester.id)])
    assert entries[1].details["removed"] == [str(tester.id)]
    assert all(e.project_id == project.id and e.actor_id == lead.id for e in entries)
    assert tester.email not in json.dumps([e.details for e in entries])


def _entries(db, project, target):
    audit.record(
        db,
        action="project.update",
        entity_type="project",
        entity_id=project.id,
        project_id=project.id,
        details={"name": "kept from outsiders"},
    )
    audit.record(
        db,
        action="target.update",
        entity_type="target",
        entity_id=target.id,
        target_id=target.id,
        details={"note": "kept from outsiders"},
    )
    audit.record(db, action="system.note", entity_type="system", details={"note": "for all"})
    db.commit()


def test_the_audit_log_holds_back_a_restricted_project_s_entries(
    db, make_user, make_target
) -> None:
    target = make_target()
    project = target.project
    member, outsider = make_user(Role.LEAD), make_user(Role.LEAD, email="out@example.test")
    admin = make_user(Role.ADMIN)
    _entries(db, project, target)
    db.add(ProjectMember(project_id=project.id, user_id=member.id))
    project.restricted = True
    db.commit()

    def listed(user) -> tuple[int, str]:
        r = _client_for(user).get("/api/audit", params={"no_sign_ins": True, "limit": 500})
        assert r.status_code == 200, r.text
        return r.json()["total"], r.text

    total_in, text_in = listed(member)
    total_out, text_out = listed(outsider)
    assert "kept from outsiders" in text_in and "kept from outsiders" not in text_out
    assert "for all" in text_out
    # The count is of what is shown: it does not give away how much is held back.
    assert total_in - total_out == 2
    assert "kept from outsiders" in listed(admin)[1]


def test_the_export_keeps_a_withheld_entry_s_place_in_the_chain(db, make_user, make_target) -> None:
    target = make_target()
    project = target.project
    outsider = make_user(Role.LEAD, email="out@example.test")
    admin = make_user(Role.ADMIN)
    _entries(db, project, target)
    project.restricted = True
    db.commit()

    r = _client_for(outsider).get("/api/audit/export")
    assert r.status_code == 200
    assert "kept from outsiders" not in r.text and str(project.id) not in r.text
    lines = [json.loads(line) for line in r.text.splitlines()]
    held = [line for line in lines if line.get("withheld")]
    assert len(held) == 2 and r.headers["X-Audit-Withheld"] == "2"
    assert all(set(line) == {"id", "prev_hash", "hash", "withheld"} for line in held)
    # An administrator is handed all of it.
    full = _client_for(admin).get("/api/audit/export")
    assert full.headers["X-Audit-Withheld"] == "0" and "kept from outsiders" in full.text
    whole = [json.loads(line) for line in full.text.splitlines()]
    # Every link is there: each entry's ``prev_hash`` is the hash before it.
    by_id = {line["id"]: line for line in whole}
    for before, line in zip(lines, lines[1:], strict=False):
        assert line["prev_hash"] == before["hash"]
        assert line["hash"] == by_id[line["id"]]["hash"]
    # The export is itself on record, with how much it held back.
    db.expire_all()
    last = db.scalars(
        select(AuditLog).where(AuditLog.action == "audit.export", AuditLog.actor_id == outsider.id)
    ).first()
    assert last is not None and last.details["withheld"] == 2

    # With a fixed endpoint the same chain, including both placeholders,
    # can be read one entry at a time despite the intervening exports.
    reader = _client_for(outsider)
    after = 0
    for expected in lines:
        page = reader.get(
            "/api/audit/export",
            params={"after": after, "limit": 1, "through": r.headers["X-Audit-Through"]},
        )
        assert [json.loads(item) for item in page.text.splitlines()] == [expected]
        after = int(page.headers["X-Audit-Last-Id"])
        assert after == expected["id"]
        assert page.headers["X-Audit-More"] == str(after < lines[-1]["id"]).lower()


def test_the_scan_monitor_counts_a_restricted_project_s_scan_and_does_not_show_it(
    db, make_user, make_target
) -> None:
    target = make_target(ready=True)
    project = target.project
    scan = db.scalars(select(Scan).where(Scan.target_id == target.id)).first()
    if scan is None:
        from tests.test_atrest_columns import _everything

        _everything(db, target)
        scan = db.scalars(select(Scan).where(Scan.target_id == target.id)).first()
    scan.status = ScanStatus.RUNNING
    member, outsider = make_user(Role.TESTER), make_user(Role.TESTER, email="out@example.test")
    db.add(ProjectMember(project_id=project.id, user_id=member.id))
    project.restricted = True
    db.commit()

    seen = _client_for(member).get("/api/system/scan-monitor").json()
    assert [r["target_hostname"] for r in seen["running"]] == [target.hostname]
    assert seen["running_withheld"] == 0

    r = _client_for(outsider).get("/api/system/scan-monitor")
    assert r.status_code == 200
    assert target.hostname not in r.text and str(project.id) not in r.text
    out = r.json()
    assert out["running"] == [] and out["running_withheld"] == 1
    # The installation's figures are the same whoever asks.
    assert out["concurrency"] == seen["concurrency"]
    assert out["ok"] == seen["ok"]


def _proposal(db, project, user, title: str) -> None:
    db.add(
        AiProposal(
            agent=next(iter(AgentKind)),
            subject_type="finding",
            subject_id=uuid.uuid4(),
            project_id=project.id,
            title=title,
            created_by=user.id,
        )
    )
    db.commit()


def test_ai_figures_count_only_what_the_reader_may_open(db, make_user, make_target) -> None:
    """Matrix V8, the second gap: a developer pinned to one client was given
    the AI usage counts of every client."""
    here = make_target().project
    elsewhere_org = Organization(name="Elsewhere Ltd", notes="")
    db.add(elsewhere_org)
    db.commit()
    lead = make_user(Role.LEAD)
    dev_here = make_user(
        Role.DEVELOPER, email="dev-here@example.test", organization_id=here.organization_id
    )
    dev_there = make_user(
        Role.DEVELOPER, email="dev-there@example.test", organization_id=elsewhere_org.id
    )
    _proposal(db, here, lead, "about here")
    _proposal(db, here, lead, "about here too")

    def proposed(user) -> int:
        r = _client_for(user).get("/api/ai/stats")
        assert r.status_code == 200, r.text
        return r.json()["proposed"]

    assert proposed(lead) == 2
    assert proposed(dev_here) == 2
    assert proposed(dev_there) == 0

    # And a restricted project's are not counted for the team outside it.
    outsider = make_user(Role.LEAD, email="out@example.test")
    here.restricted = True
    db.commit()
    assert proposed(outsider) == 0
    assert proposed(make_user(Role.ADMIN)) == 2
    oversight = _client_for(outsider).get("/api/ai/oversight")
    assert oversight.status_code == 200 and oversight.json() == []


def test_a_finding_is_given_only_to_someone_who_can_open_its_project(
    db, make_user, make_target
) -> None:
    """Matrix V8, the first gap: a finding could be assigned to any active
    account, so a developer of another client could be named on it, and
    that name shown to this client's people."""
    from tests.test_atrest_columns import _everything

    target = make_target(ready=True)
    project = target.project
    finding = _everything(db, target)
    elsewhere = Organization(name="Elsewhere Ltd", notes="")
    db.add(elsewhere)
    db.commit()
    lead = make_user(Role.LEAD)
    here = make_user(
        Role.DEVELOPER, email="dev-here@example.test", organization_id=project.organization_id
    )
    there = make_user(Role.DEVELOPER, email="dev-there@example.test", organization_id=elsewhere.id)
    viewer = make_user(
        Role.CLIENT_VIEWER, email="viewer@example.test", organization_id=project.organization_id
    )
    c = _client_for(lead)

    def give(user) -> object:
        return c.patch(f"/api/findings/{finding.id}", json={"assignee_id": str(user.id)})

    for refused in (there, viewer):
        r = give(refused)
        assert r.status_code == 400, r.text
        assert r.json()["detail"] == "The assignee cannot work on this project's findings"
    db.expire_all()
    assert db.get(type(finding), finding.id).assignee_id is None
    assert give(here).status_code == 200

    # The list for the project offers the people the rule lets through.
    offered = {p["id"] for p in c.get(f"/api/assignees?project_id={project.id}").json()}
    assert str(here.id) in offered and str(lead.id) in offered
    assert str(there.id) not in offered and str(viewer.id) not in offered

    # A restricted project: its members, and administrators.
    tester = make_user(Role.TESTER)
    admin = make_user(Role.ADMIN)
    db.add(ProjectMember(project_id=project.id, user_id=lead.id))
    project.restricted = True
    db.commit()
    assert give(tester).status_code == 400
    assert give(admin).status_code == 200
    offered = {p["id"] for p in c.get(f"/api/assignees?project_id={project.id}").json()}
    assert offered == {str(lead.id), str(admin.id)}
    # And the list of a project one cannot open is not given.
    out = _client_for(make_user(Role.LEAD, email="out@example.test"))
    assert out.get(f"/api/assignees?project_id={project.id}").status_code == 404
