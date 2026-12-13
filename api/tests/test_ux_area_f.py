"""Admin pages after the second UX review: a password an admin resets, an
account locked after failed sign-ins, an audit log that names what it is
about, AI proposals named by the object they act on, and About.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.ai.types import AgentKind, ProposalStatus
from app.enums import Priority, ProjectStatus, Severity
from app.main import create_app
from app.models import AiProposal, AuditLog, User
from app.rbac import Role
from tests.conftest import PASSWORD
from tests.test_suppressions import _finding, _target


def _session(user: User, password: str = PASSWORD) -> TestClient:
    """A browser of the user's own, apart from the test's ``client``."""
    c = TestClient(create_app())
    c.headers["X-RiftScope-CSRF"] = "1"
    r = c.post("/api/auth/login", json={"email": user.email, "password": password})
    assert r.status_code == 200, r.text
    return c


# ── Reset password ──────────────────────────────────────────────────────────


def test_an_admin_resets_a_password_shown_once(client, db, make_user, login) -> None:
    tester = make_user(Role.TESTER)
    tester.locked_until = datetime.now(UTC) + timedelta(minutes=10)
    tester.failed_logins = 3
    db.commit()
    before = _session_after_unlock(db, tester)

    login(make_user(Role.ADMIN))
    r = client.post(f"/api/users/{tester.id}/reset-password")
    assert r.status_code == 200, r.text
    password = r.json()["password"]
    assert len(password) >= 20 and password != PASSWORD

    # The old password no longer works, the new one does, and the lock is gone.
    fresh = TestClient(create_app())
    fresh.headers["X-RiftScope-CSRF"] = "1"
    old = fresh.post("/api/auth/login", json={"email": tester.email, "password": PASSWORD})
    assert old.status_code == 401
    assert _session(tester, password).get("/api/auth/me").status_code == 200
    # Sessions signed in before the reset were ended.
    assert before.get("/api/auth/me").status_code == 401

    entry = db.scalars(select(AuditLog).where(AuditLog.action == "user.password_reset")).one()
    assert entry.entity_id == str(tester.id)
    assert entry.details == {"unlocked": True} and entry.entity_id == str(tester.id)
    assert password not in str(entry.details)


def _session_after_unlock(db, user: User) -> TestClient:
    """Sign the user in on a browser of their own, the lock lifted for a
    moment so they can, then put back."""
    until, failed = user.locked_until, user.failed_logins
    user.locked_until, user.failed_logins = None, 0
    db.commit()
    session = _session(user)
    user.locked_until, user.failed_logins = until, failed
    db.commit()
    return session


def test_a_reset_is_for_an_admin_and_not_for_oneself(client, make_user, login) -> None:
    tester = make_user(Role.TESTER)
    lead = make_user(Role.LEAD)
    login(lead)
    assert client.post(f"/api/users/{tester.id}/reset-password").status_code == 403
    client.post("/api/auth/logout")

    admin = make_user(Role.ADMIN)
    login(admin)
    r = client.post(f"/api/users/{admin.id}/reset-password")
    assert r.status_code == 409
    assert "account menu" in r.json()["detail"]
    missing = "00000000-0000-0000-0000-000000000000"
    assert client.post(f"/api/users/{missing}/reset-password").status_code == 404


def test_a_locked_account_says_until_when(client, db, make_user, login) -> None:
    locked = make_user(Role.TESTER, email="locked@example.test")
    lapsed = make_user(Role.TESTER, email="lapsed@example.test")
    until = datetime.now(UTC) + timedelta(minutes=12)
    locked.locked_until = until
    lapsed.locked_until = datetime.now(UTC) - timedelta(minutes=1)
    db.commit()

    login(make_user(Role.LEAD))  # users:read is enough to see it
    rows = {u["email"]: u for u in client.get("/api/users").json()}
    assert datetime.fromisoformat(rows["locked@example.test"]["locked_until"]) == until
    # A lock that has run out is no lock.
    assert rows["lapsed@example.test"]["locked_until"] is None
    assert rows["lead@example.test"]["locked_until"] is None


# ── The audit log names what it is about ────────────────────────────────────


def test_audit_entries_carry_names(client, db, make_user, login, make_project) -> None:
    admin = make_user(Role.ADMIN)
    admin.name = "Maya Okafor"
    db.commit()
    project = make_project(status=ProjectStatus.ACTIVE)
    target = _target(db, project, "portal.example.test")
    target.label = "Patient portal"
    db.commit()

    login(admin)
    r = client.patch(f"/api/targets/{target.id}", json={"label": "Patient portal 2"})
    assert r.status_code == 200, r.text
    entry = next(
        e for e in client.get("/api/audit").json()["items"] if e["action"] == "target.update"
    )
    assert entry["actor_name"] == "Maya Okafor"
    # The name as it is now, for the entity and for the target the entry is about.
    assert entry["entity_name"] == "Patient portal 2"
    assert entry["target_name"] == "Patient portal 2"
    assert entry["project_name"] == project.name


def test_audit_log_can_leave_out_sign_ins(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    client.post("/api/organizations", json={"name": "Globex"})
    every = client.get("/api/audit").json()["items"]
    assert any(e["action"] == "auth.login" for e in every)
    kept = client.get("/api/audit", params={"no_sign_ins": "true"}).json()
    assert [e["action"] for e in kept["items"]] == ["organization.create"]
    assert kept["total"] == 1


# ── AI proposals are named by the object they act on ────────────────────────


def _proposal(db, finding, agent: AgentKind, proposed: dict, **over) -> AiProposal:
    asker = db.scalars(select(User)).first()
    p = AiProposal(
        created_by=asker.id,
        agent=agent,
        status=ProposalStatus.PENDING,
        subject_type="finding",
        subject_id=finding.id,
        project_id=finding.project_id,
        title="A proposal",
        proposed=proposed,
        **over,
    )
    db.add(p)
    db.commit()
    return p


def test_a_proposal_names_its_finding_and_what_it_holds(
    client, db, make_user, login, make_project
) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    target = _target(db, project, "shop.example.test")
    target.label = "Shipment tracking"
    db.commit()
    finding = _finding(db, target, title="Open redirect via parameter 'next'")
    finding.priority = Priority.P3
    finding.severity = Severity.MEDIUM
    finding.cvss4_score = 5.3
    db.commit()
    same = _proposal(
        db,
        finding,
        AgentKind.TRIAGE,
        {"priority": "p3", "severity": "medium", "cvss4_score": 5.3},
        subject_state={"priority": "p3", "severity": "medium"},
    )
    other = _proposal(
        db, finding, AgentKind.TRIAGE, {"priority": "p1", "severity": "high", "cvss4_score": 8.7}
    )

    login(make_user(Role.LEAD))
    rows = {p["id"]: p for p in client.get("/api/ai/proposals").json()}
    agrees = rows[str(same.id)]
    assert agrees["subject_name"] == "Open redirect via parameter 'next'"
    assert agrees["subject_target_id"] == str(target.id)
    assert agrees["subject_target_name"] == "Shipment tracking"
    assert agrees["project_name"] == project.name
    assert agrees["subject_now"]["priority"] == "p3"
    assert agrees["subject_now"]["cvss4_score"] == 5.3
    assert agrees["subject_before"] == {"priority": "p3", "severity": "medium"}
    # Approving it would change nothing: it can be dismissed.
    assert agrees["no_change"] is True
    assert rows[str(other.id)]["no_change"] is False
    # The single proposal reads the same.
    one = client.get(f"/api/ai/proposals/{same.id}").json()
    assert one["subject_name"] == agrees["subject_name"] and one["no_change"] is True


def test_a_fix_already_in_the_note_changes_nothing(
    client, db, make_user, login, make_project
) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    finding = _finding(db, _target(db, project, "a.example.test"), title="Known version")
    finding.fix_note = "Upgrade to 2.4.51 or later."
    db.commit()
    kept = _proposal(
        db, finding, AgentKind.REMEDIATION, {"permanent_fix": "Upgrade to 2.4.51 or later."}
    )
    new = _proposal(db, finding, AgentKind.REMEDIATION, {"permanent_fix": "Pin the version."})

    login(make_user(Role.LEAD))
    rows = {p["id"]: p for p in client.get("/api/ai/proposals").json()}
    assert rows[str(kept.id)]["no_change"] is True
    assert rows[str(new.id)]["no_change"] is False
    assert rows[str(new.id)]["subject_now"]["has_fix_note"] is True


def test_a_proposal_about_a_project_or_target_is_named(
    client, db, make_user, login, make_project
) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    target = _target(db, project, "b.example.test")
    asker = make_user(Role.LEAD)
    for agent, kind, sid in (
        (AgentKind.REPORTER, "project", project.id),
        (AgentKind.PLANNER, "target", target.id),
    ):
        db.add(
            AiProposal(
                created_by=asker.id,
                agent=agent,
                status=ProposalStatus.PENDING,
                subject_type=kind,
                subject_id=sid,
                project_id=project.id,
                title="t",
            )
        )
    db.commit()

    login(asker)
    rows = {p["agent"]: p for p in client.get("/api/ai/proposals").json()}
    assert rows["reporter"]["subject_name"] == project.name
    assert rows["reporter"]["subject_target_id"] is None
    assert rows["planner"]["subject_name"] == "b.example.test"
    assert rows["planner"]["subject_target_id"] == str(target.id)


# ── About ───────────────────────────────────────────────────────────────────


def test_about_is_for_everyone_signed_in(client, make_user, login, org, monkeypatch) -> None:
    assert client.get("/api/system/about").status_code == 401
    monkeypatch.setenv("RS_BUILD", "a1b2c3d")
    login(make_user(Role.CLIENT_VIEWER, organization_id=org.id))
    r = client.get("/api/system/about")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["version"] and body["build"] == "a1b2c3d"
    engines = {e["key"]: e for e in body["engines"]}
    assert engines["baseline"] == {"key": "baseline", "name": "Built-in checks", "available": True}
    assert {"nuclei", "zap", "render", "out_of_band", "jadx", "apktool", "mobsf"} <= set(engines)


def test_audit_search_finds_names(client, db, make_user, login, make_project) -> None:
    admin = make_user(Role.ADMIN)
    admin.name = "Maya Okafor"
    db.commit()
    project = make_project(status=ProjectStatus.ACTIVE)
    target = _target(db, project, "portal.example.test")
    other = _target(db, project, "other.example.test")
    target.label = "Patient portal"
    db.commit()

    login(admin)
    client.patch(f"/api/targets/{target.id}", json={"tech_stack": "python"})
    client.patch(f"/api/targets/{other.id}", json={"tech_stack": "python"})
    # A target by the name the page shows, and a person by theirs.
    found = client.get("/api/audit", params={"q": "patient", "action": "target.update"}).json()
    assert [e["target_id"] for e in found["items"]] == [str(target.id)]
    by_name = client.get("/api/audit", params={"q": "okafor", "action": "target.update"}).json()
    assert by_name["total"] == 2
