"""What the Approvals inbox and Home read: who decided a plan, the schedules
and the authorization letters that wait for a person, and a finding's latest
retest (UX review 2, area A)."""

import io
from datetime import UTC, datetime, timedelta

from app.enums import (
    FindingStatus,
    ProjectStatus,
    ScanIntensity,
    ScanProfile,
    ScanStatus,
)
from app.models import Scan, Target
from app.rbac import Role
from tests.conftest import PASSWORD
from tests.test_suppressions import _finding, _other_org_target

DAILY = {"name": "Nightly", "intensity": "passive", "cadence": "daily", "time_of_day": "02:30"}


def _session_for(user):
    from fastapi.testclient import TestClient

    from app.main import create_app

    c = TestClient(create_app())
    c.headers["X-RiftScope-CSRF"] = "1"
    r = c.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return c


def _named(db, make_user, role: Role, email: str, name: str):
    user = make_user(role, email=email)
    user.name = name
    db.commit()
    return user


def _scan(db, target: Target, requester, **over) -> Scan:
    scan = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=requester.id,
        status=over.pop("status", ScanStatus.AWAITING_APPROVAL),
        profile=ScanProfile.FULL,
        intensity=ScanIntensity.ACTIVE,
        plan={"test_classes": ["security_headers"]},
        **over,
    )
    db.add(scan)
    db.commit()
    return scan


# ── Who decided a plan ───────────────────────────────────────────────────────


def test_scan_rows_name_who_decided_each_plan(db, make_user, make_target) -> None:
    tester = _named(db, make_user, Role.TESTER, "priya@example.test", "Priya Raman")
    lead = _named(db, make_user, Role.LEAD, "daniel@example.test", "Daniel Reyes")
    target = make_target(ready=True, created_by=lead)
    waiting = _scan(db, target, tester)
    approved = _scan(
        db,
        target,
        tester,
        status=ScanStatus.COMPLETED,
        approved_by=lead.id,
        approved_at=datetime.now(UTC),
    )
    to_reject = _scan(db, target, tester)

    c = _session_for(lead)
    r = c.post(f"/api/scans/{to_reject.id}/reject", json={"note": "Duplicate of this morning's"})
    assert r.status_code == 200, r.text

    rows = {row["id"]: row for row in _session_for(tester).get("/api/scans").json()}
    assert rows[str(waiting.id)]["decided_by_name"] == ""
    assert rows[str(approved.id)]["decided_by_name"] == "Daniel Reyes"
    rejected = rows[str(to_reject.id)]
    assert rejected["status"] == "rejected"
    assert rejected["decided_by_name"] == "Daniel Reyes"
    assert rejected["decided_by"] == str(lead.id) == rows[str(approved.id)]["decided_by"]
    assert rejected["decision_note"] == "Duplicate of this morning's"
    assert rejected["requested_by_name"] == "Priya Raman"


# ── Schedules that wait for approval ─────────────────────────────────────────


def test_schedules_list_and_what_waits_for_approval(db, make_user, make_target) -> None:
    tester = _named(db, make_user, Role.TESTER, "priya@example.test", "Priya Raman")
    lead = make_user(Role.LEAD)
    target = make_target(ready=True)
    t = _session_for(tester)

    def create(**body) -> dict:
        r = t.post(f"/api/targets/{target.id}/schedules", json={**DAILY, **body})
        assert r.status_code == 201, r.text
        return r.json()

    waiting = create(name="Weekly", cadence="weekly", weekdays=[0], time_of_day="02:00")
    approved = create(name="Nightly")
    create(name="Off", enabled=False)
    lead_c = _session_for(lead)
    assert lead_c.post(f"/api/schedules/{approved['id']}/approve").status_code == 200

    every = lead_c.get("/api/schedules").json()
    assert {s["name"] for s in every} == {"Weekly", "Nightly", "Off"}

    rows = lead_c.get("/api/schedules?state=awaiting_approval").json()
    assert [s["id"] for s in rows] == [waiting["id"]]
    row = rows[0]
    assert row["target_label"] == "API" and row["target_hostname"] == "api.example.test"
    assert row["project_id"] == str(target.project_id)
    assert row["project_name"] == "Q4 External Assessment"
    assert row["organization_name"] == "Acme Corp"
    assert row["changed_by_name"] == "Priya Raman"
    assert row["cadence_label"] == "weekly on Mon at 02:00 UTC"
    assert row["approval_problem"]

    # Approving it takes it off the list.
    assert lead_c.post(f"/api/schedules/{waiting['id']}/approve").status_code == 200
    assert lead_c.get("/api/schedules?state=awaiting_approval").json() == []

    # A developer reads them (targets:read); a client viewer cannot.
    dev = _session_for(make_user(Role.DEVELOPER))
    assert len(dev.get("/api/schedules").json()) == 3
    assert _session_for(make_user(Role.CLIENT_VIEWER)).get("/api/schedules").status_code == 403


def test_schedules_are_listed_only_where_the_reader_may_look(
    db, make_user, make_target, org
) -> None:
    target = make_target(ready=True)
    _session_for(make_user(Role.TESTER)).post(f"/api/targets/{target.id}/schedules", json=DAILY)

    # A developer pinned to another client sees none of them.
    elsewhere = _other_org_target(db)
    pinned = make_user(
        Role.DEVELOPER,
        email="pinned@example.test",
        organization_id=elsewhere.project.organization_id,
    )
    assert _session_for(pinned).get("/api/schedules").json() == []
    assert len(_session_for(make_user(Role.LEAD)).get("/api/schedules").json()) == 1


# ── Authorization letters in review ──────────────────────────────────────────


def _pdf(name: str = "partner-api-authorization.pdf"):
    return (name, io.BytesIO(b"%PDF-1.4 signed letter"), "application/pdf")


def test_letters_in_review_say_whether_the_reader_may_approve(
    db, make_user, make_target, make_project
) -> None:
    registrar = _named(db, make_user, Role.LEAD, "daniel@example.test", "Daniel Reyes")
    uploader = _named(db, make_user, Role.ADMIN, "maya@example.test", "Maya Okafor")
    reviewer = make_user(Role.LEAD, email="lead.c@example.test")
    project = make_project(status=ProjectStatus.ACTIVE)
    target = make_target(project=project, created_by=registrar)

    up = _session_for(uploader)
    r = up.put(f"/api/targets/{target.id}/verify/letter", files={"file": _pdf()})
    assert r.status_code == 200, r.text

    [letter] = _session_for(reviewer).get("/api/letters").json()
    assert letter["filename"] == "partner-api-authorization.pdf"
    assert letter["uploaded_by_name"] == "Maya Okafor"
    assert letter["project_name"] == "Q4 External Assessment"
    assert letter["organization_name"] == "Acme Corp"
    assert [t["id"] for t in letter["targets"]] == [str(target.id)]
    assert letter["targets"][0]["registered_by_name"] == "Daniel Reyes"
    assert letter["can_approve"] is True and letter["cannot_approve_reason"] == ""

    [own] = up.get("/api/letters?state=in_review").json()
    assert own["can_approve"] is False
    assert own["cannot_approve_reason"] == (
        "You uploaded this letter: another Lead or Admin approves it."
    )
    [added] = _session_for(registrar).get("/api/letters").json()
    assert added["can_approve"] is False
    assert added["cannot_approve_reason"] == (
        "You added API: another Lead or Admin approves its letter."
    )

    # Testers do not review letters.
    tester = _session_for(make_user(Role.TESTER))
    assert tester.get("/api/letters").status_code == 403

    # Approved, it no longer waits.
    c = _session_for(reviewer)
    assert c.post(f"/api/targets/{target.id}/verify/letter/approve").status_code == 200
    assert c.get("/api/letters").json() == []


def test_one_letter_for_several_targets_is_listed_once(
    db, make_user, make_target, make_project
) -> None:
    registrar = make_user(Role.LEAD, email="lead.a@example.test")
    uploader = make_user(Role.LEAD, email="lead.b@example.test")
    reviewer = make_user(Role.LEAD, email="lead.c@example.test")
    project = make_project(status=ProjectStatus.ACTIVE)
    t1 = make_target(project=project, created_by=registrar)
    t1.base_url, t1.hostname, t1.label = "https://www.example.test", "www.example.test", "Web"
    db.commit()
    t2 = make_target(project=project, created_by=registrar)

    r = _session_for(uploader).put(
        f"/api/projects/{project.id}/verify/letter",
        files={"file": _pdf("scope.pdf")},
        data={"target_ids": [str(t1.id), str(t2.id)]},
    )
    assert r.status_code == 200, r.text

    letters = _session_for(reviewer).get("/api/letters").json()
    assert len(letters) == 1
    assert [t["label"] for t in letters[0]["targets"]] == ["Web", "API"]
    assert letters[0]["can_approve"] is True
    # The registrant of either target may not approve it.
    [theirs] = _session_for(registrar).get("/api/letters").json()
    assert theirs["cannot_approve_reason"] == (
        "You added Web and 1 more: another Lead or Admin approves its letter."
    )


def test_letters_stay_within_the_readers_organization(db, make_user, make_target) -> None:
    lead = make_user(Role.LEAD)
    target = make_target(ready=False, created_by=lead)
    up = _session_for(make_user(Role.ADMIN))
    r = up.put(f"/api/targets/{target.id}/verify/letter", files={"file": _pdf()})
    assert r.status_code == 200, r.text
    elsewhere = _other_org_target(db)
    pinned = make_user(
        Role.LEAD,
        email="pinned.lead@example.test",
        organization_id=elsewhere.project.organization_id,
    )
    assert _session_for(pinned).get("/api/letters").json() == []
    assert len(_session_for(lead).get("/api/letters").json()) == 1


# ── A finding's latest retest ────────────────────────────────────────────────


def test_finding_rows_carry_their_latest_retest(db, make_user, make_target) -> None:
    target = make_target(ready=True)
    retested = datetime.now(UTC) - timedelta(hours=3)
    held = _finding(
        db,
        target,
        status=FindingStatus.CLOSED,
        title="Verbose error messages",
        last_retest_at=retested,
        retest_reproduced=False,
    )
    _finding(db, target, title="Never retested")

    rows = {f["title"]: f for f in _session_for(make_user(Role.LEAD)).get("/api/findings").json()}
    assert rows[held.title]["retest_reproduced"] is False
    assert rows[held.title]["last_retest_at"].startswith(retested.isoformat()[:16])
    assert rows["Never retested"]["last_retest_at"] is None
    assert rows["Never retested"]["retest_reproduced"] is None
