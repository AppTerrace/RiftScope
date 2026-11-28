"""A scan that ended before its end, planned again from where it stopped (R1,
app/routers/scan_resume.py): the checks whose stage ran to its end are not
run again, what is left awaits a person's approval, and the gate, the
license and the kill switch are asked as for any plan."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from app.enums import ScanIntensity, ScanProfile, ScanStatus, Severity
from app.models import AuditLog, Scan
from app.rbac import Role
from app.scanning import killswitch


def _broke_off(db, target, user, **over) -> Scan:
    began = datetime.now(UTC) - timedelta(hours=1)
    timeline = [
        {"key": "auth.login", "kind": "auth", "state": "done", "requests": 3},
        {"key": "crawl", "kind": "crawl", "state": "done", "requests": 40},
        {"key": "security_headers", "kind": "check", "state": "done", "requests": 120},
        {"key": "verbose_errors", "kind": "check", "state": "partial", "requests": 30},
        {"key": "injection_probes", "kind": "check", "state": "failed", "requests": 50},
        {"key": "open_redirect", "kind": "check", "state": "skipped", "requests": 0},
    ]
    values = {
        "project_id": target.project_id,
        "target_id": target.id,
        "requested_by": user.id,
        "status": ScanStatus.FAILED,
        "profile": ScanProfile.FULL,
        "intensity": ScanIntensity.ACTIVE,
        "severity_floor": Severity.INFO,
        "test_classes": ["security_headers", "verbose_errors", "injection_probes", "open_redirect"],
        "destructive": False,
        "plan": {
            "test_classes": [
                "security_headers",
                "verbose_errors",
                "injection_probes",
                "open_redirect",
            ],
            "estimated_requests": 1000,
            "rate_per_second": 5,
            "crawl": True,
            "notes": ["An earlier note."],
            "request_note": "Please approve before noon.",
        },
        "timeline": timeline,
        "error": "Interrupted: the scan executor 'worker' stopped responding.",
        "started_at": began,
        "finished_at": began + timedelta(minutes=20),
        **over,
    }
    scan = Scan(**values)
    db.add(scan)
    db.commit()
    return scan


def test_what_ran_to_its_end_is_not_run_again_and_the_rest_awaits_approval(
    client, db, make_target, make_user, login
) -> None:
    target = make_target(ready=True)
    lead = make_user(Role.LEAD)
    old = _broke_off(db, target, lead)
    login(lead)
    r = client.post(f"/api/scans/{old.id}/resume")
    assert r.status_code == 201, r.text
    new = r.json()
    assert new["status"] == "awaiting_approval" and new["id"] != str(old.id)
    scan = db.get(Scan, new["id"])
    assert scan.test_classes == ["injection_probes", "open_redirect"]
    plan = scan.plan
    assert plan["test_classes"] == ["injection_probes", "open_redirect"]
    assert plan["resumes"] == {
        "scan_id": str(old.id),
        "not_run_again": ["security_headers", "verbose_errors"],
        "ended": "failed",
    }
    # What the finished checks sent is taken off the estimate.
    assert plan["estimated_requests"] == 1000 - 120 - 30
    assert plan["notes"][0].startswith("Resumes the scan of")
    assert "security_headers, verbose_errors" in plan["notes"][0]
    assert plan["notes"][1:] == ["An earlier note."]
    # The asker's note was for the first plan's approver, not this one's.
    assert "request_note" not in plan
    # A fingerprint of the target's settings as they are now.
    assert plan.get("config_fingerprint")
    entry = (
        db.query(AuditLog)
        .filter(AuditLog.action == "scan.plan", AuditLog.entity_id == str(scan.id))
        .one()
    )
    assert entry.details["resumes"] == str(old.id)
    assert entry.details["not_run_again"] == ["security_headers", "verbose_errors"]
    # It is a plan like any other: a person approves it.
    approved = client.post(f"/api/scans/{scan.id}/approve", json={"note": "go on"})
    assert approved.status_code == 200, approved.text


def test_destructive_classes_that_ran_are_not_sent_again(
    client, db, make_target, make_user, login
) -> None:
    target = make_target(ready=True)
    lead = make_user(Role.LEAD)
    old = _broke_off(
        db,
        target,
        lead,
        destructive=True,
        test_classes=["security_headers"],
        plan={
            "test_classes": ["security_headers"],
            "destructive_classes": ["brute_force", "active_sql_injection"],
            "estimated_requests": 500,
        },
        timeline=[
            {"key": "security_headers", "state": "done", "requests": 10},
            {"key": "brute_force", "state": "done", "requests": 200},
            {"key": "active_sql_injection", "state": "stopped", "requests": 5},
        ],
    )
    login(lead)
    r = client.post(f"/api/scans/{old.id}/resume")
    assert r.status_code == 201, r.text
    scan = db.get(Scan, r.json()["id"])
    assert scan.test_classes == []
    assert scan.plan["destructive_classes"] == ["active_sql_injection"]
    assert scan.destructive is True
    assert scan.plan["resumes"]["not_run_again"] == ["security_headers", "brute_force"]


def test_only_a_scan_that_ended_early_and_left_something_is_resumed(
    client, db, make_target, make_user, login
) -> None:
    target = make_target(ready=True)
    lead = make_user(Role.LEAD)
    login(lead)
    done = _broke_off(db, target, lead, status=ScanStatus.COMPLETED)
    r = client.post(f"/api/scans/{done.id}/resume")
    assert r.status_code == 409 and "ended before its end" in r.text
    # It broke off in the store: every check had run to its end.
    stored = _broke_off(
        db,
        target,
        lead,
        test_classes=["security_headers"],
        timeline=[
            {"key": "security_headers", "state": "done", "requests": 10},
            {"key": "store", "state": "failed", "requests": 0},
        ],
    )
    r = client.post(f"/api/scans/{stored.id}/resume")
    assert r.status_code == 409 and "nothing to resume" in r.text
    # Stopped by a person, or halted: resumed like a failure.
    stopped = _broke_off(db, target, lead, status=ScanStatus.CANCELLED)
    assert client.post(f"/api/scans/{stopped.id}/resume").status_code == 201


def test_the_gate_and_the_kill_switch_are_asked_again(
    client, db, make_target, make_user, login
) -> None:
    lead = make_user(Role.LEAD)
    login(lead)
    # A target whose ownership is not proven: refused, as a plan is.
    unproven = make_target()
    old = _broke_off(db, unproven, lead)
    r = client.post(f"/api/scans/{old.id}/resume")
    assert r.status_code == 409 and "not actionable" in r.text
    assert db.query(Scan).filter(Scan.target_id == unproven.id).count() == 1
    target = make_target(ready=True)
    old = _broke_off(db, target, lead)
    killswitch.halt(db, lead, "maintenance")
    db.commit()
    try:
        r = client.post(f"/api/scans/{old.id}/resume")
        assert r.status_code == 409 and "kill switch" in r.text
    finally:
        killswitch.resume(db, lead)
        db.commit()


def test_who_may_resume_is_who_may_plan(client, db, make_target, make_user, login) -> None:
    target = make_target(ready=True)
    lead = make_user(Role.LEAD)
    old = _broke_off(db, target, lead)
    login(make_user(Role.CLIENT_VIEWER, email="viewer@example.test", organization_id=None))
    assert client.post(f"/api/scans/{old.id}/resume").status_code in (403, 404)
    assert db.query(Scan).filter(Scan.target_id == target.id).count() == 1
