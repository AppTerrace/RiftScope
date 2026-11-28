"""Phase 3: plan -> approve -> execute -> triage, profiles, intensity, kill switch."""

from app.enums import ScanIntensity, ScanProfile, Severity
from app.rbac import Role
from app.scanning import killswitch
from app.scanning.planner import build_plan
from tests.test_scans import _ready_scannable_target, _run_full_scan


def test_planner_profiles_and_intensity(make_target) -> None:
    t = make_target(ready=True)
    quick = build_plan(ScanProfile.QUICK, ScanIntensity.PASSIVE, t)
    assert quick.severity_floor == Severity.HIGH
    # passive = reads of the base URL (headers, banner, cookies, CORS, page
    # content) and of the scripts it loads, the other scheme, the TLS
    # handshakes, security.txt and robots.txt
    # — but for the other scheme: a Quick scan keeps High and Critical
    # findings only, and leaves out a check that rates nothing above Medium
    # (tests/test_quick_floor.py).
    assert len(quick.test_classes) == 8
    assert len(build_plan(ScanProfile.FULL, ScanIntensity.PASSIVE, t).test_classes) == 9
    full = build_plan(ScanProfile.FULL, ScanIntensity.THOROUGH, t)
    assert full.severity_floor == Severity.INFO
    # Thorough adds the active probes and enumeration. The out-of-band check
    # is the twentieth, and is only planned where a callback address is set.
    assert len(full.test_classes) == 19
    with_callback = build_plan(ScanProfile.FULL, ScanIntensity.THOROUGH, t, oob_available=True)
    assert len(with_callback.test_classes) == 20
    # passive is a strict subset of thorough, which probes strictly more.
    assert set(quick.test_classes) < set(full.test_classes)
    assert full.estimated_requests > quick.estimated_requests
    assert t.hostname.lower() in full.scope_hosts


def test_scan_pauses_for_approval(client, make_user, login, make_project, db, vuln_server) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    r = client.post(
        f"/api/targets/{target.id}/scans", json={"profile": "full", "intensity": "active"}
    )
    assert r.status_code == 201
    scan = r.json()
    assert scan["status"] == "awaiting_approval"
    assert scan["plan"]["estimated_requests"] > 0
    # Nothing ran yet.
    assert scan["requests_made"] == 0
    assert client.get(f"/api/targets/{target.id}/findings").json() == []


def test_reject_scan(client, make_user, login, make_project, db, vuln_server) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.LEAD))
    scan = client.post(f"/api/targets/{target.id}/scans", json={}).json()
    r = client.post(f"/api/scans/{scan['id']}/reject", json={"note": "out of window today"})
    assert r.status_code == 200 and r.json()["status"] == "rejected"
    # a rejected scan cannot be approved
    assert client.post(f"/api/scans/{scan['id']}/approve", json={}).status_code == 409
    assert client.get(f"/api/targets/{target.id}/findings").json() == []


def test_quick_profile_reports_only_high_and_critical(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    # The vuln server advertises Apache/2.4.49 -> Critical CVE; Quick keeps only High+.
    scan = _run_full_scan(client, target.id, profile="quick", intensity="active")
    assert scan["findings_total"] >= 1
    findings = client.get(f"/api/targets/{target.id}/findings").json()
    assert findings and all(f["severity"] in ("high", "critical") for f in findings)


def test_full_profile_reports_all_severities(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    scan = _run_full_scan(client, target.id, profile="full", intensity="thorough")
    sevs = {f["severity"] for f in client.get(f"/api/targets/{target.id}/findings").json()}
    assert "critical" in sevs and ("low" in sevs or "medium" in sevs)
    assert scan["findings_total"] > 4


def test_scan_with_findings_completes_on_its_own(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    """No scan-level triage gate: the run completes and its findings stay open
    for review one by one."""
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.LEAD))
    scan = _run_full_scan(client, target.id)
    assert scan["status"] == "completed" and scan["findings_total"] > 0
    findings = client.get(f"/api/scans/{scan['id']}/findings").json()
    assert findings and all(f["status"] == "open" for f in findings)


def test_kill_switch_blocks_new_scans(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.LEAD))
    try:
        r = client.post("/api/system/kill-switch", json={"reason": "incident"})
        assert r.status_code == 200 and r.json()["scanning_halted"] is True
        # new plans and approvals are refused while halted
        assert client.post(f"/api/targets/{target.id}/scans", json={}).status_code == 409
        state = client.get("/api/system/scan-state").json()
        assert state["scanning_halted"] and state["halt_reason"] == "incident"
        # resume clears it
        assert client.post("/api/system/resume").json()["scanning_halted"] is False
        assert client.post(f"/api/targets/{target.id}/scans", json={}).status_code == 201
    finally:
        killswitch._HALT.clear()


def test_kill_switch_halts_in_flight_scan(db, make_project, make_user, vuln_server) -> None:
    """A scan aborts at its next request when the kill switch engages."""
    from app.enums import ScanStatus
    from app.models import Scan
    from app.scanning.runner import execute

    target = _ready_scannable_target(db, make_project, vuln_server)
    actor = db.query(__import__("app.models", fromlist=["User"]).User).first()
    plan = build_plan(ScanProfile.FULL, ScanIntensity.THOROUGH, target)
    scan = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=actor.id,
        status=ScanStatus.APPROVED,
        profile=ScanProfile.FULL,
        intensity=ScanIntensity.THOROUGH,
        severity_floor=plan.severity_floor,
        test_classes=[t.value for t in plan.test_classes],
        plan=plan.as_dict(),
    )
    db.add(scan)
    db.commit()
    try:
        killswitch._HALT.set()  # halt before execution
        execute(db, scan)
        db.commit()
        assert scan.status == ScanStatus.KILLED
        assert scan.requests_made == 0
    finally:
        killswitch._HALT.clear()


def test_scans_dashboard_lists_runs(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    client.post(f"/api/targets/{target.id}/scans", json={})  # awaiting_approval
    rows = client.get("/api/scans").json()
    assert len(rows) == 1 and rows[0]["status"] == "awaiting_approval"
    assert rows[0]["target_hostname"] == "localhost"


def test_destructive_classes_are_not_in_any_plan(make_target) -> None:
    from app.enums import BASELINE_TEST_CLASSES, DestructiveClass

    t = make_target(ready=True)
    for profile in ScanProfile:
        for intensity in (ScanIntensity.PASSIVE, ScanIntensity.ACTIVE, ScanIntensity.THOROUGH):
            plan = build_plan(profile, intensity, t)
            names = {c.value for c in plan.test_classes}
            assert not (names & {d.value for d in DestructiveClass})
            assert all(c in BASELINE_TEST_CLASSES for c in plan.test_classes)
