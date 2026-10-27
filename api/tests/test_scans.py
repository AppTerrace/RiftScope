"""End-to-end scan flow: gate enforcement, real checks against a local server,
deduplication, and findings triage."""

from app.enums import EngagementStatus
from app.rbac import Role


def _ready_scannable_target(db, make_engagement, vuln_server):
    """A verified, ready target pointing at the local vulnerable server, inside an
    active engagement whose RoE authorizes the loopback host."""
    from datetime import UTC, datetime

    from app.enums import TargetStatus, VerificationMethod, VerificationStatus
    from app.models import Target, User

    eng = make_engagement(status=EngagementStatus.ACTIVE)
    eng.allow_private_ips = True  # the RoE authorizes the internal/loopback host
    db.commit()
    creator = db.query(User).first()
    t = Target(
        engagement_id=eng.id,
        type="web_app",
        label="Local test app",
        base_url=f"http://localhost:{vuln_server}",
        hostname="localhost",
        verification_token="x",
        created_by=creator.id,
        verification_status=VerificationStatus.VERIFIED,
        verification_method=VerificationMethod.SIGNED_LETTER,
        verified_at=datetime.now(UTC),
        verified_by=creator.id,
        status=TargetStatus.READY,
    )
    db.add(t)
    db.commit()
    return t


def test_scan_blocked_when_target_not_actionable(client, make_user, login, make_target) -> None:
    target = make_target(verified=False)  # not ready, not verified
    login(make_user(Role.TESTER))
    r = client.post(f"/api/targets/{target.id}/scans", json={})
    assert r.status_code == 409
    assert "not actionable" in r.json()["detail"]["message"].lower()
    # The blocked attempt is still recorded (Tester has targets:read).
    scans = client.get(f"/api/targets/{target.id}/scans").json()
    assert len(scans) == 1 and scans[0]["status"] == "blocked"
    assert scans[0]["blocked_reasons"]


def test_scan_requires_scans_run(client, make_user, login, make_target) -> None:
    target = make_target(ready=True)
    login(make_user(Role.CLIENT_VIEWER))
    assert client.post(f"/api/targets/{target.id}/scans", json={}).status_code == 403


def test_full_scan_finds_baseline_issues(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    login(make_user(Role.TESTER))
    r = client.post(f"/api/targets/{target.id}/scans", json={"intensity": "thorough"})
    assert r.status_code == 201, r.text
    scan = r.json()
    assert scan["status"] == "completed"
    assert scan["requests_made"] > 0
    assert scan["findings_total"] >= 4

    findings = client.get(f"/api/targets/{target.id}/findings").json()
    titles = " ".join(f["title"].lower() for f in findings)
    assert "security header" in titles
    assert "version disclosure" in titles
    assert any(f["cwe"] == "CWE-79" for f in findings)  # input reflection
    # findings are severity-ranked
    sev_order = [f["severity"] for f in findings]
    assert sev_order == sorted(
        sev_order, key=lambda s: ["critical", "high", "medium", "low", "info"].index(s)
    )


def test_rescan_deduplicates_by_fingerprint(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    login(make_user(Role.TESTER))
    first = client.post(f"/api/targets/{target.id}/scans", json={}).json()
    second = client.post(f"/api/targets/{target.id}/scans", json={}).json()
    assert first["findings_new"] > 0
    assert second["findings_new"] == 0  # same issues, deduped
    assert second["findings_total"] == first["findings_total"]
    # total distinct findings unchanged
    findings = client.get(f"/api/targets/{target.id}/findings").json()
    assert len(findings) == first["findings_total"]


def test_triage_preserved_across_rescan(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    lead = make_user(Role.LEAD)
    login(lead)
    client.post(f"/api/targets/{target.id}/scans", json={})
    findings = client.get(f"/api/targets/{target.id}/findings").json()
    fid = findings[0]["id"]
    r = client.patch(
        f"/api/findings/{fid}", json={"status": "false_positive", "triage_note": "accepted risk"}
    )
    assert r.status_code == 200 and r.json()["status"] == "false_positive"
    # rescan; triage must survive
    client.post(f"/api/targets/{target.id}/scans", json={})
    again = client.get(f"/api/findings/{fid}").json()
    assert again["status"] == "false_positive"
    assert again["times_seen"] >= 2


def test_tester_cannot_triage(client, make_user, login, make_engagement, db, vuln_server) -> None:
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    login(make_user(Role.TESTER))
    client.post(f"/api/targets/{target.id}/scans", json={})
    findings = client.get(f"/api/targets/{target.id}/findings").json()
    r = client.patch(f"/api/findings/{findings[0]['id']}", json={"status": "confirmed"})
    assert r.status_code == 403  # Tester lacks findings:triage


def test_scan_audit_trail(client, make_user, login, make_engagement, db, vuln_server) -> None:
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    login(make_user(Role.ADMIN))
    client.post(f"/api/targets/{target.id}/scans", json={})
    actions = [e["action"] for e in client.get("/api/audit?limit=50").json()]
    assert "scan.start" in actions and "scan.complete" in actions


def test_global_findings_queue(client, make_user, login, make_engagement, db, vuln_server) -> None:
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    login(make_user(Role.DEVELOPER))  # can read + triage findings
    # developer can't run scans; use a tester session to scan
    from app.main import create_app
    from fastapi.testclient import TestClient
    from tests.conftest import PASSWORD

    tester = make_user(Role.TESTER, email="t2@example.test")
    tc = TestClient(create_app()); tc.headers["X-RiftScope-CSRF"] = "1"
    tc.post("/api/auth/login", json={"email": tester.email, "password": PASSWORD})
    tc.post(f"/api/targets/{target.id}/scans", json={})
    rows = client.get("/api/findings").json()
    assert len(rows) >= 4 and all("target_hostname" in r for r in rows)
    meds = client.get("/api/findings?severity=medium").json()
    assert all(r["severity"] == "medium" for r in meds)
