"""Phase 5: triage ratings, remediation lifecycle, resolution library and retest."""

import time
from datetime import UTC, date, datetime, timedelta

from app.enums import (
    Confidence,
    DataSensitivity,
    EngagementStatus,
    Priority,
    Severity,
)
from app.rbac import Role


def _ready_scannable_target(db, make_engagement, vuln_server):
    from app.enums import TargetStatus, VerificationMethod, VerificationStatus
    from app.models import Target, User

    eng = make_engagement(status=EngagementStatus.ACTIVE)
    eng.allow_private_ips = True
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


def _run_full_scan(client, target_id, timeout=20.0):
    r = client.post(
        f"/api/targets/{target_id}/scans",
        json={"profile": "full", "intensity": "thorough"},
    )
    assert r.status_code == 201, r.text
    scan = r.json()
    assert client.post(f"/api/scans/{scan['id']}/approve", json={}).status_code == 200
    deadline = time.time() + timeout
    while time.time() < deadline:
        s = client.get(f"/api/scans/{scan['id']}").json()
        if s["status"] in ("completed", "failed", "killed", "blocked"):
            return s
        time.sleep(0.2)
    raise AssertionError("scan did not finish")


def _poll_status(client, fid, wanted, timeout=15.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        f = client.get(f"/api/findings/{fid}").json()
        if f["status"] in wanted:
            return f
        time.sleep(0.2)
    raise AssertionError(f"finding never reached {wanted}: {f['status']}")


def _header_finding(client, target_id):
    rows = client.get(f"/api/targets/{target_id}/findings").json()
    return next(r for r in rows if "security header" in r["title"].lower())


# ── Unit: CVSS 4.0 proposal & priority ───────────────────────────────────────


def test_cvss4_translation_and_score() -> None:
    from app.scanning import cvss4

    v = cvss4.propose_from_cvss31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", Severity.CRITICAL)
    assert v.startswith("CVSS:4.0/")
    score, sev = cvss4.score(v)
    assert score == 9.3 and sev == Severity.CRITICAL
    # Missing 3.1 vector falls back to a severity template.
    assert cvss4.propose_from_cvss31("", Severity.LOW).startswith("CVSS:4.0/")
    assert cvss4.score("not a vector") == (0.0, Severity.INFO)


def test_priority_proposal() -> None:
    from app.triage import propose_priority

    assert propose_priority(Severity.CRITICAL, Confidence.LOW) == Priority.P1
    assert propose_priority(Severity.HIGH, Confidence.LOW) == Priority.P2
    assert (
        propose_priority(Severity.HIGH, Confidence.LOW, DataSensitivity.RESTRICTED) == Priority.P1
    )
    assert propose_priority(Severity.MEDIUM, Confidence.HIGH) == Priority.P3
    assert propose_priority(Severity.INFO, Confidence.HIGH) == Priority.P4


# ── Scan-produced ratings ────────────────────────────────────────────────────


def test_scan_proposes_cvss4_and_priority(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    login(make_user(Role.LEAD))
    _run_full_scan(client, target.id)
    row = _header_finding(client, target.id)
    detail = client.get(f"/api/findings/{row['id']}").json()
    assert detail["cvss4_proposed_vector"].startswith("CVSS:4.0/")
    assert detail["cvss4_score"] > 0
    assert detail["severity_confirmed"] is False
    assert detail["priority"] in ("p1", "p2", "p3", "p4")
    assert detail["test_class"]  # stamped for retest

    # The critical Apache CVE should be proposed P1.
    rows = client.get(f"/api/targets/{target.id}/findings").json()
    crit = next(r for r in rows if r["severity"] == "critical")
    assert crit["priority"] == "p1"


# ── Severity confirmation (CVSS 4.0, human confirms) ─────────────────────────


def test_confirm_severity(client, make_user, login, make_engagement, db, vuln_server) -> None:
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    login(make_user(Role.LEAD))
    _run_full_scan(client, target.id)
    fid = _header_finding(client, target.id)["id"]

    vec = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    r = client.post(f"/api/findings/{fid}/confirm-severity", json={"cvss4_vector": vec})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["severity_confirmed"] is True
    assert out["severity"] == "critical"
    assert out["cvss4_score"] == 9.3
    # Invalid vectors are rejected.
    bad = client.post(f"/api/findings/{fid}/confirm-severity", json={"cvss4_vector": "nope"})
    assert bad.status_code == 422


# ── Lifecycle state machine ──────────────────────────────────────────────────


def test_lifecycle_transitions(client, make_user, login, make_engagement, db, vuln_server) -> None:
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    lead = make_user(Role.LEAD)
    login(lead)
    _run_full_scan(client, target.id)
    fid = _header_finding(client, target.id)["id"]

    def patch(body):
        return client.patch(f"/api/findings/{fid}", json=body)

    assert patch({"status": "confirmed"}).status_code == 200
    # Can't jump straight to in_progress from confirmed.
    assert patch({"status": "in_progress"}).status_code == 409
    # Assigning requires an assignee.
    assert patch({"status": "assigned"}).status_code == 400
    assert patch({"assignee_id": str(lead.id), "status": "assigned"}).status_code == 200
    assert patch({"status": "in_progress"}).status_code == 200
    out = patch({"status": "fix_claimed", "fix_note": "escaped the output"}).json()
    assert out["status"] == "fix_claimed" and out["fix_note"] == "escaped the output"
    # allowed_transitions is surfaced for the UI.
    assert "retest" in out["allowed_transitions"]


def test_tester_cannot_triage(client, make_user, login, make_engagement, db, vuln_server) -> None:
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    login(make_user(Role.TESTER))
    _run_full_scan(client, target.id)
    fid = _header_finding(client, target.id)["id"]
    assert client.patch(f"/api/findings/{fid}", json={"status": "confirmed"}).status_code == 403


# ── Manual entry ─────────────────────────────────────────────────────────────


def test_manual_entry(client, make_user, login, make_target) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))  # Tester has findings:write
    r = client.post(
        f"/api/targets/{target.id}/findings",
        json={
            "title": "IDOR on invoice export",
            "description": "User A can fetch User B's invoice by id.",
            "severity": "high",
            "confidence": "high",
            "cwe": "CWE-639",
            "cve": "cve-2024-0001 CVE-2024-0002, cve-2024-0001",
            "endpoint": "/api/invoices/export",
        },
    )
    assert r.status_code == 201, r.text
    out = r.json()
    assert out["cve"] == "CVE-2024-0001, CVE-2024-0002"
    assert out["is_manual"] is True
    assert out["status"] == "open"
    assert out["priority"] == "p1"  # high + high-confidence
    rows = client.get(f"/api/targets/{target.id}/findings").json()
    assert any(f["id"] == out["id"] and f["is_manual"] and f["cve"] == out["cve"] for f in rows)

    bad = client.post(f"/api/targets/{target.id}/findings", json={"title": "x", "cve": "not-a-cve"})
    assert bad.status_code == 422


# ── Risk acceptance (expiry + approver) ──────────────────────────────────────


def test_risk_accept(client, make_user, login, make_engagement, db, vuln_server) -> None:
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    lead = make_user(Role.LEAD)
    login(lead)
    _run_full_scan(client, target.id)
    fid = _header_finding(client, target.id)["id"]

    until = (date.today() + timedelta(days=90)).isoformat()
    r = client.post(f"/api/findings/{fid}/risk-accept", json={"until": until, "reason": "control"})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["status"] == "risk_accepted"
    assert out["risk_accepted_until"] == until
    assert out["risk_accepted_by"] == str(lead.id)
    # Past expiry is rejected.
    past = (date.today() - timedelta(days=1)).isoformat()
    assert client.post(f"/api/findings/{fid}/risk-accept", json={"until": past}).status_code == 400


# ── Resolution library ───────────────────────────────────────────────────────


def test_resolution_library_and_stack_fallback(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    login(make_user(Role.LEAD))
    _run_full_scan(client, target.id)
    # An input-reflection finding is CWE-79, which has stack-specific guidance.
    rows = client.get(f"/api/targets/{target.id}/findings").json()
    xss = next(r for r in rows if r["cwe"] == "CWE-79")

    guide = client.get(f"/api/findings/{xss['id']}/resolution").json()
    assert guide["cwe"] == "CWE-79" and guide["stack"] == "generic"
    assert guide["short_term"] and guide["permanent_fix"] and guide["code_example"]

    # Set the target's stack to Node and the lookup prefers the Node guide.
    from app.enums import ResolutionStack
    from app.models import Target

    t = db.get(Target, target.id)
    t.tech_stack = ResolutionStack.NODE
    db.commit()
    guide2 = client.get(f"/api/findings/{xss['id']}/resolution").json()
    assert guide2["stack"] == "node"

    # The whole library is browsable.
    lib = client.get("/api/resolutions").json()
    assert len(lib) >= 10 and all("permanent_fix" in g for g in lib)


# ── Targeted retest ──────────────────────────────────────────────────────────


def test_retest_reproduces_reopens(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    login(make_user(Role.LEAD))
    _run_full_scan(client, target.id)
    fid = _header_finding(client, target.id)["id"]

    r = client.post(f"/api/findings/{fid}/retest", json={})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "retest"
    done = _poll_status(client, fid, ("reopened", "closed"))
    assert done["status"] == "reopened"
    assert done["retest_reproduced"] is True
    assert done["last_retest_at"]


def test_retest_fix_verified_closes(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    login(make_user(Role.LEAD))
    _run_full_scan(client, target.id)
    fid = _header_finding(client, target.id)["id"]

    # Simulate a fix: the stored finding no longer matches what the check produces.
    from app.models import Finding

    f = db.get(Finding, fid)
    f.fingerprint = "0" * 64
    db.commit()

    assert client.post(f"/api/findings/{fid}/retest", json={}).status_code == 200
    done = _poll_status(client, fid, ("reopened", "closed"))
    assert done["status"] == "closed"
    assert done["retest_reproduced"] is False


def test_retest_rejected_for_manual(client, make_user, login, make_target) -> None:
    target = make_target(ready=True)
    login(make_user(Role.LEAD))
    r = client.post(
        f"/api/targets/{target.id}/findings",
        json={"title": "manual", "severity": "low", "cwe": "CWE-200"},
    )
    fid = r.json()["id"]
    assert client.post(f"/api/findings/{fid}/retest", json={}).status_code == 400


def test_retest_blocked_by_kill_switch(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    login(make_user(Role.ADMIN))
    _run_full_scan(client, target.id)
    fid = _header_finding(client, target.id)["id"]
    client.post("/api/system/kill-switch", json={"reason": "pause"})
    try:
        assert client.post(f"/api/findings/{fid}/retest", json={}).status_code == 409
    finally:
        client.post("/api/system/resume")
