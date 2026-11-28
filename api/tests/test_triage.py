"""Phase 5: triage ratings, remediation lifecycle, resolution library and retest."""

import time
from datetime import UTC, date, datetime, timedelta

import pytest

from app.enums import (
    Confidence,
    DataSensitivity,
    Priority,
    ProjectStatus,
    Severity,
)
from app.rbac import Role


def _ready_scannable_target(db, make_project, vuln_server):
    from app.enums import TargetStatus, VerificationMethod, VerificationStatus
    from app.models import Target, User

    eng = make_project(status=ProjectStatus.ACTIVE)
    eng.allow_private_ips = True
    db.commit()
    creator = db.query(User).first()
    t = Target(
        project_id=eng.id,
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


def _run_full_scan(client, target_id, timeout=60.0):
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
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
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


def test_confirm_severity(client, make_user, login, make_project, db, vuln_server) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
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


def test_lifecycle_transitions(client, make_user, login, make_project, db, vuln_server) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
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


def test_tester_triages_and_a_developer_only_fixes(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
    dev = make_user(Role.DEVELOPER)
    other_dev = make_user(Role.DEVELOPER, email="other-dev@example.test")
    login(make_user(Role.TESTER))
    _run_full_scan(client, target.id)
    fid = _header_finding(client, target.id)["id"]

    def patch(body):
        return client.patch(f"/api/findings/{fid}", json=body)

    # The tester who found it confirms and assigns it.
    assert patch({"status": "confirmed", "triage_note": "seen by hand"}).status_code == 200
    assert patch({"assignee_id": str(dev.id), "status": "assigned"}).status_code == 200
    client.post("/api/auth/logout")

    # Another developer cannot touch it.
    login(other_dev)
    assert patch({"status": "in_progress"}).status_code == 403
    client.post("/api/auth/logout")

    # The assignee fixes it, and does nothing else.
    login(dev)
    assert patch({"priority": "p1"}).status_code == 403
    assert patch({"status": "false_positive"}).status_code == 403
    assert patch({"triage_note": "not mine"}).status_code == 403
    assert patch({"status": "in_progress"}).status_code == 200
    out = patch({"status": "fix_claimed", "fix_note": "escaped the header"}).json()
    assert out["status"] == "fix_claimed" and out["fix_note"] == "escaped the header"
    assert patch({"status": "in_progress"}).status_code == 200  # takes the claim back
    assert client.get("/api/assignees").status_code == 403
    until = (date.today() + timedelta(days=30)).isoformat()
    r = client.post(f"/api/findings/{fid}/risk-accept", json={"until": until, "reason": "x"})
    assert r.status_code == 403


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


def test_risk_accept(client, make_user, login, make_project, db, vuln_server) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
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
    r = client.post(f"/api/findings/{fid}/risk-accept", json={"until": past, "reason": "control"})
    assert r.status_code == 400
    # A reason is always given.
    assert client.post(f"/api/findings/{fid}/risk-accept", json={"until": until}).status_code == 422
    r = client.post(f"/api/findings/{fid}/risk-accept", json={"until": until, "reason": "   "})
    assert r.status_code == 422


# ── Resolution library ───────────────────────────────────────────────────────


def test_resolution_library_and_stack_fallback(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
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


def test_retest_reproduces_reopens(client, make_user, login, make_project, db, vuln_server) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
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
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.LEAD))
    _run_full_scan(client, target.id)
    fid = _header_finding(client, target.id)["id"]

    # Simulate a fix: the stored finding no longer matches what the check produces.
    from app.models import Finding

    f = db.get(Finding, fid)
    f.fingerprint = "0" * 64
    # (A header finding is also recognised by its header, so that an edited
    # rule does not make it look fixed: name one the check no longer reports.)
    f.param = "x-header-since-added"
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
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.ADMIN))
    _run_full_scan(client, target.id)
    fid = _header_finding(client, target.id)["id"]
    client.post("/api/system/kill-switch", json={"reason": "pause"})
    try:
        assert client.post(f"/api/findings/{fid}/retest", json={}).status_code == 409
    finally:
        client.post("/api/system/resume")


def test_a_retest_does_not_close_a_header_finding_because_its_rule_was_edited(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    """An admin tunes the rule's CWE after the finding was filed. The header is
    as missing as before; the retest used to see "another" finding and close
    this one as verified fixed."""
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.ADMIN))
    _run_full_scan(client, target.id)
    rows = client.get(f"/api/targets/{target.id}/findings").json()
    finding = next(r for r in rows if r["title"] == "Missing security header: x-frame-options")
    rules = client.get("/api/system/scan-header-rules").json()["rules"]
    rule = next(r for r in rules if r["header"] == "x-frame-options")
    body = {k: rule[k] for k in ("title", "severity", "owasp", "cvss", "description")}
    r = client.put("/api/system/scan-header-rules/x-frame-options", json={**body, "cwe": "CWE-693"})
    assert r.status_code == 200, r.text

    assert client.post(f"/api/findings/{finding['id']}/retest", json={}).status_code == 200
    done = _poll_status(client, finding["id"], ("reopened", "closed"))
    assert done["status"] == "reopened" and done["retest_reproduced"] is True


def test_a_retest_asks_for_the_findings_own_path_on_a_target_with_a_base_path(
    db, make_target, monkeypatch
) -> None:
    """A finding's endpoint is the path it was seen at, the target's base path
    included. Appended to the base URL it became /app/app/settings — a path
    that does not exist, so the finding "was gone" and was closed."""
    from app.enums import Confidence, ScanEngine
    from app.enums import TestClass as TC
    from app.models import Finding
    from app.scanning import retest

    target = make_target(ready=True)
    target.base_url = "https://app.example.test/app"
    target.hostname = "app.example.test"
    finding = Finding(
        project_id=target.project_id,
        target_id=target.id,
        fingerprint="a" * 64,
        title="Unescaped reflection of parameter 'q'",
        severity=Severity.MEDIUM,
        confidence=Confidence.LOW,
        engine=ScanEngine.BASELINE,
        test_class=TC.INPUT_REFLECTION.value,
        endpoint="/app/settings",
        param="q",
    )
    db.add(finding)
    db.commit()

    asked: list[str] = []
    monkeypatch.setattr(
        retest.checks, "iter_check", lambda tc, client, url, ctx: asked.append(url) or iter(())
    )
    with pytest.raises(retest.RetestInconclusive):  # nothing was sent by the stand-in
        retest.retest_finding(db, finding)
    # (And only there: a parameter seen on one page is not asked for on another.)
    assert asked == ["https://app.example.test/app/settings"]

    # The base path itself is asked for once, not twice.
    asked.clear()
    finding.endpoint = "/app"
    with pytest.raises(retest.RetestInconclusive):
        retest.retest_finding(db, finding)
    assert asked == ["https://app.example.test/app"]


def test_a_closed_port_is_the_answer_a_transport_retest_is_looking_for(
    db, make_target, monkeypatch
) -> None:
    """Fixed by no longer listening on port 80: the retest's request there gets
    no answer, which used to make it inconclusive for ever."""
    from app.enums import Confidence, ScanEngine
    from app.enums import TestClass as TC
    from app.models import Finding
    from app.scanning import retest
    from app.scanning.transport import RequestRecord

    target = make_target(ready=True)
    finding = Finding(
        project_id=target.project_id,
        target_id=target.id,
        fingerprint="b" * 64,
        title="HTTP is served without redirecting to HTTPS",
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        engine=ScanEngine.BASELINE,
        test_class=TC.TRANSPORT_SECURITY.value,
        endpoint="/",
        param="http",
    )
    db.add(finding)
    db.commit()

    def no_answer(tc, client, url, ctx):
        client.records.append(RequestRecord("http://x/", "GET", True, None, ["refused"]))
        return iter(())

    monkeypatch.setattr(retest.checks, "iter_check", no_answer)
    assert retest.retest_finding(db, finding) is False  # looked, and it is gone

    # For any other check, no answer is no verdict.
    finding.test_class = TC.SECURITY_HEADERS.value
    with pytest.raises(retest.RetestInconclusive, match="got no response"):
        retest.retest_finding(db, finding)

    # And a check that was answered but could read nothing says so.
    def unreadable(tc, client, url, ctx):
        client.records.append(RequestRecord("https://x/", "TLS", True, None, [], answered=True))
        ctx.gaps.append("the TLS handshake with x:443 failed (alert); no certificate was read")
        return iter(())

    monkeypatch.setattr(retest.checks, "iter_check", unreadable)
    finding.test_class = TC.TLS_CERTIFICATE.value
    with pytest.raises(retest.RetestInconclusive, match="no certificate was read"):
        retest.retest_finding(db, finding)


def test_a_manual_finding_with_a_vector_is_rated_by_the_vector(
    client, make_user, login, make_target
) -> None:
    """ "low" typed beside a 10.0 vector was stored as a confirmed low."""
    target = make_target(ready=True)
    login(make_user(Role.LEAD))
    critical = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
    r = client.post(
        f"/api/targets/{target.id}/findings",
        json={
            "title": "SQL injection",
            "severity": "low",
            "cwe": "CWE-89",
            "cvss4_vector": critical,
        },
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["severity"] == "critical" and body["severity_confirmed"] is True
    assert body["cvss4_score"] == 10.0 and body["priority"] in ("p1", "p0")
    # Without a vector the tester's own rating stands, as before.
    r = client.post(
        f"/api/targets/{target.id}/findings",
        json={"title": "Verbose banner", "severity": "low", "cwe": "CWE-200"},
    )
    assert r.json()["severity"] == "low" and r.json()["severity_confirmed"] is False
