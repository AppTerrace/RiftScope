"""End-to-end scan flow: gate enforcement, real checks against a local server,
deduplication, and findings triage."""

import json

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


def _run_full_scan(client, target_id, profile="full", intensity="thorough", timeout=20.0):
    """Plan -> approve -> poll until terminal, returning the final scan dict."""
    import time

    r = client.post(
        f"/api/targets/{target_id}/scans", json={"profile": profile, "intensity": intensity}
    )
    assert r.status_code == 201, r.text
    scan = r.json()
    assert scan["status"] == "awaiting_approval"
    r = client.post(f"/api/scans/{scan['id']}/approve", json={})
    assert r.status_code == 200, r.text
    deadline = time.time() + timeout
    while time.time() < deadline:
        s = client.get(f"/api/scans/{scan['id']}").json()
        if s["status"] in ("completed", "failed", "killed", "blocked"):
            return s
        time.sleep(0.2)
    raise AssertionError(f"scan did not finish: {s['status']}")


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
    scan = _run_full_scan(client, target.id)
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


def test_thorough_scan_finds_new_check_classes(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    """The added baseline checks (cookies, sensitive files, open redirect, CORS)
    all fire against the deliberately-vulnerable server."""
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    login(make_user(Role.TESTER))
    _run_full_scan(client, target.id, profile="full", intensity="thorough")

    findings = client.get(f"/api/targets/{target.id}/findings").json()
    cwes = {f["cwe"] for f in findings}
    titles = " ".join(f["title"].lower() for f in findings)

    assert "CWE-614" in cwes and "cookie" in titles  # insecure cookie flags
    assert "CWE-538" in cwes and "/.env" in titles  # sensitive file exposure
    assert "CWE-601" in cwes and "open redirect" in titles  # open redirect
    assert "CWE-942" in cwes and "cors" in titles  # wildcard CORS


def test_scan_reports_per_check_coverage_and_its_findings(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    """Every planned check reports the requests it sent and what it found, and
    the scan lists exactly the findings it produced."""
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    login(make_user(Role.TESTER))
    scan = _run_full_scan(client, target.id, profile="full", intensity="thorough")

    coverage = scan["engines"]
    assert set(coverage) == set(scan["plan"]["test_classes"])
    assert sum(c["requests"] for c in coverage.values()) == scan["requests_made"]
    assert all(c["requests"] >= 1 for c in coverage.values())
    assert sum(c["findings"] for c in coverage.values()) == scan["findings_total"]

    findings = client.get(f"/api/scans/{scan['id']}/findings").json()
    assert len(findings) == scan["findings_total"]
    assert {f["target_id"] for f in findings} == {str(target.id)}


def test_engagement_findings_flag_what_the_latest_scan_reported(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    """Findings a newer run of the target no longer reports are flagged, so the
    Results panel can follow the latest scan instead of accumulating."""
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    login(make_user(Role.TESTER))
    _run_full_scan(client, target.id, profile="full")
    url = f"/api/engagements/{target.engagement_id}/findings"
    first = client.get(url).json()
    assert first and all(r["in_latest_scan"] for r in first)

    # A Quick run keeps only High/Critical, so the lower findings go unobserved.
    latest = _run_full_scan(client, target.id, profile="quick")
    reported = {f["id"] for f in client.get(f"/api/scans/{latest['id']}/findings").json()}
    rows = client.get(url).json()
    assert len(rows) == len(first)  # history is kept
    assert {r["id"] for r in rows if r["in_latest_scan"]} == reported
    assert any(not r["in_latest_scan"] for r in rows)


def test_quick_scan_reports_findings_dropped_by_floor(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    """Quick keeps High/Critical only; what it filtered out is still counted, so
    a run with zero findings shows why."""
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    login(make_user(Role.TESTER))
    scan = _run_full_scan(client, target.id, profile="quick", intensity="thorough")

    coverage = scan["engines"]
    assert sum(c["below_floor"] for c in coverage.values()) > 0
    assert coverage["security_headers"]["findings"] == 0
    assert coverage["security_headers"]["below_floor"] > 0


def test_passive_scan_skips_active_probes(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    """Passive intensity reads headers only: it surfaces cookie/CORS issues but
    never the sensitive-file or open-redirect probes (those are active)."""
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    login(make_user(Role.TESTER))
    _run_full_scan(client, target.id, profile="full", intensity="passive")

    findings = client.get(f"/api/targets/{target.id}/findings").json()
    cwes = {f["cwe"] for f in findings}
    assert "CWE-614" in cwes  # passive: cookie flags from the base response
    assert "CWE-538" not in cwes  # active-only: sensitive files not probed
    assert "CWE-601" not in cwes  # active-only: open redirect not probed


def test_rescan_deduplicates_by_fingerprint(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    login(make_user(Role.TESTER))
    first = _run_full_scan(client, target.id)
    second = _run_full_scan(client, target.id)
    assert first["findings_new"] > 0
    assert second["findings_new"] == 0  # same issues, deduped
    assert second["findings_total"] == first["findings_total"]
    findings = client.get(f"/api/targets/{target.id}/findings").json()
    assert len(findings) == first["findings_total"]


def test_triage_preserved_across_rescan(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    lead = make_user(Role.LEAD)
    login(lead)
    _run_full_scan(client, target.id)
    findings = client.get(f"/api/targets/{target.id}/findings").json()
    fid = findings[0]["id"]
    r = client.patch(
        f"/api/findings/{fid}", json={"status": "false_positive", "triage_note": "accepted risk"}
    )
    assert r.status_code == 200 and r.json()["status"] == "false_positive"
    # rescan; triage must survive
    _run_full_scan(client, target.id)
    again = client.get(f"/api/findings/{fid}").json()
    assert again["status"] == "false_positive"
    assert again["times_seen"] >= 2


def test_tester_cannot_triage(client, make_user, login, make_engagement, db, vuln_server) -> None:
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    login(make_user(Role.TESTER))
    _run_full_scan(client, target.id)
    findings = client.get(f"/api/targets/{target.id}/findings").json()
    r = client.patch(f"/api/findings/{findings[0]['id']}", json={"status": "confirmed"})
    assert r.status_code == 403  # Tester lacks findings:triage


def test_scan_audit_trail(client, make_user, login, make_engagement, db, vuln_server) -> None:
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    login(make_user(Role.ADMIN))
    _run_full_scan(client, target.id)
    actions = [e["action"] for e in client.get("/api/audit?limit=50").json()]
    assert "scan.plan" in actions and "scan.approve" in actions


def test_global_findings_queue(client, make_user, login, make_engagement, db, vuln_server) -> None:
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    login(make_user(Role.DEVELOPER))  # can read + triage findings
    # developer can't run scans; use a tester session to scan
    from fastapi.testclient import TestClient

    from app.main import create_app
    from tests.conftest import PASSWORD

    tester = make_user(Role.TESTER, email="t2@example.test")
    tc = TestClient(create_app())
    tc.headers["X-RiftScope-CSRF"] = "1"
    tc.post("/api/auth/login", json={"email": tester.email, "password": PASSWORD})
    _run_full_scan(tc, target.id)
    rows = client.get("/api/findings").json()
    assert len(rows) >= 4 and all("target_hostname" in r for r in rows)
    meds = client.get("/api/findings?severity=medium").json()
    assert all(r["severity"] == "medium" for r in meds)


def test_delete_target_removes_it_and_its_records(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    from app.models import AuditLog, Finding, Scan, VerificationAttempt

    target = _ready_scannable_target(db, make_engagement, vuln_server)
    target_id = target.id
    login(make_user(Role.LEAD))
    scan = _run_full_scan(client, target_id)
    assert scan["findings_total"] > 0

    r = client.delete(f"/api/targets/{target_id}")
    assert r.status_code == 204, r.text
    assert client.get(f"/api/targets/{target_id}").status_code == 404
    db.expire_all()
    for model in (Finding, Scan, VerificationAttempt):
        assert db.query(model).filter(model.target_id == target_id).count() == 0
    # The audit trail outlives the target and records what went with it.
    entry = db.query(AuditLog).filter(AuditLog.action == "target.delete").one()
    assert entry.target_id == target_id
    assert entry.details["removed"]["findings"] == scan["findings_total"]
    assert client.get("/api/audit/verify").json()["ok"] is True


def test_delete_target_refused_while_scan_in_flight(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    from app.enums import ScanStatus
    from app.models import Scan

    target = _ready_scannable_target(db, make_engagement, vuln_server)
    login(make_user(Role.LEAD))
    plan = client.post(f"/api/targets/{target.id}/scans", json={}).json()
    db.get(Scan, plan["id"]).status = ScanStatus.RUNNING
    db.commit()
    r = client.delete(f"/api/targets/{target.id}")
    assert r.status_code == 409
    assert client.get(f"/api/targets/{target.id}").status_code == 200


def test_delete_target_requires_targets_manage(client, make_user, login, make_target) -> None:
    target = make_target()
    login(make_user(Role.TESTER))
    assert client.delete(f"/api/targets/{target.id}").status_code == 403


def test_scan_logs_every_request_in_order(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_engagement, vuln_server)
    login(make_user(Role.TESTER))
    scan = _run_full_scan(client, target.id, profile="full", intensity="thorough")

    reqs = client.get(f"/api/scans/{scan['id']}/requests").json()
    assert len(reqs) == scan["requests_made"]
    assert [r["seq"] for r in reqs] == list(range(1, len(reqs) + 1))
    assert all(r["method"] == "GET" and r["url"].startswith(target.base_url) for r in reqs)
    # Each request is attributed to the check that sent it, matching the coverage.
    per_check: dict[str, int] = {}
    for r in reqs:
        per_check[r["check"]] = per_check.get(r["check"], 0) + 1
    assert per_check == {k: v["requests"] for k, v in scan["engines"].items()}
    assert any(r["url"].endswith("/.env") and r["status"] == 200 for r in reqs)

    tail = client.get(f"/api/scans/{scan['id']}/requests?after={len(reqs) - 2}").json()
    assert [r["seq"] for r in tail] == [len(reqs) - 1, len(reqs)]


def test_request_log_is_visible_while_scan_runs(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    """Requests are committed as they're sent, before the scan itself finishes."""
    import time

    target = _ready_scannable_target(db, make_engagement, vuln_server)
    login(make_user(Role.TESTER))
    plan = client.post(
        f"/api/targets/{target.id}/scans", json={"profile": "full", "intensity": "thorough"}
    ).json()
    client.post(f"/api/scans/{plan['id']}/approve", json={})
    seen_mid_run = 0
    deadline = time.time() + 20
    while time.time() < deadline:
        n = len(client.get(f"/api/scans/{plan['id']}/requests").json())
        status = client.get(f"/api/scans/{plan['id']}").json()["status"]
        if status == "completed":
            break
        seen_mid_run = max(seen_mid_run, n)
        time.sleep(0.1)
    assert seen_mid_run > 0
    final = client.get(f"/api/scans/{plan['id']}").json()
    assert final["status"] == "completed"
    assert len(client.get(f"/api/scans/{plan['id']}/requests").json()) == final["requests_made"]


_NUCLEI_SAME_SPOT = "\n".join(
    json.dumps(
        {
            "template-id": tid,
            "info": {"name": name, "severity": "info"},
            "matched-at": "http://t/",
            **extra,
        }
    )
    for tid, name, extra in [
        ("google-floc-disabled", "Google FLoC Disabled", {}),
        ("tech-detect", "Wappalyzer Technology Detection", {"matcher-name": "nginx"}),
        ("tech-detect", "Wappalyzer Technology Detection", {"matcher-name": "php"}),
    ]
)


def _nuclei_scan(db, target, monkeypatch):
    """Run a Nuclei-only scan whose engine output is the three results above: one
    endpoint, CWE-0 throughout, distinct templates and matchers."""
    from app.enums import ScanStatus
    from app.models import Scan, User
    from app.scanning.engines import EngineResult, NucleiEngine
    from app.scanning.runner import execute

    monkeypatch.setattr(NucleiEngine, "is_available", lambda self: True)
    monkeypatch.setattr(
        NucleiEngine,
        "run",
        lambda self, *a, **kw: EngineResult(
            self.engine, True, self.parse(_NUCLEI_SAME_SPOT), requests=3
        ),
    )
    scan = Scan(
        engagement_id=target.engagement_id,
        target_id=target.id,
        requested_by=db.query(User).first().id,
        status=ScanStatus.APPROVED,
        test_classes=["nuclei"],
    )
    db.add(scan)
    db.commit()
    execute(db, scan)
    db.commit()
    assert scan.status == ScanStatus.COMPLETED, scan.error
    return scan


def test_nuclei_templates_at_one_spot_stay_distinct(
    make_engagement, db, vuln_server, monkeypatch
) -> None:
    from app.models import Finding

    target = _ready_scannable_target(db, make_engagement, vuln_server)
    first = _nuclei_scan(db, target, monkeypatch)
    assert first.findings_total == first.findings_new == 3
    rows = db.query(Finding).filter(Finding.target_id == target.id).all()
    assert len(rows) == 3
    assert all(r.endpoint == "/" and r.param == "" and r.cwe == "CWE-0" for r in rows)
    assert len({r.fingerprint for r in rows}) == 3

    second = _nuclei_scan(db, target, monkeypatch)
    assert second.findings_new == 0 and second.findings_total == 3


def test_nuclei_rescan_adopts_rows_keyed_before_templates(
    make_engagement, db, vuln_server, monkeypatch
) -> None:
    """A finding stored under the old (template-less) fingerprint keeps its row and
    triage; the templates that had collapsed into it get rows of their own."""
    from app.enums import Confidence, FindingStatus, ScanEngine, Severity
    from app.models import Finding
    from app.scanning.normalize import fingerprint

    target = _ready_scannable_target(db, make_engagement, vuln_server)
    legacy = Finding(
        engagement_id=target.engagement_id,
        target_id=target.id,
        fingerprint=fingerprint(str(target.id), "/", "", "CWE-0"),
        title="Google FLoC Disabled",
        severity=Severity.INFO,
        confidence=Confidence.MEDIUM,
        endpoint="/",
        cwe="CWE-0",
        engine=ScanEngine.NUCLEI,
        status=FindingStatus.FALSE_POSITIVE,
        triage_note="expected",
    )
    db.add(legacy)
    db.commit()

    scan = _nuclei_scan(db, target, monkeypatch)
    assert scan.findings_total == 3 and scan.findings_new == 2
    db.refresh(legacy)
    assert legacy.fingerprint == fingerprint(
        str(target.id), "/", "", "CWE-0", "google-floc-disabled"
    )
    assert legacy.status == FindingStatus.FALSE_POSITIVE and legacy.times_seen == 2
    assert db.query(Finding).filter(Finding.target_id == target.id).count() == 3
