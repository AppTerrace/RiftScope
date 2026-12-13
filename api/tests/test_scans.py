"""End-to-end scan flow: gate enforcement, real checks against a local server,
deduplication, and findings triage."""

from app.enums import ProjectStatus
from app.rbac import Role
from tests.stored_diagnostics import stored_diagnostics


def _ready_scannable_target(db, make_project, vuln_server):
    """A verified, ready target pointing at the local vulnerable server, inside an
    active project whose RoE authorizes the loopback host."""
    from datetime import UTC, datetime

    from app.enums import TargetStatus, VerificationMethod, VerificationStatus
    from app.models import Target, User

    eng = make_project(status=ProjectStatus.ACTIVE)
    eng.allow_private_ips = True  # the RoE authorizes the internal/loopback host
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


def _run_full_scan(client, target_id, profile="full", intensity="thorough", timeout=60.0):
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
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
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


def test_project_target_summary_reflects_scans_and_findings(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.LEAD))
    scan = _run_full_scan(client, target.id)
    [row] = client.get(f"/api/projects/{target.project_id}/targets").json()
    assert row["last_scan_status"] == "completed"
    assert row["last_scan_at"] == scan["created_at"]
    open_total = sum(row["open_findings"].values())
    findings = client.get(f"/api/targets/{target.id}/findings").json()
    assert open_total == len(findings) > 0
    scans = client.get(f"/api/targets/{target.id}/scans").json()
    assert scans[0]["target_hostname"] == target.hostname


def test_thorough_scan_finds_new_check_classes(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    """The added baseline checks (cookies, sensitive files, open redirect, CORS)
    all fire against the deliberately-vulnerable server."""
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    _run_full_scan(client, target.id, profile="full", intensity="thorough")

    findings = client.get(f"/api/targets/{target.id}/findings").json()
    cwes = {f["cwe"] for f in findings}
    titles = " ".join(f["title"].lower() for f in findings)

    # insecure cookie flags (over http:// no Secure is asked for: HttpOnly leads)
    assert "CWE-1004" in cwes and "cookie" in titles
    assert "CWE-538" in cwes and "/.env" in titles  # sensitive file exposure
    assert "CWE-601" in cwes and "open redirect" in titles  # open redirect
    assert "CWE-942" in cwes and "cors" in titles  # wildcard CORS


def test_scan_reports_per_check_coverage_and_its_findings(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    """Every planned check reports the requests it sent and what it found, and
    the scan lists exactly the findings it produced."""
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    scan = _run_full_scan(client, target.id, profile="full", intensity="thorough")

    coverage = scan["engines"]
    assert set(coverage) == set(scan["plan"]["test_classes"])
    assert sum(c["requests"] for c in coverage.values()) == scan["requests_made"]
    # The header-reading checks share one GET of the page, so the first of them
    # sends it and the rest send nothing.
    assert coverage["security_headers"]["requests"] == 1
    assert coverage["banner_disclosure"]["requests"] == 0
    assert all(c["complete"] for c in coverage.values())
    assert scan["partial_reason"] == ""
    assert sum(c["findings"] for c in coverage.values()) == scan["findings_total"]

    findings = client.get(f"/api/scans/{scan['id']}/findings").json()
    assert len(findings) == scan["findings_total"]
    assert {f["target_id"] for f in findings} == {str(target.id)}


def test_project_findings_flag_what_the_latest_scan_reported(
    client, make_user, login, make_project, db, vuln_server, monkeypatch
) -> None:
    """Findings a newer run of the target looked for and no longer reports are
    flagged, so the Results panel can follow the latest scan instead of
    accumulating — but only when that run could have seen them."""
    from .conftest import _VulnHandler

    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    _run_full_scan(client, target.id, profile="full")
    url = f"/api/projects/{target.project_id}/findings"
    first = client.get(url).json()
    assert first and all(r["in_latest_scan"] for r in first)

    # A Quick run keeps only High/Critical. It never looked at the lower
    # findings, so they are still current — not "no longer observed". Nor
    # are they what it reported: the panel's "Latest scan" is that run's.
    quick = _run_full_scan(client, target.id, profile="quick")
    rows = client.get(url).json()
    assert len(rows) == len(first)
    assert all(r["in_latest_scan"] for r in rows)
    reported = {f["id"] for f in client.get(f"/api/scans/{quick['id']}/findings").json()}
    assert {r["id"] for r in rows if r["latest_run"] == "reported"} == reported
    assert len(reported) == quick["findings_total"] < len(rows)
    assert {r["latest_run"] for r in rows if r["id"] not in reported} == {"not_checked"}

    # A Passive run skips the active checks: their findings stay current too.
    _run_full_scan(client, target.id, profile="full", intensity="passive")
    assert all(r["in_latest_scan"] for r in client.get(url).json())

    # Now a full run that does look, and no longer reports one issue (the site
    # was fixed: it sends the header now): that finding, and only that one, is
    # flagged. (Switching the header's rule off is not a fix, and no longer
    # reads as one: see tests/test_review_store.py.)
    send = _VulnHandler.end_headers

    def with_the_header(self) -> None:
        self.send_header("X-Frame-Options", "DENY")
        send(self)

    monkeypatch.setattr(_VulnHandler, "end_headers", with_the_header)
    latest = _run_full_scan(client, target.id, profile="full")
    reported = {f["id"] for f in client.get(f"/api/scans/{latest['id']}/findings").json()}
    rows = client.get(url).json()
    assert len(rows) == len(first)  # history is kept
    assert {r["id"] for r in rows if r["in_latest_scan"]} == reported
    gone = [r for r in rows if not r["in_latest_scan"]]
    assert [r["title"] for r in gone] == ["Missing security header: x-frame-options"]
    assert [r["latest_run"] for r in gone] == ["no_longer_observed"]
    assert {r["id"] for r in rows if r["latest_run"] == "reported"} == reported


def test_quick_scan_reports_findings_dropped_by_floor(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    """Quick keeps High/Critical only; what it filtered out is still counted, so
    a run with zero findings shows why."""
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    scan = _run_full_scan(client, target.id, profile="quick", intensity="thorough")

    coverage = scan["engines"]
    assert sum(c["below_floor"] for c in coverage.values()) > 0
    assert coverage["security_headers"]["findings"] == 0
    assert coverage["security_headers"]["below_floor"] > 0


def test_passive_scan_skips_active_probes(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    """Passive intensity reads headers only: it surfaces cookie/CORS issues but
    never the sensitive-file or open-redirect probes (those are active)."""
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    _run_full_scan(client, target.id, profile="full", intensity="passive")

    findings = client.get(f"/api/targets/{target.id}/findings").json()
    cwes = {f["cwe"] for f in findings}
    # passive: cookie flags from the base response (http://: HttpOnly leads)
    assert "CWE-1004" in cwes
    assert "CWE-538" not in cwes  # active-only: sensitive files not probed
    assert "CWE-601" not in cwes  # active-only: open redirect not probed


def test_rescan_deduplicates_by_fingerprint(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    first = _run_full_scan(client, target.id)
    second = _run_full_scan(client, target.id)
    assert first["findings_new"] > 0
    assert second["findings_new"] == 0  # same issues, deduped
    assert second["findings_total"] == first["findings_total"]
    findings = client.get(f"/api/targets/{target.id}/findings").json()
    assert len(findings) == first["findings_total"]


def test_triage_preserved_across_rescan(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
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


def test_tester_triages_what_a_scan_found(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    _run_full_scan(client, target.id)
    findings = client.get(f"/api/targets/{target.id}/findings").json()
    r = client.patch(f"/api/findings/{findings[0]['id']}", json={"status": "confirmed"})
    assert r.status_code == 200  # testers triage
    client.post("/api/auth/logout")
    login(make_user(Role.DEVELOPER))
    r = client.patch(f"/api/findings/{findings[1]['id']}", json={"status": "confirmed"})
    assert r.status_code == 403  # a developer only fixes what is assigned to them


def test_scan_audit_trail(client, make_user, login, make_project, db, vuln_server) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.ADMIN))
    _run_full_scan(client, target.id)
    actions = [e["action"] for e in client.get("/api/audit?limit=50").json()["items"]]
    assert "scan.plan" in actions and "scan.approve" in actions


def test_global_findings_queue(client, make_user, login, make_project, db, vuln_server) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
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
    client, make_user, login, make_project, db, vuln_server
) -> None:
    from app.models import AuditLog, Finding, Scan, VerificationAttempt

    target = _ready_scannable_target(db, make_project, vuln_server)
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
    client, make_user, login, make_project, db, vuln_server
) -> None:
    from app.enums import ScanStatus
    from app.models import Scan

    target = _ready_scannable_target(db, make_project, vuln_server)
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
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    scan = _run_full_scan(client, target.id, profile="full", intensity="thorough")

    reqs = client.get(f"/api/scans/{scan['id']}/requests").json()
    assert len(reqs) == scan["requests_made"]
    assert [r["seq"] for r in reqs] == list(range(1, len(reqs) + 1))
    # Read-only methods, and never a host other than the target's (the transport
    # check asks the same host over the other scheme, on its default port).
    from urllib.parse import urlsplit

    assert all(r["method"] in ("GET", "OPTIONS") for r in reqs)
    assert {urlsplit(r["url"]).hostname for r in reqs} == {target.hostname}
    assert any(r["method"] == "OPTIONS" and r["check"] == "http_methods" for r in reqs)
    # Each request is attributed to the check that sent it, matching the coverage.
    per_check: dict[str, int] = {}
    for r in reqs:
        per_check[r["check"]] = per_check.get(r["check"], 0) + 1
    # (Checks that reused the shared page sent nothing, so they log nothing.)
    assert per_check == {k: v["requests"] for k, v in scan["engines"].items() if v["requests"]}
    assert any(r["url"].endswith("/.env") and r["status"] == 200 for r in reqs)

    tail = client.get(f"/api/scans/{scan['id']}/requests?after={len(reqs) - 2}").json()
    assert [r["seq"] for r in tail] == [len(reqs) - 1, len(reqs)]


def test_request_log_is_visible_while_scan_runs(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    """Requests are committed as they're sent, before the scan itself finishes."""
    import time

    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    plan = client.post(
        f"/api/targets/{target.id}/scans", json={"profile": "full", "intensity": "thorough"}
    ).json()
    client.post(f"/api/scans/{plan['id']}/approve", json={})
    seen_mid_run = 0
    deadline = time.time() + 60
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


# ── Engine reliability ───────────────────────────────────────────────────────


def test_unreachable_target_fails_instead_of_reporting_clean(
    client, make_user, login, make_project, db
) -> None:
    """No response at all means nothing was tested: that is a failed run, not a
    completed scan with zero findings."""
    import socket

    with socket.socket() as s:  # a port nothing listens on
        s.bind(("127.0.0.1", 0))
        dead_port = s.getsockname()[1]
    target = _ready_scannable_target(db, make_project, dead_port)
    login(make_user(Role.TESTER))
    scan = _run_full_scan(client, target.id, intensity="passive")
    assert scan["status"] == "failed"
    assert "did not answer" in stored_diagnostics(db, scan).error
    assert scan["requests_made"] > 0  # the attempts are still accounted for
    assert client.get(f"/api/targets/{target.id}/findings").json() == []


def test_out_of_scope_address_fails_with_the_egress_reason(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
    target.project.allow_private_ips = False  # loopback is no longer authorized
    db.commit()
    login(make_user(Role.TESTER))
    scan = _run_full_scan(client, target.id, intensity="passive")
    assert scan["status"] == "failed"
    assert "refused by the egress policy" in stored_diagnostics(db, scan).error
    assert scan["requests_blocked"] == scan["requests_made"] > 0


def test_a_crashing_check_does_not_lose_the_other_results(
    client, make_user, login, make_project, db, vuln_server, monkeypatch
) -> None:
    from app.enums import TestClass
    from app.scanning import checks

    def boom(*_a, **_k):
        raise ValueError("unexpected response shape")

    monkeypatch.setitem(checks.CHECKS, TestClass.BANNER_DISCLOSURE, boom)
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    scan = _run_full_scan(client, target.id, intensity="passive")
    assert scan["status"] == "completed"
    assert scan["findings_total"] > 0  # headers, cookies, CORS still reported
    broken = scan["engines"]["banner_disclosure"]
    assert (
        broken["failed"] is True
        and "ValueError" in stored_diagnostics(db, scan).engines["banner_disclosure"]["detail"]
    )
    assert "failed" not in scan["engines"]["security_headers"]


def test_stop_ends_one_running_scan(
    client, make_user, login, make_project, db, vuln_server, monkeypatch
) -> None:
    """Stop halts this scan at its next request and marks it cancelled; it is
    not the kill switch, so scanning as a whole stays enabled."""
    import threading
    import time

    from app.enums import TestClass
    from app.scanning import checks, killswitch

    entered, release = threading.Event(), threading.Event()
    real = checks.CHECKS[TestClass.SECURITY_HEADERS]

    def held(c, base_url, ctx):
        entered.set()
        release.wait(5)
        yield from real(c, base_url, ctx)

    monkeypatch.setitem(checks.CHECKS, TestClass.SECURITY_HEADERS, held)
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    plan = client.post(f"/api/targets/{target.id}/scans", json={"intensity": "passive"}).json()
    assert client.post(f"/api/scans/{plan['id']}/stop").status_code == 409  # not running yet
    client.post(f"/api/scans/{plan['id']}/approve", json={})
    assert entered.wait(5)

    r = client.post(f"/api/scans/{plan['id']}/stop")
    assert r.status_code == 200, r.text
    release.set()
    deadline = time.time() + 10
    while time.time() < deadline:
        final = client.get(f"/api/scans/{plan['id']}").json()
        if final["status"] not in ("approved", "running"):
            break
        time.sleep(0.1)
    assert final["status"] == "cancelled"
    assert "Stopped" in stored_diagnostics(db, final).error
    # What was sent before the stop is still accounted for and still in the log.
    assert final["requests_made"] == len(client.get(f"/api/scans/{plan['id']}/requests").json())
    assert not killswitch.is_halted()
    assert client.get(f"/api/targets/{target.id}/findings").json() == []
    assert client.post(f"/api/scans/{plan['id']}/stop").status_code == 409  # already ended


def test_stop_closes_out_a_scan_orphaned_by_a_restart(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    from app.enums import ScanStatus
    from app.models import Scan
    from app.scanning import runner

    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    plan = client.post(f"/api/targets/{target.id}/scans", json={"intensity": "passive"}).json()
    # As left behind by a process that died mid-run: running, with no worker.
    scan = db.get(Scan, plan["id"])
    scan.status = ScanStatus.RUNNING
    db.commit()
    assert not runner.is_active(scan.id)

    r = client.post(f"/api/scans/{plan['id']}/stop")
    assert r.status_code == 200 and r.json()["status"] == "cancelled"


def test_startup_recovery_fails_scans_left_running(db, make_project, vuln_server) -> None:
    from app.enums import ScanStatus
    from app.models import Scan
    from app.scanning import runner

    target = _ready_scannable_target(db, make_project, vuln_server)
    rows = [
        Scan(
            project_id=target.project_id,
            target_id=target.id,
            requested_by=target.created_by,
            status=st,
        )
        for st in (ScanStatus.RUNNING, ScanStatus.APPROVED, ScanStatus.AWAITING_APPROVAL)
    ]
    db.add_all(rows)
    db.commit()
    assert runner.recover_interrupted(db) == 2
    db.commit()
    assert [r.status for r in rows] == [
        ScanStatus.FAILED,
        ScanStatus.FAILED,
        ScanStatus.AWAITING_APPROVAL,  # never started, so still waiting for a human
    ]
    assert "restarted" in rows[0].error


# ── A check that could not see what it asked for is not complete ─────────────


def test_unseen_counts_what_a_check_lost_and_not_what_it_skipped() -> None:
    from app.scanning.runner import _unseen
    from app.scanning.transport import RequestRecord

    def answered():
        return RequestRecord("u", "GET", True, 200)

    def refused(why="After the authorization window has closed"):
        return RequestRecord("u", "GET", False, None, [why])

    def timeout():
        return RequestRecord("u", "GET", True, None, ["timed out"])

    assert _unseen([]) == ""
    assert _unseen([answered(), answered()]) == ""
    # Skipped by design: an excluded path, a logout link.
    assert _unseen([answered(), refused("excluded path skipped")]) == ""
    assert _unseen([answered(), refused("logout link skipped")]) == ""
    out = _unseen([answered(), refused(), refused()])
    assert out.startswith("2 of 3 request(s) refused by the egress policy (After the")
    out = _unseen([answered(), timeout()])
    assert out == "1 of 2 request(s) got no answer (timed out)"
    assert "refused" in _unseen([refused(), timeout()]) and "no answer" in _unseen(
        [refused(), timeout()]
    )
    # A refused TLS handshake is an answer; a legacy version this host cannot
    # offer is nobody's loss; a closed port is what the transport check asks about.
    assert _unseen([RequestRecord("u", "TLS", True, None, ["alert"], answered=True)]) == ""
    assert _unseen([RequestRecord("u", "TLSv1.0", True, None, ["n/a"], answered=False)]) == ""
    assert _unseen([timeout()], silence_is_an_answer=True) == ""
    assert _unseen([refused()], silence_is_an_answer=True) != ""


def test_a_page_that_failed_once_is_asked_for_again() -> None:
    """One timeout on the page used to be remembered for the whole run: every
    check that reads the page then reported nothing, from no request at all."""
    from app.scanning import checks
    from app.scanning.transport import RequestFailed, ScopedResponse

    calls = []

    class Client:
        def get(self, url, headers=None, max_body=0):
            calls.append(url)
            if len(calls) == 1:
                raise RequestFailed(url, "timed out")
            return ScopedResponse(url, 200, {}, "ok", 1, [])

    ctx = checks.CheckContext()
    assert checks._page(Client(), "https://t.test/", ctx) is None
    assert checks._page(Client(), "https://t.test/", ctx).status == 200
    assert checks._page(Client(), "https://t.test/", ctx).status == 200
    assert len(calls) == 2 and ctx.gaps == []  # answered once, then remembered

    # A page that stays down is asked for twice, not once per check — and every
    # check that needed it after that is told it could not look.
    class Down:
        def get(self, url, headers=None, max_body=0):
            calls.append(url)
            raise RequestFailed(url, "timed out")

    calls.clear()
    ctx = checks.CheckContext()
    for _ in range(5):
        assert checks._page(Down(), "https://t.test/app", ctx) is None
    assert len(calls) == checks.MAX_PAGE_ATTEMPTS
    assert ctx.gaps == ["/app did not answer earlier in this run"] * 3


def test_a_target_that_stops_answering_mid_scan_leaves_the_scan_partial(
    client, make_user, login, make_project, db, vuln_server, monkeypatch
) -> None:
    """A WAF that starts dropping the scanner, or a target that goes down: the
    checks after that point found nothing because they saw nothing. The scan
    says so, and what an earlier scan found is not taken as gone."""
    from app.scanning import transport

    login(make_user(Role.ADMIN))
    target = _ready_scannable_target(db, make_project, vuln_server)
    first = _run_full_scan(client, target.id)
    assert first["status"] == "completed" and first["partial_reason"] == ""
    assert first["findings_total"] > 3
    assert all(c["complete"] for c in first["engines"].values())

    real = transport.pinned_send
    sent = 0

    def cut_off(method, url, timeout, headers=None, body=None, **kw):
        nonlocal sent
        sent += 1
        if sent > 6:
            raise OSError("connection reset by peer")
        return real(method, url, timeout, headers, body, **kw)

    monkeypatch.setattr(transport, "pinned_send", cut_off)
    second = _run_full_scan(client, target.id)
    assert second["status"] == "completed"
    assert "refused or went unanswered in:" in second["partial_reason"]
    incomplete = {k for k, c in second["engines"].items() if not c["complete"]}
    assert incomplete, second["engines"]
    # The check that was asking when it went says so; after ten requests in a
    # row went unanswered the asking stops, and the checks after that are not
    # run for a target that still does not answer.
    said = {name: second["engines"][name]["detail"] for name in incomplete - {"transport_security"}}
    for name, detail in said.items():
        assert (
            "got no answer (connection reset by peer)" in detail
            or "the target left 10 requests in a row unanswered" in detail
            or detail == "not run — the target was not answering"
        ), (name, detail)
    assert "not run — the target was not answering" in said.values()
    assert "the target was not answering" in second["partial_reason"]
    # It did not go on asking: about ten unanswered, and one more for each of
    # the next three checks (plus what the transport check asks of other ports).
    assert sent <= 6 + 10 + 3 + 6, sent
    # Nothing the first scan found in those checks is reported as gone.
    counts = second["summary"]["counts"]
    assert counts["no_longer_observed"] == 0 and counts["not_checked"] > 0, counts
