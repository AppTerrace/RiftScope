"""How raw results become stored findings: when a check has looked, what a
store survives, which finding a result is, what "no longer observed" may be
said of, and how far a false-positive rule reaches."""

import http.server
import threading
import time
import uuid
from datetime import UTC, date, datetime, timedelta
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import select

from app import audit, suppressions, sweeps
from app.db import get_sessionmaker
from app.enums import (
    Confidence,
    FindingStatus,
    Priority,
    ProjectStatus,
    ScanEngine,
    ScanIntensity,
    ScanProfile,
    ScanStatus,
    Severity,
    TargetStatus,
    VerificationMethod,
    VerificationStatus,
)
from app.findings_scope import could_reobserve
from app.models import AuditLog, Finding, Project, Scan, SuppressionRule, Target, User
from app.rbac import Role
from app.scanning import dispatch, runner
from app.scanning import settings as scan_settings
from app.scanning.normalize import RawFinding, normalize
from app.scanning.planner import build_plan
from app.scanning.transport import RequestRecord
from app.urls import endpoint_identity, normalize_base_url
from tests.stored_diagnostics import stored_diagnostics

SM = get_sessionmaker()


# ── A site whose behaviour a test can change between scans ───────────────────


class Site:
    def __init__(self) -> None:
        self.down: int | None = None  # every request answers with this status
        self.token: str | None = None  # pages need "Authorization: Bearer <token>"
        self.session_links = 0  # > 0: the home page links /shop;jsessionid=<new each time>
        self.nul = False  # the error page carries NUL bytes
        self.headers: dict[str, str] = {}  # sent with every page
        self.home_headers: dict[str, str] = {}  # sent with the home page only
        self.pages: dict[str, tuple[int, dict, str]] = {}
        self.hits: list[str] = []
        self.port = 0


def _handler(site: Site):
    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, *a) -> None:
            pass

        def _send(self, status, body, headers=None, ctype="text/html") -> None:
            data = body.encode() if isinstance(body, str) else body
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            for k, v in {**site.headers, **(headers or {})}.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_OPTIONS(self) -> None:
            self.do_GET()

        def do_GET(self) -> None:
            parts = urlsplit(self.path)
            qs = parse_qs(parts.query)
            site.hits.append(self.path)
            if site.down is not None:
                self._send(site.down, "<html>come back later</html>")
                return
            if site.token is not None and (
                self.headers.get("Authorization") != f"Bearer {site.token}"
            ):
                self._send(401, "<html>please log in</html>")
                return
            if parts.path in site.pages:
                status, headers, body = site.pages[parts.path]
                self._send(status, body, headers)
                return
            if parts.path.startswith("/riftscope-probe"):
                body = "<html>Traceback (most recent call last): File app.py, line 42</html>"
                if site.nul:
                    body = "<html>\x00Traceback (most recent call last):\x00 File app.py</html>"
                self._send(500, body)
                return
            if parts.path == "/.env":
                self._send(200, "APP_KEY=base64:Zm9vYmFy\nDB_PASSWORD=s3cr3t\n", ctype="text/plain")
                return
            if parts.path.startswith("/shop;jsessionid="):
                self._send(200, "<html><body>shop</body></html>", {"Set-Cookie": "JS=1; Path=/"})
                return
            if parts.path not in ("/", ""):
                self._send(404, "<html>not found</html>")
                return
            links = ""
            if site.session_links:
                site.session_links += 1
                links = f'<a href="/shop;jsessionid=S{site.session_links:08d}">shop</a>'
            self._send(
                200,
                f"<html><body>home {qs.get('q', [''])[0]} {links}</body></html>",
                {
                    "Server": "Apache/2.4.49 (Unix)",
                    "Set-Cookie": "sid=abc123; Path=/",
                    **site.home_headers,
                },
            )

    return H


@pytest.fixture
def site():
    s = Site()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _handler(s))
    s.port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield s
    server.shutdown()


def _target(db, make_project, port: int, project: Project | None = None, host="localhost"):
    project = project or make_project(status=ProjectStatus.ACTIVE)
    project.allow_private_ips = True
    db.commit()
    creator = db.query(User).first()
    t = Target(
        project_id=project.id,
        type="web_app",
        label="Local",
        base_url=f"http://{host}:{port}",
        hostname=host,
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


def _scan(client, target_id, timeout=60.0, **body) -> dict:
    body.setdefault("rate_per_second", 50)
    r = client.post(f"/api/targets/{target_id}/scans", json=body)
    assert r.status_code == 201, r.text
    s = r.json()
    r = client.post(f"/api/scans/{s['id']}/approve", json={})
    assert r.status_code == 200, r.text
    deadline = time.time() + timeout
    while time.time() < deadline:
        s = client.get(f"/api/scans/{s['id']}").json()
        if s["status"] in ("completed", "failed", "killed", "blocked", "cancelled"):
            # The run's thread writes its audit entry after the status, in a
            # transaction of its own. A test that reads the audit log next
            # must not get there first.
            dispatch.wait_idle(15)
            return s
        time.sleep(0.1)
    raise AssertionError(f"scan did not finish: {s['status']}")


def _rows(db, target) -> list[Finding]:
    db.expire_all()
    return list(db.scalars(select(Finding).where(Finding.target_id == target.id)))


def _latest(client, target) -> dict[str, str]:
    rows = client.get(f"/api/targets/{target.id}/findings").json()
    return {r["id"]: r["latest_run"] for r in rows}


def _raw(**over) -> RawFinding:
    fields = {
        "title": "Missing security header: x-frame-options",
        "description": "d",
        "severity": Severity.LOW,
        "confidence": Confidence.HIGH,
        "cwe": "CWE-1021",
        "owasp_category": "A05:2021",
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "endpoint": "/",
        "param": "x-frame-options",
        "evidence": "e",
        "engine": ScanEngine.BASELINE,
        "test_class": "security_headers",
    }
    return RawFinding(**{**fields, **over})


def _store(target, *raws: RawFinding, **kw):
    """What a scan's store step does with these results, in its own transaction."""
    with SM() as s:
        new, reopened, hit = runner.upsert_findings(
            s,
            project_id=target.project_id,
            target_id=target.id,
            findings=[normalize(r, str(target.id)) for r in raws],
            **kw,
        )
        out = [f.id for f in new], [f.id for f in reopened], [f.id for f in hit]
        s.commit()
    return out


def _plain_target(db, project, host: str) -> Target:
    t = Target(
        project_id=project.id,
        type="web_app",
        label=host,
        base_url=f"https://{host}",
        hostname=host,
        verification_token="x",
        created_by=db.scalars(select(User)).first().id,
    )
    db.add(t)
    db.commit()
    return t


def _audit(db, action: str) -> list[AuditLog]:
    db.expire_all()
    return list(db.scalars(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id)))


# ── 1. An answer is not always a look ────────────────────────────────────────


def _rec(status, n=1, allowed=True):
    return [
        RequestRecord(f"http://t.example/{status}/{i}", "GET", allowed, status) for i in range(n)
    ]


def test_a_rate_limited_request_has_not_looked() -> None:
    assert runner._unseen(_rec(200, 5)) == ""
    assert runner._unseen(_rec(404, 25)) == ""  # "not there" is the answer a probe is after
    said = runner._unseen([*_rec(200, 3), *_rec(429, 2)])
    assert said == "2 of 5 request(s) were rate-limited (429)"


def test_a_wall_of_gateway_errors_is_an_outage_not_an_answer() -> None:
    # A few 5xx to a probe are the application's doing (and what some checks report).
    assert runner._unseen([*_rec(200, 8), *_rec(503, 2), *_rec(500, 3)]) == ""
    # A 500 is the application speaking, however many there are.
    assert runner._unseen(_rec(500, 10)) == ""
    said = runner._unseen([*_rec(200, 5), *_rec(503, 4), *_rec(502, 1)])
    assert said == "5 of 10 request(s) were answered 502, 503: the target was unavailable"
    assert "unavailable" in runner._unseen(_rec(504, 26))


def test_logged_out_answers_count_only_on_a_scan_that_carries_a_session() -> None:
    everything_401 = [*_rec(401, 13), *_rec(404, 12)]
    # Anonymous: a 401 or 403 is what a visitor gets. An answer.
    assert runner._unseen(everything_401) == ""
    assert runner._unseen(_rec(403, 25)) == ""
    said = runner._unseen(everything_401, authenticated=True)
    assert said == "13 of 25 request(s) were answered as logged out or forbidden (401 or 403)"
    # Fewer than half: the odd page that wants more than this user has.
    assert runner._unseen([*_rec(401, 2), *_rec(200, 20)], authenticated=True) == ""

    # A 403 to a probe is the probe's answer, session or not: dotfiles the
    # server denies to everyone, a foreign Origin it refuses.
    page = RequestRecord("http://t.example/account", "GET", True, 200)
    pages = {"http://t.example/account"}
    assert runner._unseen([page, *_rec(403, 5)], authenticated=True, pages=pages) == ""
    assert runner._unseen(_rec(403, 25), authenticated=True) == ""
    # The page the check was run on, refused to a run that carries a session.
    page = RequestRecord("http://t.example/account", "GET", True, 403)
    said = runner._unseen([page, *_rec(200, 5)], authenticated=True, pages=pages)
    assert said == "1 of 6 request(s) were answered as logged out or forbidden (401 or 403)"
    assert runner._unseen([page, *_rec(200, 5)], pages=pages) == ""  # anonymous


def test_a_site_in_maintenance_does_not_read_as_fixed(
    client, make_user, login, make_project, db, site
) -> None:
    target = _target(db, make_project, site.port)
    login(make_user(Role.LEAD))
    first = _scan(client, target.id, intensity="thorough")
    assert first["status"] == "completed" and first["partial_reason"] == ""
    before = {str(f.id): f.test_class for f in _rows(db, target)}
    assert {"banner_disclosure", "insecure_cookies", "sensitive_files", "input_reflection"} <= set(
        before.values()
    )

    site.down = 503
    second = _scan(client, target.id, intensity="thorough")
    assert second["status"] == "completed"
    stored = stored_diagnostics(db, second)
    assert "the target turned requests away" in stored.partial_reason
    # The checks whose findings were there before did not look, and say so —
    # the ones that read the page another check had fetched included.
    for check in ("banner_disclosure", "insecure_cookies", "sensitive_files", "input_reflection"):
        entry = second["engines"][check]
        assert entry["complete"] is False, check
        assert "the target was unavailable" in stored.engines[check]["detail"], entry
    assert second["summary"]["counts"]["no_longer_observed"] == 0
    latest = _latest(client, target)
    assert "no_longer_observed" not in {latest[i] for i in before}

    site.down = 429
    third = _scan(client, target.id, intensity="thorough")
    assert (
        "rate-limited (429)" in stored_diagnostics(db, third).engines["sensitive_files"]["detail"]
    )
    assert third["summary"]["counts"]["no_longer_observed"] == 0


def test_an_expired_credential_does_not_read_as_fixed(
    client, make_user, login, make_project, db, site
) -> None:
    site.token = "GOOD"
    target = _target(db, make_project, site.port)
    login(make_user(Role.LEAD))
    r = client.put(
        f"/api/targets/{target.id}/auth", json={"kind": "header", "secret": "Bearer GOOD"}
    )
    assert r.status_code == 200, r.text
    first = _scan(client, target.id, intensity="active")
    assert first["status"] == "completed" and first["findings_total"] > 3
    assert first["engines"]["security_headers"]["authenticated"] is True
    found = _rows(db, target)
    assert found and all(f.seen_authenticated is True for f in found)

    site.token = "ROTATED"  # the stored credential is stale: every page answers 401
    second = _scan(client, target.id, intensity="active")
    stored = stored_diagnostics(db, second)
    assert "the target turned requests away" in stored.partial_reason
    assert "logged out or forbidden" in stored.engines["security_headers"]["detail"]
    assert second["summary"]["counts"]["no_longer_observed"] == 0
    assert "no_longer_observed" not in set(_latest(client, target).values())


# ── 2. The store ─────────────────────────────────────────────────────────────


def test_one_finding_the_database_refuses_does_not_cost_the_rest(db, make_target) -> None:
    target = make_target(ready=True)
    scan = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=db.scalars(select(User)).first().id,
        status=ScanStatus.RUNNING,
    )
    db.add(scan)
    db.commit()
    good = normalize(_raw(), str(target.id))
    bad = normalize(_raw(param="referrer-policy", title="Bad one"), str(target.id))
    bad.evidence = "stack\x00trace"  # as a page can put it there
    also_good = normalize(_raw(param="permissions-policy", title="Third"), str(target.id))

    report = runner._persist(db, scan, [good, bad, also_good])
    db.commit()

    assert report.new == 2 and len(report.finding_ids) == 2
    [(skipped, why)] = report.skipped
    assert skipped is bad and "NUL" in why
    assert {f.param for f in _rows(db, target)} == {"x-frame-options", "permissions-policy"}

    # Without a report to name it in, the refusal is raised as it always was.
    with pytest.raises(Exception, match="NUL"):
        runner.upsert_findings(
            db, project_id=target.project_id, target_id=target.id, findings=[bad]
        )
    db.rollback()


def test_values_written_beside_the_findings_are_made_storable() -> None:
    coverage = {"verbose_errors": {"detail": "Incomplete — \x00 odd", "paths": ["/a\x00", "/b"]}}
    assert runner._storable(coverage) == {
        "verbose_errors": {"detail": "Incomplete —  odd", "paths": ["/a", "/b"]}
    }
    assert runner._storable(["https://ref.example/\ud800x", 3, None]) == [
        "https://ref.example/x",
        3,
        None,
    ]


def test_a_nul_in_a_page_does_not_lose_the_scan(
    client, make_user, login, make_project, db, site
) -> None:
    site.nul = True
    target = _target(db, make_project, site.port)
    login(make_user(Role.LEAD))
    done = _scan(client, target.id, intensity="active")
    assert done["status"] == "completed", done["error"]
    assert done["requests_made"] > 10 and done["timeline"]
    stored = _rows(db, target)
    # Everything else the run found is kept, whatever became of the one finding
    # whose evidence quoted the page.
    assert len(stored) >= 5 and len(stored) == done["findings_total"]
    assert {"security_headers", "banner_disclosure", "insecure_cookies"} <= {
        f.test_class for f in stored
    }


def _approved_scan(db, target, intensity=ScanIntensity.PASSIVE, scoped=None, profile=None):
    profile = profile or (ScanProfile.FOCUS if scoped else ScanProfile.FULL)
    plan = build_plan(
        profile,
        intensity,
        target,
        scoped,
        settings=scan_settings.ScanSettings(rate_passive=50, rate_active=50),
    )
    row = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=db.scalars(select(User)).first().id,
        status=ScanStatus.APPROVED,
        profile=profile,
        intensity=intensity,
        severity_floor=plan.severity_floor,
        test_classes=[t.value for t in plan.test_classes],
        plan=plan.as_dict(),
    )
    db.add(row)
    db.commit()
    return row


def test_a_store_that_fails_still_records_the_failure(
    make_user, make_project, db, site, monkeypatch
) -> None:
    make_user(Role.LEAD)
    target = _target(db, make_project, site.port)
    row = _approved_scan(db, target)

    def broken(dbs, scan, findings, **kw):
        # The database refuses something, which ends the transaction.
        dbs.execute(select(Finding).where(Finding.title == "a\x00b")).all()
        raise AssertionError("not reached")

    monkeypatch.setattr(runner, "_persist", broken)
    runner.execute(db, row)
    db.commit()

    db.expire_all()
    row = db.get(Scan, row.id)
    assert row.status == ScanStatus.FAILED and "NUL" in row.error
    # A failed scan is not one that sent nothing and did nothing.
    assert row.requests_made > 0 and row.started_at is not None
    assert [s["key"] for s in row.timeline][-1] == "store"
    assert row.timeline[-1]["state"] == "failed"
    assert row.id not in runner._TRAFFIC


# ── 3. Row locks first, the audit log's lock last ────────────────────────────


def test_a_store_does_not_deadlock_with_a_triage_request(db, make_target, make_user) -> None:
    target = make_target(ready=True)
    user = make_user(Role.LEAD)
    seen_before = _raw(param="x-old", title="Old finding")
    _store(target, seen_before)
    old = _rows(db, target)[0]
    project = db.get(Project, target.project_id)
    # A rule that the store's next NEW finding matches: an audit entry is owed.
    db.add(
        SuppressionRule(
            organization_id=project.organization_id,
            test_class="security_headers",
            cwe="CWE-1021",
            param="x-new",
            title="New finding",
            reason="fp",
            created_by=user.id,
        )
    )
    db.commit()
    row_locked = threading.Event()
    results: dict[str, str] = {}

    def store() -> None:  # a scan's store: the new finding first, then the one seen before
        row_locked.wait(5)
        try:
            _store(target, _raw(param="x-new", title="New finding"), seen_before)
            results["store"] = "committed"
        except Exception as e:
            results["store"] = f"{type(e).__name__}: {str(e).splitlines()[0][:120]}"

    def triage() -> None:  # PATCH /findings/{id}: the row, then the audit entry
        try:
            with SM() as s:
                s.execute(select(Finding.id).where(Finding.id == old.id).with_for_update())
                row_locked.set()
                time.sleep(0.7)  # the store is now waiting for this row
                audit.record(s, action="finding.update", entity_type="finding", entity_id=old.id)
                s.commit()
            results["triage"] = "committed"
        except Exception as e:
            results["triage"] = f"{type(e).__name__}: {str(e).splitlines()[0][:120]}"

    threads = [threading.Thread(target=store), threading.Thread(target=triage)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert results == {"store": "committed", "triage": "committed"}
    assert len(_audit(db, "finding.suppressed_by_rule")) == 1
    assert audit.verify_chain(db)[0] is True


def test_creating_a_rule_does_not_deadlock_with_a_triage_request(
    db, make_project, make_user
) -> None:
    user = make_user(Role.LEAD)
    project = make_project(status=ProjectStatus.ACTIVE)
    a = _plain_target(db, project, "a.example.test")
    b = _plain_target(db, project, "b.example.test")
    for t in (a, b):
        _store(t, _raw())
    fa, fb = _rows(db, a)[0], _rows(db, b)[0]
    results: dict[str, str] = {}
    row_locked = threading.Event()

    def make_rule() -> None:  # POST /findings/{fa}/false-positive-rule
        row_locked.wait(5)
        try:
            with SM() as s:
                suppressions.create_rule(
                    s,
                    s.get(Finding, fa.id),
                    s.get(User, user.id),
                    reason="fp everywhere",
                    scope="organization",
                )
                s.commit()
            results["rule"] = "committed"
        except Exception as e:
            results["rule"] = f"{type(e).__name__}: {str(e).splitlines()[0][:120]}"

    def triage() -> None:  # PATCH /findings/{fb}
        try:
            with SM() as s:
                s.execute(select(Finding.id).where(Finding.id == fb.id).with_for_update())
                row_locked.set()
                time.sleep(0.7)
                audit.record(s, action="finding.update", entity_type="finding", entity_id=fb.id)
                s.commit()
            results["triage"] = "committed"
        except Exception as e:
            results["triage"] = f"{type(e).__name__}: {str(e).splitlines()[0][:120]}"

    threads = [threading.Thread(target=make_rule), threading.Thread(target=triage)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert results == {"rule": "committed", "triage": "committed"}
    db.expire_all()
    assert db.get(Finding, fb.id).status == FindingStatus.FALSE_POSITIVE
    assert audit.verify_chain(db)[0] is True


def test_the_request_that_makes_a_rule_audits_in_order(client, db, make_user, login, make_project):
    project = make_project(status=ProjectStatus.ACTIVE)
    a = _plain_target(db, project, "a.example.test")
    _store(a, _raw(), _raw(endpoint="/app"))
    source = next(f for f in _rows(db, a) if f.endpoint == "/")
    login(make_user(Role.LEAD))
    r = client.post(
        f"/api/findings/{source.id}/false-positive-rule", json={"reason": "blocked at the edge"}
    )
    assert r.status_code == 201, r.text
    actions = [
        e.action
        for e in db.scalars(select(AuditLog).order_by(AuditLog.id))
        if e.action.startswith(("finding.", "suppression_rule."))
    ]
    assert actions == ["finding.update", "suppression_rule.create", "finding.suppressed_by_rule"]


# ── 4. Severity follows the engine; so does what was proposed from it ────────

HIGH_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"


def test_a_severity_the_engine_changes_takes_priority_and_cvss4_with_it(db, make_target) -> None:
    target = make_target(ready=True)
    _store(target, _raw())
    f = _rows(db, target)[0]
    assert (f.severity, f.priority) == (Severity.LOW, Priority.P4)
    low4 = (f.cvss4_vector, f.cvss4_score)

    _store(target, _raw(severity=Severity.HIGH, cvss_vector=HIGH_VECTOR))
    f = _rows(db, target)[0]
    assert f.severity == Severity.HIGH and f.engine_severity == Severity.HIGH
    assert f.priority == Priority.P1  # as a new High finding of this confidence gets
    assert f.cvss4_vector == f.cvss4_proposed_vector != low4[0]
    assert f.cvss4_score > 7 > low4[1]
    assert f.times_seen == 2


def test_a_finding_a_later_run_proves_is_no_longer_called_possible(db, make_target) -> None:
    """Two checks file one finding — one that suspects it, one that shows it —
    and which runs first is an accident of the plan."""
    from app import triage

    target = make_target(ready=True)
    suspected = {
        "title": "Parameter 'q' causes a database error (possible SQL injection)",
        "severity": Severity.CRITICAL,
        "confidence": Confidence.MEDIUM,
        "cwe": "CWE-89",
        "endpoint": "/search",
        "param": "q",
        "evidence": "a quote made the page show a syntax error",
        "description": "possibly",
        "test_class": "input_reflection",
    }
    shown = {
        **suspected,
        "title": "SQL injection in parameter 'q'",
        "confidence": Confidence.HIGH,
        "evidence": "a condition written into the value is followed",
        "description": "shown",
        "test_class": "active_sql_injection",
    }
    _store(target, _raw(**suspected))
    f = _rows(db, target)[0]
    assert triage.is_lead(f.status, f.confidence, f.is_manual)
    assert f.priority == Priority.P1  # a Critical, whatever its confidence

    # A later round shows it: the finding says so, and is a lead no longer.
    _store(target, _raw(**shown))
    f = _rows(db, target)[0]
    assert (f.title, f.confidence) == ("SQL injection in parameter 'q'", Confidence.HIGH)
    assert (f.test_class, f.description) == ("active_sql_injection", "shown")
    assert "condition" in f.evidence and f.times_seen == 2
    assert not triage.is_lead(f.status, f.confidence, f.is_manual)

    # A run after that which only suspects it again takes nothing away.
    _store(target, _raw(**suspected))
    f = _rows(db, target)[0]
    assert (f.title, f.confidence) == ("SQL injection in parameter 'q'", Confidence.HIGH)
    assert "condition" in f.evidence and f.description == "shown" and f.times_seen == 3

    # The other way round — shown first, suspected later — ends the same.
    other = make_target(ready=True)
    _store(other, _raw(**shown))
    _store(other, _raw(**suspected))
    g = _rows(db, other)[0]
    assert (g.title, g.confidence, g.test_class) == (
        "SQL injection in parameter 'q'",
        Confidence.HIGH,
        "active_sql_injection",
    )


def test_a_priority_a_person_chose_and_a_confirmed_severity_stand(db, make_target) -> None:
    target = make_target(ready=True)
    _store(target, _raw(), _raw(param="referrer-policy", title="Other"))
    chosen, confirmed = sorted(_rows(db, target), key=lambda f: f.param, reverse=True)
    chosen.priority = Priority.P2  # not what Low proposes: a person's
    confirmed.severity_confirmed = True
    confirmed.cvss4_vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
    db.commit()

    high = {"severity": Severity.HIGH, "cvss_vector": HIGH_VECTOR}
    _store(target, _raw(**high), _raw(param="referrer-policy", title="Other", **high))
    chosen, confirmed = sorted(_rows(db, target), key=lambda f: f.param, reverse=True)
    assert chosen.severity == Severity.HIGH and chosen.priority == Priority.P2
    assert confirmed.severity == Severity.LOW and confirmed.priority == Priority.P4
    assert confirmed.cvss4_vector.endswith("VC:L/VI:N/VA:N/SC:N/SI:N/SA:N")
    # What the engine says is on record all the same.
    assert confirmed.engine_severity == Severity.HIGH


def test_an_accepted_risk_whose_severity_rises_is_decided_again(db, make_target) -> None:
    target = make_target(ready=True)
    _store(target, _raw(), _raw(param="referrer-policy", title="Other"))
    user = db.scalars(select(User)).first()
    for f in _rows(db, target):
        f.status = FindingStatus.RISK_ACCEPTED
        f.risk_accepted_until = date.today() + timedelta(days=90)
        f.risk_accepted_by = user.id
        f.triage_note = "Accepted for the pilot"
    db.commit()

    # One is rated higher by the next scan; the other lower.
    _store(
        target,
        _raw(severity=Severity.HIGH, cvss_vector=HIGH_VECTOR),
        _raw(param="referrer-policy", title="Other", severity=Severity.INFO),
        scan_id=None,
    )
    by_param = {f.param: f for f in _rows(db, target)}
    raised, lowered = by_param["x-frame-options"], by_param["referrer-policy"]
    assert raised.severity == Severity.HIGH and raised.status == FindingStatus.OPEN
    assert raised.risk_accepted_until is None and raised.risk_accepted_by is None
    assert raised.triage_note.startswith("Accepted for the pilot\n")
    assert "accepted when this was rated low" in raised.triage_note
    assert lowered.severity == Severity.INFO and lowered.status == FindingStatus.RISK_ACCEPTED

    [entry] = _audit(db, "finding.risk_acceptance_ended")
    assert entry.entity_id == str(raised.id)
    assert entry.details["severity_from"] == "low" and entry.details["severity_to"] == "high"
    assert entry.details["from"] == "risk_accepted" and entry.details["to"] == "open"
    assert entry.details["accepted_by"] == str(user.id)


# ── 5. "No longer observed" ──────────────────────────────────────────────────


def _fake_scan(**over):
    fields = {
        "test_classes": ["security_headers"],
        "engines": {"security_headers": {"available": True, "complete": True}},
        "severity_floor": Severity.INFO,
        "plan": {},
        "target": SimpleNamespace(base_url="http://t.example"),
    }
    return SimpleNamespace(**{**fields, **over})


def _fake_finding(**over):
    fields = {
        "test_class": "security_headers",
        "severity": Severity.LOW,
        "engine_severity": None,
        "seen_authenticated": None,
        "endpoint": "/",
        "param": "x-frame-options",
    }
    return SimpleNamespace(**{**fields, **over})


def test_the_floor_is_compared_with_what_the_engine_says() -> None:
    quick = _fake_scan(severity_floor=Severity.HIGH)
    # A person rated it High; the engine still says Low, and a High-and-up scan
    # dropped it before anything was stored.
    raised = _fake_finding(severity=Severity.HIGH, engine_severity=Severity.LOW)
    assert could_reobserve(quick, raised) is False
    # No engine-side severity on record: the finding's own is the best guess.
    assert could_reobserve(quick, _fake_finding(severity=Severity.HIGH)) is True
    lowered = _fake_finding(severity=Severity.LOW, engine_severity=Severity.HIGH)
    assert could_reobserve(quick, lowered) is True


def test_a_finding_whose_severity_a_person_raised_is_not_gone_after_a_quick_scan(
    client, make_user, login, make_project, db, site
) -> None:
    target = _target(db, make_project, site.port)
    login(make_user(Role.LEAD))
    _scan(client, target.id, intensity="passive")
    f = next(f for f in _rows(db, target) if f.param == "x-frame-options")
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    r = client.post(f"/api/findings/{f.id}/confirm-severity", json={"cvss4_vector": vector})
    assert r.status_code == 200 and r.json()["severity"] in ("high", "critical")

    quick = _scan(client, target.id, profile="quick", intensity="passive")
    assert quick["summary"]["counts"]["no_longer_observed"] == 0
    assert _latest(client, target)[str(f.id)] == "not_checked"


def test_a_rule_or_probe_switched_off_does_not_make_its_findings_gone(
    client, make_user, login, make_project, db, site
) -> None:
    target = _target(db, make_project, site.port)
    login(make_user(Role.ADMIN))
    first = _scan(client, target.id, intensity="thorough")
    assert "x-frame-options" in first["engines"]["security_headers"]["rules"]
    assert "/.env" in first["engines"]["sensitive_files"]["paths"]
    assert "q" in first["engines"]["input_reflection"]["params"]
    # No browser ran beside the reflection check, and the run says so.
    assert first["engines"]["input_reflection"]["subtests"] == {"browser": "not_run: no browser"}
    rows = _rows(db, target)
    header = next(f for f in rows if f.param == "x-frame-options")
    env = next(f for f in rows if f.endpoint == "/.env")
    other_header = next(f for f in rows if f.param == "referrer-policy")

    r = client.put("/api/system/scan-header-rules/x-frame-options", json={"enabled": False})
    assert r.status_code == 200, r.text
    r = client.post(
        "/api/system/scan-wordlists",
        json={"category": "sensitive_file", "value": "/.env", "enabled": False},
    )
    assert r.status_code in (200, 201), r.text
    # …and one issue really is fixed, to show the run can still say so.
    site.headers["Referrer-Policy"] = "no-referrer"

    second = _scan(client, target.id, intensity="thorough")
    assert "x-frame-options" not in second["engines"]["security_headers"]["rules"]
    assert "/.env" not in second["engines"]["sensitive_files"]["paths"]
    latest = _latest(client, target)
    assert latest[str(header.id)] == "not_checked"
    assert latest[str(env.id)] == "not_checked"
    assert latest[str(other_header.id)] == "no_longer_observed"
    gone = [x["title"] for x in second["summary"]["no_longer_observed"]]
    assert gone == ["Missing security header: referrer-policy"]


def test_probe_keys_in_coverage_decide_what_was_asked_about() -> None:
    scan = _fake_scan(
        test_classes=["security_headers", "sensitive_files", "api_exposure", "input_reflection"],
        engines={
            "security_headers": {"complete": True, "rules": ["x-frame-options"]},
            "sensitive_files": {"complete": True, "paths": ["/.env", "/backup.sql"]},
            "api_exposure": {"complete": True, "paths": ["/openapi.json"]},
            "input_reflection": {"complete": True, "params": ["q"]},
            "crawl": {"pages": ["/search"], "params": {"/search": ["term"]}},
        },
    )
    assert could_reobserve(scan, _fake_finding())
    assert could_reobserve(scan, _fake_finding(param="x-frame-options (weak value)"))
    assert not could_reobserve(scan, _fake_finding(param="referrer-policy"))

    def at(check, endpoint, param=""):
        return _fake_finding(test_class=check, endpoint=endpoint, param=param)

    assert could_reobserve(scan, at("sensitive_files", "/.env"))
    assert not could_reobserve(scan, at("sensitive_files", "/.git/HEAD"))
    assert could_reobserve(scan, at("api_exposure", "/openapi.json", "api-docs"))
    assert not could_reobserve(scan, at("api_exposure", "/swagger.json", "api-docs"))
    # GraphQL introspection is not an entry of the list: asked every time.
    assert could_reobserve(scan, at("api_exposure", "/graphql", "introspection"))
    assert could_reobserve(scan, at("input_reflection", "/", "q"))
    assert not could_reobserve(scan, at("input_reflection", "/", "search"))
    # A name the crawl read off a page was tried on that page, and only there.
    assert could_reobserve(scan, at("input_reflection", "/search", "term"))
    assert not could_reobserve(scan, at("input_reflection", "/", "term"))
    # A scan from before any of this was recorded reads as it did.
    old = _fake_scan(engines={"security_headers": {"complete": True}})
    assert could_reobserve(old, _fake_finding(param="referrer-policy"))


def test_engine_findings_and_what_the_engine_was_run_with() -> None:
    def nuclei(endpoint="/", param="exposed-panel"):
        return _fake_finding(test_class="nuclei", endpoint=endpoint, param=param)

    full = _fake_scan(
        test_classes=["nuclei", "zap"],
        engines={
            "nuclei": {"complete": True, "absent_templates": ["renamed-template"]},
            "zap": {"complete": True},
        },
    )
    # A template an update removed or renamed was not run: not gone.
    assert not could_reobserve(full, nuclei(param="renamed-template:matcher"))
    assert could_reobserve(full, nuclei("/admin/login"))

    # A scoped scan gives the engines the approved functions and follows nothing.
    focus = _fake_scan(
        test_classes=["nuclei", "zap"],
        engines={
            "nuclei": {"complete": True, "addresses": ["/api/users"]},
            "zap": {"complete": True, "addresses": ["/api/users"]},
        },
        plan={"scoped_endpoints": [{"path": "/api/users"}]},
    )

    def zap(endpoint):
        return _fake_finding(test_class="zap", endpoint=endpoint, param="zap-10038")

    assert could_reobserve(focus, zap("/")) and could_reobserve(focus, zap("/api/users/"))
    assert not could_reobserve(focus, zap("/admin/console"))
    assert could_reobserve(focus, nuclei("/api/users/.git/config"))
    assert not could_reobserve(focus, nuclei("/api/orders/.git/config"))
    # A scoped scan from before the addresses were recorded: read off its plan.
    older = _fake_scan(
        test_classes=["zap"],
        engines={"zap": {"complete": True}},
        plan={"scoped_endpoints": [{"path": "/api/users/{id}/orders"}]},
    )
    assert could_reobserve(older, zap("/api/users")) and not could_reobserve(older, zap("/x"))


def test_a_finding_seen_only_with_a_session_is_not_gone_for_a_run_without_one() -> None:
    def scan(**session):
        return _fake_scan(engines={"security_headers": {"complete": True, **session}})

    behind_login = _fake_finding(seen_authenticated=True)
    assert could_reobserve(scan(authenticated=True, session_state="verified"), behind_login)
    assert not could_reobserve(scan(authenticated=False), behind_login)
    assert not could_reobserve(scan(authenticated=True, session_state="lost"), behind_login)
    public = _fake_finding(seen_authenticated=False)
    assert could_reobserve(scan(authenticated=False), public)
    assert could_reobserve(scan(authenticated=False), _fake_finding())  # nothing on record


def test_the_store_records_whether_a_finding_needs_a_session(db, make_target) -> None:
    target = make_target(ready=True)
    _store(target, _raw(), authenticated=True)
    assert _rows(db, target)[0].seen_authenticated is True
    _store(target, _raw(), authenticated=True)
    assert _rows(db, target)[0].seen_authenticated is True
    _store(target, _raw(), authenticated=False)  # an anonymous run sees it too
    assert _rows(db, target)[0].seen_authenticated is False
    _store(target, _raw(), authenticated=True)
    assert _rows(db, target)[0].seen_authenticated is False


# ── 6. Which finding a result is ─────────────────────────────────────────────


def test_endpoint_identity() -> None:
    assert endpoint_identity("/shop;jsessionid=A1B2") == "/shop"
    assert endpoint_identity("/a;v=1/b;x=2/") == "/a/b"
    assert endpoint_identity("/docs/") == endpoint_identity("/docs") == "/docs"
    assert endpoint_identity("/") == endpoint_identity("") == "/"
    assert endpoint_identity("/a%2Fb") == endpoint_identity("/a%2fb")
    assert endpoint_identity("/search?q=1") == "/search?q=1"
    assert endpoint_identity("/search/?q=1", keep_query=False) == "/search"
    assert endpoint_identity("https://h.example/x/;p=1?y=2") == "/x?y=2"
    # Not a path: compared as it is.
    assert endpoint_identity("(non-existent path)") == "(non-existent path)"
    assert endpoint_identity("Lcom/app/Main;->run") == "Lcom/app/Main;->run"


def test_a_session_id_in_a_path_does_not_file_the_page_again(
    client, make_user, login, make_project, db, site
) -> None:
    site.session_links = 1
    # The shop page lacks a header the home page sends, so it has a finding
    # of its own: what it shares with the home page is one finding, kept at
    # the shorter address (runner._grouped).
    site.home_headers = {"X-Frame-Options": "DENY"}
    target = _target(db, make_project, site.port)
    login(make_user(Role.LEAD))
    first = _scan(client, target.id, intensity="passive", crawl=True)
    before = _rows(db, target)
    shop = {f.id: f.endpoint for f in before if "jsessionid" in f.endpoint}
    assert shop, [f.endpoint for f in before]

    second = _scan(client, target.id, intensity="passive", crawl=True)
    after = _rows(db, target)
    assert len(after) == len(before) == first["findings_total"]
    assert second["summary"]["counts"]["new"] == 0
    assert second["summary"]["counts"]["no_longer_observed"] == 0
    again = {f.id: f for f in after if "jsessionid" in f.endpoint}
    assert set(again) == set(shop)
    assert all(f.times_seen == 2 for f in again.values())
    # The endpoint shown is the one last observed.
    assert {f.endpoint for f in again.values()}.isdisjoint(shop.values())
    assert "no_longer_observed" not in set(_latest(client, target).values())


def test_a_closing_slash_does_not_file_the_page_again(
    client, make_user, login, make_project, db, site
) -> None:
    target = _target(db, make_project, site.port)
    login(make_user(Role.LEAD))
    page = "<html><body>docs</body></html>"
    # The docs page lacks a header the base page sends, so it has a finding
    # of its own (what it shares with the base page is filed there, once).
    framed = {"X-Frame-Options": "DENY"}
    site.pages["/docs"] = site.pages["/docs/"] = (200, {}, page)
    site.pages["/"] = (200, framed, '<html><body><a href="/docs">d</a></body></html>')
    first = _scan(client, target.id, intensity="passive", crawl=True, checks=["security_headers"])
    site.pages["/"] = (200, framed, '<html><body><a href="/docs/">d</a></body></html>')
    second = _scan(client, target.id, intensity="passive", crawl=True, checks=["security_headers"])
    counts = second["summary"]["counts"]
    assert (counts["new"], counts["no_longer_observed"]) == (0, 0)
    assert second["findings_total"] == first["findings_total"] == len(_rows(db, target))
    docs = [f for f in _rows(db, target) if f.endpoint.startswith("/docs")]
    assert docs and all(f.endpoint == "/docs/" and f.times_seen == 2 for f in docs)


def _nuclei(**over) -> RawFinding:
    fields = {
        "title": "Exposed panel",
        "cwe": "CWE-0",
        "endpoint": "/admin/",
        "param": "exposed-panel:login",
        "engine": ScanEngine.NUCLEI,
        "test_class": "nuclei",
        "cvss_vector": "",
    }
    return _raw(**{**fields, **over})


def test_a_cwe_added_by_an_update_keeps_the_finding_and_its_triage(db, make_target) -> None:
    target = make_target(ready=True)
    _store(target, _nuclei())
    f = _rows(db, target)[0]
    f.status = FindingStatus.FALSE_POSITIVE
    f.triage_note = "Not ours: the vendor's demo page"
    db.commit()
    old_fingerprint = f.fingerprint

    # The template gains a CWE (and a new name) with the next definitions update.
    new, _, hit = _store(target, _nuclei(cwe="CWE-200", title="Exposed admin panel"))
    assert new == [] and hit == [f.id]
    [f] = _rows(db, target)
    assert f.status == FindingStatus.FALSE_POSITIVE and "vendor's demo" in f.triage_note
    assert f.cwe == "CWE-200" and f.fingerprint != old_fingerprint and f.times_seen == 2
    # Keyed as a retest will compute it: from the endpoint and CWE it now has.
    assert f.fingerprint == normalize(_nuclei(cwe="CWE-200"), str(target.id)).fingerprint


def test_identity_is_never_guessed(db, make_target) -> None:
    target = make_target(ready=True)

    def xss(**over):
        fields = {
            "title": "Unescaped reflection of parameter 'q'",
            "cwe": "CWE-79",
            "param": "q",
            "test_class": "input_reflection",
        }
        return _raw(**{**fields, **over})

    _store(target, xss())
    [reflection] = _rows(db, target)
    reflection.status = FindingStatus.FALSE_POSITIVE
    db.commit()

    # Another finding of the same check on the same parameter is another finding.
    sqli = xss(title="Parameter 'q' causes a database error (possible SQL injection)", cwe="CWE-89")
    new, _, _ = _store(target, sqli)
    assert len(new) == 1
    # The same parameter and title from another check is not the same finding.
    new, _, _ = _store(target, xss(test_class="open_redirect", cwe="CWE-601"))
    assert len(new) == 1
    assert db.get(Finding, reflection.id).status == FindingStatus.FALSE_POSITIVE
    assert len(_rows(db, target)) == 3

    # Two stored findings that a result could be: neither is touched, it is new.
    _store(target, _nuclei(endpoint="/panel"), _nuclei(endpoint="/panel/", cwe="CWE-16"))
    twins = [f for f in _rows(db, target) if f.test_class == "nuclei"]
    assert len(twins) == 2
    new, _, _ = _store(target, _nuclei(endpoint="/panel", cwe="CWE-200"))
    assert len(new) == 1
    assert {f.times_seen for f in _rows(db, target) if f.id in {t.id for t in twins}} == {1}


def test_default_port_is_not_a_different_target(client, db, make_user, login, make_project) -> None:
    assert normalize_base_url("http://example.com:80")[0] == "http://example.com"
    assert normalize_base_url("https://example.com:443/app/")[0] == "https://example.com/app"
    assert normalize_base_url("https://example.com:8443")[0] == "https://example.com:8443"
    assert normalize_base_url("http://example.com:443")[0] == "http://example.com:443"

    project = make_project(status=ProjectStatus.ACTIVE)
    login(make_user(Role.ADMIN))
    url = f"/api/projects/{project.id}/targets"
    body = {"type": "web_app", "label": "Site"}
    r = client.post(url, json={**body, "base_url": "http://one.example.test:80"})
    assert r.status_code == 201 and r.json()["base_url"] == "http://one.example.test"
    assert client.post(url, json={**body, "base_url": "http://one.example.test"}).status_code == 409

    # A target saved before the port was dropped is still the same target.
    old = _plain_target(db, project, "two.example.test")
    old.base_url = "https://two.example.test:443"
    db.commit()
    r = client.post(url, json={**body, "base_url": "https://two.example.test"})
    assert r.status_code == 409, r.text
    r = client.post(
        f"/api/projects/{project.id}/targets/bulk",
        json={
            "type": "web_app",
            "lines": ["https://two.example.test", "http://one.example.test:80"],
            "dry_run": True,
        },
    )
    assert r.status_code == 200, r.text
    assert [row["outcome"] for row in r.json()["rows"]] == ["exists", "exists"]


# ── 7. False-positive rules ──────────────────────────────────────────────────


def _two_projects(db, make_project):
    one = make_project(status=ProjectStatus.ACTIVE)
    two = make_project(status=ProjectStatus.ACTIVE)
    a = _plain_target(db, one, "a.example.test")
    a2 = _plain_target(db, one, "a2.example.test")
    b = _plain_target(db, two, "b.example.test")
    return a, a2, b


def _remember(client, finding_id, **body):
    return client.post(
        f"/api/findings/{finding_id}/false-positive-rule",
        json={"reason": "Output is JSON-encoded on this app", **body},
    )


def test_a_rule_reaches_its_target_unless_asked_for_more(
    client, db, make_user, login, make_project
) -> None:
    a, a2, b = _two_projects(db, make_project)
    for t in (a, a2, b):
        _store(t, _raw(), _raw(endpoint="/app"))
    source = next(f for f in _rows(db, a) if f.endpoint == "/")
    login(make_user(Role.LEAD))

    r = _remember(client, source.id)
    assert r.status_code == 201, r.text
    rule = r.json()["rule"]
    assert rule["scope"] == "target" and rule["target_id"] == str(a.id)
    assert rule["target_label"] == "a.example.test" and rule["project_id"] is None
    assert r.json()["also_marked"] == 1  # the same finding at /app on the same target

    def statuses(t):
        return sorted(f.status.value for f in _rows(db, t))

    assert statuses(a) == ["false_positive", "false_positive"]
    assert statuses(a2) == statuses(b) == ["open", "open"]
    # New findings: marked on the rule's target, filed open anywhere else.
    _store(a, _raw(endpoint="/new"))
    _store(a2, _raw(endpoint="/new"))
    assert next(f for f in _rows(db, a) if f.endpoint == "/new").status.value == "false_positive"
    assert next(f for f in _rows(db, a2) if f.endpoint == "/new").status.value == "open"

    # The same kind of finding can have a rule on another target, or a wider one.
    other = next(f for f in _rows(db, a2) if f.endpoint == "/")
    assert _remember(client, source.id).status_code == 409  # this one exists
    r = _remember(client, other.id, scope="project")
    assert r.status_code == 201, r.text
    assert r.json()["rule"]["scope"] == "project"
    assert r.json()["rule"]["project_name"] and r.json()["rule"]["target_id"] is None
    assert statuses(a2) == ["false_positive"] * 3
    assert statuses(b) == ["open", "open"]  # another project

    theirs = next(f for f in _rows(db, b) if f.endpoint == "/")
    r = _remember(client, theirs.id, scope="organization")
    assert r.status_code == 201 and r.json()["rule"]["scope"] == "organization"
    assert statuses(b) == ["false_positive", "false_positive"]
    created = _audit(db, "suppression_rule.create")
    assert [e.details["scope"] for e in created] == ["target", "project", "organization"]
    assert created[0].details["scope_target_id"] == str(a.id)


def test_a_rule_can_be_limited_to_endpoints_under_a_path(
    client, db, make_user, login, make_project
) -> None:
    a, _, _ = _two_projects(db, make_project)
    _store(a, _raw(endpoint="/static/app.js"), _raw(endpoint="/static/x"), _raw(endpoint="/pay"))
    source = next(f for f in _rows(db, a) if f.endpoint == "/static/app.js")
    login(make_user(Role.LEAD))
    assert _remember(client, source.id, endpoint_prefix="/other/").status_code == 422
    r = _remember(client, source.id, endpoint_prefix="/static/")
    assert r.status_code == 201 and r.json()["rule"]["endpoint_prefix"] == "/static/"
    by_endpoint = {f.endpoint: f.status.value for f in _rows(db, a)}
    assert by_endpoint == {
        "/static/app.js": "false_positive",
        "/static/x": "false_positive",
        "/pay": "open",
    }
    _store(a, _raw(endpoint="/static/y"), _raw(endpoint="/checkout"))
    by_endpoint = {f.endpoint: f.status.value for f in _rows(db, a)}
    assert by_endpoint["/static/y"] == "false_positive" and by_endpoint["/checkout"] == "open"


def test_a_rule_does_not_decide_a_high_finding_by_itself(
    client, db, make_user, login, make_project
) -> None:
    a, _, _ = _two_projects(db, make_project)
    _store(a, _raw(), _raw(endpoint="/admin", severity=Severity.HIGH))
    source = next(f for f in _rows(db, a) if f.endpoint == "/")
    login(make_user(Role.LEAD))
    r = _remember(client, source.id)
    # The open High match is left for a person.
    assert r.status_code == 201 and r.json()["also_marked"] == 0
    assert next(f for f in _rows(db, a) if f.endpoint == "/admin").status == FindingStatus.OPEN

    scan = Scan(
        project_id=a.project_id,
        target_id=a.id,
        requested_by=db.scalars(select(User)).first().id,
        status=ScanStatus.RUNNING,
    )
    db.add(scan)
    db.commit()
    report = runner._persist(
        db,
        scan,
        [
            normalize(_raw(endpoint="/low"), str(a.id)),
            normalize(_raw(endpoint="/crit", severity=Severity.CRITICAL), str(a.id)),
        ],
    )
    db.commit()
    assert (report.new, report.suppressed, report.suggested) == (2, 1, 1)
    by_endpoint = {f.endpoint: f for f in _rows(db, a)}
    assert by_endpoint["/low"].status == FindingStatus.FALSE_POSITIVE
    crit = by_endpoint["/crit"]
    assert crit.status == FindingStatus.OPEN and crit.suppressed_by_rule_id is None
    assert "suggests this is a false positive" in crit.triage_note
    assert "critical" in crit.triage_note and r.json()["rule"]["id"][:8] in crit.triage_note
    # The audit entry of the one that was marked is owed to the caller, who
    # writes it after its own last row.
    assert [e["action"] for e in report.audit_events] == ["finding.suppressed_by_rule"]
    assert _audit(db, "finding.suppressed_by_rule") == []


def test_an_expired_rule_gives_back_what_it_marked(
    client, db, make_user, login, make_project
) -> None:
    a, _, _ = _two_projects(db, make_project)
    _store(a, _raw(), _raw(endpoint="/one"), _raw(endpoint="/two"), _raw(endpoint="/three"))
    by_endpoint = {f.endpoint: f for f in _rows(db, a)}
    login(make_user(Role.LEAD))
    today = datetime.now(UTC).date()
    r = _remember(client, by_endpoint["/"].id, expires_on=today.isoformat())
    assert r.status_code == 201 and r.json()["also_marked"] == 3
    rule_id = r.json()["rule"]["id"]
    # A person makes the verdict their own for one of them.
    r = client.patch(
        f"/api/findings/{by_endpoint['/two'].id}", json={"triage_note": "Confirmed: not ours"}
    )
    assert r.status_code == 200 and r.json()["status"] == "false_positive"

    # Through its last day the rule holds.
    assert sweeps.run_once(SM)["suppression_expiry"] == {"released": 0}
    rule = db.get(SuppressionRule, uuid.UUID(rule_id))
    rule.expires_on = today - timedelta(days=1)
    db.commit()
    assert sweeps.run_once(SM)["suppression_expiry"] == {"released": 2}

    after = {f.endpoint: f for f in _rows(db, a)}
    for endpoint in ("/one", "/three"):
        assert after[endpoint].status == FindingStatus.OPEN
        assert after[endpoint].suppressed_by_rule_id is None
        assert "expired on" in after[endpoint].triage_note
    assert after["/two"].status == FindingStatus.FALSE_POSITIVE  # judged by hand since
    assert after["/"].status == FindingStatus.FALSE_POSITIVE  # the person's own decision
    released = _audit(db, "finding.suppression_released")
    assert {e.entity_id for e in released} == {str(after["/one"].id), str(after["/three"].id)}
    assert released[0].details["rule_id"] == rule_id
    assert released[0].details["from"] == "false_positive" and released[0].details["to"] == "open"
    assert sweeps.run_once(SM)["suppression_expiry"] == {"released": 0}  # once
    assert client.get("/api/audit/verify").json()["ok"] is True


def test_a_disabled_rule_keeps_what_it_marked_past_its_date(
    client, db, make_user, login, make_project
) -> None:
    a, _, _ = _two_projects(db, make_project)
    _store(a, _raw(), _raw(endpoint="/one"))
    by_endpoint = {f.endpoint: f for f in _rows(db, a)}
    login(make_user(Role.LEAD))
    rule_id = _remember(client, by_endpoint["/"].id).json()["rule"]["id"]
    rule = db.get(SuppressionRule, uuid.UUID(rule_id))
    rule.enabled = False
    rule.expires_on = datetime.now(UTC).date() - timedelta(days=3)
    db.commit()
    assert sweeps.run_once(SM)["suppression_expiry"] == {"released": 0}
    assert {f.endpoint: f.status.value for f in _rows(db, a)}["/one"] == "false_positive"


def test_a_scan_says_how_many_findings_its_rules_suppressed(
    client, make_user, login, make_project, db, site
) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    first = _target(db, make_project, site.port, project)
    second = _target(db, make_project, site.port, project, host="127.0.0.1")
    login(make_user(Role.ADMIN))
    assert _scan(client, first.id, intensity="passive")["status"] == "completed"
    header = next(f for f in _rows(db, first) if f.param == "x-frame-options")
    cookie = next(f for f in _rows(db, first) if f.test_class == "insecure_cookies")
    for f in (header, cookie):
        assert _remember(client, f.id, scope="project").status_code == 201

    done = _scan(client, second.id, intensity="passive")
    assert done["status"] == "completed"
    assert done["summary"]["counts"]["suppressed_by_rule"] == 2
    assert done["summary"]["counts"]["rule_suggested"] == 0
    store = done["timeline"][-1]
    assert store["key"] == "store" and "2 marked false positive by a rule" in store["detail"]
    marked = [f for f in _rows(db, second) if f.status == FindingStatus.FALSE_POSITIVE]
    assert len(marked) == 2
    # Each is audited, after the scan's own row was written.
    assert {e.entity_id for e in _audit(db, "finding.suppressed_by_rule")} >= {
        str(f.id) for f in marked
    }
    from app.scanning import changes

    db.expire_all()
    assert changes.suppressed_by_rule(db.get(Scan, uuid.UUID(done["id"]))) == 2
    assert client.get("/api/audit/verify").json()["ok"] is True


# ── 8. A scoped path with a placeholder ──────────────────────────────────────


def test_a_scoped_path_with_a_placeholder_is_not_requested(
    make_user, make_project, db, site
) -> None:
    make_user(Role.LEAD)
    target = _target(db, make_project, site.port)
    # The orders page lacks a header the base page sends: a finding of its own.
    site.pages["/"] = (200, {"X-Frame-Options": "DENY"}, "<html><body>home</body></html>")
    site.pages["/orders"] = (200, {}, "<html><body>orders</body></html>")
    scoped = [
        {"function_id": None, "path": "/users/{id}/orders", "method": "GET", "name": "orders"},
        {"function_id": None, "path": "/orders", "method": "GET", "name": "all orders"},
    ]
    row = _approved_scan(db, target, scoped=scoped)
    runner.execute(db, row)
    db.commit()

    assert row.status == ScanStatus.COMPLETED
    # Nothing was asked of the braces…
    assert not [p for p in site.hits if "users" in p or "%7B" in p]
    assert [p for p in site.hits if p == "/orders"]
    # …so nothing was filed under that function, and the coverage says why.
    filed = {f.endpoint for f in _rows(db, target) if f.test_class == "security_headers"}
    # (the base address is not: a Focus scan stays on its functions)
    assert filed == {"/orders"}
    entry = row.engines["security_headers"]
    assert entry["complete"] is True and entry["skipped_paths"] == ["/users/{id}/orders"]
    assert "/users/{id}/orders" in entry["held_back"] and "placeholder" in entry["held_back"]
    stage = next(s for s in row.timeline if s["key"] == "security_headers")
    assert stage["state"] == "done" and "/users/{id}/orders" in stage["detail"]
    # The path was not visited: what was filed there before is not "gone".
    stale = _fake_finding(endpoint="/users/{id}/orders")
    assert could_reobserve(row, stale) is False
    assert could_reobserve(row, _fake_finding(endpoint="/orders")) is True


# ── 9. and 10. What a re-observation writes ──────────────────────────────────


def test_a_scan_that_reopens_a_finding_audits_it(
    client, make_user, login, make_project, db, site
) -> None:
    target = _target(db, make_project, site.port)
    login(make_user(Role.LEAD))
    _scan(client, target.id, intensity="passive", checks=["security_headers"])
    f = next(x for x in _rows(db, target) if x.param == "x-frame-options")
    f.status = FindingStatus.CLOSED
    db.commit()

    again = _scan(client, target.id, intensity="passive", checks=["security_headers"])
    assert again["findings_reopened"] == 1
    db.expire_all()
    assert db.get(Finding, f.id).status == FindingStatus.REOPENED
    [entry] = _audit(db, "finding.reopened")
    assert entry.entity_id == str(f.id) and entry.target_id == target.id
    assert entry.details == {
        "from": "closed",
        "to": "reopened",
        "scan_id": again["id"],
        "reason": "observed again",
    }
    assert client.get("/api/audit/verify").json()["ok"] is True


def test_a_description_that_names_what_was_seen_follows_the_evidence(db, make_target) -> None:
    target = make_target(ready=True)

    def cookies(names: str) -> RawFinding:
        return _raw(
            title="Cookie set without Secure/HttpOnly/SameSite flags",
            description=f"1 cookie(s) ({names}) are set without: HttpOnly.",
            evidence=f"Set-Cookie {names}: missing HttpOnly",
            cwe="CWE-614",
            param="set-cookie",
            test_class="insecure_cookies",
        )

    _store(target, cookies("sid"))
    _store(target, cookies("cart"))
    [f] = _rows(db, target)
    assert "cart" in f.evidence and "(cart)" in f.description and "sid" not in f.description
