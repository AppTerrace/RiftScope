"""Between "approved" and "running", and around a retest.

What a plan was approved on is compared with what the run would read; a
schedule's standing approval with the plan each firing makes; a retest asks
where the finding was seen, says when it could not look, leaves a person's
decision alone and keeps to the target's limits; and the executor's loop, the
schedules and the queue do not stop for one failure or run hours late."""

import http.server
import json
import logging
import threading
import time
import uuid
from dataclasses import fields
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import select, text

from app.config import Settings
from app.db import get_sessionmaker
from app.enums import (
    CatalogFunctionStatus,
    Confidence,
    FindingStatus,
    ScanEngine,
    ScanIntensity,
    ScanProfile,
    ScanStatus,
    Severity,
    SpecFormat,
)
from app.enums import TestClass as TC
from app.models import (
    AuditLog,
    CatalogFunction,
    Finding,
    Scan,
    ScanExecutor,
    ScanLiveProgress,
    ScanRequest,
    ScanSchedule,
    SpecDocument,
    User,
)
from app.rbac import Role
from app.scanning import (
    dispatch,
    monitor,
    plan_basis,
    retest,
    runner,
    schedules,
    target_rate,
)
from app.scanning import stages as stage
from app.scanning.transport import RequestRecord
from app.scanning.wordlists import Wordlists
from tests.stored_diagnostics import stored_diagnostics
from tests.test_scans import _ready_scannable_target

SM = get_sessionmaker()
DONE = ("completed", "failed", "killed", "blocked", "cancelled")


# ── A site whose behaviour a test can change ─────────────────────────────────


class Site:
    def __init__(self) -> None:
        self.port = 0
        self.down: int | None = None  # every request answers with this status
        self.delay = 0.0
        self.item_fixed = False  # /item no longer reflects q
        self.extra: dict[str, tuple[int, str]] = {}
        self.hits: list[tuple[float, str]] = []

    def paths(self, since: int = 0) -> list[str]:
        return [p for _, p in self.hits[since:]]


def _handler(site: Site):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, status: int, body: str, ctype: str = "text/html") -> None:
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_OPTIONS(self):
            self.do_GET()

        def do_GET(self):
            parts = urlsplit(self.path)
            qs = parse_qs(parts.query)
            site.hits.append((time.monotonic(), self.path))
            if site.delay:
                time.sleep(site.delay)
            if site.down is not None:
                self._send(site.down, "<html>maintenance</html>")
            elif parts.path in site.extra:
                status, body = site.extra[parts.path]
                self._send(status, body)
            elif parts.path == "/.env":
                self._send(200, "APP_KEY=base64:Zm9vYmFy\nDB_PASSWORD=s3cr3t\n", "text/plain")
            elif parts.path == "/item":
                # A page that only exists with its own parameter.
                if "id" not in qs:
                    self._send(404, "<html>no such item</html>")
                else:
                    echoed = "" if site.item_fixed else qs.get("q", [""])[0]
                    self._send(200, f"<html><body>item {echoed}</body></html>")
            elif parts.path in ("/", ""):
                self._send(
                    200,
                    f"<html><body>home {qs.get('q', [''])[0]} "
                    '<a href="/item?id=5">item</a></body></html>',
                )
            else:
                self._send(404, "<html>not found</html>")

    return Handler


@pytest.fixture
def site():
    s = Site()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _handler(s))
    s.port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield s
    server.shutdown()


@pytest.fixture
def logs(monkeypatch, caplog):
    """What the scan loggers write. (Alembic's logging setup, run once for the
    test database, switches off every logger that existed before it.)"""
    for name in ("riftscope.retest", "riftscope.dispatch"):
        monkeypatch.setattr(logging.getLogger(name), "disabled", False)
    caplog.set_level(logging.ERROR, logger="riftscope")
    return caplog


@pytest.fixture
def external(monkeypatch):
    """This process is an API in front of a separate worker."""
    monkeypatch.setattr(dispatch, "is_external", lambda: True)


def _plan(client, target, **body) -> dict:
    body.setdefault("rate_per_second", 50)
    r = client.post(f"/api/targets/{target.id}/scans", json=body)
    assert r.status_code == 201, r.text
    return r.json()


def _wait(client, scan_id: str, timeout: float = 30.0) -> dict:
    deadline = time.time() + timeout
    while True:
        s = client.get(f"/api/scans/{scan_id}").json()
        if s["status"] in DONE:
            return s
        assert time.time() < deadline, f"scan stayed {s['status']}"
        time.sleep(0.1)


def _scan(client, target, **body) -> dict:
    plan = _plan(client, target, **body)
    r = client.post(f"/api/scans/{plan['id']}/approve", json={})
    assert r.status_code == 200, r.text
    return _wait(client, plan["id"])


def _settled(client, finding_id, timeout: float = 30.0) -> dict:
    """The finding once its retest is over."""
    deadline = time.time() + timeout
    while True:
        f = client.get(f"/api/findings/{finding_id}").json()
        if f["status"] != "retest":
            return f
        assert time.time() < deadline, "the retest did not end"
        time.sleep(0.1)


def _retest(client, finding_id) -> dict:
    r = client.post(f"/api/findings/{finding_id}/retest", json={})
    assert r.status_code == 200, r.text
    return _settled(client, finding_id)


def _findings(db, target) -> list[Finding]:
    db.expire_all()
    return list(db.scalars(select(Finding).where(Finding.target_id == target.id)))


def _entries(db, action: str, entity_id=None) -> list[dict]:
    db.expire_all()
    q = select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id)
    if entity_id is not None:
        q = q.where(AuditLog.entity_id == str(entity_id))
    return [e.details for e in db.scalars(q)]


def _retest_result(db, finding_id, timeout: float = 10.0) -> dict:
    """The retest's own audit entry (written just before the thread ends)."""
    deadline = time.time() + timeout
    while True:
        found = _entries(db, retest.RESULT_ACTION, finding_id)
        if found:
            return found[-1]
        assert time.time() < deadline, "the retest wrote no audit entry"
        time.sleep(0.1)


def _add_paths(client, n: int = 20) -> None:
    r = client.post(
        "/api/system/scan-wordlists/bulk",
        json={"category": "sensitive_file", "values": [f"/backup/db-{i}.sql" for i in range(n)]},
    )
    assert r.status_code == 200, r.text


def _set_credentials(client, target, value: str = "Bearer LIVE-SESSION-TOKEN") -> None:
    r = client.put(f"/api/targets/{target.id}/auth", json={"kind": "header", "secret": value})
    assert r.status_code == 200, r.text


# ── What was approved, and what runs ─────────────────────────────────────────


def test_every_probe_list_is_read_by_a_check_the_fingerprint_knows() -> None:
    """A list added to Wordlists without a line in LISTS_READ_BY would be left
    out of every fingerprint: changes to it would go unnoticed."""
    mapped = {name for names in plan_basis.LISTS_READ_BY.values() for name in names}
    assert mapped == {f.name for f in fields(Wordlists)}


def test_a_plan_carries_a_fingerprint_and_never_the_secret(
    client, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.ADMIN))
    _set_credentials(client, target, "Bearer TOP-SECRET-VALUE")
    plan = _plan(client, target, intensity="thorough")
    fp = plan["plan"][plan_basis.KEY]
    assert fp["version"] == plan_basis.VERSION
    assert {
        "probe_lists",
        "header_rules",
        "engine_settings",
        "target_settings",
        "credentials",
        "network",
    } <= set(fp)
    assert "templates" not in fp  # no Nuclei in this plan
    assert fp["credentials"]["kind"] == "header" and fp["credentials"]["changed_at"]
    assert "TOP-SECRET" not in json.dumps(plan)
    # The same plan against the same state has the same fingerprint.
    again = _plan(client, target, intensity="thorough")
    assert again["plan"][plan_basis.KEY] == fp


def test_a_plan_is_not_approved_once_the_lists_or_the_credentials_changed(
    client, make_user, login, make_project, db, site
) -> None:
    """Planned: 26 requests, anonymous. Before approval, probe paths and a
    credential were added — and the approval started a scan nobody had seen:
    176 requests, each carrying the credential."""
    target = _ready_scannable_target(db, make_project, site.port)
    login(make_user(Role.ADMIN))
    plan = _plan(client, target, intensity="thorough", checks=["sensitive_files"])
    _add_paths(client)
    _set_credentials(client, target)
    sent_before = len(site.hits)

    r = client.post(f"/api/scans/{plan['id']}/approve", json={})
    assert r.status_code == 409, r.text
    [reason] = r.json()["detail"]["reasons"]
    assert "plan the scan again" in reason
    assert "probe lists" in reason and "credentials" in reason
    row = client.get(f"/api/scans/{plan['id']}").json()
    assert row["status"] == "blocked" and row["blocked_reasons"] == [reason]
    [blocked] = _entries(db, "scan.blocked", plan["id"])
    assert blocked["at"] == "approval" and blocked["changed"] == ["credentials", "probe_lists"]
    time.sleep(0.3)
    assert len(site.hits) == sent_before  # nothing was sent

    # Planned again, the reviewer sees what will run, and it runs.
    again = _plan(client, target, intensity="thorough", checks=["sensitive_files"])
    assert again["plan"]["estimated_requests"] > plan["plan"]["estimated_requests"]
    assert client.post(f"/api/scans/{again['id']}/approve", json={}).status_code == 200
    assert _wait(client, again["id"])["status"] == "completed"


def test_a_queued_scan_does_not_start_once_the_target_settings_changed(
    client, make_user, login, make_target, db, external
) -> None:
    """The same window, for a scan that waits: approved, queued, and the
    target's settings changed before a worker took it."""
    target = make_target(ready=True)
    login(make_user(Role.ADMIN))
    plan = _plan(client, target, intensity="passive")
    r = client.post(f"/api/scans/{plan['id']}/approve", json={})
    assert r.status_code == 200 and r.json()["status"] == "queued"
    r = client.put(f"/api/targets/{target.id}/scan-settings", json={"max_rate_per_second": 2})
    assert r.status_code == 200, r.text

    assert dispatch.ExecutorLoop(SM, "worker-1").poll_once() == []
    row = client.get(f"/api/scans/{plan['id']}").json()
    assert row["status"] == "blocked" and "plan the scan again" in row["blocked_reasons"][0]
    assert "the target's scan settings" in row["blocked_reasons"][0]
    blocked = _entries(db, "scan.blocked", plan["id"])[-1]
    assert blocked["at"] == "start" and blocked["changed"] == ["target_settings"]


def test_a_change_the_plan_does_not_read_blocks_nothing(
    client, make_user, login, make_project, db, site
) -> None:
    """A scan that reads headers is not held up by a new probe path, and a
    plan carries its own rate: Scan configuration may move under it."""
    target = _ready_scannable_target(db, make_project, site.port)
    login(make_user(Role.ADMIN))
    plan = _plan(client, target, intensity="passive", checks=["insecure_cookies"])
    _add_paths(client)
    defaults = client.get("/api/system/scan-settings").json()["defaults"]
    r = client.put("/api/system/scan-settings", json={**defaults, "rate_thorough": 20})
    assert r.status_code == 200, r.text
    assert client.post(f"/api/scans/{plan['id']}/approve", json={}).status_code == 200
    assert _wait(client, plan["id"])["status"] == "completed"


def test_an_edited_header_rule_blocks_a_plan_that_reads_headers(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.ADMIN))
    plan = _plan(client, target, intensity="passive", checks=["security_headers"])
    rules = client.get("/api/system/scan-header-rules").json()["rules"]
    rule = next(r for r in rules if r["header"] == "x-frame-options")
    body = {k: rule[k] for k in ("title", "owasp", "cvss", "description", "cwe")}
    r = client.put(
        "/api/system/scan-header-rules/x-frame-options", json={**body, "severity": "high"}
    )
    assert r.status_code == 200, r.text
    r = client.post(f"/api/scans/{plan['id']}/approve", json={})
    assert r.status_code == 409 and "the header rules" in r.json()["detail"]["reasons"][0]


def test_a_plan_made_without_a_fingerprint_is_approved_and_gets_one(
    client, make_user, login, make_project, db, site
) -> None:
    """Plans made before fingerprints were taken have nothing to compare with:
    they are approved as they always were, and from then on what starts is
    what stood at the approval."""
    target = _ready_scannable_target(db, make_project, site.port)
    login(make_user(Role.ADMIN))
    plan = _plan(client, target, intensity="thorough", checks=["sensitive_files"])
    row = db.get(Scan, uuid.UUID(plan["id"]))
    row.plan = {k: v for k, v in row.plan.items() if k != plan_basis.KEY}
    db.commit()
    _add_paths(client, 3)
    assert client.post(f"/api/scans/{plan['id']}/approve", json={}).status_code == 200
    done = _wait(client, plan["id"])
    assert done["status"] == "completed" and plan_basis.KEY in done["plan"]


def test_a_focus_plan_does_not_run_once_its_functions_are_no_longer_approved(
    client, make_user, login, make_target, db, external
) -> None:
    target = make_target(ready=True)
    admin = make_user(Role.ADMIN)
    login(admin)
    spec = SpecDocument(
        project_id=target.project_id,
        target_id=target.id,
        filename="api.md",
        source_format=SpecFormat.MARKDOWN,
        data=b"# API",
        uploaded_by=admin.id,
    )
    db.add(spec)
    db.flush()
    fn = CatalogFunction(
        spec_document_id=spec.id,
        project_id=target.project_id,
        target_id=target.id,
        name="Orders",
        method="GET",
        path="/orders",
        status=CatalogFunctionStatus.APPROVED,
    )
    db.add(fn)
    db.commit()
    body = {"profile": "focus", "intensity": "passive", "function_ids": [str(fn.id)]}
    at_approval, at_start = _plan(client, target, **body), _plan(client, target, **body)
    assert at_start["plan"]["scoped_endpoints"][0]["path"] == "/orders"
    r = client.post(f"/api/scans/{at_start['id']}/approve", json={})
    assert r.status_code == 200 and r.json()["status"] == "queued"

    fn.status = CatalogFunctionStatus.EXCLUDED  # the approval is withdrawn
    db.commit()

    r = client.post(f"/api/scans/{at_approval['id']}/approve", json={})
    assert r.status_code == 409, r.text
    assert "no longer approved" in r.json()["detail"]["reasons"][0]
    assert dispatch.ExecutorLoop(SM, "worker-1").poll_once() == []
    row = client.get(f"/api/scans/{at_start['id']}").json()
    assert row["status"] == "blocked" and "/orders" in row["blocked_reasons"][0]
    blocked = _entries(db, "scan.blocked", at_start["id"])[-1]
    assert blocked["at"] == "start" and blocked["functions_no_longer_approved"] == ["/orders"]


# ── A schedule's standing approval ───────────────────────────────────────────

NIGHTLY = {"name": "Nightly", "intensity": "thorough", "cadence": "daily", "time_of_day": "02:30"}


def _schedule(client, db, target, **body) -> ScanSchedule:
    r = client.post(f"/api/targets/{target.id}/schedules", json={**NIGHTLY, **body})
    assert r.status_code == 201, r.text
    r = client.post(f"/api/schedules/{r.json()['id']}/approve")
    assert r.status_code == 200, r.text
    db.expire_all()
    return db.get(ScanSchedule, uuid.UUID(r.json()["id"]))


def _fire(db, sched: ScanSchedule) -> schedules.FireResult:
    """Make the schedule due a minute ago and tick."""
    db.expire_all()
    row = db.get(ScanSchedule, sched.id)
    row.next_run_at = datetime.now(UTC) - timedelta(minutes=1)
    db.commit()
    [result] = schedules.tick(SM)
    db.expire_all()
    return result


def _end_run(db, result: schedules.FireResult) -> None:
    """The run a firing queued is over (so the next firing is not held back)."""
    scan = db.get(Scan, result.scan_id)
    scan.status = ScanStatus.CANCELLED
    db.commit()


def test_a_standing_approval_lapses_when_what_the_schedule_runs_changed(
    client, make_user, login, make_target, db
) -> None:
    """Approved: 2,162 requests at 8 a second, anonymous. Then credentials were
    added and Scan configuration raised, and the next firing started under the
    same approval with 33,852 requests at 50 a second, signed in."""
    target = make_target(ready=True)
    admin = make_user(Role.ADMIN)
    login(admin)
    sched = _schedule(client, db, target, options={"crawl": True})
    approved = sched.approved_basis
    assert approved["fingerprint"]["version"] == plan_basis.VERSION
    assert approved["estimated_requests"] > 0

    first = _fire(db, sched)
    assert first.outcome == "started"
    assert db.get(Scan, first.scan_id).plan[plan_basis.KEY] == approved["fingerprint"]
    _end_run(db, first)

    _set_credentials(client, target)
    second = _fire(db, sched)
    assert second.outcome == "skipped" and second.scan_id is None
    assert "approve the schedule again" in second.detail and "credentials" in second.detail
    row = db.get(ScanSchedule, sched.id)
    assert row.approved_by is None and row.approved_at is None and row.approved_basis is None
    assert row.last_result == "skipped" and row.last_detail == second.detail
    skip = _entries(db, "schedule.skip", sched.id)[-1]
    assert skip["approval_cleared"] is True and skip["changed"] == ["credentials"]
    assert client.get(f"/api/schedules/{sched.id}").json()["approval_problem"]

    # Approved again — for what it runs now — it runs.
    assert client.post(f"/api/schedules/{sched.id}/approve").status_code == 200
    third = _fire(db, sched)
    assert third.outcome == "started"
    _end_run(db, third)

    # Scan configuration goes into every plan a schedule makes.
    defaults = client.get("/api/system/scan-settings").json()["defaults"]
    r = client.put(
        "/api/system/scan-settings",
        json={**defaults, "crawl_max_pages": 500, "rate_thorough": 50},
    )
    assert r.status_code == 200, r.text
    fourth = _fire(db, sched)
    assert fourth.outcome == "skipped" and "Scan configuration" in fourth.detail
    assert db.get(ScanSchedule, sched.id).approved_by is None


def test_a_standing_approval_lapses_when_a_run_would_send_twice_as_much(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.ADMIN))
    sched = _schedule(client, db, target)
    now = sched.approved_basis["estimated_requests"]
    # Twice what was approved is still that plan; more is another one.
    same = {"fingerprint": sched.approved_basis["fingerprint"], "estimated_requests": now}
    assert schedules.basis_problem({**same, "estimated_requests": (now + 1) // 2}, same) == ("", {})
    sched.approved_basis = {**same, "estimated_requests": now // 2 - 1}
    db.commit()

    result = _fire(db, sched)
    assert result.outcome == "skipped" and "more than twice" in result.detail
    row = db.get(ScanSchedule, sched.id)
    assert row.approved_by is None and row.approved_basis is None
    skip = _entries(db, "schedule.skip", sched.id)[-1]
    assert skip["approval_cleared"] is True and skip["estimated_requests"] == now


def test_a_schedule_approved_before_this_was_kept_runs_and_starts_keeping_it(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.ADMIN))
    sched = _schedule(client, db, target)
    sched.approved_basis = None
    db.commit()
    assert _fire(db, sched).outcome == "started"
    assert db.get(ScanSchedule, sched.id).approved_basis["fingerprint"]["version"] == 1


def test_editing_a_schedule_drops_what_its_approval_was_given_for(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.ADMIN))
    sched = _schedule(client, db, target)
    r = client.put(f"/api/schedules/{sched.id}", json={**NIGHTLY, "intensity": "passive"})
    assert r.status_code == 200 and r.json()["approved_by"] is None
    db.expire_all()
    assert db.get(ScanSchedule, sched.id).approved_basis is None


# ── Retests ──────────────────────────────────────────────────────────────────


def _reflection_on_item(client, db, target) -> Finding:
    done = _scan(client, target, intensity="active", crawl=True, checks=["input_reflection"])
    assert done["status"] == "completed", done
    return next(f for f in _findings(db, target) if f.endpoint == "/item" and f.param == "q")


def test_a_retest_asks_for_the_page_with_its_own_query(
    client, make_user, login, make_project, db, site
) -> None:
    """XSS seen on /item?id=5. The retest asked for /item?q=…, got the 404 the
    page gives without its id, and closed a finding that was still there."""
    target = _ready_scannable_target(db, make_project, site.port)
    login(make_user(Role.LEAD))
    finding = _reflection_on_item(client, db, target)
    assert retest.observed_url(db, finding, target) == f"http://localhost:{site.port}/item?id=5"

    before = len(site.hits)
    done = _retest(client, finding.id)
    assert done["status"] == "reopened" and done["retest_reproduced"] is True
    asked = site.paths(before)
    # Its own page and its own parameter: not the base URL, not the whole list.
    assert asked and all(p.startswith("/item?id=5&q=") for p in asked), asked
    assert len(asked) <= 2

    # Fixed for real: the same question, and now the answer is "gone".
    site.item_fixed = True
    done = _retest(client, finding.id)
    assert done["status"] == "closed" and done["retest_reproduced"] is False
    result = _retest_result(db, finding.id)
    assert result["verdict"] == "fixed" and result["applied"] is True


def test_a_page_that_cannot_be_read_is_no_verdict(
    client, make_user, login, make_project, db, site
) -> None:
    """With nothing on record to say which query the page needs, the retest
    can only ask for the path. A 404 there says the retest had nothing to look
    at, not that the finding is fixed."""
    target = _ready_scannable_target(db, make_project, site.port)
    login(make_user(Role.LEAD))
    finding = _reflection_on_item(client, db, target)
    db.execute(text("DELETE FROM scan_requests"))  # the scan's log is gone
    db.commit()

    done = _retest(client, finding.id)
    assert done["status"] == "open" and done["retest_reproduced"] is None
    assert done["last_retest_at"]
    assert "[retest " in done["triage_note"] and "HTTP 404" in done["triage_note"]
    result = _retest_result(db, finding.id)
    assert result["verdict"] == "inconclusive" and "could not be read" in result["reason"]
    assert result["applied"] is True and result["status"] == "open"
    # What it sent is on record, though no request log holds a retest's requests.
    assert result["requests"] >= 1 and result["statuses"] == {"404": result["requests"]}


def test_a_target_that_answers_503_to_everything_is_no_verdict(
    client, make_user, login, make_project, db, site
) -> None:
    target = _ready_scannable_target(db, make_project, site.port)
    login(make_user(Role.LEAD))
    _scan(client, target, intensity="thorough", checks=["sensitive_files", "input_reflection"])
    rows = _findings(db, target)
    env = next(f for f in rows if f.endpoint == "/.env")
    reflected = next(f for f in rows if f.test_class == "input_reflection" and f.endpoint == "/")
    site.down = 503
    for finding in (env, reflected):
        done = _retest(client, finding.id)
        assert done["status"] == "open" and done["retest_reproduced"] is None, finding.title
        assert "HTTP 503" in done["triage_note"]


def test_a_file_that_is_gone_is_fixed_and_only_its_own_path_is_asked_for(
    client, make_user, login, make_project, db, site
) -> None:
    """For a file that should not be served, 404 is what a fix looks like. And
    the retest of one path is that path, not the whole probe list again."""
    target = _ready_scannable_target(db, make_project, site.port)
    login(make_user(Role.LEAD))
    _scan(client, target, intensity="thorough", checks=["sensitive_files"])
    env = next(f for f in _findings(db, target) if f.endpoint == "/.env")

    before = len(site.hits)
    done = _retest(client, env.id)
    assert done["status"] == "reopened"
    asked = site.paths(before)
    assert "/.env" in asked and len(asked) <= 2, asked  # the file, and one catch-all probe
    result = _retest_result(db, env.id)
    assert result["requests"] == len(asked) and result["request_budget"] <= retest.MAX_REQUESTS

    site.extra["/.env"] = (404, "gone")
    done = _retest(client, env.id)
    assert done["status"] == "closed" and done["retest_reproduced"] is False
    assert "[retest" not in done["triage_note"]


def test_a_retest_of_a_path_no_longer_in_the_lists_is_no_verdict(
    client, make_user, login, make_project, db, site
) -> None:
    target = _ready_scannable_target(db, make_project, site.port)
    login(make_user(Role.ADMIN))
    _scan(client, target, intensity="thorough", checks=["sensitive_files"])
    env = next(f for f in _findings(db, target) if f.endpoint == "/.env")
    r = client.put(
        "/api/system/scan-wordlists/default",
        json={"category": "sensitive_file", "value": "/.env", "enabled": False},
    )
    assert r.status_code == 200, r.text
    before = len(site.hits)
    done = _retest(client, env.id)
    assert done["status"] == "open" and "no longer in the probe lists" in done["triage_note"]
    assert len(site.hits) == before


def test_a_decision_made_during_the_retest_stands(
    client, make_user, login, make_project, db, site
) -> None:
    """A PATCH to "in progress" during the retest returned 200 — and the
    retest's thread then set "closed" over it."""
    target = _ready_scannable_target(db, make_project, site.port)
    login(make_user(Role.LEAD))
    _scan(client, target, intensity="thorough", checks=["sensitive_files"])
    env = next(f for f in _findings(db, target) if f.endpoint == "/.env")
    site.extra["/.env"] = (404, "gone")
    site.delay = 0.8
    r = client.post(f"/api/findings/{env.id}/retest", json={})
    assert r.status_code == 200 and r.json()["status"] == "retest"
    r = client.patch(
        f"/api/findings/{env.id}",
        json={"status": "in_progress", "triage_note": "not deployed yet"},
    )
    assert r.status_code == 200 and r.json()["status"] == "in_progress"

    result = _retest_result(db, env.id, timeout=20)
    assert result["verdict"] == "fixed" and result["applied"] is False
    assert result["decided_meanwhile"] == "in_progress"
    after = client.get(f"/api/findings/{env.id}").json()
    assert after["status"] == "in_progress" and after["triage_note"] == "not deployed yet"
    assert after["retest_reproduced"] is None and after["last_retest_at"] is None


def test_an_inconclusive_retest_says_why_and_keeps_what_a_person_wrote(
    client, make_user, login, make_project, db, site
) -> None:
    target = _ready_scannable_target(db, make_project, site.port)
    login(make_user(Role.LEAD))
    _scan(client, target, intensity="thorough", checks=["sensitive_files"])
    env = next(f for f in _findings(db, target) if f.endpoint == "/.env")
    r = client.patch(f"/api/findings/{env.id}", json={"triage_note": "ops say it is fixed"})
    assert r.status_code == 200
    row = db.get(type(target), target.id)
    row.base_url = "http://localhost:1"  # nothing listens there
    db.commit()

    done = _retest(client, env.id)
    assert done["status"] == "open" and done["retest_reproduced"] is None
    first, second = done["triage_note"].split("\n")
    assert first == "ops say it is fixed"
    assert second.startswith("[retest ") and "got no response" in second
    assert "got no response" in _retest_result(db, env.id)["reason"]

    # A second inconclusive retest replaces the line; it does not pile up.
    done = _retest(client, env.id)
    assert done["triage_note"].count("[retest ") == 1
    assert done["triage_note"].startswith("ops say it is fixed\n")


def test_a_retest_that_crashes_is_logged_and_says_so(
    client, make_user, login, make_project, db, site, monkeypatch, logs
) -> None:
    target = _ready_scannable_target(db, make_project, site.port)
    login(make_user(Role.LEAD))
    _scan(client, target, intensity="thorough", checks=["sensitive_files"])
    env = next(f for f in _findings(db, target) if f.endpoint == "/.env")

    def broken(tc, client_, url, ctx):
        raise KeyError("a bug in the check")

    monkeypatch.setattr(retest.checks, "iter_check", broken)
    done = _retest(client, env.id)
    assert done["status"] == "open" and "internal error (KeyError" in done["triage_note"]
    crash = next(r for r in logs.records if "retest of finding" in r.getMessage())
    assert crash.exc_info is not None and crash.exc_info[0] is KeyError  # with its traceback
    assert "internal error" in _retest_result(db, env.id)["reason"]


def _finding(db, target, **kw) -> Finding:
    finding = Finding(
        project_id=target.project_id,
        target_id=target.id,
        fingerprint=uuid.uuid4().hex * 2,
        title="A finding",
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        engine=ScanEngine.BASELINE,
        **{"test_class": TC.SECURITY_HEADERS.value, "endpoint": "/", "param": "x", **kw},
    )
    db.add(finding)
    db.commit()
    return finding


def test_a_retest_holds_no_database_connection_while_it_sends(db, make_target, monkeypatch) -> None:
    """Each retest sat idle in a transaction for as long as the target took to
    answer: six retests of a slow target, six pooled connections gone."""
    target = make_target(ready=True)
    finding = _finding(db, target)
    held: list[bool] = []

    def look(tc, client, url, ctx):
        held.append(db.in_transaction())
        client.records.append(RequestRecord(url, "GET", True, 200))
        return iter(())

    monkeypatch.setattr(retest.checks, "iter_check", look)
    assert retest.retest_finding(db, finding, release=True) is False
    assert held == [False]
    # A caller that owns the transaction keeps it.
    assert retest.retest_finding(db, finding) is False
    assert held == [False, True]


def test_a_retest_has_a_request_budget(db, make_project, make_user, site, monkeypatch) -> None:
    """71 requests for three findings, with nothing to stop a retest running a
    whole probe list. A retest that reaches its budget gives no verdict — and
    asks for one parameter, or one path, however long the list is."""
    make_user(Role.LEAD)
    target = _ready_scannable_target(db, make_project, site.port)
    lists = Wordlists()
    one = _finding(db, target, test_class=TC.INPUT_REFLECTION.value, param="crawled_name")
    narrowed = retest._narrowed(TC.INPUT_REFLECTION, one, lists)
    assert narrowed.reflection_params == ("crawled_name",)  # not in the lists; asked all the same
    assert retest._budget(TC.INPUT_REFLECTION, narrowed, 1) < retest._budget(
        TC.INPUT_REFLECTION, lists, 2
    )
    env = _finding(db, target, test_class=TC.SENSITIVE_FILES.value, endpoint="/.env", param="")
    assert retest._narrowed(TC.SENSITIVE_FILES, env, lists).sensitive_files == (
        next(e for e in lists.sensitive_files if e[0] == "/.env"),
    )
    long_list = Wordlists(dirs=tuple(f"/dir-{i}/" for i in range(500)))
    assert retest._budget(TC.DIRECTORY_LISTING, long_list, 1) == retest.MAX_REQUESTS  # capped

    # The CORS check asks five times; with room for one, it is cut off.
    cors = _finding(db, target, test_class=TC.CORS_MISCONFIG.value)
    monkeypatch.setattr(retest, "MAX_REQUESTS", 1)
    sent = retest.Sent()
    before = len(site.hits)
    with pytest.raises(retest.RetestInconclusive, match="budget of 1 requests"):
        retest.retest_finding(db, cors, sent=sent)
    assert len(site.hits) - before == 1 and sent.requests == 1 and sent.budget == 1


def test_retests_of_one_target_share_its_rate() -> None:
    """Three retests at once sent 6 requests a second against a ceiling of 2:
    each had the ceiling to itself."""
    clock = {"now": 100.0}
    waited: list[float] = []

    def sleep(seconds: float) -> None:
        waited.append(seconds)
        clock["now"] += seconds

    target, other = uuid.uuid4(), uuid.uuid4()
    a, b, c = (target_rate.limiter(target, 2.0) for _ in range(3))
    for limiter in (a, b, c):
        limiter._now, limiter._pause = (lambda: clock["now"]), sleep
    assert a.acquire("host") == 0.0
    assert b.acquire("host") == pytest.approx(0.5)  # half a second after a's request
    assert c.acquire("host") == pytest.approx(0.5)  # and half a second after b's
    assert clock["now"] == pytest.approx(101.0)
    # A slower sender waits its own interval from whoever sent last.
    slow = target_rate.limiter(target, 1.0)
    slow._now, slow._pause = (lambda: clock["now"]), sleep
    assert slow.acquire("host") == pytest.approx(1.0)
    # Another target has a clock of its own.
    elsewhere = target_rate.limiter(other, 2.0)
    elsewhere._now, elsewhere._pause = (lambda: clock["now"]), sleep
    assert elsewhere.acquire("host") == 0.0
    # A wait gives way to a halt.
    assert a.acquire("host", interrupt=lambda: True) > 0 and len(waited) == 3


def test_parallel_retests_keep_to_the_targets_ceiling(
    client, make_user, login, make_project, db, site
) -> None:
    target = _ready_scannable_target(db, make_project, site.port)
    login(make_user(Role.ADMIN))
    _scan(client, target, intensity="thorough", checks=["sensitive_files", "input_reflection"])
    rows = _findings(db, target)
    picks = [
        next(f for f in rows if f.endpoint == "/.env"),
        next(f for f in rows if f.test_class == "input_reflection" and f.endpoint == "/"),
    ]
    r = client.put(f"/api/targets/{target.id}/scan-settings", json={"max_rate_per_second": 4})
    assert r.status_code == 200, r.text
    before = len(site.hits)
    for _ in range(2):  # each finding twice over, all at once
        for finding in picks:
            assert client.post(f"/api/findings/{finding.id}/retest", json={}).status_code == 200
        for finding in picks:
            _settled(client, finding.id)
    times = [t for t, _ in site.hits[before:]]
    assert len(times) >= 4
    gaps = [b - a for a, b in zip(times, times[1:], strict=False)]
    # A quarter of a second apart, whoever sent them: measured where they
    # arrive, so with some slack for each request's own way there.
    assert min(gaps) > 0.1, gaps
    assert times[-1] - times[0] > 0.25 * (len(times) - 1) * 0.85, gaps


def test_a_retest_does_not_run_beside_a_scan_of_its_target(
    client, make_user, login, make_project, db, site
) -> None:
    target = _ready_scannable_target(db, make_project, site.port)
    lead = make_user(Role.LEAD)
    login(lead)
    _scan(client, target, intensity="thorough", checks=["sensitive_files"])
    env = next(f for f in _findings(db, target) if f.endpoint == "/.env")
    running = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=lead.id,
        status=ScanStatus.RUNNING,
        profile=ScanProfile.FULL,
        intensity=ScanIntensity.PASSIVE,
        claimed_by="worker-elsewhere",
    )
    db.add(running)
    db.commit()
    before = len(site.hits)
    # Refused at once: the finding does not go to "retest" and back.
    refused = client.post(f"/api/findings/{env.id}/retest")
    assert refused.status_code == 409, refused.text
    assert "a scan is running on this target" in refused.text.lower()
    db.expire_all()
    assert db.get(Finding, env.id).status == FindingStatus.OPEN
    assert len(site.hits) == before
    running.status = ScanStatus.CANCELLED
    db.commit()

    # And the other way round: a scan approved while a retest is out waits.
    retest._IN_FLIGHT[target.id] += 1
    try:
        plan = _plan(client, target, intensity="passive", checks=["insecure_cookies"])
        r = client.post(f"/api/scans/{plan['id']}/approve", json={})
        assert r.status_code == 200 and r.json()["status"] == "queued"
        queued = _entries(db, "scan.queued", plan["id"])[-1]
        assert queued["reason"] == "a retest is running on this target"
    finally:
        del retest._IN_FLIGHT[target.id]
    dispatch.kick(SM)
    assert _wait(client, plan["id"])["status"] == "completed"


def test_a_retest_is_not_started_when_the_gate_has_closed(db, make_target, monkeypatch) -> None:
    target = make_target(ready=True)
    finding = _finding(db, target)
    asked: list[str] = []
    monkeypatch.setattr(
        retest.checks, "iter_check", lambda tc, c, url, ctx: asked.append(url) or iter(())
    )
    target.project.window_end = datetime.now(UTC) - timedelta(minutes=1)
    target.project.window_start = datetime.now(UTC) - timedelta(days=1)
    db.commit()
    with pytest.raises(retest.RetestInconclusive, match="not started: the gate refused"):
        retest.retest_finding(db, finding)
    assert asked == []


# ── The executor's loop ──────────────────────────────────────────────────────


def _quiet_loop(monkeypatch, **kw) -> dispatch.ExecutorLoop:
    loop = dispatch.ExecutorLoop(SM, "worker-x", poll_seconds=0.05, tick_seconds=3600, **kw)
    monkeypatch.setattr(loop, "tick_schedules", lambda: [])
    monkeypatch.setattr(loop, "tick_updates", lambda: None)
    monkeypatch.setattr(loop, "poll_apk_jobs", lambda: [])
    return loop


def test_a_failing_dispatch_in_the_watch_does_not_end_the_loop(monkeypatch) -> None:
    """One exception there ended the loop's thread and disarmed the dead-man's
    switch: no heartbeat, no kill switch, no queue — and nothing said so."""
    calls = {"n": 0}

    def boom(sm, owner):
        calls["n"] += 1
        raise RuntimeError("the database went away")

    monkeypatch.setattr(dispatch, "dispatch", boom)
    monkeypatch.setattr(dispatch, "reap", lambda sm: [uuid.uuid4()])
    loop = _quiet_loop(monkeypatch)
    assert loop.watch()  # the pass itself reports what it closed, and does not raise
    thread = loop.start()
    try:
        time.sleep(0.6)
        assert thread.is_alive() and calls["n"] > 3
        assert runner._SIGNAL_WATCH["grace"] > 0
        assert loop.restarts == 0  # it never broke: each step is its own
    finally:
        loop.stop(wait=5)
    assert not thread.is_alive() and runner._SIGNAL_WATCH["grace"] == 0.0


def test_an_embedded_loop_that_breaks_is_started_again_with_the_switch_armed(
    monkeypatch, logs
) -> None:
    loop = _quiet_loop(monkeypatch)
    polls = {"n": 0}
    monkeypatch.setattr(loop, "poll_once", lambda: polls.__setitem__("n", polls["n"] + 1))
    real_step = loop._step
    broke = {"n": 0}

    def step(what, fn):
        if broke["n"] < 2 and polls["n"] >= 1:
            broke["n"] += 1
            raise RuntimeError("the loop itself broke")
        real_step(what, fn)

    monkeypatch.setattr(loop, "_step", step)
    monkeypatch.setattr(dispatch, "RESTART_PAUSE_SECONDS", 0.05)
    thread = loop.start()
    try:
        deadline = time.time() + 5
        while (loop.restarts < 2 or polls["n"] < 4) and time.time() < deadline:
            time.sleep(0.02)
        assert thread.is_alive() and loop.restarts == 2 and polls["n"] >= 4
        # Armed throughout: a loop that keeps breaking must not keep its
        # scans alive by being restarted.
        assert runner._SIGNAL_WATCH["grace"] > 0
    finally:
        loop.stop(wait=5)
    said = [r for r in logs.records if "starting it again" in r.getMessage()]
    assert len(said) == 2 and all(r.levelno == logging.CRITICAL and r.exc_info for r in said)


def test_a_worker_whose_loop_breaks_drains_and_exits_with_an_error(monkeypatch) -> None:
    from app import worker

    events: list[str] = []
    looked = threading.Event()

    class BrokenLoop:
        poll_seconds, tick_seconds = 2.0, 30.0

        def __init__(self, sm, owner) -> None:
            pass

        def stop(self) -> None:
            events.append("stop")

        def look_around(self) -> None:
            # Beside the loop, for the system check: no part of its order.
            looked.set()

        def run_forever(self) -> None:
            events.append("run")
            raise RuntimeError("the loop itself broke")

        def shutdown(self) -> bool:
            events.append("drain")
            return True

    monkeypatch.setattr(worker.dispatch, "ExecutorLoop", BrokenLoop)
    monkeypatch.setattr(worker, "startup", lambda owner: 0)
    monkeypatch.setattr(worker.signal, "signal", lambda *a: None)
    monkeypatch.setattr(worker.logging, "basicConfig", lambda **kw: None)
    with pytest.raises(SystemExit) as exit_:
        worker.main()
    assert exit_.value.code == 1 and events == ["run", "drain"]
    # The worker looked at its host beside the loop, whatever became of the loop.
    assert looked.wait(5)


def test_settings_under_which_a_scan_outlives_its_row_are_refused(monkeypatch) -> None:
    ok = Settings()
    assert ok.scan_executor_problem is None and ok.scan_signal_grace_effective == 60.0
    # Embedded, the switch may be off; with a worker of its own it may not.
    assert Settings(scan_signal_grace_seconds=0).scan_executor_problem is None
    off = Settings(scan_signal_grace_seconds=0, scan_worker="external")
    assert "RS_SCAN_SIGNAL_GRACE_SECONDS is 0" in (off.scan_executor_problem or "")
    # The scan must end itself before its executor is taken for lost.
    late = Settings(scan_signal_grace_seconds=180, scan_executor_timeout_seconds=180)
    assert "must be smaller than RS_SCAN_EXECUTOR_TIMEOUT_SECONDS" in late.scan_executor_problem
    # A slow poll stretches the grace to five polls.
    slow = Settings(scan_poll_seconds=40, scan_executor_timeout_seconds=180)
    assert slow.scan_signal_grace_effective == 200.0
    assert "RS_SCAN_POLL_SECONDS" in (slow.scan_executor_problem or "")

    from app import worker

    monkeypatch.setattr(dispatch, "get_settings", lambda: late)
    with pytest.raises(RuntimeError, match="RS_SCAN_EXECUTOR_TIMEOUT_SECONDS"):
        dispatch.ExecutorLoop(SM, dispatch.EMBEDDED_OWNER).start()
    monkeypatch.setattr(worker, "get_settings", lambda: late)
    with pytest.raises(SystemExit, match="RS_SCAN_EXECUTOR_TIMEOUT_SECONDS"):
        worker.main()


def _heartbeat(db, owner: str, *, hostname: str, pid: int, poll: float = 0.1) -> None:
    monitor.beat(
        db, owner, kind=monitor.WORKER, started_at=datetime.now(UTC), poll_seconds=poll, running=0
    )
    db.execute(
        text("UPDATE scan_executors SET hostname = :h, pid = :p WHERE owner = :o"),
        {"h": hostname, "p": pid, "o": owner},
    )
    db.commit()


def test_a_second_worker_under_the_same_id_does_not_start(db, monkeypatch) -> None:
    """Two workers with the default id closed out each other's running scans
    as "interrupted" every time one of them started."""
    from app import worker

    assert worker.other_worker_problem("worker") is None  # nobody has the name

    # Somebody reported a moment ago and keeps reporting: it is alive.
    _heartbeat(db, "worker", hostname="other-host", pid=7)
    stop = threading.Event()

    def keep_reporting() -> None:
        with SM() as s:
            while not stop.wait(0.05):
                s.execute(text("UPDATE scan_executors SET last_seen_at = clock_timestamp()"))
                s.commit()

    reporter = threading.Thread(target=keep_reporting, daemon=True)
    reporter.start()
    try:
        problem = worker.other_worker_problem("worker")
    finally:
        stop.set()
        reporter.join(5)
    assert problem and "other-host" in problem and "RS_SCAN_WORKER_ID" in problem
    monkeypatch.setattr(worker, "startup", lambda owner: pytest.fail("startup ran"))
    monkeypatch.setattr(worker, "other_worker_problem", lambda owner: problem)
    with pytest.raises(SystemExit, match="Another scan worker"):
        worker.main()
    monkeypatch.undo()

    # Reported a moment ago and then nothing: this worker's own previous
    # life, killed. It starts (after a few of that worker's polls).
    _heartbeat(db, "worker", hostname="other-host", pid=7)
    assert worker.other_worker_problem("worker") is None
    # One that said goodbye, and this very process, are not somebody else.
    db.execute(text("UPDATE scan_executors SET stopped = true"))
    db.commit()
    assert monitor.held_by_another(db, "worker", 180.0) is None
    monitor.beat(
        db, "worker", kind=monitor.WORKER, started_at=datetime.now(UTC), poll_seconds=2, running=0
    )
    db.commit()
    assert monitor.held_by_another(db, "worker", 180.0) is None
    assert db.get(ScanExecutor, "worker") is not None


# ── Schedules that fail, and runs that are late ──────────────────────────────


def _standing(db, target, user, name: str, *, due: datetime, **kw) -> ScanSchedule:
    sched = ScanSchedule(
        project_id=target.project_id,
        target_id=target.id,
        name=name,
        profile=ScanProfile.FULL,
        intensity=ScanIntensity.PASSIVE,
        enabled=True,
        next_run_at=due,
        created_by=user.id,
        changed_by=user.id,
        approved_by=user.id,
        approved_at=datetime.now(UTC),
        **{"cadence": "daily", "time_of_day": due.strftime("%H:%M"), **kw},
    )
    db.add(sched)
    db.commit()
    return sched


def test_one_failing_schedule_does_not_starve_the_others(
    db, make_user, make_target, make_project, monkeypatch
) -> None:
    """A firing that raised rolled back its own "next run": the same row was
    picked first on every tick, and no other schedule ever fired."""
    from app.enums import ProjectStatus

    user = make_user(Role.LEAD)
    broken = make_target(ready=True)
    healthy = make_target(ready=True, project=make_project(status=ProjectStatus.ACTIVE))
    now = datetime.now(UTC)
    a = _standing(db, broken, user, "A", due=now - timedelta(minutes=10))
    b = _standing(db, healthy, user, "B", due=now - timedelta(minutes=5))
    was_due = a.next_run_at
    real = schedules.build_plan

    def flaky(profile, intensity, target, *args, **kw):
        if target.id == broken.id:
            raise RuntimeError("this one cannot be planned")
        return real(profile, intensity, target, *args, **kw)

    monkeypatch.setattr(schedules, "build_plan", flaky)
    first, second = schedules.tick(SM, now=now)
    assert (first.schedule_id, first.outcome) == (a.id, "error")
    assert (second.schedule_id, second.outcome) == (b.id, "started")
    db.expire_all()
    assert db.get(ScanSchedule, a.id).next_run_at > was_due  # moved on all the same
    assert db.get(ScanSchedule, a.id).last_result == "skipped"
    assert db.get(ScanSchedule, a.id).last_detail.startswith("Error: this run could not be")
    assert "cannot be planned" in _entries(db, "schedule.error", a.id)[-1]["reason"]
    assert schedules.tick(SM, now=now) == []  # neither is due again


def test_a_schedule_naming_a_check_that_is_gone_is_skipped_not_a_crash(
    db, make_user, make_target
) -> None:
    user = make_user(Role.LEAD)
    target = make_target(ready=True)
    now = datetime.now(UTC)
    sched = _standing(db, target, user, "Old", due=now - timedelta(minutes=1), checks=["old_check"])
    [result] = schedules.tick(SM, now=now)
    assert result.outcome == "skipped" and "old_check" in result.detail
    assert "no longer exists" in result.detail
    db.expire_all()
    assert db.get(ScanSchedule, sched.id).next_run_at > now


def test_a_run_found_hours_late_is_missed_not_started(db, make_user, make_target) -> None:
    """ "Daily at 22:00" fired at 09:43, when the executor came back."""
    user = make_user(Role.LEAD)
    target = make_target(ready=True)
    now = datetime.now(UTC)
    due = (now - timedelta(hours=11)).replace(second=0, microsecond=0)
    sched = _standing(db, target, user, "Nightly", due=due)

    [result] = schedules.tick(SM, now=now)
    assert result.outcome == "missed" and result.scan_id is None
    db.expire_all()
    row = db.get(ScanSchedule, sched.id)
    assert row.next_run_at == due + timedelta(days=1)  # its next time, as planned
    assert row.last_result == "skipped" and row.last_detail.startswith("Missed: the run due")
    assert row.approved_by == user.id  # a missed run is nobody's decision
    assert db.scalar(select(Scan.id).where(Scan.schedule_id == sched.id)) is None
    missed = _entries(db, "schedule.missed", sched.id)[-1]
    assert missed["due_at"] == due.isoformat() and missed["late_seconds"] >= 11 * 3600 - 60

    # An hour late is late, not missed.
    soon = _standing(db, target, user, "Hourly", due=now - timedelta(hours=1))
    [result] = schedules.tick(SM, now=now)
    assert (result.schedule_id, result.outcome) == (soon.id, "started")


def test_lateness_is_counted_from_the_latest_run_time(db, make_user, make_target) -> None:
    """An hourly schedule found three and a half hours late missed three runs
    and is half an hour late for the fourth: that one starts."""
    user = make_user(Role.LEAD)
    target = make_target(ready=True)
    now = datetime.now(UTC)
    hourly = {"cadence": "interval", "interval_hours": 1, "time_of_day": None}
    sched = _standing(
        db, target, user, "Hourly", due=now - timedelta(hours=3, minutes=30), **hourly
    )
    assert schedules.latest_slot(sched, sched.next_run_at, now) == now - timedelta(minutes=30)
    assert schedules.misfire_grace(sched) == timedelta(hours=1)  # its own interval, not six hours
    [result] = schedules.tick(SM, now=now)
    assert result.outcome == "started"

    weekly = ScanSchedule(cadence="weekly", time_of_day="02:00", weekdays=[0, 3])
    monday = datetime(2026, 1, 5, 2, 0, tzinfo=UTC)
    friday = datetime(2026, 1, 9, 10, 0, tzinfo=UTC)
    assert schedules.latest_slot(weekly, monday, friday) == datetime(2026, 1, 8, 2, 0, tzinfo=UTC)
    assert schedules.misfire_grace(weekly) == timedelta(hours=6)


def test_an_approval_does_not_wait_in_the_queue_for_ever(
    client, make_user, login, make_target, db, external
) -> None:
    """An approved scan started whenever a worker next appeared — a day or a
    week after somebody had agreed to it."""
    target = make_target(ready=True)
    login(make_user(Role.LEAD))
    old, fresh = _plan(client, target, intensity="passive"), _plan(client, target)
    for plan in (old, fresh):
        r = client.post(f"/api/scans/{plan['id']}/approve", json={})
        assert r.status_code == 200 and r.json()["status"] == "queued"
    row = db.get(Scan, uuid.UUID(old["id"]))
    row.approved_at = datetime.now(UTC) - timedelta(hours=25)
    db.commit()
    assert dispatch.approval_max_age() == timedelta(hours=24)

    with SM() as s:
        started = dispatch._claim(s, "worker-1")
    for scan_id in started:  # nothing runs them here
        runner._ACTIVE.discard(scan_id)
    assert [str(i) for i in started] == [fresh["id"]]
    after = client.get(f"/api/scans/{old['id']}").json()
    assert after["status"] == "blocked" and after["started_at"] is None
    assert after["blocked_reasons"][0].startswith("Approved too long ago")
    blocked = _entries(db, "scan.blocked", old["id"])[-1]
    assert blocked["approval_expired"] is True and blocked["waited_seconds"] >= 25 * 3600
    with SM() as s:  # close the other one out
        s.get(Scan, uuid.UUID(fresh["id"])).status = ScanStatus.CANCELLED
        s.commit()


# ── Clocks, and a run that ends outside the runner ───────────────────────────


def test_stored_progress_is_judged_on_the_databases_clock(db, make_target, monkeypatch) -> None:
    """The worker stamped the row with its clock and the API compared it with
    its own: an hour's difference made every scan "not reporting", or stalled."""
    target = make_target(ready=True)
    user = db.scalar(select(User))
    scan = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=user.id,
        status=ScanStatus.RUNNING,
        profile=ScanProfile.FULL,
        intensity=ScanIntensity.PASSIVE,
        claimed_by="worker-1",
        started_at=datetime.now(UTC),
    )
    db.add(scan)
    db.commit()

    class WorkerClock(datetime):
        @classmethod
        def now(cls, tz=None):  # this host's clock is an hour behind
            return datetime.now(tz) - timedelta(hours=1)

    monkeypatch.setattr(runner, "datetime", WorkerClock)
    runner._ACTIVE.add(scan.id)
    try:
        runner._show(scan.id, {"phase": "checks", "check": "security_headers"})
        runner.publish_progress(db)
        db.commit()
    finally:
        runner._ACTIVE.discard(scan.id)
        runner._PROGRESS.pop(scan.id, None)
    monkeypatch.undo()

    live = runner.stored_progress(db, scan.id)
    assert live is not None and live["phase"] == "checks"
    assert 0 <= live["idle_seconds"] < 5
    view = monitor._running_view(db, scan, datetime.now(UTC), {})
    assert view["reporting"] is True and view["stalled"] is False
    assert view["silent_seconds"] < 5

    # A row nobody refreshed is stale by the same clock.
    db.execute(text("UPDATE scan_live_progress SET updated_at = now() - interval '5 minutes'"))
    db.commit()
    assert runner.stored_progress(db, scan.id) is None
    assert db.get(ScanLiveProgress, scan.id) is not None


def test_a_run_that_ends_outside_the_runner_keeps_its_requests_and_stages(
    client, make_user, login, make_project, db, site, monkeypatch
) -> None:
    """The scan had sent its requests and gone through its stages; it broke
    while being closed, and read: failed, 0 requests, no stages."""
    target = _ready_scannable_target(db, make_project, site.port)
    login(make_user(Role.LEAD))
    real = runner.execute

    def breaks_at_the_end(db_, scan, write, **kw):
        real(db_, scan, write, **kw)
        raise RuntimeError("could not be closed")

    monkeypatch.setattr(runner, "execute", breaks_at_the_end)
    plan = _plan(client, target, intensity="passive", checks=["insecure_cookies", "http_methods"])
    assert client.post(f"/api/scans/{plan['id']}/approve", json={}).status_code == 200
    done = _wait(client, plan["id"])
    assert (
        done["status"] == "failed"
        and stored_diagnostics(db, done).error == "The scan stopped on an internal error"
    )
    logged = db.scalar(
        select(ScanRequest.seq)
        .where(ScanRequest.scan_id == uuid.UUID(plan["id"]))
        .order_by(ScanRequest.seq.desc())
    )
    assert logged and done["requests_made"] == logged
    keys = [s["key"] for s in done["timeline"]]
    assert keys[:2] == ["insecure_cookies", "http_methods"]
    assert all(
        s["state"] != stage.RUNNING and s["state"] != stage.PENDING for s in done["timeline"]
    )


def test_failing_a_run_counts_what_was_refused_and_closes_the_stage_at_work(
    db, make_target
) -> None:
    target = make_target(ready=True)
    user = db.scalar(select(User))
    scan = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=user.id,
        status=ScanStatus.RUNNING,
        profile=ScanProfile.FULL,
        intensity=ScanIntensity.PASSIVE,
    )
    db.add(scan)
    db.flush()
    for seq, allowed in enumerate((True, True, False), start=1):
        db.add(
            ScanRequest(
                scan_id=scan.id,
                seq=seq,
                check="security_headers",
                method="GET",
                url="https://api.example.test/",
                allowed=allowed,
                status=200 if allowed else None,
            )
        )
    db.commit()
    stages = stage.RunStages([("security_headers", stage.CHECK), ("store", stage.STORE)])
    stages.begin("security_headers")

    dispatch._fail(scan.id, SM, "The scan stopped on an internal error", stages=stages)
    db.refresh(scan)
    assert scan.status == ScanStatus.FAILED
    assert (scan.requests_made, scan.requests_blocked) == (3, 1)
    assert [(s["key"], s["state"]) for s in scan.timeline] == [
        ("security_headers", stage.FAILED),
        ("store", stage.SKIPPED),
    ]
    assert scan.partial_reason == "the run ended on an internal error"
