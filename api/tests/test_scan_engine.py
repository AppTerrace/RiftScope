"""Engine behaviour and Scan configuration: the shared page fetch, per-cookie
flags, CORS reflection, connection pinning, the request budget, partial runs,
regressions, engine settings, the approval policy, and config export/import."""

import http.server
import threading
import time
from datetime import UTC, datetime, timedelta

import pytest

from app.enums import (
    FindingStatus,
    ScanIntensity,
    ScanProfile,
    ScanStatus,
    Severity,
    TestClass,
)
from app.rbac import Role
from app.scanning import checks, killswitch, wordlists
from app.scanning import settings as scan_settings
from app.scanning.planner import build_plan, estimate_requests
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import (
    RequestBudgetExhausted,
    ScopedHttpClient,
    pinned_send,
)

from .test_scans import _ready_scannable_target

NOW = datetime(2026, 6, 1, tzinfo=UTC)


def _ctx(host: str = "app.example.test", **kw) -> EgressContext:
    return EgressContext(
        allowed_hosts=frozenset({host}),
        window_start=NOW - timedelta(days=1),
        window_end=NOW + timedelta(days=1),
        **kw,
    )


def _client(sender, **kw) -> ScopedHttpClient:
    return ScopedHttpClient(
        _ctx(),
        rate_limiter=RateLimiter(1000, sleep=lambda s: None),
        resolver=lambda h: ["93.184.216.34"],
        sender=sender,
        now=lambda: NOW,
        **kw,
    )


def _scan(client, target_id, timeout=30.0, **body):
    """Plan -> approve -> poll until terminal. Fast by default (50 req/s)."""
    body.setdefault("rate_per_second", 50)
    r = client.post(f"/api/targets/{target_id}/scans", json=body)
    assert r.status_code == 201, r.text
    scan = r.json()
    r = client.post(f"/api/scans/{scan['id']}/approve", json={})
    assert r.status_code == 200, r.text
    deadline = time.time() + timeout
    while time.time() < deadline:
        s = client.get(f"/api/scans/{scan['id']}").json()
        if s["status"] in ("completed", "failed", "killed", "blocked"):
            return s
        time.sleep(0.1)
    raise AssertionError(f"scan did not finish: {s['status']}")


# ── Checks ───────────────────────────────────────────────────────────────────


def test_header_reading_checks_share_one_fetch() -> None:
    calls: list[tuple[str, dict]] = []

    def sender(method, url, timeout, headers=None, body=None):
        calls.append((url, headers or {}))
        return 200, {"Server": "nginx/1.3.9", "Set-Cookie": "sid=1"}, "<html></html>"

    client = _client(sender)
    ctx = checks.CheckContext()
    for tc in (
        TestClass.SECURITY_HEADERS,
        TestClass.BANNER_DISCLOSURE,
        TestClass.INSECURE_COOKIES,
        TestClass.CORS_MISCONFIG,
    ):
        checks.run_check(tc, client, "http://app.example.test/", ctx)
    # One plain GET shared by the three header-reading checks; the CORS check
    # sends its own probes: a foreign Origin, a null one, then — both refused —
    # the two look-alikes of the site's own name (an http:// site has no
    # cleartext twin to ask about).
    assert "Origin" not in calls[0][1]
    assert [c[1].get("Origin") for c in calls[1:]] == [
        "https://riftscope-oob.example",
        "null",
        "https://app.example.test.riftscope-oob.example",
        "https://riftscope-oobexample.test",
    ]


def test_page_cache_is_not_shared_between_runs() -> None:
    n = 0

    def sender(method, url, timeout, headers=None, body=None):
        nonlocal n
        n += 1
        return 200, {}, ""

    client = _client(sender)
    checks.run_check(TestClass.SECURITY_HEADERS, client, "http://app.example.test/")
    checks.run_check(TestClass.SECURITY_HEADERS, client, "http://app.example.test/")
    assert n == 2  # no context given => a fresh one each time (a retest must re-fetch)


def test_verbose_error_signatures_are_specific_and_editable() -> None:
    # A stock nginx 404 names the server; that is a banner, not a stack trace.
    page = "<html><center>nginx/1.24.0</center> Warning: cookies are required</html>"

    def site(m, u, t, h=None, b=None):
        # (The site's own page does not say it: what the home page says too is
        # not an error message — see test_review_checks.)
        return (200, {}, "<html>home</html>") if u.endswith(".test/") else (404, {}, page)

    client = _client(site)
    assert checks.run_check(TestClass.VERBOSE_ERRORS, client, "http://app.example.test/") == []

    custom = checks.CheckContext(
        wordlists=wordlists.Wordlists(error_signatures=("cookies are required",))
    )
    found = checks.run_check(TestClass.VERBOSE_ERRORS, client, "http://app.example.test/", custom)
    assert len(found) == 1


@pytest.mark.parametrize(
    "page",
    [
        "<title>Error: SQLITE_ERROR: near &quot;)&quot;: syntax error</title>",
        "<pre>at Layer.handle [as handle_request] "
        "(/app/node_modules/express/lib/router/layer.js:95:5)</pre>",
        "TypeError: x is not a function\n    at node:internal/process/task_queues:95:5",
        "goroutine 1 [running]:\nmain.main()",
        "ActiveRecord::RecordNotFound in UsersController#show",
        "PG::SyntaxError: ERROR:  syntax error at or near",
    ],
)
def test_error_pages_of_other_stacks_are_recognised(page) -> None:
    """The signatures knew PHP, Java, .NET and Python: an Express application's
    stack, or a SQLite error passed on as it came, was a server error and no
    more."""

    def site(m, u, t, h=None, b=None):
        return (200, {}, "<html>home</html>") if u.endswith(".test/") else (500, {}, page)

    found = checks.run_check(TestClass.VERBOSE_ERRORS, _client(site), "http://app.example.test/")
    assert [f.cwe for f in found] == ["CWE-209"]


def test_an_ordinary_page_that_names_such_a_stack_is_not_an_error_page() -> None:
    page = "<html>Built with node modules and Go routines; see /docs/sqlite errors.</html>"

    def site(m, u, t, h=None, b=None):
        return (200, {}, "<html>home</html>") if u.endswith(".test/") else (404, {}, page)

    assert (
        checks.run_check(TestClass.VERBOSE_ERRORS, _client(site), "http://app.example.test/") == []
    )


def test_nuclei_results_from_different_templates_do_not_collide() -> None:
    import json

    from app.scanning.engines import NucleiEngine
    from app.scanning.normalize import normalize

    lines = [
        {"template-id": "tech-detect", "matcher-name": "nginx", "info": {"name": "Tech: nginx"}},
        {"template-id": "tech-detect", "matcher-name": "php", "info": {"name": "Tech: php"}},
        {"template-id": "waf-detect", "info": {"name": "WAF"}},
    ]
    for item in lines:
        item["matched-at"] = "http://t.example/"
    raw = NucleiEngine().parse("\n".join(json.dumps(i) for i in lines))
    assert [r.param for r in raw] == ["tech-detect:nginx", "tech-detect:php", "waf-detect"]
    # None carries a CWE, yet each keeps its own fingerprint.
    assert len({normalize(r, "target-1").fingerprint for r in raw}) == 3


def test_nuclei_rate_limit_comes_from_settings() -> None:
    from app.scanning.engines import NucleiEngine

    cmd = NucleiEngine().command("http://t/", "http://127.0.0.1:9", "/tpl", rate_limit=7)
    assert cmd[cmd.index("-rate-limit") + 1] == "7"
    cmd = NucleiEngine().command("http://t/", "http://127.0.0.1:9", "/tpl")
    assert cmd[cmd.index("-rate-limit") + 1] == "20"


# ── Transport ────────────────────────────────────────────────────────────────


def test_request_budget_stops_the_client() -> None:
    client = _client(lambda m, u, t, h=None, b=None: (200, {}, ""), max_requests=3)
    for _ in range(3):
        client.get("http://app.example.test/")
    with pytest.raises(RequestBudgetExhausted):
        client.get("http://app.example.test/")
    assert client.request_count == 3


def test_extra_headers_reach_the_sender_under_auth() -> None:
    from app.enums import TargetAuthKind
    from app.scanning.auth import AuthSession, AuthSpec

    seen: dict = {}

    def sender(method, url, timeout, headers=None, body=None):
        seen.update(headers or {})
        return 200, {}, ""

    auth = AuthSession(
        AuthSpec(
            kind=TargetAuthKind.HEADER,
            static_headers={"Authorization": "Bearer tok-12345"},
            secrets=("tok-12345",),
        )
    )
    _client(sender, auth=auth).get("http://app.example.test/", {"Origin": "https://x.test"})
    assert seen == {"Origin": "https://x.test", "Authorization": "Bearer tok-12345"}


class _EchoHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/big":
            self.send_response(200)
            self.end_headers()
            try:
                for _ in range(64):
                    self.wfile.write(b"x" * 65536)  # 4 MiB
            except (BrokenPipeError, ConnectionResetError):
                pass  # the client stopped reading at its cap — the point of the test
            return
        body = f"host={self.headers.get('Host')} ua={self.headers.get('User-Agent')}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def echo_server():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _EchoHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()


def test_pinned_send_connects_to_the_vetted_address(echo_server, monkeypatch) -> None:
    """The name is never resolved a second time: a hostname that resolves nowhere
    still reaches the address the policy vetted, with the name in Host."""
    monkeypatch.setattr("app.scanning.transport._outbound_proxy_applies", lambda url: False)
    url = f"http://rebind.invalid:{echo_server}/"
    status, _headers, text = pinned_send(
        "GET", url, 5.0, {"Host": "evil.example"}, ips=["127.0.0.1"], user_agent="RS-Test/1"
    )
    assert status == 200
    # Host is the URL's own name — a caller-supplied Host cannot redirect it.
    assert text == f"host=rebind.invalid:{echo_server} ua=RS-Test/1"


def test_pinned_send_falls_through_unreachable_addresses(echo_server, monkeypatch) -> None:
    monkeypatch.setattr("app.scanning.transport._outbound_proxy_applies", lambda url: False)
    url = f"http://dual.invalid:{echo_server}/"
    # ::1 has no listener (the server is IPv4-only); the next vetted address is used.
    status, _h, _t = pinned_send("GET", url, 5.0, ips=["::1", "127.0.0.1"])
    assert status == 200


def test_response_body_is_capped(echo_server, monkeypatch) -> None:
    from app.scanning.transport import MAX_BODY_BYTES

    monkeypatch.setattr("app.scanning.transport._outbound_proxy_applies", lambda url: False)
    _s, _h, text = pinned_send("GET", f"http://127.0.0.1:{echo_server}/big", 5.0)
    assert len(text) == MAX_BODY_BYTES


def test_credential_header_cannot_be_host() -> None:
    from app.enums import TargetAuthKind
    from app.scanning.auth import build_auth_spec

    for name in ("Host", "content-length", "Proxy-Authorization", "X Bad"):
        with pytest.raises(ValueError):
            build_auth_spec(
                kind=TargetAuthKind.HEADER,
                config={"header_name": name},
                secret={"header_value": "v"},
            )
    with pytest.raises(ValueError):
        build_auth_spec(
            kind=TargetAuthKind.API_KEY,
            config={"name": "Host", "location": "header"},
            secret={"key": "v"},
        )
    spec = build_auth_spec(
        kind=TargetAuthKind.HEADER,
        config={"header_name": "X-Api-Token"},
        secret={"header_value": "v"},
    )
    assert spec.static_headers == {"X-Api-Token": "v"}


# ── Planner & settings ───────────────────────────────────────────────────────


def test_estimate_counts_host_checks_once(make_target) -> None:
    t = make_target(ready=True)
    wl = wordlists.DEFAULTS
    base = build_plan(ScanProfile.FULL, ScanIntensity.THOROUGH, t)
    scoped = [{"function_id": None, "path": f"/api/v{i}", "method": "GET"} for i in range(3)]
    # Told not to stay on its functions, a Focus scan runs the host-wide
    # checks too (tests/test_focus_scope.py is about one that stays).
    focus = build_plan(ScanProfile.FOCUS, ScanIntensity.THOROUGH, t, scoped, focus_only=False)
    # the shared page GET (asked once more if it goes unanswered) and the
    # redirects the header check may follow from it, 2 CORS probes, 1 OPTIONS,
    # then the parameter probes
    page = checks.MAX_PAGE_ATTEMPTS + checks.MAX_REDIRECT_HOPS
    per_url = page + 3 + len(wl.reflection_params) + len(wl.redirect_params)
    # a parameter that steers a redirect is asked again in two more forms
    per_url += 2 * checks.MAX_REDIRECT_BYPASS_PARAMS
    # the names the page itself shows, for both parameter probes, and the
    # reflection check's one request with a made-up parameter
    per_url += 2 * checks.MAX_PAGE_PARAMS + 1
    # and, for a parameter a database complained about, the quote once and
    # twice more
    per_url += 2 * checks.MAX_PARAM_FINDINGS
    # the injection probes: a bounded number of the page's known parameters,
    # each with the template value, the line break and two traversal paths
    from app.scanning.active_probes import INJECTION_REQUESTS_PER_PARAM, MAX_INJECTION_PARAMS

    per_url += MAX_INJECTION_PARAMS * INJECTION_REQUESTS_PER_PARAM
    # error page (and its catch-all probe) + transport (and where a cleartext
    # redirect leads) + directories + files (and a bounded number of catch-all
    # probes shaped like them), the most handshakes the TLS check makes,
    # security.txt (two places), robots.txt and the cross-domain policy files,
    # and the API documentation paths (with their catch-all probe) and GraphQL
    # endpoints
    from app.scanning.tls_check import MAX_PROBES

    host = 2 + 2 + len(wl.dirs) + len(wl.sensitive_files) + checks.MAX_SENSITIVE_CATCH_ALLS
    # …and, for the directories, robots.txt and the folders it keeps robots out of
    host += 1 + checks.MAX_ROBOTS_DIRS
    host += MAX_PROBES + checks.WELL_KNOWN_REQUESTS
    host += len(wl.api_docs) + 1 + len(checks.GRAPHQL_PATHS)
    # once per run: the CORS look-alike origins, the target's own script files
    # and their source maps, and the forwarded-host probe after a plain request
    host += checks.CORS_LOOKALIKE_REQUESTS + checks.MAX_SCRIPT_FETCHES
    host += checks.MAX_SOURCE_MAP_PROBES + 2
    # and what the GraphQL check may ask of an endpoint's fields
    from app.scanning import graphql_check

    host += graphql_check.request_bound(len(checks.GRAPHQL_PATHS))
    # a description of the API longer than a page is asked for once more
    host += 1
    # and the handshakes of the WebSocket addresses the site's scripts name
    # and the versioned addresses the run knows, asked at older versions
    from app.scanning import api_versions, websockets

    host += websockets.REQUEST_BOUND + api_versions.REQUEST_BOUND
    # and the places beyond the query that the reflection check and the
    # injection probes also ask about: a bounded number a run, which grows
    # with the addresses the run visits (scanning/place_probes.py)
    from app.scanning import place_probes

    asked = set(base.test_classes)
    # …and, at Thorough, one level beneath the directories that answered
    # (scanning/content_discovery.py) — which a Focus scan does not ask.
    from app.scanning import content_discovery

    below = content_discovery.request_bound(
        {"dirs": content_discovery.MAX_RECURSED_DIRS}, len(wl.dirs), len(wl.param_names)
    )
    assert base.estimated_requests == per_url + host + below + place_probes.request_bound(asked, 1)
    # Three more URLs for the per-page checks; the host-wide probes are not repeated.
    # …and each function is asked once first, to see that it is there.
    assert focus.estimated_requests == (
        per_url * 4 + host + place_probes.request_bound(set(focus.test_classes), 4) + len(scoped)
    )
    assert estimate_requests([TestClass.BANNER_DISCLOSURE], wl, urls=1) == checks.MAX_PAGE_ATTEMPTS


def test_plan_follows_settings_and_overrides(make_target) -> None:
    t = make_target(ready=True)
    cfg = scan_settings.ScanSettings(
        rate_active=1.5,
        request_timeout_seconds=20,
        max_requests_per_scan=10,
        user_agent="Acme-Pentest/2",
        disabled_checks=("input_reflection",),
        second_approver="destructive",
    )
    plan = build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, t, settings=cfg)
    assert plan.rate_per_second == 1.5
    assert TestClass.INPUT_REFLECTION not in plan.test_classes
    assert plan.skipped_checks == [TestClass.INPUT_REFLECTION]
    d = plan.as_dict()
    assert (d["timeout_seconds"], d["max_requests"], d["user_agent"]) == (20, 10, "Acme-Pentest/2")
    assert d["second_approver_required"] is False
    assert any("request budget" in n for n in plan.notes)  # estimate > 10

    picked = build_plan(
        ScanProfile.FULL,
        ScanIntensity.PASSIVE,
        t,
        settings=cfg,
        only_checks=[TestClass.SENSITIVE_FILES, TestClass.SECURITY_HEADERS],
        rate_per_second=9,
        destructive=True,
    )
    # A custom selection replaces the intensity's preset, in the engine's order.
    assert picked.test_classes == [TestClass.SECURITY_HEADERS, TestClass.SENSITIVE_FILES]
    assert picked.rate_per_second == 9
    assert picked.second_approver_required is True


def test_plan_says_how_much_nuclei_can_send_in_its_time_limit(make_target) -> None:
    t = make_target(ready=True)
    cfg = scan_settings.ScanSettings(nuclei_rate_limit=10, nuclei_timeout_seconds=1800)
    # A plan faster than Nuclei's setting: the setting is the ceiling.
    plan = build_plan(
        ScanProfile.FULL, ScanIntensity.PASSIVE, t, settings=cfg, use_nuclei=True,
        nuclei_available=True, rate_per_second=20,
    )  # fmt: skip
    assert plan.as_dict()["nuclei_timeout_seconds"] == 1800
    assert any(
        "at most 30 min at 10 requests/second (about 18,000 requests)" in n for n in plan.notes
    )
    # At the intensity's own rate (Passive: 2 a second) Nuclei keeps to the plan's.
    gentle = build_plan(
        ScanProfile.FULL, ScanIntensity.PASSIVE, t, settings=cfg, use_nuclei=True,
        nuclei_available=True,
    )  # fmt: skip
    assert any(
        "at most 30 min at 2 requests/second (about 3,600 requests)" in n for n in gentle.notes
    )
    # A plan made before the setting existed runs with the built-in limit.
    from app.scanning.runner import _plan_settings

    assert _plan_settings({})[-1] == scan_settings.DEFAULTS.nuclei_timeout_seconds
    with pytest.raises(ValueError):
        scan_settings.ScanSettings(nuclei_timeout_seconds=30)


def test_stored_settings_survive_a_bad_value(db, make_user) -> None:
    from app.models import ScanSettingsRow

    make_user(Role.ADMIN)
    db.add(ScanSettingsRow(id=1, values={"rate_active": 999, "user_agent": "Kept/1"}))
    db.commit()
    cfg = scan_settings.load(db)
    assert cfg.user_agent == "Kept/1"
    assert cfg.rate_active == scan_settings.DEFAULTS.rate_active  # invalid value dropped


def test_scan_settings_api(client, make_user, login) -> None:
    login(make_user(Role.LEAD))  # scans:run, not system:manage
    r = client.get("/api/system/scan-settings")
    assert r.status_code == 200
    body = r.json()
    assert body["settings"] == body["defaults"] and body["updated_at"] is None
    assert {c["id"] for c in body["checks"]} >= {"security_headers", "cors_misconfig"}
    assert client.put("/api/system/scan-settings", json={"rate_active": 1}).status_code == 403

    client.post("/api/auth/logout")
    login(make_user(Role.ADMIN))
    new = {**body["defaults"], "rate_active": 1, "disabled_checks": ["open_redirect"]}
    r = client.put("/api/system/scan-settings", json=new)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["settings"]["rate_active"] == 1
    assert out["settings"]["disabled_checks"] == ["open_redirect"]
    assert out["updated_at"] is not None

    for bad in (
        {"rate_active": 0},
        {"user_agent": "two\nlines"},
        {"disabled_checks": ["nuclei"]},
        {"second_approver": "sometimes"},
        {"max_requests_per_scan": -1},
    ):
        r = client.put("/api/system/scan-settings", json={**new, **bad})
        assert r.status_code == 422, bad

    audit = client.get("/api/audit?action=scan_settings.update").json()
    assert audit["total"] == 1
    assert audit["items"][0]["details"]["changed"]["rate_active"] == {"from": 4.0, "to": 1.0}

    r = client.delete("/api/system/scan-settings")
    assert r.json()["settings"] == body["defaults"]


def test_disabled_check_is_left_out_of_plans(client, make_user, login, make_target) -> None:
    target = make_target(ready=True)
    login(make_user(Role.ADMIN))
    defaults = client.get("/api/system/scan-settings").json()["defaults"]
    client.put(
        "/api/system/scan-settings",
        json={**defaults, "disabled_checks": ["security_headers", "banner_disclosure"]},
    )
    scan = client.post(f"/api/targets/{target.id}/scans", json={"intensity": "passive"}).json()
    assert scan["test_classes"] == [
        "insecure_cookies",
        "cors_misconfig",
        "transport_security",
        "tls_certificate",
        "well_known_files",
        "page_content",
        "client_scripts",
    ]
    assert scan["plan"]["skipped_checks"] == ["security_headers", "banner_disclosure"]

    # A selection made only of switched-off checks leaves nothing to run.
    r = client.post(f"/api/targets/{target.id}/scans", json={"checks": ["security_headers"]})
    assert r.status_code == 422
    r = client.post(f"/api/targets/{target.id}/scans", json={"checks": ["nuclei"]})
    assert r.status_code == 422  # not a built-in check


def test_second_approver_policy(client, make_user, login, make_target, monkeypatch) -> None:
    # The policy is the subject here; don't actually launch the approved scan.
    monkeypatch.setattr("app.scanning.approval.launch_background", lambda *a, **kw: None)
    target = make_target(ready=True)
    admin = make_user(Role.ADMIN)
    lead = make_user(Role.LEAD)
    login(admin)
    defaults = client.get("/api/system/scan-settings").json()["defaults"]
    client.put("/api/system/scan-settings", json={**defaults, "second_approver": "always"})

    scan = client.post(f"/api/targets/{target.id}/scans", json={}).json()
    assert scan["plan"]["second_approver_required"] is True
    assert scan["requested_by"] == str(admin.id)
    r = client.post(f"/api/scans/{scan['id']}/approve", json={})
    assert r.status_code == 403 and "second person" in r.json()["detail"]
    # Still waiting: the refusal did not consume the plan.
    assert client.get(f"/api/scans/{scan['id']}").json()["status"] == "awaiting_approval"

    client.post("/api/auth/logout")
    login(lead)
    r = client.post(f"/api/scans/{scan['id']}/approve", json={})
    assert r.status_code == 200, r.text


# ── Runs ─────────────────────────────────────────────────────────────────────


def _approved_scan(db, target, plan):
    from app.models import Scan, User

    scan = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=db.query(User).first().id,
        status=ScanStatus.APPROVED,
        profile=ScanProfile.FULL,
        intensity=ScanIntensity.THOROUGH,
        severity_floor=plan.severity_floor,
        test_classes=[t.value for t in plan.test_classes],
        plan=plan.as_dict(),
    )
    db.add(scan)
    db.commit()
    return scan


def test_request_budget_ends_a_run_with_partial_results(db, make_project, vuln_server) -> None:
    from app.models import Finding
    from app.scanning.runner import execute

    target = _ready_scannable_target(db, make_project, vuln_server)
    cfg = scan_settings.ScanSettings(max_requests_per_scan=5, rate_thorough=50)
    plan = build_plan(ScanProfile.FULL, ScanIntensity.THOROUGH, target, settings=cfg)
    scan = _approved_scan(db, target, plan)
    execute(db, scan)
    db.commit()

    assert scan.status == ScanStatus.COMPLETED
    assert scan.requests_made == 5
    assert "request budget of 5" in scan.partial_reason
    # What the first checks found is kept…
    assert scan.findings_total > 0
    assert db.query(Finding).filter(Finding.target_id == target.id).count() == scan.findings_total
    # …and the coverage says which checks did not finish.
    assert scan.engines["security_headers"]["complete"] is True
    unfinished = [k for k, v in scan.engines.items() if not v["complete"]]
    assert "sensitive_files" in unfinished
    assert scan.engines["sensitive_files"]["detail"].startswith("not run")


class _TimedOutEngine:
    """Stands in for Nuclei: one out-of-scope request through the scope proxy,
    one result, then the time limit."""

    def is_available(self) -> bool:
        return True

    def run(self, base_url, proxy_url, **kw):
        import socket
        from urllib.parse import urlsplit

        from app.enums import Confidence, ScanEngine
        from app.scanning.engines import EngineResult
        from app.scanning.normalize import RawFinding

        self.timeout = kw.get("timeout")
        proxy = urlsplit(proxy_url)
        with socket.create_connection((proxy.hostname, proxy.port), timeout=5) as sock:
            sock.sendall(b"GET http://localhost:9/ HTTP/1.1\r\nHost: localhost:9\r\n\r\n")
            assert b" 403 " in sock.recv(200)
        found = RawFinding(
            title="Exposed panel",
            description="",
            severity=Severity.LOW,
            confidence=Confidence.MEDIUM,
            cwe="CWE-200",
            owasp_category="",
            cvss_vector="",
            endpoint="/panel",
            param="exposed-panel",
            evidence="",
            engine=ScanEngine.NUCLEI,
        )
        return EngineResult(
            ScanEngine.NUCLEI, True, [found], "stopped at its 900 s time limit", 12, True
        )


def test_an_engine_at_its_time_limit_gives_a_partial_result_not_a_failure(
    db, make_project, vuln_server, monkeypatch
) -> None:
    from app.enums import ScanEngine
    from app.scanning import runner

    engine = _TimedOutEngine()
    monkeypatch.setitem(runner.ENGINES, ScanEngine.NUCLEI, engine)
    target = _ready_scannable_target(db, make_project, vuln_server)
    plan = build_plan(
        ScanProfile.FULL,
        ScanIntensity.PASSIVE,
        target,
        use_nuclei=True,
        nuclei_available=True,
        settings=scan_settings.ScanSettings(rate_passive=50, nuclei_timeout_seconds=1200),
    )
    scan = _approved_scan(db, target, plan)
    runner.execute(db, scan)
    db.commit()

    # The engine ran with the time limit Scan configuration froze into the plan.
    assert scan.plan["nuclei_timeout_seconds"] == 1200 and engine.timeout == 1200

    # The scan finishes and says its result is partial…
    assert scan.status == ScanStatus.COMPLETED, scan.error
    assert scan.partial_reason == "the nuclei engine reached its time limit"
    # …what the engine found before the limit is kept…
    nuclei = scan.engines["nuclei"]
    assert nuclei["findings"] == 1 and nuclei["requests"] == 12
    # …it is marked partial (so its earlier findings are not read as fixed)…
    assert nuclei["partial"] is True and nuclei["complete"] is False
    # …and what the scope proxy refused is reported apart from the engine's own detail.
    assert nuclei["detail"] == "stopped at its 900 s time limit"
    assert nuclei["refused"] == 1
    assert "port 9 on localhost is not in the project scope" in nuclei["refused_example"]


class _HeldBackEngine:
    """Stands in for Nuclei: every template it was given ran, and some of the
    library was held back before it started."""

    def is_available(self) -> bool:
        return True

    def run(self, base_url, proxy_url, **kw):
        from app.enums import ScanEngine
        from app.scanning.engines import EngineResult

        return EngineResult(
            ScanEngine.NUCLEI,
            True,
            [],
            "9904 templates run",
            40,
            held_back=(
                "232 HTTP template(s) were not run, because the scope proxy could not hold "
                "everything they do to the target: 229 also use another protocol"
            ),
            held_back_templates=("mixed-one", "mixed-two"),
        )


def test_templates_held_back_do_not_make_a_finished_engine_a_failed_one(
    db, make_project, vuln_server, monkeypatch
) -> None:
    from app.enums import ScanEngine
    from app.scanning import runner

    monkeypatch.setitem(runner.ENGINES, ScanEngine.NUCLEI, _HeldBackEngine())
    target = _ready_scannable_target(db, make_project, vuln_server)
    plan = build_plan(
        ScanProfile.FULL,
        ScanIntensity.PASSIVE,
        target,
        use_nuclei=True,
        nuclei_available=True,
        settings=scan_settings.ScanSettings(rate_passive=50),
    )
    scan = _approved_scan(db, target, plan)
    runner.execute(db, scan)
    db.commit()

    assert scan.status == ScanStatus.COMPLETED, scan.error
    # The engine ran everything it was given: the scan is whole, the stage is done…
    assert not scan.partial_reason
    nuclei = scan.engines["nuclei"]
    assert nuclei["complete"] is True and nuclei["detail"] == "9904 templates run"
    stage = next(s for s in scan.timeline if s["key"] == "nuclei")
    assert stage["state"] == "done"
    # …and both the coverage and the stage still say what was left out.
    assert nuclei["held_back"].startswith("232 HTTP template(s) were not run")
    assert nuclei["held_back_templates"] == ["mixed-one", "mixed-two"]
    assert stage["detail"].startswith("9904 templates run; 232 HTTP template(s) were not run")


def test_a_finding_of_a_template_held_back_is_not_read_as_gone() -> None:
    from types import SimpleNamespace as NS

    from app.findings_scope import could_reobserve

    scan = NS(
        test_classes=["nuclei"],
        engines={
            "nuclei": {"available": True, "complete": True, "held_back_templates": ["mixed-one"]}
        },
        severity_floor=Severity.INFO,
        plan={},
        target=NS(base_url="http://t.example"),
    )

    def finding(param: str):
        return NS(test_class="nuclei", severity=Severity.LOW, endpoint="/", param=param)

    assert could_reobserve(scan, finding("exposed-panel"))
    assert could_reobserve(scan, finding("exposed-panel:mixed-one"))  # a matcher's name
    # The template was not run this time, so its silence says nothing.
    assert not could_reobserve(scan, finding("mixed-one"))
    assert not could_reobserve(scan, finding("mixed-one:version"))


def test_an_engine_that_breaks_off_makes_the_scan_partial() -> None:
    from app.scanning.runner import _engine_partial_reason

    crashed = {"available": True, "detail": "nuclei exited with code 1: [FTL] boom"}
    assert _engine_partial_reason("nuclei", crashed) == "the nuclei engine did not finish"
    assert _engine_partial_reason("nuclei", {"available": True, "detail": "80 templates run"}) == ""
    # Templates held back on purpose are told apart from the run's own account.
    held = {"available": True, "detail": "80 templates run", "held_back": "2 were not run"}
    assert _engine_partial_reason("nuclei", held) == ""
    # An engine the approved plan names and the run could not start: the scan
    # that ran is not the one that was approved, and says so.
    assert _engine_partial_reason("nuclei", {"available": False, "detail": "not installed"}) == (
        "the nuclei engine could not run: not installed"
    )


def test_a_scan_whose_plan_names_an_engine_that_is_not_there_is_partial(
    db, make_project, vuln_server
) -> None:
    """The plan was approved with Nuclei in it; at run time there is no Nuclei
    (the image was rebuilt without it, or its templates were removed). The
    scan once finished as a whole one, with the engine's stage "skipped"."""
    from app.scanning import runner

    target = _ready_scannable_target(db, make_project, vuln_server)
    plan = build_plan(
        ScanProfile.FULL,
        ScanIntensity.PASSIVE,
        target,
        use_nuclei=True,
        nuclei_available=True,
        settings=scan_settings.ScanSettings(rate_passive=50),
    )
    scan = _approved_scan(db, target, plan)
    runner.execute(db, scan)
    db.commit()

    assert scan.status == ScanStatus.COMPLETED, scan.error
    assert scan.partial_reason == (
        "the nuclei engine could not run: nuclei is not installed on this host"
    )
    nuclei = scan.engines["nuclei"]
    assert nuclei["available"] is False and nuclei["complete"] is False
    # What the built-in checks found is kept all the same.
    assert scan.findings_total > 0


def test_kill_switch_mid_run_keeps_what_was_found(
    db, make_project, vuln_server, monkeypatch
) -> None:
    from app.scanning.runner import execute

    target = _ready_scannable_target(db, make_project, vuln_server)
    cfg = scan_settings.ScanSettings(rate_thorough=50)
    plan = build_plan(ScanProfile.FULL, ScanIntensity.THOROUGH, target, settings=cfg)
    scan = _approved_scan(db, target, plan)

    # Engaged once eight requests have gone out. (Counted in requests, not in
    # how often the switch is asked: it is asked during a request as well.)
    from app.scanning import transport

    sent = {"n": 0}
    real_send = transport.pinned_send

    def counted(*a, **kw):
        sent["n"] += 1
        return real_send(*a, **kw)

    monkeypatch.setattr(transport, "pinned_send", counted)
    monkeypatch.setattr(killswitch, "is_halted", lambda: sent["n"] >= 8)
    execute(db, scan)
    db.commit()

    assert scan.status == ScanStatus.KILLED
    assert scan.partial_reason.startswith("halted by the kill switch")
    assert 0 < scan.requests_made < plan.estimated_requests
    assert scan.findings_total > 0 and len(scan.finding_ids) == scan.findings_total
    assert any(v["detail"].startswith("not run") for v in scan.engines.values())


def test_one_failing_check_does_not_sink_the_run(
    db, make_project, vuln_server, monkeypatch
) -> None:
    from app.scanning.runner import execute

    def boom(client, base_url, ctx):
        raise RuntimeError("check bug")
        yield  # pragma: no cover

    monkeypatch.setitem(checks.CHECKS, TestClass.BANNER_DISCLOSURE, boom)
    target = _ready_scannable_target(db, make_project, vuln_server)
    cfg = scan_settings.ScanSettings(rate_passive=50)
    plan = build_plan(ScanProfile.FULL, ScanIntensity.PASSIVE, target, settings=cfg)
    scan = _approved_scan(db, target, plan)
    execute(db, scan)
    db.commit()

    assert scan.status == ScanStatus.COMPLETED
    assert "banner_disclosure check failed" in scan.partial_reason
    assert scan.engines["banner_disclosure"]["detail"].startswith(
        "Check did not finish (RuntimeError"
    )
    assert scan.engines["banner_disclosure"]["failed"] is True
    assert scan.engines["security_headers"]["findings"] > 0


def test_focus_scan_does_not_repeat_host_wide_probes(db, make_project, vuln_server) -> None:
    from app.scanning.runner import execute

    target = _ready_scannable_target(db, make_project, vuln_server)
    cfg = scan_settings.ScanSettings(rate_thorough=50)
    scoped = [{"function_id": None, "path": "/account", "method": "GET", "name": "a"}]
    # A Focus scan told to look around its functions as well (one that stays
    # on them does not run these checks at all: tests/test_focus_scope.py).
    plan = build_plan(
        ScanProfile.FOCUS, ScanIntensity.THOROUGH, target, scoped, settings=cfg, focus_only=False
    )
    scan = _approved_scan(db, target, plan)
    execute(db, scan)
    db.commit()

    assert scan.status == ScanStatus.COMPLETED
    wl = wordlists.DEFAULTS
    assert scan.engines["directory_listing"]["requests"] == len(wl.dirs)
    # one per file, plus the single catch-all probe
    assert scan.engines["sensitive_files"]["requests"] == len(wl.sensitive_files) + 1
    assert scan.engines["transport_security"]["requests"] == 1
    assert scan.engines["verbose_errors"]["requests"] == 1
    assert scan.requests_made <= plan.estimated_requests


def test_focus_scan_probes_the_parameters_the_specification_names(
    db, make_project, vuln_server
) -> None:
    from app.models import ScanRequest
    from app.scanning.runner import execute

    target = _ready_scannable_target(db, make_project, vuln_server)
    cfg = scan_settings.ScanSettings(rate_active=50)
    scoped = [
        {
            "function_id": None,
            "path": "/account",
            "method": "GET",
            "name": "a",
            "params": [{"name": "report_ref", "in": "query"}, {"name": "id", "in": "path"}],
        }
    ]
    plan = build_plan(
        ScanProfile.FOCUS,
        ScanIntensity.ACTIVE,
        target,
        scoped,
        settings=cfg,
        only_checks=[TestClass.INPUT_REFLECTION, TestClass.INJECTION_PROBES],
    )
    scan = _approved_scan(db, target, plan)
    execute(db, scan)
    db.commit()

    assert scan.status == ScanStatus.COMPLETED
    urls = [u for (u,) in db.query(ScanRequest.url).filter(ScanRequest.scan_id == scan.id)]
    # The name a page would never show is asked about — at the function it
    # belongs to, by both checks, and nowhere else.
    asked = [u for u in urls if "report_ref=" in u]
    assert len(asked) >= 3 and all("/account?" in u for u in asked)
    assert scan.requests_made <= plan.estimated_requests


def test_rescan_keeps_confirmed_severity_and_reopens_regressions(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    from app.models import Finding

    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.LEAD))
    first = _scan(client, target.id, intensity="passive")
    assert first["findings_reopened"] == 0

    rows = db.query(Finding).filter(Finding.target_id == target.id).all()
    confirmed = next(f for f in rows if f.param == "content-security-policy")
    confirmed.severity = Severity.HIGH  # a human raised it and confirmed
    confirmed.severity_confirmed = True
    fixed = next(f for f in rows if f.param == "x-frame-options")
    fixed.status = FindingStatus.CLOSED  # verified fixed…
    dismissed = next(f for f in rows if f.param == "referrer-policy")
    dismissed.status = FindingStatus.FALSE_POSITIVE
    db.commit()

    second = _scan(client, target.id, intensity="passive")
    db.expire_all()
    assert db.get(Finding, confirmed.id).severity == Severity.HIGH  # not reset to medium
    assert db.get(Finding, fixed.id).status == FindingStatus.REOPENED  # …and back again
    assert db.get(Finding, dismissed.id).status == FindingStatus.FALSE_POSITIVE
    assert second["findings_reopened"] == 1 and second["findings_new"] == 0


def test_changing_a_rule_cwe_keeps_the_same_finding(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    from app.models import Finding

    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.ADMIN))
    _scan(client, target.id, checks=["security_headers"])
    before = db.query(Finding).filter(Finding.target_id == target.id).count()
    old = db.query(Finding).filter(Finding.param == "x-frame-options").one()
    old.status = FindingStatus.CONFIRMED
    db.commit()

    r = client.put(
        "/api/system/scan-header-rules/x-frame-options",
        json={"severity": "low", "cwe": "CWE-451", "owasp": "A05:2021", "description": "edited"},
    )
    assert r.status_code == 200, r.text
    scan = _scan(client, target.id, checks=["security_headers"])
    db.expire_all()
    assert scan["findings_new"] == 0
    assert db.query(Finding).filter(Finding.target_id == target.id).count() == before
    same = db.get(Finding, old.id)
    assert same.cwe == "CWE-451" and same.status == FindingStatus.CONFIRMED
    assert same.times_seen == 2


def test_recover_interrupted_scans(db, make_target, make_user) -> None:
    from app.models import Scan
    from app.scanning.runner import recover_interrupted

    target = make_target(ready=True)
    user = make_user(Role.TESTER)
    rows = {
        st: Scan(project_id=target.project_id, target_id=target.id, requested_by=user.id, status=st)
        for st in (ScanStatus.RUNNING, ScanStatus.APPROVED, ScanStatus.AWAITING_APPROVAL)
    }
    db.add_all(rows.values())
    db.commit()

    assert recover_interrupted(db) == 2
    db.commit()
    assert rows[ScanStatus.RUNNING].status == ScanStatus.FAILED
    assert rows[ScanStatus.APPROVED].status == ScanStatus.FAILED
    assert "restarted" in rows[ScanStatus.RUNNING].error
    assert rows[ScanStatus.AWAITING_APPROVAL].status == ScanStatus.AWAITING_APPROVAL


# ── Retest ───────────────────────────────────────────────────────────────────


def test_retest_uses_the_operator_probe_lists(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    """A finding from an operator-added path must still reproduce on retest —
    with the built-in lists it never would, and would be closed as 'fixed'."""
    from .test_triage import _poll_status

    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.ADMIN))
    # /images/ is a built-in; switch it off and add the same listing under a
    # custom alias the built-in list does not know (the server indexes /images/).
    r = client.post("/api/system/scan-wordlists", json={"category": "dir", "value": "/images"})
    assert r.status_code == 409 or r.status_code == 201  # normalised to /images/ (a built-in)
    r = client.post(
        "/api/system/scan-wordlists",
        json={"category": "sensitive_file", "value": "/images/", "signature": "Index of"},
    )
    assert r.status_code == 201, r.text
    _scan(client, target.id, checks=["sensitive_files"])
    rows = client.get(f"/api/targets/{target.id}/findings").json()
    custom = next(f for f in rows if f["title"] == "Sensitive file exposed: /images/")

    assert client.post(f"/api/findings/{custom['id']}/retest", json={}).status_code == 200
    done = _poll_status(client, custom["id"], ("reopened", "closed"))
    assert done["status"] == "reopened" and done["retest_reproduced"] is True


def test_retest_against_an_unreachable_target_is_inconclusive(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    from app.models import Finding, Target

    from .test_triage import _header_finding

    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.LEAD))
    _scan(client, target.id, checks=["security_headers"])
    fid = _header_finding(client, target.id)["id"]

    # The service goes away (nothing listens on port 1).
    t = db.get(Target, target.id)
    t.base_url = "http://localhost:1"
    db.commit()

    assert client.post(f"/api/findings/{fid}/retest", json={}).status_code == 200
    deadline = time.time() + 15
    while time.time() < deadline:
        db.expire_all()
        f = db.get(Finding, fid)
        if f.status != FindingStatus.RETEST:
            break
        time.sleep(0.2)
    # Not "closed — verified fixed": back where it was, with no verdict recorded.
    assert f.status == FindingStatus.OPEN
    assert f.retest_reproduced is None


# ── Probe lists ──────────────────────────────────────────────────────────────


def test_wordlist_values_are_validated(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    url = "/api/system/scan-wordlists"
    for bad in (
        {"category": "dir", "value": "admin"},  # not origin-relative
        {"category": "dir", "value": "//evil.example/"},
        {"category": "sensitive_file", "value": "/a b"},
        {"category": "sensitive_file", "value": "/x" * 2000},  # wider than the column
        {"category": "redirect_param", "value": "next=1"},
        {"category": "reflection_param", "value": "q\r\nX-Injected: 1"},
        {"category": "error_signature", "value": "   "},
        {"category": "nope", "value": "x"},
    ):
        assert client.post(url, json=bad).status_code == 422, bad

    r = client.post(url, json={"category": "dir", "value": "/staging"})
    assert r.status_code == 201 and r.json()["value"] == "/staging/"  # trailing slash added
    r = client.post(url, json={"category": "error_signature", "value": "Internal trace id:"})
    assert r.status_code == 201
    cats = {c["category"]: c for c in client.get(url).json()["categories"]}
    assert "Internal trace id:" in cats["error_signature"]["effective"]
    assert cats["error_signature"]["hint"]


def test_wordlist_bulk_add(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    r = client.post(
        "/api/system/scan-wordlists/bulk",
        json={
            "category": "dir",
            "values": ["/staging/", "/staging", "/admin/", "", "no-slash", "/qa/"],
        },
    )
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["added"] == 2  # /staging/ and /qa/
    assert out["skipped"] == ["/staging/", "/admin/"]  # a repeat, and a built-in
    assert [i["value"] for i in out["invalid"]] == ["no-slash"]
    cats = {c["category"]: c for c in client.get("/api/system/scan-wordlists").json()["categories"]}
    assert {"/staging/", "/qa/"} <= set(cats["dir"]["effective"])


def test_builtin_entry_can_be_switched_off_and_on(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    url = "/api/system/scan-wordlists/default"
    body = {"category": "redirect_param", "value": "next", "enabled": False}
    r = client.put(url, json=body)
    assert r.status_code == 200, r.text
    cat = next(c for c in r.json()["categories"] if c["category"] == "redirect_param")
    assert "next" not in cat["effective"] and "next" in cat["defaults"]
    assert client.put(url, json=body).status_code == 200  # idempotent

    r = client.put(url, json={**body, "enabled": True})
    cat = next(c for c in r.json()["categories"] if c["category"] == "redirect_param")
    assert "next" in cat["effective"] and cat["entries"] == []

    assert client.put(url, json={**body, "value": "not-a-default"}).status_code == 404


def test_header_rule_cvss_must_be_a_vector(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    url = "/api/system/scan-header-rules/x-test-header"
    assert client.put(url, json={"cvss": "CVSS:" + "x" * 120}).status_code == 422
    assert client.put(url, json={"cvss": "CVSS:high"}).status_code == 422
    ok = client.put(url, json={"cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"})
    assert ok.status_code == 200


# ── Export / import ──────────────────────────────────────────────────────────


def test_scan_config_round_trip(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    defaults = client.get("/api/system/scan-settings").json()["defaults"]
    client.put("/api/system/scan-settings", json={**defaults, "rate_thorough": 12})
    client.post("/api/system/scan-wordlists", json={"category": "dir", "value": "/staging/"})
    client.put(
        "/api/system/scan-wordlists/default",
        json={"category": "dir", "value": "/old/", "enabled": False},
    )
    client.put(
        "/api/system/scan-header-rules/x-frame-options",
        json={"severity": "high", "cwe": "CWE-1021", "description": "tight"},
    )

    doc = client.get("/api/system/scan-config/export").json()
    assert doc["version"] == 1 and doc["settings"] == {"rate_thorough": 12.0}
    assert len(doc["wordlists"]) == 2 and len(doc["header_rules"]) == 1

    # Wipe everything, then restore from the document.
    empty = {"version": 1, "settings": {}, "wordlists": [], "header_rules": []}
    r = client.post("/api/system/scan-config/import", json=empty)
    assert r.status_code == 200, r.text
    assert client.get("/api/system/scan-config/export").json()["wordlists"] == []

    r = client.post("/api/system/scan-config/import", json=doc)
    assert r.status_code == 200, r.text
    assert r.json() == {"settings_changed": 1, "wordlist_entries": 2, "header_rules": 1}
    assert client.get("/api/system/scan-config/export").json() == doc
    dirs = next(
        c
        for c in client.get("/api/system/scan-wordlists").json()["categories"]
        if c["category"] == "dir"
    )
    assert "/staging/" in dirs["effective"] and "/old/" not in dirs["effective"]


def test_scan_config_import_is_all_or_nothing(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    client.post("/api/system/scan-wordlists", json={"category": "dir", "value": "/keep/"})
    bad = {
        "version": 1,
        "settings": {"rate_active": 2},
        "wordlists": [{"category": "dir", "value": "/ok/"}, {"category": "dir", "value": "bad"}],
        "header_rules": [],
    }
    r = client.post("/api/system/scan-config/import", json=bad)
    assert r.status_code == 422 and "wordlists[1]" in r.json()["detail"]
    doc = client.get("/api/system/scan-config/export").json()
    assert [w["value"] for w in doc["wordlists"]] == ["/keep/"] and doc["settings"] == {}

    bad_settings = {"version": 1, "settings": {"rate_active": 0}}
    assert client.post("/api/system/scan-config/import", json=bad_settings).status_code == 422
    assert client.post("/api/system/scan-config/import", json={"version": 2}).status_code == 422

    client.post("/api/auth/logout")
    login(make_user(Role.LEAD))
    assert client.get("/api/system/scan-config/export").status_code == 403


# ── "Latest scan" coverage ───────────────────────────────────────────────────


def test_could_reobserve_respects_what_the_scan_covered() -> None:
    from types import SimpleNamespace as NS

    from app.findings_scope import could_reobserve

    def scan(**kw):
        base = dict(
            test_classes=["security_headers", "sensitive_files"],
            engines={},
            severity_floor=Severity.INFO,
            plan={"scoped_endpoints": [{"path": "/api/users"}]},
            target=NS(base_url="http://t.example"),
        )
        return NS(**{**base, **kw})

    def finding(**kw):
        base = dict(test_class="security_headers", severity=Severity.LOW, endpoint="/")
        return NS(**{**base, **kw})

    assert could_reobserve(scan(), finding())
    assert not could_reobserve(scan(), finding(test_class="open_redirect"))  # check not run
    assert not could_reobserve(scan(severity_floor=Severity.HIGH), finding())  # below the floor
    partial = {"security_headers": {"available": True, "complete": False}}
    assert not could_reobserve(scan(engines=partial), finding())  # check cut short
    assert could_reobserve(scan(), finding(endpoint="/api/users/"))  # a scoped endpoint
    assert not could_reobserve(scan(), finding(endpoint="/api/orders"))  # never visited
    # Host-wide checks see the whole origin whatever the scope was.
    assert could_reobserve(scan(), finding(test_class="sensitive_files", endpoint="/.env"))


# ── Pinning over TLS ─────────────────────────────────────────────────────────


@pytest.fixture
def tls_server(tmp_path, monkeypatch):
    """An HTTPS server on 127.0.0.1 whose certificate is for ``pinned.test``,
    trusted through SSL_CERT_FILE (so verification is real, not switched off)."""
    import ssl

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pinned.test")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("pinned.test")]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_file = tmp_path / "cert.pem"
    key_file = tmp_path / "key.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _EchoHandler)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert_file, key_file)
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("SSL_CERT_FILE", str(cert_file))
    monkeypatch.setattr("app.scanning.transport._outbound_proxy_applies", lambda url: False)
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()


def test_pinned_https_verifies_the_certificate_against_the_hostname(tls_server) -> None:
    import httpx

    # Connects to the vetted IP, yet SNI and verification use the real name.
    status, _h, text = pinned_send(
        "GET", f"https://pinned.test:{tls_server}/", 5.0, ips=["127.0.0.1"]
    )
    assert status == 200 and text.startswith(f"host=pinned.test:{tls_server}")
    # Same address under another name: the certificate does not match, so it fails
    # — pinning has not turned verification into "whatever is at that IP".
    with pytest.raises(httpx.ConnectError):
        pinned_send("GET", f"https://other.test:{tls_server}/", 5.0, ips=["127.0.0.1"])


def test_a_kept_tls_connection_is_not_shared_between_names(tls_server) -> None:
    """A scan's kept connections (tests/test_kept_connections.py) are per
    name: one verified for pinned.test is not there for another name at the
    same address to ride on."""
    import httpx

    from app.scanning.transport import KeptConnections

    kept = KeptConnections()
    try:
        for _ in range(2):
            status, _h, text = pinned_send(
                "GET",
                f"https://pinned.test:{tls_server}/",
                5.0,
                ips=["127.0.0.1"],
                connections=kept,
            )
            assert status == 200 and text.startswith(f"host=pinned.test:{tls_server}")
        with pytest.raises(httpx.ConnectError):
            pinned_send(
                "GET", f"https://other.test:{tls_server}/", 5.0, ips=["127.0.0.1"], connections=kept
            )
    finally:
        kept.close()
