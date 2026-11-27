"""Crawl / endpoint discovery: bounded, same-origin, GET only, through the
scan's client — and what the runner does with the pages it finds."""

import http.server
import threading
import time
from datetime import timedelta
from types import SimpleNamespace as NS
from urllib.parse import parse_qs, urlsplit

import pytest

from app.enums import ScanIntensity, ScanProfile, ScanStatus, Severity, TestClass
from app.rbac import Role
from app.scanning import checks, place_probes, wordlists
from app.scanning import settings as scan_settings
from app.scanning.checks import CheckContext
from app.scanning.crawl import (
    MAX_PARAMS_PER_PAGE,
    MAX_REDIRECTING_ASKED,
    SEED_REQUESTS,
    Crawler,
    others_cap,
)
from app.scanning.planner import build_plan, estimate_requests
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import RequestBudgetExhausted, ScanHalted, ScopedHttpClient

from .test_scan_checks import HOST, NOW
from .test_scans import _ready_scannable_target

BASE = f"https://{HOST}"
HTML = {"Content-Type": "text/html"}
TEXT = {"Content-Type": "text/plain"}


def _client(handler, **kw) -> ScopedHttpClient:
    return ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({HOST}),
            allowed_ports=frozenset({443, 80}),
            window_start=NOW - timedelta(hours=1),
            window_end=NOW + timedelta(hours=1),
        ),
        rate_limiter=RateLimiter(1000, sleep=lambda s: None),
        resolver=lambda h: ["93.184.216.34"],
        sender=lambda m, u, t, h=None, b=None: handler(m, u, h or {}),
        now=lambda: NOW,
        **kw,
    )


def _site(pages: dict[str, tuple[int, dict[str, str], str]]):
    def handler(method, url, headers):
        parts = urlsplit(url)
        key = parts.path + (f"?{parts.query}" if parts.query else "")
        return pages.get(key) or pages.get(parts.path) or (404, HTML, "<html>nope</html>")

    return handler


def _crawl(pages, base: str = BASE, max_pages: int = 30, max_depth: int = 2, **client_kw):
    client = _client(_site(pages), **client_kw)
    ctx = CheckContext()
    crawler = Crawler(
        base,
        lambda url: checks._page(client, url, ctx),
        max_pages=max_pages,
        max_depth=max_depth,
        skip=client.would_skip,
    )
    crawler.run()
    return crawler, client


def _requested(client) -> list[str]:
    return [r.url.removeprefix(BASE) or "/" for r in client.records]


def page(body: str) -> tuple[int, dict[str, str], str]:
    return 200, HTML, f"<html><body>{body}</body></html>"


# ── What it follows ──────────────────────────────────────────────────────────

SITE = {
    "": page(
        '<a href="/about">About</a> <a href="products?page=2&sort=name">Products</a>'
        '<a href="#top">top</a> <a href="mailto:hi@example.test">mail</a>'
        '<a href="javascript:void(0)">js</a> <a href="/about#team">Team</a>'
        '<a href="https://other.example.test/x">elsewhere</a>'
        f'<a href="http://{HOST}/plain">other scheme</a>'
        f'<a href="https://{HOST}:8443/admin">other port</a>'
        '<a href="/static/app.js">script</a> <a href="/brochure.PDF">pdf</a>'
        '<form action="/search" method="get"><input name="q"><input name="lang">'
        '<input type="submit" value="Go"></form>'
        '<form action="/subscribe" method="post"><input name="email"></form>'
    ),
    "/about": page('<a href="/about/team">Team</a> <a href="/products?page=3&ref=about">P</a>'),
    "/products": page("<p>products</p>"),
    "/search": page("<p>results</p>"),
    "/about/team": page('<a href="/about/team/alice">Alice</a>'),
    "/about/team/alice": page("<p>alice</p>"),
}


def test_crawl_follows_links_and_get_forms_within_the_origin() -> None:
    crawler, client = _crawl(SITE)
    assert list(crawler.pages) == ["/", "/about", "/products", "/search", "/about/team"]
    assert [p.depth for p in crawler.pages.values()] == [0, 1, 1, 1, 2]
    assert all(p.answered_ok for p in crawler.pages.values())
    # Parameter names: from query strings (wherever the link was seen) and GET form fields.
    assert crawler.params_for("/products") == ("page", "sort", "ref")
    assert crawler.params_for("/search") == ("q", "lang")
    assert crawler.params_for("/about") == ()
    # The base URL is not handed back for checking: every scan checks it already.
    assert [p.path for p in crawler.checkable()] == [
        "/about",
        "/products",
        "/search",
        "/about/team",
    ]
    assert crawler.finished and not crawler.truncated

    # GET only, the page as linked, nothing off the origin, no static files,
    # nothing behind a POST form, nothing deeper than two links.
    assert {r.method for r in client.records} == {"GET"}
    # Pages that take parameters are fetched before those that do not.
    assert _requested(client) == [
        "/",
        "/robots.txt",
        "/sitemap.xml",
        "/products?page=2&sort=name",
        "/search",
        "/about",
        "/about/team",
    ]
    assert crawler.skipped == {"off-origin": 3, "static file": 2}
    assert crawler.fetched == 5 and crawler.seed_requests == 2
    assert client.request_count <= crawler.max_pages + SEED_REQUESTS


def test_crawl_reads_robots_and_the_sitemap() -> None:
    robots = (
        "User-agent: *\nAllow: /public/\nAllow: /wild/*\nDisallow: /hidden/\n"
        f"Sitemap: {BASE}/maps/main.xml\nSitemap: https://cdn.example.net/sitemap.xml\n"
        f"Sitemap: {BASE}/maps/third.xml\nSitemap: {BASE}/maps/fourth.xml\n"
        f"Sitemap: {BASE}/maps/fifth.xml\n"
    )
    pages = {
        "": page("<p>home, no links</p>"),
        "/robots.txt": (200, TEXT, robots),
        "/sitemap.xml": (
            200,
            {"Content-Type": "application/xml"},
            f"<urlset><url><loc>{BASE}/from-default?a=1&amp;b=2</loc></url></urlset>",
        ),
        "/maps/main.xml": (
            200,
            {"Content-Type": "application/xml"},
            f"<urlset><url><loc> {BASE}/from-map </loc></url>"
            "<url><loc>https://other.example.test/off</loc></url></urlset>",
        ),
        "/public/": page("<p>public</p>"),
        "/from-default": page("<p>d</p>"),
        "/from-map": page("<p>m</p>"),
        "/hidden/": page("<p>should not be fetched</p>"),
    }
    crawler, client = _crawl(pages)
    assert list(crawler.pages) == ["/", "/public/", "/from-default", "/from-map"]
    assert crawler.params_for("/from-default") == ("a", "b")
    # robots.txt and four sitemaps (/sitemap.xml, then the ones robots.txt
    # names, in its order): the seed cap.
    assert crawler.seed_requests == SEED_REQUESTS
    requested = _requested(client)
    assert "/maps/fourth.xml" in requested
    assert (
        "/maps/fifth.xml" not in requested and "/hidden/" not in requested
    )  # Disallow is not a map
    assert "/wild/*" not in requested


def test_crawl_does_not_seed_when_only_the_base_page_is_wanted() -> None:
    crawler, client = _crawl(SITE, max_depth=0)
    assert list(crawler.pages) == ["/"] and _requested(client) == ["/"]


def test_crawl_follows_a_same_origin_redirect_only() -> None:
    pages = {
        "": page('<a href="/old">old</a> <a href="/away">away</a>'),
        "/old": (302, {"Location": "/new?from=old"}, ""),
        "/new": page("<p>new</p>"),
        "/away": (302, {"Location": "https://other.example.test/landing"}, ""),
    }
    crawler, client = _crawl(pages)
    assert list(crawler.pages) == ["/", "/old", "/away", "/new"]
    # A redirecting URL is not a page to check; where it leads (on this origin) is.
    assert [p.path for p in crawler.checkable()] == ["/new"]
    assert crawler.params_for("/new") == ("from",)
    assert all(HOST in r.url for r in client.records)


# ── Bounds ───────────────────────────────────────────────────────────────────


def _chain(n: int) -> dict:
    """/ -> /p1 -> /p2 … and every page also links to ten siblings."""
    pages = {"": page("".join(f'<a href="/p{i}">p</a>' for i in range(1, n + 1)))}
    for i in range(1, n + 1):
        pages[f"/p{i}"] = page(f'<a href="/p{i}/child">c</a>')
        pages[f"/p{i}/child"] = page("<p>leaf</p>")
    return pages


def test_page_cap_stops_the_crawl() -> None:
    crawler, client = _crawl(_chain(40), max_pages=7)
    assert crawler.fetched == 7 and crawler.truncated and crawler.finished
    assert len([p for p in crawler.pages.values() if p.fetched]) == 7
    assert client.request_count == 7 + 2  # the pages, robots.txt and sitemap.xml
    assert len(crawler.checkable()) == 6


def test_depth_cap_stops_the_crawl() -> None:
    crawler, _ = _crawl(_chain(3), max_depth=1)
    assert list(crawler.pages) == ["/", "/p1", "/p2", "/p3"]  # the children are one link too far
    deep, _ = _crawl(_chain(3), max_depth=2)
    assert len(deep.pages) == 7


def test_parameter_names_are_bounded_and_plain() -> None:
    query = "&".join(f"k{i}=1" for i in range(40)) + "&bad%20name=1&x%0d%0ay=1"
    crawler, _ = _crawl({"": page(f'<a href="/list?{query}">l</a>'), "/list": page("ok")})
    params = crawler.params_for("/list")
    assert len(params) == MAX_PARAMS_PER_PAGE and params[0] == "k0"
    assert all(p.startswith("k") for p in params)


# ── What it leaves alone ─────────────────────────────────────────────────────


def test_crawl_skips_excluded_paths_and_logout_links() -> None:
    pages = {
        "": page(
            '<a href="/admin/users">admin</a> <a href="/account/logout">out</a>'
            '<a href="/public/../admin/x">sneaky</a> <a href="/shop">shop</a>'
            '<form action="/admin/search"><input name="q"></form>'
        ),
        "/shop": page('<a href="/SignOut?next=/">bye</a>'),
        "/robots.txt": (200, TEXT, "Allow: /admin/allowed\n"),
    }
    crawler, client = _crawl(pages, excluded_paths=("/admin",))
    assert list(crawler.pages) == ["/", "/shop"]
    assert crawler.skipped == {"excluded path": 4, "logout link": 2}
    # Never queued, so never requested — and no refusal clutters the request log.
    requested = _requested(client)
    assert not any(
        "admin" in u or "logout" in u.lower() or "signout" in u.lower() for u in requested
    )
    assert all(r.allowed for r in client.records)


def test_crawl_keeps_what_it_found_when_cut_short() -> None:
    pages = _chain(10)
    client = _client(_site(pages), max_requests=5)
    ctx = CheckContext()
    crawler = Crawler(BASE, lambda u: checks._page(client, u, ctx), max_pages=30, max_depth=2)
    with pytest.raises(RequestBudgetExhausted):
        crawler.run()
    assert not crawler.finished and client.request_count == 5
    assert [p.path for p in crawler.checkable()] == ["/p1", "/p2"]  # 2 seeds + / + two pages

    calls = {"n": 0}

    def halted() -> bool:
        calls["n"] += 1
        return calls["n"] > 4

    stopped = _client(_site(pages), halt_check=halted)
    ctx = CheckContext()
    crawler = Crawler(BASE, lambda u: checks._page(stopped, u, ctx), max_pages=30, max_depth=2)
    with pytest.raises(ScanHalted):
        crawler.run()
    assert not crawler.finished and 0 < stopped.request_count < 6


def test_crawl_shares_fetches_with_the_checks() -> None:
    client = _client(_site({"": page('<a href="/about">a</a>'), "/about": page("about")}))
    ctx = CheckContext()
    crawler = Crawler(BASE, lambda u: checks._page(client, u, ctx), max_pages=5, max_depth=1)
    crawler.run()
    sent = client.request_count
    # The base URL and the discovered page were already read by the crawl.
    checks.run_check(TestClass.SECURITY_HEADERS, client, BASE, ctx)
    checks.run_check(TestClass.SECURITY_HEADERS, client, crawler.pages["/about"].url, ctx)
    assert client.request_count == sent


# ── Planner and settings ─────────────────────────────────────────────────────


def test_plan_records_the_crawl_and_its_caps(make_target) -> None:
    t = make_target(ready=True)
    cfg = scan_settings.ScanSettings(crawl_max_pages=12, crawl_max_depth=3)
    plain = build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, t, settings=cfg)
    assert plain.crawl is False and plain.as_dict()["crawl"] is False
    assert not any("Crawl" in n for n in plain.notes)

    plan = build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, t, settings=cfg, crawl=True)
    d = plan.as_dict()
    assert (d["crawl"], d["crawl_max_pages"], d["crawl_max_depth"]) == (True, 12, 3)
    assert any(
        n.startswith("Crawl included: up to 12 same-origin page(s), 3 link(s) deep")
        for n in plan.notes
    )
    wl = wordlists.DEFAULTS
    # the page (asked again once if unanswered, and its redirects followed by
    # the header check), 2 CORS probes, 1 OPTIONS, then the parameter probes
    from app.scanning.active_probes import INJECTION_REQUESTS_PER_PARAM, MAX_INJECTION_PARAMS
    from app.scanning.checks import (
        MAX_PAGE_ATTEMPTS,
        MAX_PAGE_PARAMS,
        MAX_REDIRECT_BYPASS_PARAMS,
        MAX_REDIRECT_HOPS,
    )

    page = MAX_PAGE_ATTEMPTS + MAX_REDIRECT_HOPS
    per_url = page + 3 + len(wl.reflection_params) + len(wl.redirect_params)
    per_url += 2 * MAX_REDIRECT_BYPASS_PARAMS  # a steering parameter, in two more forms
    # The names the page itself shows, for both probes, and the reflection
    # check's one request with a made-up parameter.
    per_url += 2 * MAX_PAGE_PARAMS + 1
    # …and, for a parameter a database complained about, the quote once and
    # twice more.
    per_url += 2 * checks.MAX_PARAM_FINDINGS
    # The injection probes: a bounded number of the page's known parameters.
    per_url += MAX_INJECTION_PARAMS * INJECTION_REQUESTS_PER_PARAM
    # The crawl's fetches, the per-page checks on every page it may find, and
    # up to ten discovered parameter names on each for both parameter probes
    # — and twice as many addresses that turn out to be no page (an API's
    # answers, redirects): they are asked, and checked where they answer.
    found = 12 + others_cap(12)
    extra = (found + SEED_REQUESTS) + per_url * found + 2 * MAX_PARAMS_PER_PAGE * found
    # …and the places beyond the query on the pages it may find
    # (scanning/place_probes.py): a bounded number a run.
    asked = set(plan.test_classes)
    extra += place_probes.request_bound(asked, 1 + found) - place_probes.request_bound(asked, 1)
    # …and the addresses that sent the visitor elsewhere, each asked whether
    # one of its own parameters decides where.
    extra += MAX_REDIRECTING_ASKED * (
        MAX_PAGE_ATTEMPTS + MAX_PARAMS_PER_PAGE + 2 * MAX_REDIRECT_BYPASS_PARAMS
    )
    assert plan.estimated_requests == plain.estimated_requests + extra

    # Passive: no parameter probes, so discovered parameters add nothing.
    passive = [TestClass.SECURITY_HEADERS, TestClass.CORS_MISCONFIG]
    each = page + 2
    from app.scanning.checks import CORS_LOOKALIKE_REQUESTS
    from app.scanning.crawl import MAX_SCRIPTS_MINED

    # The CORS look-alike origins are asked once per run, not once per page;
    # and a crawl reads a few of its pages' script files for the addresses
    # they name (where no check reads them anyway).
    assert estimate_requests(passive, wl, urls=1, crawl_pages=5) == (
        each + (15 + SEED_REQUESTS) + each * 15 + CORS_LOOKALIKE_REQUESTS + MAX_SCRIPTS_MINED
    )


def test_focus_scan_does_not_crawl(make_target) -> None:
    t = make_target(ready=True)
    scoped = [{"function_id": None, "path": "/api/a", "method": "GET", "name": "a"}]
    plan = build_plan(ScanProfile.FOCUS, ScanIntensity.ACTIVE, t, scoped, crawl=True)
    assert plan.crawl is False
    assert "Crawl not included: a Focus scan stays on its approved functions" in plan.notes
    same = build_plan(ScanProfile.FOCUS, ScanIntensity.ACTIVE, t, scoped)
    assert plan.estimated_requests == same.estimated_requests


def test_crawl_caps_are_engine_settings(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    body = client.get("/api/system/scan-settings").json()
    assert body["defaults"]["crawl_max_pages"] == 30 and body["defaults"]["crawl_max_depth"] == 2
    new = {**body["defaults"], "crawl_max_pages": 5, "crawl_max_depth": 1}
    r = client.put("/api/system/scan-settings", json=new)
    assert r.status_code == 200 and r.json()["settings"]["crawl_max_pages"] == 5
    for bad in (
        {"crawl_max_pages": 0},
        {"crawl_max_pages": 501},
        {"crawl_max_depth": -1},
        {"crawl_max_depth": 11},
    ):
        assert client.put("/api/system/scan-settings", json={**new, **bad}).status_code == 422, bad


def test_latest_scan_coverage_includes_crawled_pages() -> None:
    from app.findings_scope import could_reobserve

    def scan(engines):
        return NS(
            test_classes=["security_headers"],
            engines=engines,
            severity_floor=Severity.INFO,
            plan={},
            target=NS(base_url="http://t.example"),
        )

    finding = NS(test_class="security_headers", severity=Severity.LOW, endpoint="/about")
    assert not could_reobserve(scan({}), finding)  # a scan without a crawl never went there
    crawled = {"crawl": {"available": True, "pages": ["/about/", "/shop"]}}
    assert could_reobserve(scan(crawled), finding)
    assert not could_reobserve(scan({"crawl": {"pages": ["/shop"]}}), finding)


# ── A real scan against a local site ─────────────────────────────────────────


class _SiteHandler(http.server.BaseHTTPRequestHandler):
    seen: list[str] = []

    def log_message(self, *args):
        pass

    def _send(self, status: int, body: str, ctype: str = "text/html", headers: dict | None = None):
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        type(self).seen.append(self.path)
        parts = urlsplit(self.path)
        qs = parse_qs(parts.query)
        port = self.server.server_address[1]
        if parts.path == "/":
            self._send(
                200,
                "<html><body>"
                '<a href="/about">About</a> <a href="/admin/panel">Admin</a>'
                '<a href="/account/logout">Sign out</a>'
                '<a href="https://elsewhere.example.test/">Partner</a>'
                f'<a href="http://localhost:{port + 1}/other-service">other port</a>'
                '<form action="/find" method="get"><input name="needle"></form>'
                '<form action="/delete-everything" method="post"><input name="sure"></form>'
                "</body></html>",
            )
        elif parts.path == "/about":
            self._send(200, '<html><body>About us <a href="/deep/1">more</a></body></html>')
        elif parts.path == "/find":
            # Reflects its own parameter unescaped — a name no built-in list has.
            self._send(200, f"<html><body>Results for {qs.get('needle', [''])[0]}</body></html>")
        elif parts.path == "/deep/1":
            self._send(200, '<html><body><a href="/deep/2">deeper</a></body></html>')
        elif parts.path == "/robots.txt":
            self._send(200, "User-agent: *\nAllow: /from-robots\n", "text/plain")
        elif parts.path == "/from-robots":
            self._send(200, "<html><body>listed in robots.txt</body></html>")
        else:
            self._send(404, "<html><body>not found</body></html>")

    do_OPTIONS = do_GET


@pytest.fixture
def site():
    _SiteHandler.seen = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SiteHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def _scan(client, target_id, timeout=60.0, **body):
    body.setdefault("rate_per_second", 50)
    r = client.post(f"/api/targets/{target_id}/scans", json=body)
    assert r.status_code == 201, r.text
    scan = r.json()
    assert client.post(f"/api/scans/{scan['id']}/approve", json={}).status_code == 200
    deadline = time.time() + timeout
    while time.time() < deadline:
        s = client.get(f"/api/scans/{scan['id']}").json()
        if s["status"] in ("completed", "failed", "killed", "blocked", "cancelled"):
            return s
        time.sleep(0.1)
    raise AssertionError(f"scan did not finish: {s['status']}")


CHECKS = ["security_headers", "input_reflection", "sensitive_files"]


def test_scan_with_a_crawl_checks_the_pages_it_finds(
    client, make_user, login, make_project, db, site
) -> None:
    target = _ready_scannable_target(db, make_project, site)
    login(make_user(Role.LEAD))
    client.put(f"/api/targets/{target.id}/scan-settings", json={"excluded_paths": ["/admin"]})

    # Without the opt-in, only the base URL is looked at.
    plain = _scan(client, target.id, checks=CHECKS)
    assert plain["status"] == "completed" and "crawl" not in plain["engines"]
    assert plain["plan"]["crawl"] is False
    before = client.get(f"/api/targets/{target.id}/findings").json()
    assert {f["endpoint"] for f in before} == {"/"}

    _SiteHandler.seen.clear()
    scan = _scan(client, target.id, checks=CHECKS, crawl=True)
    assert scan["status"] == "completed", scan
    assert scan["plan"]["crawl"] is True and scan["plan"]["crawl_max_pages"] == 30
    assert any(n.startswith("Crawl included") for n in scan["plan"]["notes"])

    crawl = scan["engines"]["crawl"]
    assert crawl["complete"] is True and crawl["detail"] == "" and crawl["truncated"] is False
    # /deep/2 is three links from the base URL: past the depth cap of two.
    assert crawl["pages"] == ["/about", "/find", "/from-robots", "/deep/1"]
    assert crawl["skipped"] == {
        "excluded path": 1,
        "logout link": 1,
        "off-origin": 2,
    }
    # robots.txt, sitemap.xml, the base page and the four pages found.
    assert crawl["requests"] == 7 and crawl["fetched"] == 5

    reqs = client.get(f"/api/scans/{scan['id']}/requests").json()
    assert {r["method"] for r in reqs} == {"GET"}
    assert [r for r in reqs if r["check"] == "crawl"] and len(reqs) == scan["requests_made"]
    asked = {urlsplit(p).path for p in _SiteHandler.seen}
    assert not asked & {"/admin/panel", "/account/logout", "/delete-everything", "/deep/2"}
    assert all(urlsplit(r["url"]).port == site for r in reqs)
    # The estimate is an upper bound on everything sent, the crawl included…
    assert scan["requests_made"] <= scan["plan"]["estimated_requests"]
    # …and every coverage entry accounts for its own requests.
    assert sum(c["requests"] for c in scan["engines"].values()) == scan["requests_made"]
    # The header check read each page from the crawl's fetch: it sent nothing itself.
    assert scan["engines"]["security_headers"]["requests"] == 0
    # The host-wide check ran once, not once per page.
    wl = wordlists.DEFAULTS
    assert scan["engines"]["sensitive_files"]["requests"] == len(wl.sensitive_files)

    findings = client.get(f"/api/targets/{target.id}/findings").json()
    endpoints = {f["endpoint"] for f in findings}
    # The pages show the same missing headers as the base page: that is one
    # fact about the site, filed once, under the first page. A page with
    # something of its own (the reflecting form) is filed under itself.
    assert endpoints == {"/", "/find"}
    assert {"/about", "/from-robots", "/deep/1"} <= asked  # and they were read
    # The form's field name joined the reflection probes for its own page only.
    reflected = [f for f in findings if f["cwe"] == "CWE-79"]
    assert [(f["endpoint"], f["param"]) for f in reflected] == [("/find", "needle")]
    probed = [p for p in _SiteHandler.seen if "needle=" in p]
    assert probed and all(urlsplit(p).path == "/find" for p in probed)

    # A retest has no crawl to tell it about "needle": it asks for the finding's
    # own parameter, so a finding that is still there is not closed as fixed.
    from .test_triage import _poll_status

    assert client.post(f"/api/findings/{reflected[0]['id']}/retest", json={}).status_code == 200
    done = _poll_status(client, reflected[0]["id"], ("reopened", "closed"))
    assert done["status"] == "reopened" and done["retest_reproduced"] is True


def test_request_budget_cuts_a_crawl_short_and_says_so(db, make_project, site) -> None:
    from app.models import Scan, User
    from app.scanning.runner import execute

    target = _ready_scannable_target(db, make_project, site)
    cfg = scan_settings.ScanSettings(max_requests_per_scan=4, rate_passive=50)
    plan = build_plan(
        ScanProfile.FULL,
        ScanIntensity.PASSIVE,
        target,
        settings=cfg,
        only_checks=[TestClass.SECURITY_HEADERS],
        crawl=True,
    )
    assert any("request budget" in n for n in plan.notes)
    scan = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=db.query(User).first().id,
        status=ScanStatus.APPROVED,
        profile=ScanProfile.FULL,
        intensity=ScanIntensity.PASSIVE,
        severity_floor=plan.severity_floor,
        test_classes=[t.value for t in plan.test_classes],
        plan=plan.as_dict(),
    )
    db.add(scan)
    db.commit()
    execute(db, scan)
    db.commit()
    assert scan.status == ScanStatus.COMPLETED and scan.requests_made == 4
    assert "request budget of 4" in scan.partial_reason
    crawl = scan.engines["crawl"]
    assert crawl["complete"] is False and crawl["detail"].startswith("stopped — the request budget")
    assert crawl["requests"] == 4
    assert scan.engines["security_headers"]["detail"].startswith("not run")


def test_focus_scan_ignores_the_crawl_opt_in(
    client, make_user, login, make_project, db, site
) -> None:
    target = _ready_scannable_target(db, make_project, site)
    login(make_user(Role.LEAD))
    r = client.post(
        f"/api/targets/{target.id}/scans",
        json={"profile": "focus", "crawl": True, "checks": ["security_headers"]},
    )
    # (Focus may be refused where the module is unlicensed; when planned, it has no crawl.)
    if r.status_code == 201:
        assert r.json()["plan"]["crawl"] is False
        assert any("Crawl not included" in n for n in r.json()["plan"]["notes"])
