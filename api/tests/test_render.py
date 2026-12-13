"""The rendering crawl (app/scanning/render.py), and the three of this change
together: a single-page application is crawled in a browser, the calls its
scripts make are probed, and what one of them fetches is heard by the
callback listener.

The tests that start Chromium are skipped where Node, Playwright or a browser
is not installed; the crawl's own handling of what a browser showed is tested
without one.
"""

import asyncio
import http.client
import http.server
import json
import os
import socket
import threading
import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

from app.config import get_settings
from app.db import get_sessionmaker
from app.enums import (
    Confidence,
    ProjectStatus,
    ScanIntensity,
    ScanProfile,
    Severity,
    TargetStatus,
    TestClass,
    VerificationMethod,
    VerificationStatus,
)
from app.models import Target, User
from app.oast import listener as oast_listener
from app.rbac import Role
from app.scanning import exchanges, render, xss_confirm
from app.scanning.crawl import Crawler
from app.scanning.planner import build_plan
from app.scanning.policy import EgressContext
from app.scanning.transport import (
    RateLimiter,
    RequestBudgetExhausted,
    ScanHalted,
    ScopedHttpClient,
    ScopedResponse,
)
from tests.stored_diagnostics import stored_diagnostics

# ── The crawl, given what a browser showed ───────────────────────────────────

ORIGIN = "https://app.example.test"


def _crawl(pages: dict[str, str], shown: dict[str, render.Rendered], **options):
    """Crawl ``pages`` (path -> HTML) with a browser that shows ``shown``."""

    def fetch(url: str) -> ScopedResponse:
        path = urlsplit(url).path or "/"
        body = pages.get(path)
        status = 200 if body is not None else 404
        return ScopedResponse(url, status, {"content-type": "text/html"}, body or "", 1, [])

    rendered: list[str] = []

    def show(url: str):
        rendered.append(url)
        return shown.get(urlsplit(url).path or "/")

    crawler = Crawler(ORIGIN + "/", fetch, max_pages=20, max_depth=2, render=show, **options)
    crawler.run()
    return crawler, rendered


def test_what_the_rendered_page_shows_is_queued_like_any_link() -> None:
    shown = {
        "/": render.Rendered(
            url=ORIGIN + "/",
            links=[ORIGIN + "/users", ORIGIN + "/#/settings", "https://other.example/x"],
            forms=[
                ("GET", ORIGIN + "/search", ["q", "sort"]),
                ("POST", ORIGIN + "/login", ["user", "password"]),
            ],
            requests=[
                ("GET", ORIGIN + "/", "document"),
                ("GET", ORIGIN + "/api/items?page=1&size=20", "fetch"),
                ("GET", ORIGIN + "/static/app.js", "script"),
                ("GET", ORIGIN + "/api/me", "xhr"),
            ],
        )
    }
    # The HTML itself names nothing: a shell.
    crawler, rendered = _crawl({"/": "<html><div id=app></div></html>"}, shown)
    assert set(crawler.pages) == {"/", "/users", "/search", "/api/items", "/api/me"}
    # A call the page's script made carries its parameter names to the checks.
    assert crawler.params_for("/api/items") == ("page", "size")
    assert crawler.params_for("/search") == ("q", "sort")
    # Not a page: another origin, a form that would be submitted with POST, a
    # script file. A route in the fragment is this same page.
    assert crawler.skipped.get("off-origin") == 1
    # Only a page that is read for its links is rendered (HTML, answered 200).
    assert rendered == [ORIGIN + "/"]


def test_a_rendered_link_is_held_to_what_every_link_is() -> None:
    shown = {
        "/": render.Rendered(
            url=ORIGIN + "/",
            links=[ORIGIN + "/logout", ORIGIN + "/admin/users"],
            requests=[("GET", ORIGIN + "/cart/add?item=5", "fetch")],
        )
    }

    def skip(url: str) -> str | None:
        return "excluded path" if "/admin" in url else None

    crawler, _ = _crawl({"/": "<html></html>"}, shown, skip=skip)
    assert set(crawler.pages) == {"/", "/cart/add"}  # (no client here to refuse the action)
    assert crawler.skipped == {"logout link": 1, "excluded path": 1}


def test_a_browser_that_shows_nothing_leaves_the_crawl_as_it_was() -> None:
    crawler, rendered = _crawl({"/": '<html><a href="/about">about</a></html>', "/about": "x"}, {})
    assert set(crawler.pages) == {"/", "/about"} and crawler.finished
    assert rendered == [ORIGIN + "/", ORIGIN + "/about"][: len(rendered)]


# ── The plan ─────────────────────────────────────────────────────────────────


def test_rendering_is_planned_with_a_crawl_where_a_browser_is(make_target) -> None:
    t = make_target(ready=True)
    plain = build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, t, crawl=True)
    assert plain.crawl_render is False and "crawl_render" not in plain.as_dict()

    plan = build_plan(
        ScanProfile.FULL, ScanIntensity.ACTIVE, t, crawl=True, render=True, render_available=True
    )
    assert plan.crawl_render is True and plan.as_dict()["crawl_render"] is True
    assert any("rendered in a browser" in n and "GET only" in n for n in plan.notes)
    # Each page may ask for a bounded number of requests of its own, and the
    # browser is asked whether a reflection the scan finds runs.
    assert any(n.startswith("Reflected XSS is confirmed in that browser") for n in plan.notes)
    # …and whether a page's own script writes a parameter into the page.
    from app.scanning import dom_xss, prototype_pollution

    assert any(n.startswith("DOM-based XSS is looked for there too") for n in plan.notes)
    # …and whether a page that forbids no framing is drawn in a frame.
    from app.scanning import framing

    assert any(n.startswith("Framing is tried in that browser") for n in plan.notes)
    # …and whether it lets its address set a property of every object.
    assert any(n.startswith("Prototype pollution in the page") for n in plan.notes)
    assert plan.estimated_requests == plain.estimated_requests + (
        plan.crawl_max_pages * render.MAX_REQUESTS_PER_PAGE
        + render.MAX_ROUTE_REQUESTS
        + xss_confirm.request_bound()
        + dom_xss.request_bound()
        + framing.request_bound()
        + prototype_pollution.request_bound()
    )
    # Without the reflection check there is nothing to confirm.
    headers_only = build_plan(
        ScanProfile.FULL,
        ScanIntensity.ACTIVE,
        t,
        crawl=True,
        render=True,
        render_available=True,
        only_checks=[TestClass.SECURITY_HEADERS],
    )
    assert not any("Reflected XSS" in n for n in headers_only.notes)

    # Asked for where it cannot be: said, and not planned.
    none = build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, t, crawl=True, render=True)
    assert none.crawl_render is False and any("no browser is installed" in n for n in none.notes)
    alone = build_plan(
        ScanProfile.FULL, ScanIntensity.ACTIVE, t, render=True, render_available=True
    )
    assert alone.crawl_render is False and any("part of a crawl" in n for n in alone.notes)


def test_the_note_says_what_was_not_sent() -> None:
    stats = render.RenderStats(pages=3, requests=14, writes=2, off_origin=5, off_origin_scripts=1)
    said = stats.note()
    assert "3 page(s) rendered in a browser (14 request(s))" in said
    assert "2 that would change something" in said and "5 to other hosts" in said
    assert (
        render.RenderStats(error="Chromium did not start: no sandbox")
        .note()
        .startswith("pages were not rendered — Chromium did not start")
    )


# ── A single-page application ────────────────────────────────────────────────

_SHELL = """<!doctype html><html><head><title>App</title>
<link rel="icon" href="/admin/favicon.png"></head><body>
<div id="app"></div><a href="#/files">Files</a>
<button routerlink="/reports">Reports</button>
<img src="/logo.png"><script src="https://cdn.other.test/lib.js"></script>
<script src="/app.js"></script></body></html>"""

_APP_JS = """
fetch('/api/items?page=1').then(r => r.json()).then(j => {
  const a = document.createElement('a');
  a.href = '/api/greet?name=' + j.user; a.textContent = 'greet';
  document.body.appendChild(a);
});
fetch('/api/track', {method: 'POST', body: 'x'}).catch(() => {});
fetch('/admin/stats').catch(() => {});
fetch('/api/guarded?name=x').catch(() => {});
fetch('/old-items').catch(() => {});
try { new WebSocket('ws://' + location.host + '/socket'); } catch (e) {}
window.addEventListener('hashchange', () => {
  if (location.hash === '#/files') {
    fetch('/api/file?name=readme.txt');
    fetch('/api/preview?url=' + encodeURIComponent('https://cdn.example.test/a.png'));
  }
  if (location.hash === '#/reports') fetch('/api/reports?year=2026');
});
"""

_PASSWD = "root:x:0:0:root:/root:/bin/bash\n"

_VIEWS = """<!doctype html><html><body><div id="o"></div>
<a href="#/home">Home</a> <a href="#/search">Search</a> <a href="#/find">Find</a>
<script>
function draw() {
  const at = location.hash.indexOf('?');
  const view = at < 0 ? location.hash : location.hash.slice(0, at);
  const q = new URLSearchParams(at < 0 ? '' : location.hash.slice(at + 1)).get('q') || '';
  const out = document.getElementById('o');
  fetch('/api/me?fields=id');
  const asked = (path) => fetch(path + '?q=' + encodeURIComponent(q)).then(r => r.json());
  if (view === '#/search') asked('/api/search').then(() => { out.innerHTML = q; });
  if (view === '#/find') asked('/api/find').then(() => { out.textContent = q; });
}
window.addEventListener('hashchange', draw); draw();
</script></body></html>"""


@pytest.fixture
def spa():
    """A site that is a shell and a script: nothing of it is in the HTML."""
    state = SimpleNamespace(requests=[], port=0, fixed=False)

    class Handler(http.server.BaseHTTPRequestHandler):
        def _answer(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            parts = urlsplit(self.path)
            query = parse_qs(parts.query, keep_blank_values=True)
            sent = {name.lower(): value for name, value in self.headers.items()}
            state.requests.append((self.command, self.path, sent))
            code, ctype, body, extra = 200, "application/json", "{}", {}
            if parts.path == "/":
                ctype, body = "text/html", _SHELL
            elif parts.path == "/app.js":
                ctype, body = "application/javascript", _APP_JS
            elif parts.path == "/api/items":
                body = json.dumps({"user": "bob", "items": [1, 2]})
            elif parts.path == "/old-items":
                code, extra = 302, {"Location": "/api/items?page=2&legacy=1"}
            elif parts.path.startswith("/dom/"):
                # Pages whose own script takes a value from the address. The
                # server writes nothing of it back, whatever it is.
                read = "new URLSearchParams(location.search).get('v') || ''"
                ctype = "text/html"
                if parts.path == "/dom/write":  # as a language picker does it
                    body = (
                        "<html><form><select name=v><script>var v = " + read + ";"
                        'document.write("<option value=\'" + v + "\'>" + v + "</option>");'
                        "</script><option>English</option></select></form></html>"
                    )
                elif parts.path == "/dom/href":
                    # …and as many a page does it: from the address as the
                    # browser holds it, decoded with decodeURI, which leaves
                    # an encoded "=" or "/" as it is.
                    body = (
                        "<html><form><select name=v><script>"
                        "var at = document.location.href.indexOf('v=');"
                        "if (at >= 0) { var v = document.location.href.substring(at + 2);"
                        'document.write("<option value=\'" + v + "\'>" + decodeURI(v) + '
                        '"</option>"); }'
                        "</script><option>English</option></select></form></html>"
                    )
                elif parts.path == "/dom/inner":
                    body = (
                        "<html><div id=o></div><script>"
                        "document.getElementById('o').innerHTML = " + read + ";</script></html>"
                    )
                elif parts.path == "/dom/guarded":  # the same, under a policy
                    body = (
                        "<html><div id=o></div><script nonce=n1>"
                        "document.getElementById('o').innerHTML = " + read + ";</script></html>"
                    )
                    extra = {"Content-Security-Policy": "script-src 'nonce-n1'"}
                else:  # /dom/text: written as text, which is all it is
                    body = (
                        "<html><div id=o></div><script>"
                        "document.getElementById('o').textContent = " + read + ";</script></html>"
                    )
            elif parts.path in ("/api/search", "/api/find"):
                # What a view is drawn from comes back late: in a scan every
                # read of a page waits its turn at the scan's rate.
                time.sleep(2.2)
            elif parts.path == "/views":
                # An application that keeps its views after the #: each reads
                # its own parameter there, asks the API with it, and draws.
                ctype, body = "text/html", _VIEWS
            elif parts.path == "/api/greet":
                import re

                name = re.sub(
                    r"\{\{(\d+)\*(\d+)\}\}",
                    lambda x: str(int(x.group(1)) * int(x.group(2))),
                    query.get("name", [""])[0],
                )
                ctype, body = "text/html", f"<html>Hello {name}</html>"
            elif parts.path == "/api/guarded":
                # Writes the value back as it came, under a policy that lets
                # no inline script run.
                ctype, body = "text/html", f"<html>Hello {query.get('name', [''])[0]}</html>"
                extra = {"Content-Security-Policy": "default-src 'none'"}
            elif parts.path == "/api/encoded":
                import html as html_lib

                shown = html_lib.escape(query.get("name", [""])[0])
                ctype, body = "text/html", f"<html>Hello {shown}</html>"
            elif parts.path == "/api/file":
                name = query.get("name", [""])[0]
                ctype = "text/plain"
                leaks = name.endswith("etc/passwd") and not state.fixed
                body = _PASSWD if leaks else "a readme"
            elif parts.path == "/api/preview":
                # Fetches what it is handed — when that is on this machine.
                target = urlsplit(query.get("url", [""])[0])
                if target.hostname == "127.0.0.1" and target.port:
                    try:
                        conn = http.client.HTTPConnection("127.0.0.1", target.port, timeout=5)
                        conn.request("GET", target.path, headers={"User-Agent": "preview/1.0"})
                        conn.getresponse().read()
                        conn.close()
                    except OSError:
                        pass
            elif parts.path in ("/robots.txt", "/sitemap.xml", "/logo.png"):
                code, body = 404, "{}"
            data = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            for name, value in extra.items():
                self.send_header(name, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        do_GET = do_POST = do_HEAD = do_OPTIONS = _answer

        def log_message(self, *args: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    state.port = server.server_address[1]
    state.url = f"http://127.0.0.1:{state.port}"
    state.asked = lambda: [(m, p) for m, p, _h in state.requests]
    try:
        yield state
    finally:
        server.shutdown()


def _scan_client(spa, **options) -> ScopedHttpClient:
    now = datetime.now(UTC)
    return ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"127.0.0.1"}),
            allowed_ports=frozenset({spa.port}),
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
            allow_private_ips=True,
        ),
        rate_limiter=RateLimiter(200),
        **options,
    )


@pytest.fixture
def browser(monkeypatch):
    """Skip where a browser cannot be started; as root, without its sandbox
    (Chromium refuses to run sandboxed as root)."""
    if not render.available():
        pytest.skip("Node is not installed: the rendering crawl is not tested here")
    if os.geteuid() == 0:
        monkeypatch.setattr(get_settings(), "render_no_sandbox", True)

    def start(client: ScopedHttpClient, base_url: str, **options) -> render.Renderer:
        renderer = render.Renderer(client, base_url, user_agent="RiftScope-test/1.0", **options)
        try:
            renderer.start()
        except render.RenderUnavailable as e:
            pytest.skip(f"no browser here: {e}")
        started.append(renderer)
        return renderer

    started: list[render.Renderer] = []
    yield start
    for renderer in started:
        renderer.close()


def test_a_rendered_page_shows_what_its_scripts_do(spa, browser) -> None:
    client = _scan_client(spa, excluded_paths=("/admin",), extra_headers={"X-Tenant": "acme"})
    renderer = browser(client, spa.url + "/")
    shown = renderer.render(spa.url + "/")
    assert shown is not None and shown.status == 200 and shown.error == ""
    asked = {u.replace(spa.url, "") for _m, u, _k in shown.requests}
    # The script's calls, the one behind a route in the fragment included, and
    # the hop a redirect led to.
    assert {
        "/",
        "/app.js",
        "/api/items?page=1",
        "/old-items",
        "/api/items?page=2&legacy=1",
        "/api/file?name=readme.txt",
        # A view a router's attribute names, on a button: opened as the route
        # in the fragment that it is, where the application keeps its views.
        "/api/reports?year=2026",
    } <= asked
    assert "/reports" not in asked and spa.url + "/#/reports" in shown.links
    assert any(u.startswith("/api/preview?url=") for u in asked)
    # A link the script added once its data had arrived.
    assert spa.url + "/api/greet?name=bob" in shown.links

    received = spa.asked()
    # Nothing that writes, nothing excluded, no image; and the other host was
    # never asked (it does not exist: the proxy would have refused it too).
    assert all(method == "GET" for method, _ in received)
    assert not any(
        path.startswith(("/admin", "/logo.png", "/api/track", "/socket", "/favicon"))
        for _, path in received
    )
    # Every request the target received is one the scan's client admitted,
    # carries the target's extra header and the plan's User-Agent…
    logged = [r.url.replace(spa.url, "") for r in client.records if r.allowed]
    assert sorted(path for _, path in received) == sorted(logged)
    assert all(h.get("x-tenant") == "acme" for _m, _p, h in spa.requests)
    assert all(h.get("user-agent") == "RiftScope-test/1.0" for _m, _p, h in spa.requests)
    # …and what it refused is on record, with why.
    refused = [(r.url.replace(spa.url, ""), r.reasons) for r in client.records if not r.allowed]
    assert ("/admin/stats", ["excluded path skipped"]) in refused
    # (A browser that asks for the page's icon through the interception is
    # refused it the same way; one that does not ends at the dead end below.)
    assert all(p.startswith("/admin/") and why == ["excluded path skipped"] for p, why in refused)
    stats = renderer.stats
    assert (stats.pages, stats.writes, stats.routes) == (1, 1, 2)
    assert stats.refused == len(refused)
    assert stats.off_origin >= 1 and stats.off_origin_scripts == 1
    assert stats.requests == len(logged)
    # What was admitted went out through the scope proxy, from the script that
    # drives the browser. Chromium itself had nowhere to send anything: what
    # it tried on its own (the page's icon, its socket) ended at a dead end.
    renderer.close()
    assert renderer.proxied >= 1
    assert renderer.stats.unasked >= 1


def test_a_script_placed_in_a_parameter_is_seen_to_run_or_not(spa, browser) -> None:
    client = _scan_client(spa)
    renderer = browser(client, spa.url + "/")
    ran = xss_confirm.confirm(renderer, spa.url + "/api/greet?name=bob", "name")
    assert ran.ran and ran.tried == 1 and ran.context == "markup"
    # Written back encoded, or under a policy that runs no inline script:
    # every variation was loaded, and none ran.
    for path in ("/api/encoded?name=bob", "/api/guarded?name=bob"):
        tried = xss_confirm.confirm(renderer, spa.url + path, "name")
        assert not tried.ran and tried.tried == xss_confirm.VARIATIONS
    # A load is the document (and its scripts): nothing else, each admitted.
    paths = {urlsplit(r.url).path for r in client.records}
    assert paths == {"/api/greet", "/api/encoded", "/api/guarded"}
    assert all(r.allowed for r in client.records)
    assert renderer.stats.confirm_loads == 1 + 2 * xss_confirm.VARIATIONS

    from app.scanning.normalize import RawFinding

    def filed() -> RawFinding:
        return RawFinding(
            title="Unescaped reflection of parameter 'name'",
            description="… This may be exploitable as reflected XSS — a human must confirm.",
            severity="medium",
            confidence=Confidence.MEDIUM,
            cwe="CWE-79",
            owasp_category="A03:2021",
            cvss_vector="",
            endpoint="/api/greet",
            param="name",
            evidence="Sent name=…",
        )

    confirmed, not_confirmed = filed(), filed()
    xss_confirm.apply(confirmed, ran)
    assert confirmed.title == "Reflected XSS in parameter 'name' (confirmed in a browser)"
    assert confirmed.confidence == Confidence.HIGH and "a human must confirm" not in (
        confirmed.description
    )
    assert "Confirmed in a browser" in confirmed.evidence
    xss_confirm.apply(not_confirmed, tried)
    assert not_confirmed.title.startswith("Unescaped reflection")
    assert "Not confirmed in a browser: 5 variation(s)" in not_confirmed.evidence
    assert "not the same as safe" in not_confirmed.evidence


def test_markup_a_pages_own_script_writes_is_seen_in_the_browser(spa, browser) -> None:
    """The server writes nothing of the value back, so the reflection check
    has nothing to read: only a browser sees what the page's script does."""
    from app.scanning import dom_xss

    client = _scan_client(spa)
    renderer = browser(client, spa.url + "/")
    found = {}
    for page in ("write", "href", "inner", "text", "guarded"):
        url = f"{spa.url}/dom/{page}?v=English"
        found[page] = list(dom_xss.check(renderer, url, dom_xss.parameters(url, (), set())))
    # Written with document.write, and set as innerHTML: each ran a script.
    [wrote], [inner] = found["write"], found["inner"]
    # A page that reads its address as the browser holds it and decodes it
    # with decodeURI: found only by a value encoded as a browser encodes one.
    [href] = found["href"]
    assert href.endpoint == "/dom/href" and "document.write" in href.evidence
    assert wrote.title == "Page's own script writes parameter 'v' into the page as markup"
    assert (wrote.cwe, wrote.endpoint, wrote.param) == ("CWE-79", "/dom/write", "v")
    assert wrote.confidence == Confidence.HIGH and wrote.test_class == "input_reflection"
    assert "document.write" in wrote.evidence and "innerHTML" in inner.evidence
    assert "The server does not write the value back" in wrote.description
    # Written as text, or under a policy that runs no inline script: nothing,
    # after every variation was loaded.
    assert found["text"] == [] and found["guarded"] == []
    # Each load was a GET of the page, asked of the scan's client.
    assert {r.method for r in client.records} == {"GET"} and all(r.allowed for r in client.records)
    assert {urlsplit(r.url).path for r in client.records} == {
        "/dom/write",
        "/dom/href",
        "/dom/inner",
        "/dom/text",
        "/dom/guarded",
    }
    assert renderer.stats.confirm_loads <= 5 * dom_xss.VARIATIONS
    # The value goes as a browser would send it: what a script may decode
    # itself is left for it, and what would end the query is not.
    sent = dom_xss.address("http://t/p?a=1&v=old", "v", "<s>x=1;y('a/b')&#</s>")
    assert sent == "http://t/p?a=1&v=%3Cs%3Ex=1;y(%27a/b%27)%26%23%3C/s%3E"

    # Which parameters are asked about: the page's own first, then what the
    # crawl saw it take; not one a reflection was found in; two at most.
    names = dom_xss.parameters("http://t/p?a=1&b=2", ("c", "a"), set())
    assert names == ["a", "b"]
    assert dom_xss.parameters("http://t/p?a=1", ("c", "d"), {"a"}) == ["c", "d"]
    assert dom_xss.parameters("http://t/p", (), set()) == []
    # …and a few views kept in the fragment, one parameter each: such a load
    # lets the application read its API, which it draws the view from.
    assert dom_xss.request_bound() == dom_xss.VARIATIONS * (
        dom_xss.MAX_PAGES * dom_xss.MAX_PARAMS * render.MAX_CONFIRM_REQUESTS
        + dom_xss.MAX_VIEWS * render.MAX_VIEW_CONFIRM_REQUESTS
    )
    # Each parameter once, at the first view seen to pass it on; what every
    # view sends comes last.
    # Each parameter once: first one a view sent to a function named as the
    # view is, at that view; then at the first view seen to pass it on; what
    # every view sends comes last.
    views = [
        ("http://t/", "#/home", ("fields", "q"), ()),
        ("http://t/", "#/orders", ("fields", "q", "page"), ()),
        ("http://t/", "#/search", ("fields", "q"), ("q",)),
    ]
    assert dom_xss.views_to_ask(views) == [
        ("http://t/", "#/search", "q"),
        ("http://t/", "#/orders", "page"),
        ("http://t/", "#/home", "fields"),
    ]
    assert dom_xss.view_address("http://t/app/?v=2", "#/search", "q", "<b>'x'") == (
        "http://t/app/?v=2#/search?q=%3Cb%3E%27x%27"
    )


def test_a_view_kept_in_the_fragment_is_asked_about_its_own_parameter(spa, browser) -> None:
    """An application drawn in the browser reads a view's parameter from the
    part of the address the server never sees (#/search?q=…), and draws the
    view from what its API answers. Which parameter a view takes is read off
    what it was seen to ask its API with; the load that asks lets it read."""
    from app.scanning import dom_xss

    client = _scan_client(spa)
    renderer = browser(client, spa.url + "/views")
    shown = renderer.render(spa.url + "/views")
    views = {route: (names, own) for route, names, own in shown.views}
    # /api/search is named as the view #/search is: its q is the view's own.
    assert views["#/search"] == (("fields", "q"), ("q",))
    assert views["#/find"] == (("fields", "q"), ("q",))
    assert views["#/home"] == (("fields",), ())
    asks = dom_xss.views_to_ask([(spa.url + "/views", r, n, o) for r, n, o in shown.views])
    assert asks[0][1:] == ("#/search", "q")

    [found] = list(dom_xss.check_view(renderer, spa.url + "/views", "#/search", "q"))
    assert (found.cwe, found.endpoint, found.param) == ("CWE-79", "/views#/search", "q")
    assert found.confidence == Confidence.HIGH and "innerHTML" in found.evidence
    assert "after the #" in found.description
    # (The view's data came back after two seconds: asked before it was
    # drawn, the browser would have seen nothing.)
    # The twin writes the same value as text: nothing, after every variation.
    assert list(dom_xss.check_view(renderer, spa.url + "/views", "#/find", "q")) == []
    # Nothing but reads went out.
    assert {m for m, _p in spa.asked()} == {"GET"}


def test_a_page_is_held_to_the_scans_request_budget(spa, browser) -> None:
    client = _scan_client(spa, max_requests=2)
    renderer = browser(client, spa.url + "/")
    with pytest.raises(RequestBudgetExhausted):
        renderer.render(spa.url + "/")
    time.sleep(0.3)
    assert len(spa.asked()) == 2
    # The browser is gone with the budget.
    assert renderer.render(spa.url + "/") is None


def test_a_halt_ends_the_page_and_the_browser(spa, browser) -> None:
    halted = threading.Event()
    client = _scan_client(spa, halt_check=halted.is_set)
    renderer = browser(client, spa.url + "/", halt_check=halted.is_set)
    assert renderer.render(spa.url + "/api/greet?name=x") is not None
    before = len(spa.asked())
    halted.set()
    with pytest.raises(ScanHalted):
        renderer.render(spa.url + "/")
    time.sleep(0.3)
    assert len(spa.asked()) == before


def test_a_browser_that_cannot_start_says_why(spa, monkeypatch) -> None:
    if not render.available():
        pytest.skip("Node is not installed")
    monkeypatch.setenv("RS_CHROMIUM_PATH", "/nonexistent/chromium")
    renderer = render.Renderer(_scan_client(spa), spa.url + "/", user_agent="x")
    with pytest.raises(render.RenderUnavailable) as e:
        renderer.start()
    assert "Chromium did not start" in str(e.value)
    assert renderer.render(spa.url + "/") is None


_PLAYWRIGHT_SANDBOX = (
    "Chromium sandboxing failed! | To avoid the sandboxing issue, do either of the following: "
    "| - (preferred): Configure your environment to support sandboxing "
    "| - (alternative): Launch Chromium without sandbox using 'chromiumSandbox: false' option"
)


def test_a_sandbox_that_is_not_allowed_is_said_with_its_fix_first() -> None:
    said = render._start_failure(_PLAYWRIGHT_SANDBOX, no_sandbox=False)
    # Callers quote the first 200 characters; the fix must be in them.
    assert "deploy/seccomp-chromium.json" in said[:200]
    assert "RS_RENDER_SANDBOX=auto" in said[:200]
    assert "chromiumSandbox" not in said


def test_another_start_failure_is_said_as_chromium_said_it() -> None:
    assert render._start_failure("Executable doesn't exist", no_sandbox=False) == (
        "Chromium did not start: Executable doesn't exist"
    )
    # Already without the sandbox: telling them to turn it off would not help.
    said = render._start_failure(_PLAYWRIGHT_SANDBOX, no_sandbox=True)
    assert "RS_RENDER_SANDBOX" not in said


class _Starts(render.Renderer):
    """A renderer whose browser is not started: it notes how it was asked to
    start, and refuses the sandbox where the "host" does."""

    def __init__(self, *, refuses_sandbox: bool) -> None:
        self.asked: list[bool] = []
        self.refuses_sandbox = refuses_sandbox
        self._dead = False
        self._messages = None  # type: ignore[assignment]
        self._stderr = None  # type: ignore[assignment]

    def _start(self, *, no_sandbox: bool) -> None:
        self.asked.append(no_sandbox)
        if self.refuses_sandbox and not no_sandbox:
            self._dead = True
            raise render.RenderUnavailable("Chromium did not start: its sandbox…", sandbox=True)


@pytest.fixture
def sandbox_setting(monkeypatch):
    """RS_RENDER_SANDBOX for one test, on a host of which nothing is known yet."""
    monkeypatch.setattr(render, "_sandbox_seen", None)
    monkeypatch.setattr(get_settings(), "render_no_sandbox", False)

    def choose(mode: str) -> None:
        monkeypatch.setattr(get_settings(), "render_sandbox", mode)

    return choose


def test_auto_starts_with_the_sandbox_where_the_host_allows_it(sandbox_setting) -> None:
    sandbox_setting("auto")
    renderer = _Starts(refuses_sandbox=False)
    renderer.start()
    assert renderer.asked == [False]
    assert renderer.sandboxed is True
    assert render.sandbox_state() is True


def test_auto_starts_without_the_sandbox_where_the_host_refuses_it_and_asks_once(
    sandbox_setting,
) -> None:
    sandbox_setting("auto")
    first = _Starts(refuses_sandbox=True)
    first.start()
    # With it, then without: and it is a browser that runs, not a stopped one.
    assert first.asked == [False, True]
    assert first.sandboxed is False
    assert first._dead is False
    assert render.sandbox_state() is False
    # The next browser of this process is not started twice.
    second = _Starts(refuses_sandbox=True)
    second.start()
    assert second.asked == [True]
    assert second.sandboxed is False


def test_required_never_starts_without_the_sandbox(sandbox_setting) -> None:
    sandbox_setting("required")
    renderer = _Starts(refuses_sandbox=True)
    with pytest.raises(render.RenderUnavailable) as e:
        renderer.start()
    assert renderer.asked == [False]
    assert e.value.sandbox is True
    # Nothing started: nothing is known of what a start would be like.
    assert render.sandbox_state() is None


def test_off_and_the_older_switch_never_try_the_sandbox(sandbox_setting, monkeypatch) -> None:
    sandbox_setting("off")
    renderer = _Starts(refuses_sandbox=True)
    renderer.start()
    assert renderer.asked == [True]
    assert renderer.sandboxed is False

    sandbox_setting("required")
    monkeypatch.setattr(get_settings(), "render_no_sandbox", True)
    assert render.sandbox_mode() == "off"
    older = _Starts(refuses_sandbox=True)
    older.start()
    assert older.asked == [True]


def test_a_start_that_fails_for_another_reason_is_not_tried_again(sandbox_setting) -> None:
    sandbox_setting("auto")

    class Missing(_Starts):
        def _start(self, *, no_sandbox: bool) -> None:
            self.asked.append(no_sandbox)
            raise render.RenderUnavailable("Chromium did not start: Executable doesn't exist")

    renderer = Missing(refuses_sandbox=False)
    with pytest.raises(render.RenderUnavailable):
        renderer.start()
    assert renderer.asked == [False]


# ── All of it: a scan of the application ─────────────────────────────────────


@pytest.fixture
def callback(monkeypatch):
    """The callback listener, running, on an address of this machine."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    monkeypatch.setattr(get_settings(), "oast_public_url", f"http://127.0.0.1:{port}")
    monkeypatch.setattr(get_settings(), "oast_grace_seconds", 4.0)
    loop = asyncio.new_event_loop()
    stop: asyncio.Event | None = None

    async def run() -> None:
        nonlocal stop
        stop = asyncio.Event()
        ready.set()
        await oast_listener.serve("127.0.0.1", port, get_sessionmaker(), stop)

    ready = threading.Event()
    thread = threading.Thread(target=lambda: loop.run_until_complete(run()), daemon=True)
    thread.start()
    ready.wait(5)
    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            break
        except OSError:
            time.sleep(0.1)
    yield port
    assert stop is not None
    loop.call_soon_threadsafe(stop.set)
    thread.join(10)


def test_a_single_page_application_is_crawled_probed_and_heard(
    client, db, make_project, make_user, login, spa, browser, callback
) -> None:
    lead = make_user(Role.LEAD)
    project = make_project(status=ProjectStatus.ACTIVE)
    project.allow_private_ips = True
    creator = db.query(User).first()
    target = Target(
        project_id=project.id,
        type="web_app",
        label="Single-page app",
        base_url=spa.url,
        hostname="127.0.0.1",
        verification_token="x",
        created_by=creator.id,
        verification_status=VerificationStatus.VERIFIED,
        verification_method=VerificationMethod.SIGNED_LETTER,
        verified_at=datetime.now(UTC),
        verified_by=creator.id,
        status=TargetStatus.READY,
        scan_settings={"excluded_paths": ["/admin"]},
    )
    db.add(target)
    db.commit()
    login(lead)
    # (Is a browser here at all? The fixture skips the test when it is not.)
    browser(_scan_client(spa), spa.url + "/").close()
    spa.requests.clear()

    r = client.post(
        f"/api/targets/{target.id}/scans",
        json={
            "profile": "full",
            "intensity": "active",
            "checks": ["input_reflection", "injection_probes", "out_of_band"],
            "crawl": True,
            "render": True,
            "rate_per_second": 50,
        },
    )
    assert r.status_code == 201, r.text
    scan = r.json()
    assert scan["plan"]["crawl_render"] is True
    assert scan["plan"]["test_classes"] == ["input_reflection", "injection_probes", "out_of_band"]
    assert client.post(f"/api/scans/{scan['id']}/approve", json={}).status_code == 200
    deadline = time.time() + 120
    while time.time() < deadline:
        done = client.get(f"/api/scans/{scan['id']}").json()
        if done["status"] in ("completed", "failed", "killed", "blocked"):
            break
        time.sleep(0.3)
    assert done["status"] == "completed", done

    crawl = done["engines"]["crawl"]
    stored = stored_diagnostics(db, done)
    assert crawl["rendered"] >= 1 and "rendered in a browser" in stored.engines["crawl"]["detail"]
    # Pages nothing in the HTML names: the calls of the application's script.
    assert {"/api/items", "/api/file", "/api/preview", "/api/greet"} <= set(crawl["pages"])
    assert crawl["params"]["/api/file"] == ["name"]
    # The same calls are kept by their shape, for a person to send to the
    # Function Catalog — where each waits to be approved, and none is sent.
    assert (
        crawl["seen_api"] >= 4
        and "kept by their shape (no values)" in stored.engines["crawl"]["detail"]
    )
    asked_before = len(spa.requests)
    r = client.post(f"/api/scans/{scan['id']}/seen-api/import")
    assert r.status_code == 201, r.text
    proposed = {(f["method"], f["path"]): f["status"] for f in r.json()["functions"]}
    assert {("GET", "/api/items"), ("GET", "/api/file")} <= set(proposed)
    assert set(proposed.values()) == {"pending"} and len(spa.requests) == asked_before

    found = {
        (f["cwe"], f["endpoint"], f["param"])
        for f in client.get(f"/api/targets/{target.id}/findings").json()
    }
    assert ("CWE-22", "/api/file", "name") in found  # a file read by a climbing path
    assert ("CWE-1336", "/api/greet", "name") in found  # a template that ran the value
    assert ("CWE-918", "/api/preview", "url") in found  # a fetch the listener heard
    # A reflection the browser ran is filed as confirmed; one a policy stopped
    # stays as the reflection check filed it, and says what was tried.
    reflected = {
        f["endpoint"]: client.get(f"/api/findings/{f['id']}").json()
        for f in client.get(f"/api/targets/{target.id}/findings").json()
        if f["cwe"] == "CWE-79"
    }
    ran = reflected["/api/greet"]
    assert ran["title"] == "Reflected XSS in parameter 'name' (confirmed in a browser)"
    assert ran["confidence"] == "high" and "Confirmed in a browser" in ran["evidence"]
    held = reflected["/api/guarded"]
    assert held["title"].startswith("Unescaped reflection")
    assert "Not confirmed in a browser" in held["evidence"]
    # The run says that its browser was asked, and the coverage matrix reads
    # it: a script that ran is the script-execution case's finding.
    assert done["engines"]["input_reflection"]["subtests"] == {"browser": "ran"}
    matrix = client.get(f"/api/targets/{target.id}/methodology").json()
    cases = {row["id"]: row["status"] for row in matrix["items"]}
    assert cases["WSTG-CLNT-02"] == "finding" and cases["WSTG-CLNT-01"] != "not_tested"

    # What reached the target: GET only, never the excluded path, and every
    # request within the plan's estimate.
    assert all(method in ("GET", "HEAD", "OPTIONS") for method, _ in spa.asked())
    assert not any(path.startswith("/admin") for _, path in spa.asked())
    assert done["requests_made"] <= scan["plan"]["estimated_requests"]
    log = client.get(f"/api/scans/{scan['id']}/requests?limit=2000").json()
    assert any(row["check"] == "crawl" and "/api/items?page=1" in row["url"] for row in log)

    # A retest asks about the finding's own parameter, where it was seen —
    # and for the fetch, hears the callback again.
    by_cwe = {f["cwe"]: f for f in client.get(f"/api/targets/{target.id}/findings").json()}

    def retested(cwe: str) -> dict:
        fid = by_cwe[cwe]["id"]
        assert client.post(f"/api/findings/{fid}/retest", json={}).status_code == 200
        end = time.time() + 60
        while time.time() < end:
            f = client.get(f"/api/findings/{fid}").json()
            if f["status"] != "retest":
                return f
            time.sleep(0.2)
        raise AssertionError("the retest never ended")

    assert retested("CWE-22")["status"] == "reopened"
    assert retested("CWE-918")["status"] == "reopened"
    spa.fixed = True
    fixed = retested("CWE-22")
    assert fixed["status"] == "closed" and fixed["retest_reproduced"] is False


def test_a_script_that_ran_is_pictured_only_where_screenshots_are_kept(spa, browser) -> None:
    """A project that keeps screenshots gets the page with the script having
    run; one that does not is handed none. Nothing is asked of the target
    for the picture."""
    from app.scanning.normalize import RawFinding

    def finding() -> RawFinding:
        return RawFinding(
            title="Reflected input",
            description="",
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            cwe="CWE-79",
            owasp_category="",
            cvss_vector="",
            endpoint="/api/greet",
            param="name",
        )

    without = browser(_scan_client(spa), spa.url + "/")
    ran = xss_confirm.confirm(without, spa.url + "/api/greet?name=bob", "name")
    assert ran.ran and ran.shot is None

    client = _scan_client(spa)
    kept = browser(client, spa.url + "/", screenshots=True)
    before = client.request_count
    ran = xss_confirm.confirm(kept, spa.url + "/api/greet?name=bob", "name")
    assert ran.ran and ran.shot is not None
    data, kind = ran.shot
    assert kind == "image/jpeg" and data.startswith(b"\xff\xd8")
    assert 1000 < len(data) <= exchanges.MAX_SCREENSHOT
    # The picture cost no request beyond the loads the confirmation makes.
    assert client.request_count - before == ran.tried
    rf = finding()
    xss_confirm.apply(rf, ran)
    assert rf.screenshot == ran.shot
