"""Whether a page that forbids no framing is drawn in a frame of another
site (app/scanning/framing.py, render_page.cjs ``framed``): asked of a real
browser, against pages that say nothing of framing and pages that forbid it
each way."""

import http.server
import os
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

import pytest
from cvss import CVSS3

from app.config import get_settings
from app.enums import Confidence, Severity
from app.scanning import framing, render
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import ScopedHttpClient

PAGES = {
    # path: (headers, body)
    "/open": ({}, "<h1>Transfer</h1><form method=post action=/pay><button>Pay</button></form>"),
    "/plain": ({}, "<h1>About</h1><p>Nothing to click here.</p>"),
    "/deny": ({"X-Frame-Options": "DENY"}, "<h1>Settings</h1><form><button>Save</button></form>"),
    "/same": ({"X-Frame-Options": "SAMEORIGIN"}, "<h1>Profile</h1><form><input name=a></form>"),
    "/csp": (
        {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'self'"},
        "<h1>Orders</h1><form><input name=a></form>",
    ),
    "/anyone": (
        {"Content-Security-Policy": "frame-ancestors *"},
        "<h1>Widget</h1><form><button>Vote</button></form>",
    ),
}


@dataclass
class Site:
    port: int = 0
    requests: list[tuple[str, str]] = field(default_factory=list)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"


@contextmanager
def serving() -> Iterator[Site]:
    site = Site()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:  # silence
            pass

        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            site.requests.append(("GET", path))
            headers, body = PAGES.get(path, ({}, ""))
            if path == "/":
                # The home page: links to the others, and no word on framing.
                body = "<h1>Home</h1>" + "".join(f'<a href="{p}">{p}</a> ' for p in PAGES)
            data = f"<!doctype html><html><body>{body}</body></html>".encode()
            self.send_response(200 if path in PAGES or path == "/" else 404)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    site.port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield site
    finally:
        server.shutdown()
        server.server_close()


def _client(site: Site) -> ScopedHttpClient:
    now = datetime.now(UTC)
    return ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"127.0.0.1"}),
            allowed_ports=frozenset({site.port}),
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
            allow_private_ips=True,
        ),
        rate_limiter=RateLimiter(200),
    )


@pytest.fixture
def browser(monkeypatch):
    if not render.available():
        pytest.skip("Node is not installed: the scan's browser is not tested here")
    if os.geteuid() == 0:
        monkeypatch.setattr(get_settings(), "render_no_sandbox", True)
    started: list[render.Renderer] = []

    def start(client: ScopedHttpClient, base_url: str) -> render.Renderer:
        renderer = render.Renderer(client, base_url, user_agent="RiftScope-test/1.0")
        try:
            renderer.start()
        except render.RenderUnavailable as e:
            pytest.skip(f"no browser here: {e}")
        started.append(renderer)
        return renderer

    yield start
    for renderer in started:
        renderer.close()


class _Session:
    def __init__(self, same_site: str) -> None:
        self.same_site = {"sid": same_site}


def _band(score: float) -> str:
    for name, top in (("info", 0.0), ("low", 3.9), ("medium", 6.9), ("high", 8.9)):
        if score <= top:
            return name
    return "critical"


def test_the_browser_draws_what_forbids_no_framing_and_refuses_what_does(browser) -> None:
    with serving() as site:
        client = _client(site)
        renderer = browser(client, site.url + "/")
        drawn = renderer.framed(f"{site.url}/open")
        assert drawn is not None and drawn["drew"] and drawn["controls"] == 2
        assert drawn["at"] == f"{site.url}/open"
        # The page around the frame is no site's, and nothing was fetched for it.
        assert drawn["parent"] == "null"
        # Chromium refuses each of the three ways of forbidding it.
        for path in ("/deny", "/same", "/csp"):
            refused = renderer.framed(f"{site.url}{path}")
            assert refused is not None and not refused["drew"], path
        # Only the framed documents were asked for: one GET each, the scan's own.
        assert site.requests == [("GET", p) for p in ("/open", "/deny", "/same", "/csp")]
        assert [r.method for r in client.records] == ["GET"] * 4
        assert all(urlsplit(r.url).hostname == "127.0.0.1" for r in client.records)


def test_a_page_seen_to_be_framed_is_a_finding_and_one_that_is_refused_is_not(browser) -> None:
    with serving() as site:
        client = _client(site)
        renderer = browser(client, site.url + "/")
        urls = [f"{site.url}{path}" for path in PAGES]
        pages = {url: client.get(url) for url in urls}
        # Asked only of the pages whose answer says nothing of framing. (One
        # that names everybody is the headers check's: "*" does not name the
        # page of no site this test frames with.)
        assert framing.candidates(urls, pages) == [f"{site.url}/open", f"{site.url}/plain"]
        before = len(site.requests)
        found = list(framing.check(renderer, urls, pages, _Session("None")))
        assert [f.endpoint for f in found] == ["/open", "/plain"]
        assert len(site.requests) - before == 2 <= framing.MAX_PAGES
        first, plain = found
        assert first.title == (
            "Page is drawn inside a frame of another site (seen in the scan's browser)"
        )
        assert (first.cwe, first.confidence) == ("CWE-1021", Confidence.HIGH)
        assert first.test_class == "security_headers" and first.param == "x-frame-options"
        # Controls to click on, and a session a browser sends along: medium.
        assert first.severity == Severity.MEDIUM and "SameSite=None" in first.description
        # Nothing to click on: low.
        assert plain.severity == Severity.LOW
        for f in found:
            assert _band(float(CVSS3(f.cvss_vector).scores()[0])) == f.severity.value
        # A session a browser keeps out of a cross-site frame: said, and low.
        [lax] = list(framing.check(renderer, urls[:1], pages, _Session("Lax")))
        assert lax.severity == Severity.LOW and "not marked SameSite=None" in lax.description
        # The pages that forbid it: the browser is not asked, and nothing is filed.
        only_closed = [f"{site.url}{p}" for p in ("/deny", "/same", "/csp", "/anyone")]
        before = len(site.requests)
        assert list(framing.check(renderer, only_closed, pages)) == []
        assert len(site.requests) == before


def test_without_a_page_read_or_a_browser_alive_nothing_is_asked() -> None:
    class Closed:
        alive = False

        def framed(self, url: str):  # pragma: no cover - must not be called
            raise AssertionError("a closed browser was asked")

    class Page:
        status = 200
        headers = {"content-type": "text/html"}
        text = "<html><body><form></form></body></html>"

    assert framing.candidates(["http://t.example/a"], {}) == []
    assert (
        list(framing.check(Closed(), ["http://t.example/a"], {"http://t.example/a": Page()})) == []
    )
    assert not framing.forbids_no_framing(None)
    assert framing.request_bound() == framing.MAX_PAGES * render.MAX_CONFIRM_REQUESTS


def test_a_rendering_scan_writes_what_its_browser_saw_into_the_finding_of_the_missing_header(
    client, db, make_project, make_user, login, browser
) -> None:
    """In a whole scan: the page whose missing header is on file gets one
    finding, saying what the browser saw; another page that is drawn gets one
    of its own; a page that forbids framing gets none."""
    import time

    from app.enums import ProjectStatus, TargetStatus, VerificationMethod, VerificationStatus
    from app.models import Target, User
    from app.rbac import Role

    with serving() as site:
        lead = make_user(Role.LEAD)
        project = make_project(status=ProjectStatus.ACTIVE)
        project.allow_private_ips = True
        creator = db.query(User).first()
        target = Target(
            project_id=project.id,
            type="web_app",
            label="Framed pages",
            base_url=site.url + "/",
            hostname="127.0.0.1",
            verification_token="x",
            created_by=creator.id,
            verification_status=VerificationStatus.VERIFIED,
            verification_method=VerificationMethod.SIGNED_LETTER,
            verified_at=datetime.now(UTC),
            verified_by=creator.id,
            status=TargetStatus.READY,
        )
        db.add(target)
        db.commit()
        login(lead)
        # (Is a browser here at all? The fixture skips the test when it is not.)
        browser(_client(site), site.url + "/").close()
        site.requests.clear()
        r = client.post(
            f"/api/targets/{target.id}/scans",
            json={
                "profile": "full",
                "intensity": "active",
                "checks": ["security_headers", "input_reflection"],
                "crawl": True,
                "render": True,
                "rate_per_second": 50,
            },
        )
        assert r.status_code == 201, r.text
        scan = r.json()
        assert scan["plan"]["crawl_render"] is True
        assert client.post(f"/api/scans/{scan['id']}/approve", json={}).status_code == 200
        deadline = time.time() + 150
        while time.time() < deadline:
            done = client.get(f"/api/scans/{scan['id']}").json()
            if done["status"] in ("completed", "failed", "killed", "blocked"):
                break
            time.sleep(0.3)
        assert done["status"] == "completed", done

        findings = client.get(f"/api/targets/{target.id}/findings").json()
        about_framing = [f for f in findings if f["param"] == "x-frame-options"]
        by_path = {f["endpoint"]: f for f in about_framing}
        # The same fact of three answers is one finding, kept at the shortest
        # address and naming the others (runner._grouped); it says what the
        # browser saw.
        assert len(about_framing) == len(by_path) == 1
        assert set(by_path) == {"/"}
        for f in about_framing:
            assert f["title"].startswith("Page is drawn inside a frame of another site")
            assert f["confidence"] == "high"
        home = client.get(f"/api/findings/{by_path['/']['id']}").json()
        assert home["test_class"] == "security_headers"
        assert sorted(home["affected"]) == ["/open", "/plain"]
        # What the headers check read is kept under what the browser saw.
        assert "the frame drew" in home["evidence"]
        assert "Response headers present" in home["evidence"]
        # Only GETs, and within what the plan counted.
        assert {m for m, _p in site.requests} == {"GET"}
        assert done["requests_made"] <= scan["plan"]["estimated_requests"]
