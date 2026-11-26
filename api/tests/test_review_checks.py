"""What a second, adversarial reading of the built-in web checks found, each
with the neighbouring case that must stay as it was: pages longer than the
old read limit, a base URL that redirects, answers a firewall gives, values
an application rewrites before it echoes them, and findings that were filed
once per page or once per build for one fact."""

import html
import http.server
import itertools
import json
import socketserver
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlsplit

import pytest

from app.enums import (
    Confidence,
    ScanIntensity,
    ScanProfile,
    Severity,
    TargetAuthKind,
    TestClass,
)
from app.scanning import checks as c
from app.scanning import markup, reflection, wordlists
from app.scanning.auth import MAX_LOGIN_REDIRECTS, AuthSession, AuthSpec
from app.scanning.checks import CheckContext, run_check
from app.scanning.crawl import Crawler
from app.scanning.cve_feed import CveFeed
from app.scanning.normalize import RawFinding, cvss_base_score, normalize, redact
from app.scanning.planner import (
    _INTENSITY_CHECKS,
    build_plan,
    estimate_requests,
    login_requests,
)
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import (
    MAX_BODY_BYTES,
    MAX_LOGIN_PAGE_LOOKUPS,
    MAX_NEEDLESS_RELOGINS,
    MAX_RELOGINS,
    ScopedHttpClient,
)

from .test_scan_checks import HOST, NOW, _client, _page, _run

BASE = f"https://{HOST}/"
MARKER = "riftscope-oob.example"
AWS_KEY = "AKIAIOSFODNN7ABCDEFG"
JQUERY_BANNER = "/*! jQuery v1.8.3 jquery.com | jquery.org/license */\n"


def _q(url: str, name: str) -> str:
    return parse_qs(urlsplit(url).query, keep_blank_values=True).get(name, [""])[0]


def _html(body: str, status: int = 200, **headers):
    return status, {"Content-Type": "text/html; charset=utf-8", **headers}, body


def _only(found):
    assert len(found) == 1, [f.title for f in found]
    return found[0]


def _in_band(f: RawFinding) -> bool:
    low, high = c._SEVERITY_BAND[f.severity]
    return low <= cvss_base_score(f.cvss_vector) <= high


def _by_path(pages: dict):
    """A site that answers each path with what ``pages`` says (a tuple, or a
    function of the URL), and 404 for the rest."""

    def handler(m, u, h):
        answer = pages.get(urlsplit(u).path)
        if answer is None:
            return 404, {"Content-Type": "text/html"}, "<html>not found</html>"
        return answer(u) if callable(answer) else answer

    return handler


# ── Pages longer than the old read limit ─────────────────────────────────────

_PAD = "<p>" + ("lorem ipsum dolor sit amet " * 40) + "</p>\n"


class _LongPages(http.server.BaseHTTPRequestHandler):
    """A real server (the read limit is the transport's, not a scripted
    sender's): a page of ordinary markup whose form, scripts, search echo and
    last link come after the first 64 kB."""

    def log_message(self, *args) -> None:
        pass

    def _send(self, ctype: str, body: str) -> None:
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        parts = urlsplit(self.path)
        if parts.path == "/static/app.js":
            return self._send(
                "application/javascript",
                JQUERY_BANNER + "var a = 1;\n//# sourceMappingURL=app.js.map\n",
            )
        if parts.path == "/static/app.js.map":
            # The original source — and the key left in it — lies past 64 kB.
            return self._send(
                "application/json",
                json.dumps(
                    {
                        "version": 3,
                        "sources": ["src/a.ts"],
                        "mappings": "AAAA;" * 16000,
                        "sourcesContent": [f"const AWS = '{AWS_KEY}'; // prod"],
                    }
                ),
            )
        if parts.path == "/":
            q = parse_qs(parts.query).get("q", [""])[0]
            tail = (
                f"<p>You searched for {q}</p>"
                '<form method="post" action="/transfer"><input name="amount"></form>'
                '<a href="/late-admin-console">console</a>'
                '<script src="/static/app.js"></script></body></html>'
            )
            return self._send("text/html", "<!doctype html><html><body>" + _PAD * 70 + tail)
        self._send("text/html", "<html>a page</html>")


class _LocalServer(http.server.ThreadingHTTPServer):
    def server_bind(self) -> None:
        # Without the name lookup the standard server makes for its own
        # address (seconds, where the resolver is slow).
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


@pytest.fixture
def long_pages() -> Iterator[str]:
    server = _LocalServer(("127.0.0.1", 0), _LongPages)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}/"
    server.shutdown()
    server.server_close()


def _local_client() -> ScopedHttpClient:
    now = datetime.now(UTC)
    return ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"127.0.0.1"}),
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
            allow_private_ips=True,
        ),
        rate_limiter=RateLimiter(1000, sleep=lambda s: None),
    )


def test_what_a_page_carries_after_its_first_64_kb_is_read(long_pages) -> None:
    assert len(_PAD * 70) > MAX_BODY_BYTES
    client = _local_client()
    ctx = CheckContext()
    content = run_check(TestClass.PAGE_CONTENT, client, long_pages, ctx)
    assert "anti-csrf-token" in [f.param for f in content]
    scripts = run_check(TestClass.CLIENT_SCRIPTS, client, long_pages, ctx)
    assert "js-library:jquery" in [f.param for f in scripts]
    reflected = run_check(TestClass.INPUT_REFLECTION, client, long_pages, ctx)
    assert [(f.param, f.cwe) for f in reflected] == [("q", "CWE-79")]
    # The whole page was there to read: nothing is reported as not looked at.
    assert ctx.gaps == [] and len(ctx.pages[long_pages].text) > MAX_BODY_BYTES


def test_the_crawl_follows_a_link_at_the_end_of_a_long_page(long_pages) -> None:
    client = _local_client()
    ctx = CheckContext()
    crawler = Crawler(long_pages, lambda url: c._page(client, url, ctx), max_pages=5, max_depth=1)
    crawler.run()
    assert "/late-admin-console" in crawler.pages


def test_a_source_map_is_read_whole_and_searched_like_a_script(long_pages) -> None:
    found = run_check(TestClass.CLIENT_SCRIPTS, _local_client(), long_pages, CheckContext())
    in_map = _only([f for f in found if f.param == "secret:aws_access_key"])
    assert in_map.endpoint == "/static/app.js.map" and "a source map" in in_map.title
    assert AWS_KEY not in in_map.evidence  # masked, as everywhere
    exposed = _only([f for f in found if f.param == "source-map"])
    assert "sourcesContent" in exposed.evidence


def test_a_page_longer_than_what_is_read_is_said_to_be_so() -> None:
    # (A scripted sender hands over the whole body: one as long as the limit
    # stands for a page that was cut there.)
    long_page = "<html><body>" + "a" * c.MAX_PAGE_BYTES + "</body></html>"
    site = lambda m, u, h: _html(long_page)  # noqa: E731
    for tc in (TestClass.PAGE_CONTENT, TestClass.CLIENT_SCRIPTS):
        ctx = CheckContext()
        run_check(tc, _client(site), BASE, ctx)
        assert len(ctx.gaps) == 1 and "what lies past that was not read" in ctx.gaps[0], tc
    # A check that reads the page's headers has seen all it reads.
    ctx = CheckContext()
    run_check(TestClass.BANNER_DISCLOSURE, _client(site), BASE, ctx)
    run_check(TestClass.SECURITY_HEADERS, _client(site), BASE, ctx)
    assert ctx.gaps == []
    # … and a page of ordinary length is not reported as cut.
    ctx = CheckContext()
    run_check(TestClass.PAGE_CONTENT, _client(_page()), BASE, ctx)
    assert ctx.gaps == []


def test_a_probe_answer_longer_than_what_is_read_is_said_once() -> None:
    long_page = "<html>" + "a" * c.MAX_PAGE_BYTES + "</html>"
    ctx = CheckContext()
    run_check(TestClass.INPUT_REFLECTION, _client(lambda m, u, h: _html(long_page)), BASE, ctx)
    assert len([g for g in ctx.gaps if "an answer at /" in g]) == 1


def test_the_parser_reads_the_tags_of_a_whole_page() -> None:
    links = "".join(f'<a href="/p/{i}">x</a>' for i in range(20_000))
    doc = markup.parse(f"<html>{links}<script src='/last.js'></script></html>")
    assert len(doc.links) == 20_000 and doc.resources[-1].url == "/last.js"
    # Still bounded: a body of nothing but tags is not read to its end.
    assert len(markup.parse("<a href=x>" * 200_000).links) == markup.MAX_TAGS


# ── A base URL that redirects ────────────────────────────────────────────────

_LOGIN_PAGE = (
    '<html><form method="post" action="/login"><input name="user">'
    '<input type="password" name="pw"></form>'
    '<script src="https://cdn.example.net/jquery-1.8.3.min.js"></script>'
    f'<script>var k="{AWS_KEY}";</script></html>'
)


def _redirecting_site(location: str = "/login"):
    return _by_path(
        {
            "/": (302, {"Location": location, "Set-Cookie": "lang=en; Path=/"}, ""),
            "/login": _html(_LOGIN_PAGE, **{"Set-Cookie": "PHPSESSID=abc123; path=/"}),
        }
    )


def test_a_base_url_that_redirects_is_judged_by_the_page_it_leads_to() -> None:
    client = _client(_redirecting_site())
    ctx = CheckContext()
    cookies = _only(run_check(TestClass.INSECURE_COOKIES, client, BASE, ctx))
    # The redirect's own cookie and the landing page's, each judged.
    assert 'cookie "lang"' in cookies.evidence and 'cookie "PHPSESSID"' in cookies.evidence
    assert cookies.endpoint == "/"
    content = run_check(TestClass.PAGE_CONTENT, client, BASE, ctx)
    assert {"anti-csrf-token", "subresource-integrity"} <= {f.param for f in content}
    scripts = run_check(TestClass.CLIENT_SCRIPTS, client, BASE, ctx)
    assert {"js-library:jquery", "secret:aws_access_key"} <= {f.param for f in scripts}
    headers = run_check(TestClass.SECURITY_HEADERS, client, BASE, ctx)
    assert "content-security-policy" in [f.param for f in headers]
    # The two pages were fetched once between the four checks.
    assert client.request_count == 2


def test_a_redirect_that_leaves_the_site_is_not_followed_by_any_check() -> None:
    client = _client(_redirecting_site("https://sso.example.net/login"))
    ctx = CheckContext()
    for tc in (TestClass.PAGE_CONTENT, TestClass.CLIENT_SCRIPTS, TestClass.INSECURE_COOKIES):
        found = run_check(tc, client, BASE, ctx)
        assert [f.param for f in found] == (
            ["set-cookie"] if tc == TestClass.INSECURE_COOKIES else []
        )
    assert client.request_count == 1


@pytest.mark.parametrize(
    "location",
    [f"https://{HOST}:443/login", f"https://{HOST.upper()}/login", f"HTTPS://{HOST}/login"],
)
def test_this_site_written_another_way_is_still_this_site(location) -> None:
    client = _client(_redirecting_site(location))
    found = run_check(TestClass.SECURITY_HEADERS, client, BASE, CheckContext())
    # The login page was fetched and judged, not just the redirect.
    assert client.request_count == 2
    assert "content-security-policy" in [f.param for f in found]


@pytest.mark.parametrize("location", ["//[oops", "http://[::1", "https://a:b:c/"])
def test_a_location_that_is_not_an_address_ends_no_check(location) -> None:
    site = lambda m, u, h: (302, {"Location": location}, "")  # noqa: E731
    ctx = CheckContext()
    for tc in (
        TestClass.SECURITY_HEADERS,
        TestClass.INSECURE_COOKIES,
        TestClass.PAGE_CONTENT,
        TestClass.CLIENT_SCRIPTS,
    ):
        run_check(tc, _client(site), BASE, ctx)  # does not raise


def test_a_max_age_of_five_thousand_digits_ends_no_check() -> None:
    long_age = {"Strict-Transport-Security": "max-age=" + "9" * 5000}
    found, _ = _run(TestClass.SECURITY_HEADERS, _page(long_age))
    assert "strict-transport-security (weak value)" not in [f.param for f in found]
    assert c.weak_header_value("strict-transport-security", "max-age=" + "9" * 5000) is None


# ── Cookies ──────────────────────────────────────────────────────────────────


class _SignedIn(AuthSession):
    """A session as the login leaves it: the scan's client carries it, and it
    remembers the Set-Cookie lines the login answered with."""

    def __init__(self, set_cookies: list[str]) -> None:
        super().__init__(AuthSpec(kind=TargetAuthKind.COOKIE, static_cookie="sid=abc"), BASE)
        self.login_set_cookies = set_cookies


def _client_with(auth: AuthSession, handler) -> ScopedHttpClient:
    return ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({HOST}),
            window_start=NOW - timedelta(hours=1),
            window_end=NOW + timedelta(hours=1),
        ),
        rate_limiter=RateLimiter(1000, sleep=lambda s: None),
        resolver=lambda h: ["93.184.216.34"],
        sender=lambda m, u, t, h=None, b=None: handler(m, u, h or {}),
        now=lambda: NOW,
        auth=auth,
    )


def test_the_session_cookie_set_at_login_is_judged() -> None:
    # No page of the scan sets a cookie: the session cookie came with the login.
    auth = _SignedIn(["SESSIONID=0123456789abcdef; Path=/", "theme=dark; Secure; SameSite=Lax"])
    client = _client_with(auth, _page())
    f = _only(run_check(TestClass.INSECURE_COOKIES, client, BASE, CheckContext(authenticated=True)))
    assert 'cookie "SESSIONID" lacks Secure, HttpOnly, SameSite (set at login)' in f.evidence
    assert 'cookie "theme" lacks HttpOnly (set at login)' in f.evidence
    assert "0123456789abcdef" not in f.evidence + f.description  # names only
    assert (f.severity, f.cwe) == (Severity.MEDIUM, "CWE-614")
    # A login that set its cookie well leaves nothing to report.
    good = _SignedIn(["SESSIONID=0123456789abcdef; Path=/; Secure; HttpOnly; SameSite=Lax"])
    assert run_check(TestClass.INSECURE_COOKIES, _client_with(good, _page()), BASE) == []


@pytest.mark.parametrize(
    "deleted",
    [
        "sid=gone; Max-Age=-1; Path=/",
        "sid=gone; Max-Age=0",
        "sid=gone; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
    ],
)
def test_a_cookie_being_deleted_is_not_a_cookie_being_set(deleted) -> None:
    assert _run(TestClass.INSECURE_COOKIES, _page({"Set-Cookie": deleted}))[0] == []


def test_a_cookie_with_a_lifetime_is_a_cookie_being_set() -> None:
    for live in (
        "sid=abc; Max-Age=3600",
        "sid=abc; Max-Age=soon; Expires=Wed, 21 Oct 2099 07:28:00 GMT",
    ):
        assert len(_run(TestClass.INSECURE_COOKIES, _page({"Set-Cookie": live}))[0]) == 1, live


def test_no_secure_flag_is_asked_of_a_site_served_over_http() -> None:
    plain = f"http://{HOST}/"
    flagged = _page({"Set-Cookie": "sid=abc; HttpOnly; SameSite=Lax"})
    assert _run(TestClass.INSECURE_COOKIES, flagged, plain)[0] == []
    bare = _only(_run(TestClass.INSECURE_COOKIES, _page({"Set-Cookie": "sid=abc"}), plain)[0])
    assert "Secure" not in bare.evidence and "HttpOnly" in bare.evidence
    # Over HTTPS the same cookie is asked for it.
    assert _run(TestClass.INSECURE_COOKIES, flagged)[0][0].cwe == "CWE-614"


@pytest.mark.parametrize(
    ("cookie", "cwe", "severity"),
    [
        ("sid=abc; HttpOnly; SameSite=Lax", "CWE-614", Severity.MEDIUM),
        ("sid=abc; Secure; SameSite=Lax", "CWE-1004", Severity.LOW),
        ("sid=abc; Secure; HttpOnly", "CWE-1275", Severity.LOW),
        ("sid=abc", "CWE-614", Severity.MEDIUM),  # several: the most serious
        ("sid=abc; Secure", "CWE-1004", Severity.LOW),
    ],
)
def test_a_cookie_finding_is_filed_under_the_weakness_of_what_is_missing(
    cookie, cwe, severity
) -> None:
    f = _only(_run(TestClass.INSECURE_COOKIES, _page({"Set-Cookie": cookie}))[0])
    assert (f.cwe, f.severity) == (cwe, severity) and _in_band(f)


def test_the_cookie_evidence_survives_the_redactor() -> None:
    cookies = "csrftoken=x1; Path=/\nauth_token=x2; Secure\npassword=x3; HttpOnly; SameSite=Lax"
    f = _only(_run(TestClass.INSECURE_COOKIES, _page({"Set-Cookie": cookies}))[0])
    stored = normalize(f, "target-1").evidence
    assert stored == redact(f.evidence) == f.evidence
    assert 'cookie "csrftoken" lacks Secure, HttpOnly, SameSite' in stored
    assert 'cookie "auth_token" lacks HttpOnly, SameSite' in stored
    assert 'cookie "password" lacks Secure' in stored
    assert "REDACTED" not in stored and "x1" not in stored


# ── Sensitive files ──────────────────────────────────────────────────────────


def test_a_refusal_served_with_200_for_dot_paths_is_not_eight_exposed_files() -> None:
    def refuses_dot_paths(body: str, ctype: str):
        def site(m, u, h):
            if "/." in urlsplit(u).path:
                return 200, {"Content-Type": ctype}, body
            return 404, {"Content-Type": "text/html"}, "<html>nope</html>"

        return site

    fragment = "<h1>Access denied</h1><p>Request blocked. Ref 81723</p>"
    assert _run(TestClass.SENSITIVE_FILES, refuses_dot_paths(fragment, "text/html"))[0] == []
    # The same refusal as JSON is JSON — which /.vscode/settings.json is too.
    # What tells them apart is a made-up name of the same shape: it gets the
    # same answer.
    found, client = _run(
        TestClass.SENSITIVE_FILES, refuses_dot_paths('{"error":"forbidden"}', "application/json")
    )
    assert found == []
    asked = [urlsplit(r.url).path for r in client.records]
    twin = _only([p for p in asked if "riftscope-absent" in p])
    assert twin.startswith("/.vscode/riftscope-absent-") and twin.endswith(".json")
    # A plain-text refusal is no .env, no .htpasswd and no .npmrc either.
    assert _run(TestClass.SENSITIVE_FILES, refuses_dot_paths("Forbidden.", "text/plain"))[0] == []


_REAL_FILES = {
    "/.env": "APP_ENV=production\nDB_PASSWORD=hunter2hunter2\n",
    "/.htpasswd": "admin:$apr1$Qk3x$abcdefghijklmnopqrstu.\n",
    "/.DS_Store": "\x00\x00\x00\x01Bud1\x00\x00\x10\x00",
    "/.vscode/settings.json": '{"editor.tabSize": 2}',
    "/.git/logs/HEAD": f"{'0' * 40} {'a' * 40} Dev <d@example.test> 1700000000 +0000\tclone\n",
    "/.npmrc": "//registry.npmjs.org/:_authToken=abcdef\n",
    "/secrets.yml": "production:\n  secret_key_base: abcdef\n",
    "/.htaccess": "RewriteEngine On\n",
    "/backup.sql": "INSERT INTO users VALUES (1,'admin');",
}


def test_a_sensitive_file_that_is_there_is_reported_and_rated_for_what_it_is() -> None:
    site = _by_path({p: (200, {"Content-Type": "text/plain"}, b) for p, b in _REAL_FILES.items()})
    found, _ = _run(TestClass.SENSITIVE_FILES, site)
    by_path = {f.endpoint: f for f in found}
    assert set(by_path) == set(_REAL_FILES)
    assert by_path["/.env"].severity == by_path["/backup.sql"].severity == Severity.HIGH
    assert by_path["/.DS_Store"].severity == Severity.LOW
    assert by_path["/.vscode/settings.json"].severity == Severity.LOW
    assert by_path["/.htaccess"].severity == Severity.MEDIUM
    assert all(_in_band(f) for f in found), [(f.endpoint, f.cvss_vector) for f in found]
    # The contents never reach the evidence.
    assert not any("hunter2" in f.evidence or "apr1" in f.evidence for f in found)


_METRICS = (
    "# HELP http_requests_total Total number of HTTP requests\n"
    "# TYPE http_requests_total counter\n"
    'http_requests_total{method="GET",route="/api/orders",status="200"} 1027\n'
    "# TYPE process_resident_memory_bytes gauge\n"
    "process_resident_memory_bytes 1.4e+08\n"
)


def test_metrics_served_to_anyone_are_reported_and_a_page_that_only_has_the_name_is_not() -> None:
    """What a monitoring system scrapes (Prometheus's text format) tells a
    visitor the routes, the versions and how busy the application is."""
    site = _by_path({"/metrics": (200, {"Content-Type": "text/plain; version=0.0.4"}, _METRICS)})
    found, _ = _run(TestClass.SENSITIVE_FILES, site)
    (metrics,) = found
    assert metrics.endpoint == "/metrics"
    assert metrics.severity == Severity.MEDIUM
    # Said as what it is: system information given to whoever asks, not a file
    # that leaks credentials or source.
    assert metrics.title == "Application metrics are served to anyone: /metrics"
    assert metrics.cwe == "CWE-497"
    assert "credentials" not in metrics.description
    # None of the figures reach the evidence.
    assert "1027" not in metrics.evidence
    assert _in_band(metrics)
    # A page of the application at that address — a dashboard called Metrics —
    # is not the exposition format, and is not reported.
    page = _by_path({"/metrics": (200, {"Content-Type": "text/html"}, "<h1>Metrics</h1>")})
    assert _run(TestClass.SENSITIVE_FILES, page)[0] == []


def test_the_estimate_counts_the_made_up_names_the_file_check_may_ask_for() -> None:
    # Every file there, each of its own shape: the most the check can send.
    paths = [p for p, _ in wordlists.DEFAULT_SENSITIVE_FILES]
    contents = dict(wordlists.DEFAULT_SENSITIVE_FILES)

    def site(m, u, h):
        path = urlsplit(u).path
        if path in contents:
            body = _REAL_FILES.get(path) or f"{contents[path] or 'KEY=value'}\n"
            return 200, {"Content-Type": "text/plain"}, body
        return 404, {}, ""

    _, client = _run(TestClass.SENSITIVE_FILES, site)
    assert client.request_count > len(paths)  # some made-up names were asked for
    assert client.request_count <= estimate_requests(
        [TestClass.SENSITIVE_FILES], wordlists.DEFAULTS, urls=1
    )


# ── Verbose errors ───────────────────────────────────────────────────────────

_SHELL = (
    "<!doctype html><html><head><script>window.onerror=function(m,s,l,c,e){"
    "if(Error.captureStackTrace){Error.captureStackTrace(e)};report(e)}</script></head>"
    '<body><div id="root"></div></body></html>'
)
_TRACE = (
    "<html><pre>Traceback (most recent call last):\n"
    '  File "/srv/app/views.py", line 88, in item\nValueError: invalid literal</pre></html>'
)


def test_what_the_sites_own_page_says_is_not_an_error_message() -> None:
    # A single-page app's shell, served for every path, with an error reporter
    # in its inline script.
    assert _run(TestClass.VERBOSE_ERRORS, lambda m, u, h: _html(_SHELL))[0] == []
    # A documentation site whose every page (its 404 too) links java.lang.String.
    nav = "<html><nav><a href='/api/java.lang.String.html'>java.lang.String</a></nav></html>"
    docs = lambda m, u, h: _html(nav, 200 if urlsplit(u).path == "/" else 404)  # noqa: E731
    assert _run(TestClass.VERBOSE_ERRORS, docs)[0] == []
    # A shell served under an application whose own base page is something else.
    shell_elsewhere = lambda m, u, h: _html("<html>home</html>" if u == BASE else _SHELL)  # noqa: E731
    assert _run(TestClass.VERBOSE_ERRORS, shell_elsewhere)[0] == []


def test_a_stack_trace_for_a_missing_path_is_still_reported() -> None:
    site = lambda m, u, h: _html("<html>home</html>") if u == BASE else _html(_TRACE, 500)  # noqa: E731
    f = _only(_run(TestClass.VERBOSE_ERRORS, site)[0])
    assert f.cwe == "CWE-209" and "Traceback" in f.evidence


# ── Reflection: what the application did to the value ────────────────────────


def _reflecting(render, param: str = "q"):
    return lambda m, u, h: _html(render(_q(u, param)))


def _encode_dq(s: str) -> str:
    return s.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")


@pytest.mark.parametrize(
    ("name", "render", "says"),
    [
        ("lower-cased", lambda q: f"<p>Results for {q.lower()}</p>", "in the text of the page"),
        ("upper-cased", lambda q: f"<p>Results for {q.upper()}</p>", "in the text of the page"),
        ("cut to 20 characters", lambda q: f"<p>Results for {q[:20]}</p>", "in the text"),
        (
            "an event handler, the apostrophe left alone",
            lambda q: f'<a href="#" onclick="track(\'{_encode_dq(q)}\')">x</a>',
            "the onclick event handler",
        ),
        (
            "an event handler, every character an HTML reference",
            lambda q: f'<a href="#" onclick="track(\'{html.escape(q, quote=True)}\')">x</a>',
            "as character references",
        ),
        (
            "an attribute with no quotes around it",
            lambda q: f"<input name=q value={_encode_dq(q)}>",
            "with no quotes around it",
        ),
        (
            "script code, outside any string, everything encoded",
            lambda q: f"<script>var page = {html.escape(q, quote=True)};</script>",
            "outside any string",
        ),
        (
            "script code after a string that has closed",
            lambda q: f"<script>var a = 'x'; var page = {html.escape(q, quote=True)};</script>",
            "outside any string",
        ),
        (
            "the whole of href, everything encoded",
            lambda q: f'<a href="{html.escape(q, quote=True)}">back</a>',
            "the start of href",
        ),
    ],
)
def test_reflections_the_reader_used_to_miss(name, render, says) -> None:
    f = _only(
        _run(TestClass.INPUT_REFLECTION, _reflecting(lambda q: f"<html>{render(q)}</html>"))[0]
    )
    assert (f.param, f.cwe) == ("q", "CWE-79"), name
    assert says in f.evidence, (name, f.evidence)


@pytest.mark.parametrize(
    ("name", "render"),
    [
        ("text, encoded", lambda q: f"<p>{html.escape(q)}</p>"),
        ("text, encoded and lower-cased", lambda q: f"<p>{html.escape(q).lower()}</p>"),
        ("text, encoded and upper-cased", lambda q: f"<p>{html.escape(q).upper()}</p>"),
        ("text, encoded and cut short", lambda q: f"<p>{html.escape(q)[:30]}</p>"),
        # Cut before the specials: the quote after the value is the page's own.
        ("a quoted attribute, the value cut to its marker", lambda q: f'<a title="{q[:12]}">x</a>'),
        ("a quoted attribute, encoded", lambda q: f'<input value="{html.escape(q)}">'),
        # In the middle of an address the value chooses no scheme.
        ("inside href, not at its start", lambda q: f'<a href="/search?q={html.escape(q)}">x</a>'),
        ("src of an image", lambda q: f'<img src="{html.escape(q)}">'),
        (
            "an event handler, escaped for script and then for HTML",
            lambda q: (
                "<a onclick=\"track('"
                + html.escape(q.replace("'", "\\x27").replace('"', "\\x22").replace("<", "\\x3c"))
                + "')\">x</a>"
            ),
        ),
        (
            "a script string with an apostrophe before the value",
            lambda q: (
                "<script>var s = \"It's "
                + json.dumps(q)[1:-1].replace("<", "\\u003c")
                + '";</script>'
            ),
        ),
        (
            "a template literal over several lines",
            lambda q: "<script>var t = `\n  <b>" + html.escape(q, quote=True) + "</b>\n`;</script>",
        ),
        (
            "a script comment",
            lambda q: f"<script>// searched: {html.escape(q, quote=True)}\n</script>",
        ),
        (
            "an unquoted attribute written as part of a URL",
            lambda q: (
                "<a href=/search?q="
                + q.replace("'", "%27").replace('"', "%22").replace("<", "%3C").replace(">", "%3E")
                + ">x</a>"
            ),
        ),
    ],
)
def test_reflections_that_are_safe_where_they_land_stay_unreported(name, render) -> None:
    found, _ = _run(TestClass.INPUT_REFLECTION, _reflecting(lambda q: f"<html>{render(q)}</html>"))
    assert found == [], (name, [f.evidence for f in found])


def test_the_reader_names_the_attribute_and_how_the_value_sits_in_it() -> None:
    m = "rsrefl0a1b2c"
    p = reflection.probe(m)
    enc = html.escape(p, quote=True)

    def worst(body):
        return reflection.worst(reflection.find(body, m))

    hit = worst(f"<a href={enc}>x</a>")
    assert (hit.context, hit.attr, hit.tag, hit.leads) == ("tag", "href", "a", True)
    hit = worst(f'<form action="{enc}">')
    assert hit.address and (hit.attr, hit.quote) == ("action", '"')
    hit = worst(f"<a onclick=\"go('{enc}')\">x</a>")
    assert hit.handler and (hit.js_quote, hit.entities) == ("'", "'\"<>")
    # A quote inside a value that has no quotes around it opens nothing: the
    # text after the tag is text again.
    assert worst(f"<input value=it's><p>{enc}</p>") is None
    hit = worst(f"<input value=it's><p>{p}</p>")
    assert (hit.context, hit.attr) == ("html", "")
    # A value echoed in capitals is still read by what follows it.
    hit = worst(f"<p>{p.upper()}</p>")
    assert (hit.context, hit.raw) == ("html", "'\"<>")


def test_a_reflection_that_needs_a_space_to_matter_is_flagged_with_less_confidence() -> None:
    def render(q):
        return f"<html><input name=q value={html.escape(q, quote=True)}></html>"

    f = _only(_run(TestClass.INPUT_REFLECTION, _reflecting(render))[0])
    assert f.confidence == Confidence.LOW and "a space ends it" in f.description


# ── Open redirect ────────────────────────────────────────────────────────────


def _redirect_page(render):
    def site(m, u, h):
        value = _q(u, "next")
        return render(value) if value else _html("<html>home</html>")

    return site


def test_a_script_redirect_with_escaped_slashes_is_an_open_redirect() -> None:
    def render(value):
        dest = json.dumps(value).replace("/", "\\/")  # as PHP's json_encode writes it
        return _html(f"<html><script>window.location.href={dest};</script></html>")

    f = _only(_run(TestClass.OPEN_REDIRECT, _redirect_page(render))[0])
    assert (f.param, f.cwe, f.confidence) == ("next", "CWE-601", Confidence.MEDIUM)


def test_a_refresh_response_header_is_an_open_redirect() -> None:
    site = _redirect_page(lambda v: _html("<html>bye</html>", Refresh=f"0; url={v}"))
    f = _only(_run(TestClass.OPEN_REDIRECT, site)[0])
    assert f.param == "next" and "Refresh: 0; url=https://" + MARKER in f.evidence
    # A refresh to the page itself that carries the value along goes nowhere.
    stays = _redirect_page(lambda v: _html("<html>x</html>", Refresh=f"5; url=/?from={v}"))
    assert _run(TestClass.OPEN_REDIRECT, stays)[0] == []


def test_a_redirect_through_a_variable_is_flagged_at_low_confidence() -> None:
    def render(value):
        return _html(
            f"<html><script>var dest = {json.dumps(value)}; window.location = dest;</script></html>"
        )

    f = _only(_run(TestClass.OPEN_REDIRECT, _redirect_page(render))[0])
    assert (f.param, f.confidence) == ("next", Confidence.LOW)
    assert "a human must confirm" in f.description

    # The address kept in a variable the page never goes to: not a redirect.
    def kept(value):
        return _html(
            f"<html><script>var from = {json.dumps(value)}; window.location = home;</script></html>"
        )

    assert _run(TestClass.OPEN_REDIRECT, _redirect_page(kept))[0] == []


# ── A filter in front that answers the probe with an error ──────────────────


def test_an_error_for_the_probe_in_any_parameter_is_one_finding_and_probing_goes_on() -> None:
    def waf(m, u, h):
        if "%27" in u:
            return _html("<html>blocked</html>", 503)
        return _html(f"<html><p>{_q(u, 'term')}</p></html>")

    found, client = _run(TestClass.INPUT_REFLECTION, waf)
    f = _only(found)
    assert (f.param, f.cwe, f.severity) == ("(any parameter)", "CWE-20", Severity.LOW)
    assert "a parameter name made up for this request" in f.evidence and _in_band(f)
    # Every listed parameter was still probed, with one control request and
    # the page itself beside them.
    probed = {k for r in client.records for k in parse_qs(urlsplit(r.url).query)}
    assert set(wordlists.DEFAULT_REFLECTION_PARAMS) <= probed
    assert client.request_count == len(wordlists.DEFAULT_REFLECTION_PARAMS) + 2


def test_an_error_for_one_parameter_is_that_parameters_finding() -> None:
    def site(m, u, h):
        if "%27" in _raw_query_value(u, "id") or "%27" in _raw_query_value(u, "page"):
            return _html("<html>error</html>", 500)
        return _html("<html>ok</html>")

    found, client = _run(TestClass.INPUT_REFLECTION, site)
    assert [(f.param, f.cwe) for f in found] == [("id", "CWE-20"), ("page", "CWE-20")]
    # The control request was sent once, not once per failing parameter.
    assert sum("rs-absent-" in r.url for r in client.records) == 1


def _raw_query_value(url: str, name: str) -> str:
    for pair in urlsplit(url).query.split("&"):
        key, _, value = pair.partition("=")
        if key == name:
            return value
    return ""


def test_a_stack_trace_shown_for_a_probed_parameter_is_reported_as_one() -> None:
    def site(m, u, h):
        if "%27" in _raw_query_value(u, "id"):
            return _html(_TRACE, 500)
        return _html("<html>ok</html>")

    f = _only(_run(TestClass.INPUT_REFLECTION, site)[0])
    assert (f.param, f.cwe, f.severity) == ("id", "CWE-209", Severity.MEDIUM)
    assert f.title == "Verbose error message exposes internals: parameter 'id'"
    assert "Traceback" in f.evidence and _in_band(f)
    # A page that always carries the words is not showing an error.
    always = lambda m, u, h: _html(_SHELL)  # noqa: E731
    assert _run(TestClass.INPUT_REFLECTION, always)[0] == []


# ── Links that change something when asked for ──────────────────────────────


def test_parameter_probes_leave_a_link_that_changes_something_alone() -> None:
    url = BASE + "cart/add?item=5"
    for tc in (TestClass.INPUT_REFLECTION, TestClass.OPEN_REDIRECT):
        client = _client(_page())
        ctx = CheckContext()
        assert run_check(tc, client, url, ctx) == []
        assert client.request_count == 0
        assert len(ctx.gaps) == 1 and '("add")' in ctx.gaps[0] and "/cart/add" in ctx.gaps[0]
    # An ordinary page with a parameter of its own is probed, and keeps it.
    client = _client(_page())
    run_check(TestClass.INPUT_REFLECTION, client, BASE + "item?id=5", CheckContext())
    assert client.request_count > 10
    assert all("id=5" in r.url or "id=rsrefl" in r.url for r in client.records)


def test_a_scan_with_the_destructive_authorization_probes_such_a_link() -> None:
    client = ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({HOST}),
            window_start=NOW - timedelta(hours=1),
            window_end=NOW + timedelta(hours=1),
            allow_destructive=True,
        ),
        rate_limiter=RateLimiter(1000, sleep=lambda s: None),
        resolver=lambda h: ["93.184.216.34"],
        sender=lambda m, u, t, h=None, b=None: _html("<html>ok</html>"),
        now=lambda: NOW,
    )
    ctx = CheckContext()
    run_check(TestClass.INPUT_REFLECTION, client, BASE + "cart/add?item=5", ctx)
    assert client.request_count > 10 and ctx.gaps == []


# ── The page's own parameter names ───────────────────────────────────────────


def test_the_names_a_page_shows_for_its_own_address_are_probed() -> None:
    page = (
        '<html><form method="get" action="/"><input name="needle"></form>'
        '<a href="/?sort_by=price">sort</a>'
        '<form method="get" action="/elsewhere"><input name="other"></form>'
        '<form method="post" action="/"><input name="posted"></form>'
        '<a href="https://another.example/?offsite=1">x</a>'
    )

    def site(m, u, h):
        return _html(page + f"<p>{_q(u, 'needle')}</p><p>{_q(u, 'sort_by')}</p></html>")

    found, client = _run(TestClass.INPUT_REFLECTION, site)
    assert [f.param for f in found] == ["needle", "sort_by"]
    probed = {k for r in client.records for k in parse_qs(urlsplit(r.url).query)}
    # A name that belongs to another address, to a POST form or to another
    # site is not this page's to be asked.
    assert not probed & {"other", "posted", "offsite"}
    # … and the redirect probe asks them too, within what the plan allows for.
    _, client = _run(TestClass.OPEN_REDIRECT, site)
    assert any("needle=" in r.url for r in client.records)
    for tc in (TestClass.INPUT_REFLECTION, TestClass.OPEN_REDIRECT):
        _, client = _run(tc, site)
        assert client.request_count <= estimate_requests([tc], wordlists.DEFAULTS, urls=1)


# ── The estimate, with a form login ──────────────────────────────────────────


def _form_login(**config) -> AuthSpec:
    return AuthSpec(
        kind=TargetAuthKind.FORM,
        login_url=BASE + "login",
        login_fields={"u": "a", "p": "b"},
        **config,
    )


class _LoginTarget:
    """As much of a target as the planner reads to count its login."""

    def __init__(self, kind: TargetAuthKind, **config) -> None:
        self.auth_kind = kind
        self.auth_config = config


def test_a_form_login_is_counted_with_each_of_its_parts() -> None:
    hops = MAX_LOGIN_REDIRECTS + 1
    assert login_requests(_LoginTarget(TargetAuthKind.NONE)) == 0
    assert login_requests(_LoginTarget(TargetAuthKind.COOKIE)) == 0
    # The login page read first, then the credentials.
    assert login_requests(_LoginTarget(TargetAuthKind.FORM)) == 2 * hops
    assert login_requests(_LoginTarget(TargetAuthKind.FORM, prefetch_login=False)) == hops
    assert login_requests(_LoginTarget(TargetAuthKind.FORM, login_format="json")) == hops
    checked = _LoginTarget(TargetAuthKind.FORM, logged_in_url=BASE + "me")
    assert login_requests(checked) == 3 * hops
    wl = wordlists.DEFAULTS
    plain = estimate_requests([TestClass.BANNER_DISCLOSURE], wl, urls=1)
    with_login = estimate_requests([TestClass.BANNER_DISCLOSURE], wl, urls=1, login=2 * hops)
    # Once before the scan; then again — and the request repeated — each time
    # the session is lost or a path answers a fresh session as logged out; and
    # the pages looked at to see whether a redirect led to the login.
    again = MAX_RELOGINS + MAX_NEEDLESS_RELOGINS
    assert with_login == plain + 2 * hops + again * (2 * hops + 1) + MAX_LOGIN_PAGE_LOOKUPS
    # A pasted cookie is logged in with nothing; its check is what is asked.
    assert login_requests(_LoginTarget(TargetAuthKind.COOKIE)) == 0
    assert login_requests(_LoginTarget(TargetAuthKind.COOKIE, logged_in_url=BASE + "me")) == hops


@pytest.mark.parametrize(
    "intensity", [ScanIntensity.PASSIVE, ScanIntensity.ACTIVE, ScanIntensity.THOROUGH]
)
def test_the_estimate_bounds_a_form_login_scan_that_keeps_losing_its_session(intensity) -> None:
    """An application that answers 401 for everything it does not know: each
    such answer makes the scan log in again, until it stops doing so."""

    def site(m, u, h):
        path = urlsplit(u).path
        if path == "/login":
            if m == "POST":
                return 302, {"Location": "/", "Set-Cookie": "sid=0123456789abcdef; Path=/"}, ""
            return _html(
                '<html><form method="post" action="/login"><input name="u">'
                '<input type="password" name="p"></form></html>'
            )
        if path == "/":
            scripts = "".join(f'<script src="/js/{i}.js"></script>' for i in range(4))
            return _html(f"<html>home{scripts}</html>")
        return 401, {"Content-Type": "application/json"}, '{"error":"unauthorized"}'

    client = _client_with(AuthSession(_form_login(), BASE), site)
    client.prepare()
    ctx = CheckContext(authenticated=True)
    counted = [tc for tc in _INTENSITY_CHECKS[intensity] if tc != TestClass.TLS_CERTIFICATE]
    for tc in counted:
        run_check(tc, client, BASE, ctx)
    # The case is the one meant: a fresh session gets the same answer, so
    # these logins were not needed — and there are no more of them than the
    # client allows itself.
    assert client.relogins == 0
    assert 0 < client._needless_relogins <= MAX_NEEDLESS_RELOGINS
    login = login_requests(_LoginTarget(TargetAuthKind.FORM))
    assert client.request_count <= estimate_requests(
        counted, wordlists.DEFAULTS, urls=1, login=login
    )
    if intensity == ScanIntensity.PASSIVE:
        # It is the login's share that makes the estimate hold: the checks'
        # own requests are fewer than what was sent.
        assert client.request_count > estimate_requests(counted, wordlists.DEFAULTS, urls=1)


def test_the_plan_of_a_form_login_target_says_what_it_allows_for(make_target) -> None:
    t = make_target(ready=True)
    anonymous = build_plan(ScanProfile.FULL, ScanIntensity.PASSIVE, t)
    assert not any(n.startswith("Login:") for n in anonymous.notes)
    t.auth_kind = TargetAuthKind.FORM
    t.auth_config = {"login_url": "https://example.com/login", "username": "a"}
    plan = build_plan(ScanProfile.FULL, ScanIntensity.PASSIVE, t)
    login = login_requests(t)
    again = MAX_RELOGINS + MAX_NEEDLESS_RELOGINS
    assert plan.estimated_requests == (
        anonymous.estimated_requests + login + again * (login + 1) + MAX_LOGIN_PAGE_LOOKUPS
    )
    assert any(n.startswith("Login: the estimate allows up to") for n in plan.notes)


# ── A script whose name changes with every build ─────────────────────────────


def _build(name: str):
    return _by_path(
        {
            "/": _html(f'<html><script src="/assets/{name}"></script></html>'),
            f"/assets/{name}": (
                200,
                {"Content-Type": "application/javascript"},
                JQUERY_BANNER + f'var k="{AWS_KEY}";\n//# sourceMappingURL={name}.map',
            ),
            f"/assets/{name}.map": (
                200,
                {"Content-Type": "application/json"},
                '{"version":3,"sources":["a.ts"],"mappings":"A"}',
            ),
        }
    )


def test_a_finding_about_a_hashed_bundle_is_the_same_finding_after_a_deploy() -> None:
    before = _run(TestClass.CLIENT_SCRIPTS, _build("vendor.3f9a1c2e.js"))[0]
    after = _run(TestClass.CLIENT_SCRIPTS, _build("vendor.b71d0e44.js"))[0]
    assert {f.param for f in before} == {"js-library:jquery", "secret:aws_access_key", "source-map"}

    def identity(found):
        return sorted((f.param, normalize(f, "target-1").fingerprint) for f in found)

    assert identity(before) == identity(after)
    assert {f.endpoint for f in after} == {"/assets/vendor.*.js", "/assets/vendor.*.js.map"}
    # The file as it was served is in the evidence, for whoever goes to look.
    assert all("vendor.b71d0e44.js" in f.evidence for f in after)


@pytest.mark.parametrize(
    ("path", "filed_as"),
    [
        ("/assets/vendor.3f9a1c2e.js", "/assets/vendor.*.js"),
        ("/assets/index-DiwrgTda.js", "/assets/index-*.js"),
        ("/static/js/main.3f9a1c2e.chunk.js", "/static/js/main.*.chunk.js"),
        ("/static/js/main.3f9a1c2e.chunk.js.map", "/static/js/main.*.chunk.js.map"),
        ("/js/runtime~main.0a1b2c3d4e5f.js", "/js/runtime~main.*.js"),
        # Versions, words and plain names are not hashes.
        ("/js/jquery-3.4.1.min.js", "/js/jquery-3.4.1.min.js"),
        ("/js/bootstrap.bundle.min.js", "/js/bootstrap.bundle.min.js"),
        ("/js/app.20240115.js", "/js/app.20240115.js"),
        ("/js/polyfills-es2015.js", "/js/polyfills-es2015.js"),
        ("/", "/"),
    ],
)
def test_the_content_hash_in_a_file_name(path, filed_as) -> None:
    assert c._stable_path(path) == filed_as


def test_a_retest_of_a_hashed_bundle_finding_asks_the_page_not_the_pattern() -> None:
    # A retest runs the check at the base URL and at the finding's endpoint.
    client = _client(_build("vendor.b71d0e44.js"))
    ctx = CheckContext()
    at_base = run_check(TestClass.CLIENT_SCRIPTS, client, BASE, ctx)
    assert "/assets/vendor.*.js" in {f.endpoint for f in at_base}
    sent = client.request_count
    at_endpoint = run_check(TestClass.CLIENT_SCRIPTS, client, BASE + "assets/vendor.*.js", ctx)
    # The pattern is not a file to ask for: nothing is sent, and the check
    # says it did not look there rather than report the file as gone.
    assert at_endpoint == [] and client.request_count == sent
    assert len(ctx.gaps) == 1 and "changes with each build" in ctx.gaps[0]


def test_many_things_shaped_like_keys_do_not_cost_seconds() -> None:
    letters = "ABCDEFGHJKLMNPQRSTUVWXYZ234567"
    keys = "\n".join(
        f"AKIA{a}{b}CDEFGHJKLMNP{x}{y}"
        for a, b, x, y in itertools.islice(itertools.product(letters, repeat=4), 47_000)
    )
    site = _by_path(
        {
            "/": _html('<html><script src="/a.js"></script></html>'),
            "/a.js": (200, {"Content-Type": "application/javascript"}, keys),
        }
    )
    started = time.monotonic()
    found, _ = _run(TestClass.CLIENT_SCRIPTS, site)
    assert time.monotonic() - started < 3  # measured: 0.05 s; 13 s before
    listed = _only([f for f in found if f.param == "secret:aws_access_key"])
    assert listed.evidence.count("\n") == 9  # the first ten, as before
    assert len(c._credentials_in(keys)) == c.MAX_CREDENTIALS_PER_FILE


# ── One fact, one finding ────────────────────────────────────────────────────

_JSON = {"Content-Type": "application/json", "Strict-Transport-Security": "max-age=31536000"}


@pytest.mark.parametrize(
    "answer",
    [
        (200, _JSON, '{"ok":true}'),
        (401, {**_JSON, "WWW-Authenticate": "Bearer"}, '{"error":"unauthorized"}'),
        (204, {"Strict-Transport-Security": "max-age=31536000"}, ""),
        (200, {"Content-Type": "image/png", "Strict-Transport-Security": "max-age=31536000"}, "x"),
    ],
)
def test_headers_that_protect_a_document_are_not_asked_of_what_is_not_one(answer) -> None:
    found, _ = _run(TestClass.SECURITY_HEADERS, lambda m, u, h: answer)
    # What is asked of every response still is.
    assert sorted(f.param for f in found) == [
        "cross-origin-resource-policy",
        "x-content-type-options",
    ]


def test_a_document_is_still_asked_for_all_of_them() -> None:
    found, _ = _run(TestClass.SECURITY_HEADERS, _page())
    assert len(found) == len(c.DEFAULT_HEADER_RULES)


_SITE_PAGE = (
    '<html><script src="https://code.jquery.com/jquery-1.8.3.min.js"></script>'
    '<link rel="stylesheet" href="https://cdn.example.net/site.css"></html>'
)
_SITE_HEADERS = {"Server": "nginx/1.18.0", "Set-Cookie": "lang=en"}
_PER_PAGE = (
    TestClass.SECURITY_HEADERS,
    TestClass.BANNER_DISCLOSURE,
    TestClass.INSECURE_COOKIES,
    TestClass.PAGE_CONTENT,
    TestClass.CLIENT_SCRIPTS,
)


def _scan_pages(site, paths, ctx):
    client = _client(site)
    found: dict[str, list[str]] = {}
    for tc in _PER_PAGE:  # as a scan does: each check, page after page
        for path in paths:
            for f in run_check(tc, client, BASE.rstrip("/") + path, ctx):
                found.setdefault(path, []).append(f.param)
    return found


def test_what_every_page_of_a_site_shows_is_filed_for_the_first() -> None:
    site = _page(_SITE_HEADERS, _SITE_PAGE)
    paths = ["/", "/about", "/contact", "/products", "/blog"]
    found = _scan_pages(site, paths, CheckContext(site_wide_once=True))
    assert list(found) == ["/"] and len(found["/"]) == 12
    # Without it — a retest, which asks about one page — each page is told
    # what it shows, whatever the base page shows.
    found = _scan_pages(site, paths, CheckContext())
    assert all(len(found[p]) == 12 for p in paths)


def test_a_page_that_differs_from_the_first_is_filed() -> None:
    def site(m, u, h):
        if urlsplit(u).path == "/account":
            headers = {
                "Content-Type": "text/html",
                "Server": "nginx/1.18.0",
                # One header more than the base page has, one cookie more —
                "Content-Security-Policy": "default-src 'self'",
                "Set-Cookie": "lang=en\ncart=5; Secure",
            }
            # — and a library the base page does not load.
            other = (
                '<html><script src="https://code.jquery.com/jquery-2.1.0.min.js"></script></html>'
            )
            return 200, headers, other
        return 200, {"Content-Type": "text/html", **_SITE_HEADERS}, _SITE_PAGE

    ctx = CheckContext(site_wide_once=True)
    client = _client(site)
    account: list[RawFinding] = []
    for tc in _PER_PAGE:
        run_check(tc, client, BASE, ctx)
        account += run_check(tc, client, BASE + "account", ctx)
    assert sorted(f.param for f in account) == [
        "js-library:jquery",
        "set-cookie",
        "subresource-integrity",
    ]
    cookie = next(f for f in account if f.param == "set-cookie")
    assert 'cookie "cart"' in cookie.evidence and 'cookie "lang"' not in cookie.evidence
    sri = next(f for f in account if f.param == "subresource-integrity")
    assert "jquery-2.1.0" in sri.evidence and "site.css" not in sri.evidence


def test_a_page_that_lacks_what_the_first_page_has_is_filed() -> None:
    def site(m, u, h):
        headers = {"Content-Type": "text/html"}
        if urlsplit(u).path == "/":
            headers["X-Frame-Options"] = "DENY"
        return 200, headers, "<html>ok</html>"

    ctx = CheckContext(site_wide_once=True)
    client = _client(site)
    run_check(TestClass.SECURITY_HEADERS, client, BASE, ctx)
    later = run_check(TestClass.SECURITY_HEADERS, client, BASE + "embed", ctx)
    assert [f.param for f in later] == ["x-frame-options"]


def _nginx_feed(count: int) -> CveFeed:
    return CveFeed(
        [
            {
                "product": "nginx",
                "cve": f"CVE-2021-{10000 + i}",
                "severity": "high" if i == 7 else "medium",
                "cwe": "CWE-20",
                "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                "summary": f"nginx flaw {i}",
                "version_start_including": "1.0.0",
                "version_end_excluding": "1.20.0",
            }
            for i in range(count)
        ]
    )


def test_the_cves_of_one_banner_version_are_one_finding() -> None:
    ctx = CheckContext(cve_matcher=_nginx_feed(40).match)
    found = run_check(
        TestClass.BANNER_DISCLOSURE, _client(_page({"Server": "nginx/1.18.0"})), BASE, ctx
    )
    assert [f.param for f in found] == ["banner:nginx", "server"]
    known = found[0]
    assert known.title == "Known-vulnerable version: nginx/1.18.0 (CVE-2021-10007 and 39 more)"
    assert "40 known vulnerabilities" in known.description and known.severity == Severity.HIGH
    assert known.cve.startswith("CVE-2021-10007") and "CVE-2021-10039" in known.cve
    assert "nginx flaw 7" in known.description and known.cwe == "CWE-1395"
    # The same finding when the feed learns of one more.
    more = run_check(
        TestClass.BANNER_DISCLOSURE,
        _client(_page({"Server": "nginx/1.18.0"})),
        BASE,
        CheckContext(cve_matcher=_nginx_feed(41).match),
    )
    assert normalize(more[0], "t").fingerprint == normalize(known, "t").fingerprint
    # One CVE is named in the title, and two products are two findings.
    one = _run(TestClass.BANNER_DISCLOSURE, _page({"Server": "Apache/2.4.50 (Unix) PHP/5.4.1"}))[0]
    assert [f.param for f in one] == ["banner:apache", "banner:php", "server"]
    assert "(CVE-2021-42013)" in one[0].title and one[0].cve == "CVE-2021-42013"


# ── Banners ──────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "value", ["Microsoft-HTTPAPI/2.0", "Apache-Coyote/1.1", "1.1 varnish", "nginx", "cloudflare"]
)
def test_a_protocol_version_is_not_a_software_version(value) -> None:
    assert _run(TestClass.BANNER_DISCLOSURE, _page({"Server": value}))[0] == []


@pytest.mark.parametrize(
    "value", ["nginx/1.18.0", "Apache-Coyote/1.1 Tomcat/9.0.31", "Jetty(9.4.43.v20210629)"]
)
def test_a_software_version_is_still_a_disclosure(value) -> None:
    found = _run(TestClass.BANNER_DISCLOSURE, _page({"Server": value}))[0]
    assert [f.param for f in found] == ["server"]


def test_a_version_written_in_brackets_is_read_as_product_and_version() -> None:
    seen: list[str] = []

    def matcher(value: str):
        seen.append(value)
        return CveFeed(
            [{"product": "jetty", "cve": "CVE-2023-26048", "version_end_excluding": "9.4.51"}]
        ).match(value)

    ctx = CheckContext(cve_matcher=matcher)
    site = _page({"Server": "Jetty(9.4.43.v20210629)"})
    found = run_check(TestClass.BANNER_DISCLOSURE, _client(site), BASE, ctx)
    assert [f.param for f in found] == ["banner:jetty", "server"]
    assert found[0].cve == "CVE-2023-26048" and "Jetty/9.4.43" in found[0].title
    # The evidence is the header as it was sent.
    assert found[0].evidence.startswith("server: Jetty(9.4.43.v20210629)")


def test_a_long_banner_costs_nothing_and_is_matched_by_its_beginning() -> None:
    seen: list[str] = []

    def matcher(value: str):
        seen.append(value)
        return []

    ctx = CheckContext(cve_matcher=matcher)
    long_value = "nginx/1.18.0 " + "1" * 90_000 + " a/1 " * 9000
    started = time.monotonic()
    found = run_check(
        TestClass.BANNER_DISCLOSURE, _client(_page({"Server": long_value})), BASE, ctx
    )
    assert time.monotonic() - started < 2  # measured: milliseconds; 37 s before
    assert [f.param for f in found] == ["server"]
    assert seen and all(len(v) <= c.MAX_BANNER_CHARS for v in seen)
    assert len(found[0].evidence) < c.MAX_BANNER_CHARS + 20
    # The pattern itself does not go quadratic on a row of digits.
    started = time.monotonic()
    assert c._VERSION_RE.search("1" * 200_000) is None
    assert time.monotonic() - started < 1


# ── The forwarded-host probe and caches ──────────────────────────────────────


@pytest.mark.parametrize(
    "cache_headers",
    [
        {"Age": "37"},
        {"X-Cache": "HIT"},
        {"X-Cache": "TCP_HIT from edge-3"},
        {"CF-Cache-Status": "HIT"},
        {"X-Cache-Hits": "0, 2"},
        {"X-Varnish": "32770 3"},
    ],
)
def test_the_forwarded_host_probe_is_not_sent_to_a_page_a_cache_answers_for(cache_headers) -> None:
    def cached(m, u, h):
        host = h.get("X-Forwarded-Host", HOST)
        return _html(f'<html><a href="https://{host}/x">x</a></html>', **cache_headers)

    client = _client(cached)
    ctx = CheckContext()
    assert run_check(TestClass.HOST_HEADER, client, BASE, ctx) == []
    # One plain request, and no probe: nothing that a cache could keep.
    assert client.request_count == 1
    assert len(ctx.gaps) == 1 and "the forwarded-host probe was not sent" in ctx.gaps[0]


@pytest.mark.parametrize(
    "cache_headers", [{}, {"Age": "0"}, {"X-Cache": "MISS"}, {"CF-Cache-Status": "DYNAMIC"}]
)
def test_the_forwarded_host_probe_is_sent_where_no_cache_answered(cache_headers) -> None:
    def trusting(m, u, h):
        host = h.get("X-Forwarded-Host", HOST)
        return _html(f'<html><a href="https://{host}/x">x</a></html>', **cache_headers)

    client = _client(trusting)
    ctx = CheckContext()
    assert len(run_check(TestClass.HOST_HEADER, client, BASE, ctx)) == 1
    assert client.request_count == 2 and ctx.gaps == []
    assert client.request_count <= estimate_requests([TestClass.HOST_HEADER], wordlists.DEFAULTS, 1)


# ── Directory listings of other servers ──────────────────────────────────────


@pytest.mark.parametrize(
    "listing",
    [
        "<html><head><title>Directory Listing For [/files/]</title></head></html>",  # Tomcat
        '<html><H1>host - /files/</H1><pre><A HREF="/">[To Parent Directory]</A></pre></html>',
        "<HTML><HEAD><TITLE>Directory: /files/</TITLE></HEAD></HTML>",  # Jetty
        "<html><head><title>index of /files</title></head></html>",  # lower case
        "<html><head><title>Index of /files</title></head></html>",
    ],
)
def test_a_directory_index_is_recognised_whichever_server_wrote_it(listing) -> None:
    f = _only(_run(TestClass.DIRECTORY_LISTING, _by_path({"/files/": _html(listing)}))[0])
    assert f.endpoint == "/files/"


def test_a_page_that_is_not_an_index_is_not_one() -> None:
    page = "<html><title>Files</title><p>Our directory: /files/ holds the downloads.</p></html>"
    assert _run(TestClass.DIRECTORY_LISTING, _by_path({"/files/": _html(page)}))[0] == []


def test_the_folders_robots_txt_keeps_robots_out_of_are_asked_for() -> None:
    """What a site hides from a search engine is where a tester looks: a
    folder named only in robots.txt, and listed to whoever asks for it."""
    robots = (
        "User-agent: *\nDisallow: /ftp\nDisallow: /private/  # staff\nAllow: /public/\n"
        "Disallow: /\nDisallow: /*.pdf$\nDisallow: /search?q=\nDisallow: /notes.txt\n"
    )
    listing = "<html><head><title>listing directory /ftp</title></head></html>"
    site = _by_path(
        {
            "/robots.txt": (200, {"Content-Type": "text/plain"}, robots),
            "/ftp": _html(listing),
            "/private/": _html("<html><p>Sign in to continue.</p></html>"),
        }
    )
    found, client = _run(TestClass.DIRECTORY_LISTING, site)[:2]
    assert [f.endpoint for f in found] == ["/ftp"]
    # Asked for: the two folders — not the whole site, a pattern, a search or a file.
    assert c.robots_directories(robots) == ["/ftp", "/private/"]
    # It stays inside what the plan estimates for the check.
    assert client.request_count <= estimate_requests(
        [TestClass.DIRECTORY_LISTING], wordlists.DEFAULTS, 1
    )
    # A file of many lines is read to the bound and no further.
    many = "\n".join(f"Disallow: /d{n}/" for n in range(40))
    assert len(c.robots_directories(many)) == c.MAX_ROBOTS_DIRS
    # A page that answers for /robots.txt is not a robots file.
    html = _by_path({"/robots.txt": _html("<html>Disallow: /ftp</html>"), "/ftp": _html(listing)})
    assert _run(TestClass.DIRECTORY_LISTING, html)[0] == []


# ── What a header's value says ───────────────────────────────────────────────


def _header_params(headers: dict[str, str], body: str = "<html>ok</html>") -> list[str]:
    return [f.param for f in _run(TestClass.SECURITY_HEADERS, _page(headers, body))[0]]


@pytest.mark.parametrize(
    "policy",
    [
        "default-src 'self'; frame-ancestors *",
        "default-src 'self'; frame-ancestors https:",
        "default-src 'self'; frame-ancestors http: https:",
        "default-src 'self'; frame-ancestors https://*",
    ],
)
def test_a_frame_ancestors_that_names_everybody_stands_in_for_nothing(policy) -> None:
    assert "x-frame-options" in _header_params({"Content-Security-Policy": policy})


@pytest.mark.parametrize(
    "policy",
    [
        "default-src 'self'; frame-ancestors 'none'",
        "default-src 'self'; frame-ancestors 'self'",
        "default-src 'self'; Frame-Ancestors 'self' https://partner.example.net",
        "default-src 'self'; FRAME-ANCESTORS https://*.example.net",
    ],
)
def test_a_frame_ancestors_that_names_who_may_frame_replaces_x_frame_options(policy) -> None:
    assert "x-frame-options" not in _header_params({"Content-Security-Policy": policy})


@pytest.mark.parametrize(
    ("policy", "names"),
    [
        ("script-src 'self' https://*", "https://*"),
        ("script-src 'self' http://*", "http://*"),
        ("default-src 'none'; script-src 'self' https://*:443", "https://*:443"),
        ("script-src 'self'; script-src-elem *", "script-src-elem allows *"),
        ("script-src 'self'; script-src-elem 'self' 'unsafe-inline'", "script-src-elem allows"),
        ("script-src-elem 'unsafe-inline'", "script-src-elem allows 'unsafe-inline'"),
    ],
)
def test_a_script_policy_that_lets_any_host_in_is_weak(policy, names) -> None:
    weakness = c.weak_header_value("content-security-policy", policy)
    assert weakness is not None and names in weakness
    assert "content-security-policy (weak value)" in _header_params(
        {"Content-Security-Policy": policy}
    )


@pytest.mark.parametrize(
    "policy",
    [
        "script-src 'self' https://cdn.example.net",
        "script-src 'self' https://*.example.net",
        "script-src 'self'; script-src-elem 'self' https://cdn.example.net",
        "script-src 'nonce-abc' 'strict-dynamic' https://*",  # ignored beside strict-dynamic
    ],
)
def test_a_script_policy_that_names_its_hosts_is_sound(policy) -> None:
    assert c.weak_header_value("content-security-policy", policy) is None


@pytest.mark.parametrize(
    ("policy", "named"),
    [
        ("script-src 'self' https://pastebin.com https://code.example.net", "https://pastebin.com"),
        ("script-src 'self' cdn.jsdelivr.net", "cdn.jsdelivr.net"),
        ("default-src 'self' *.github.io", "*.github.io"),
        ("script-src 'self' https://www.unpkg.com/", "https://www.unpkg.com/"),
        ("script-src 'self'; script-src-elem https://raw.githubusercontent.com", "script-src-elem"),
    ],
)
def test_a_script_policy_that_lets_in_a_host_anyone_can_publish_on_is_weak(policy, named) -> None:
    """An allowlist is as tight as its loosest host: a paste site, a package
    mirror, every site of a hosting platform."""
    weakness = c.weak_header_value("content-security-policy", policy)
    assert weakness is not None and named in weakness
    assert "anyone can publish on" in weakness


@pytest.mark.parametrize(
    "policy",
    [
        # One site of a platform is its owner's to answer for; so is one file.
        "script-src 'self' https://team.github.io",
        "script-src 'self' https://cdn.jsdelivr.net/npm/react@18.3.1/umd/react.production.min.js",
        "script-src 'self' https://mypastebin.com https://pastebin.com.example.net",
        "script-src 'nonce-abc' 'strict-dynamic' https://pastebin.com",
        # Only script: an image or a style from there runs nothing.
        "script-src 'self'; img-src https://pastebin.com; style-src cdn.jsdelivr.net",
    ],
)
def test_a_script_policy_that_names_one_site_or_one_file_there_is_sound(policy) -> None:
    assert c.weak_header_value("content-security-policy", policy) is None


def test_a_meta_policy_that_upgrades_requests_counts_for_mixed_content() -> None:
    mixed = '<script src="http://cdn.example.net/a.js" integrity="sha384-x"></script>'
    meta = '<meta http-equiv="Content-Security-Policy" content="upgrade-insecure-requests">'
    page = "<html><head>{}</head><body>" + mixed + "</body></html>"
    plain = [f.param for f in _run(TestClass.PAGE_CONTENT, _page(body=page.format("")))[0]]
    assert "mixed-content" in plain
    upgraded = [f.param for f in _run(TestClass.PAGE_CONTENT, _page(body=page.format(meta)))[0]]
    assert "mixed-content" not in upgraded


@pytest.mark.parametrize(
    ("value", "weak"),
    [
        ("unsafe-url", True),
        ("unsafe-url, foo", True),  # the last value a browser knows decides
        ("no-referrer, unsafe-url, some-future-policy", True),
        ("unsafe-url, strict-origin-when-cross-origin", False),
        ("foo", False),
        ("no-referrer", False),
    ],
)
def test_the_last_referrer_policy_a_browser_knows_decides(value, weak) -> None:
    assert (c.weak_header_value("referrer-policy", value) is not None) is weak


def test_a_weak_hsts_rated_low_carries_a_vector_that_scores_low() -> None:
    found, _ = _run(TestClass.SECURITY_HEADERS, _page({"Strict-Transport-Security": "max-age=60"}))
    weak = _only([f for f in found if f.param == "strict-transport-security (weak value)"])
    assert weak.severity == Severity.LOW and _in_band(weak)
    # The rule's own rating, for the header being absent, is untouched.
    missing = _only(
        [f for f in _run(TestClass.SECURITY_HEADERS, _page())[0] if f.param.startswith("strict")]
    )
    assert missing.severity == Severity.MEDIUM and _in_band(missing)
    # A weak policy keeps the rule's severity and vector.
    csp = {"Content-Security-Policy": "script-src *", "Strict-Transport-Security": "max-age=60"}
    found, _ = _run(TestClass.SECURITY_HEADERS, _page(csp))
    assert all(_in_band(f) for f in found if f.param.endswith("(weak value)"))


# ── robots.txt, security.txt ─────────────────────────────────────────────────


def test_robots_paths_are_read_by_their_words() -> None:
    robots = (
        "Disallow: /db_backup.sql\nDisallow: /old-site/\nDisallow: /site.bak\n"
        "Disallow: /config.php\nDisallow: /wp-admin/\nDisallow: /.git/\n"
        # None of these names a place that is not for the public.
        "Disallow: /secretary-of-state/\nDisallow: /administrative-law/\n"
        "Disallow: /blog/how-to-setup-your-old-phone\nDisallow: /*.sql$\n"
        "Disallow: /internals-of-the-jvm/\nDisallow: /catalog/\n"
    )
    assert c.sensitive_robots_paths(robots) == [
        "Disallow: /db_backup.sql",
        "Disallow: /old-site/",
        "Disallow: /site.bak",
        "Disallow: /config.php",
        "Disallow: /wp-admin/",
        "Disallow: /.git/",
    ]


def _security_txt(expires: str):
    body = f"Contact: mailto:security@example.test\nExpires: {expires}\n"
    return _by_path({"/.well-known/security.txt": (200, {"Content-Type": "text/plain"}, body)})


def test_a_security_txt_whose_date_has_passed_is_reported_as_expired() -> None:
    f = _only(_run(TestClass.WELL_KNOWN_FILES, _security_txt("2021-01-01T00:00:00Z"))[0])
    assert (f.param, f.severity) == ("security.txt-expires", Severity.INFO)
    assert "2021-01-01" in f.description and f.endpoint == "/.well-known/security.txt"
    # In date, or with a date that cannot be read: published, nothing to say.
    for expires in ("2999-01-01T00:00:00.000Z", "2999-01-01T00:00:00+02:00", "next spring"):
        assert _run(TestClass.WELL_KNOWN_FILES, _security_txt(expires))[0] == [], expires


# ── GraphQL that does not answer a GET ───────────────────────────────────────

_APOLLO_REFUSAL = (
    '{"errors":[{"message":"This operation has been blocked as a potential Cross-Site Request '
    "Forgery (CSRF). Please either specify a 'content-type' header or provide a non-empty "
    'value for one of the following headers: x-apollo-operation-name, apollo-require-preflight"}]}'
)


def test_the_introspection_get_carries_the_header_apollo_asks_for() -> None:
    def apollo(m, u, h):
        if urlsplit(u).path != "/graphql":
            return 404, {}, ""
        if h.get("Apollo-Require-Preflight") != "true":
            return 400, {"Content-Type": "application/json"}, _APOLLO_REFUSAL
        return (
            200,
            {"Content-Type": "application/json"},
            '{"data":{"__schema":{"queryType":{"name":"Query"}}}}',
        )

    f = _only(_run(TestClass.API_EXPOSURE, apollo)[0])
    assert (f.endpoint, f.param) == ("/graphql", "introspection")


@pytest.mark.parametrize(
    "refusal",
    [
        (400, {"Content-Type": "application/json"}, _APOLLO_REFUSAL),
        (405, {"Allow": "POST", "Content-Type": "text/plain"}, "Method Not Allowed"),
        (
            400,
            {"Content-Type": "application/json"},
            '{"errors":[{"message":"Must provide query string."}]}',
        ),
    ],
)
def test_a_graphql_endpoint_that_refuses_a_get_is_said_to_be_untested(refusal) -> None:
    client = _client(_by_path({"/graphql": refusal}))
    ctx = CheckContext()
    assert run_check(TestClass.API_EXPOSURE, client, BASE, ctx) == []
    assert len(ctx.gaps) == 1
    assert "/graphql" in ctx.gaps[0] and "not testable by GET" in ctx.gaps[0]


def test_a_site_with_no_graphql_is_not_said_to_have_one() -> None:
    for answer in ((404, {}, ""), (405, {"Allow": "GET, HEAD"}, ""), (400, {}, "Bad Request")):
        ctx = CheckContext()
        run_check(TestClass.API_EXPOSURE, _client(lambda m, u, h, a=answer: a), BASE, ctx)
        assert ctx.gaps == [], answer


# ── HTTP that redirects to HTTP first ────────────────────────────────────────


def test_a_cleartext_redirect_is_followed_once_before_http_is_called_unredirected() -> None:
    def canonical_first(m, u, h):
        if u == f"http://{HOST}/":
            return 301, {"Location": f"http://{HOST}/home"}, ""
        if u == f"http://{HOST}/home":
            return 301, {"Location": f"https://{HOST}/home"}, ""
        return 200, {}, ""

    found, client = _run(TestClass.TRANSPORT_SECURITY, canonical_first)
    assert found == [] and client.request_count == 2

    def never_https(m, u, h):
        if u == f"http://{HOST}/":
            return 301, {"Location": f"http://{HOST}/home"}, ""
        return 200, {}, "<html>served in cleartext</html>"

    found, client = _run(TestClass.TRANSPORT_SECURITY, never_https)
    f = _only(found)
    assert f.param == "http-redirect" and f"GET http://{HOST}/home -> HTTP 200" in f.evidence
    assert f"Location: http://{HOST}/home" in f.evidence
    assert client.request_count <= estimate_requests(
        [TestClass.TRANSPORT_SECURITY], wordlists.DEFAULTS, 1
    )


def test_a_cleartext_redirect_to_a_host_outside_the_scan_is_not_followed() -> None:
    other = lambda m, u, h: (301, {"Location": f"http://www.{HOST}/"}, "")  # noqa: E731
    client = _client(other)
    ctx = CheckContext()
    assert run_check(TestClass.TRANSPORT_SECURITY, client, BASE, ctx) == []
    # Nothing was sent there, nothing was refused, and the check says what it
    # does not know.
    assert [urlsplit(r.url).hostname for r in client.records] == [HOST]
    assert all(r.allowed for r in client.records)
    assert len(ctx.gaps) == 1 and f"www.{HOST}" in ctx.gaps[0]


def test_a_null_origin_without_credentials_is_rated_as_the_wildcard_is() -> None:
    def null_only(m, u, h):
        allowed = {"Access-Control-Allow-Origin": "null"} if h.get("Origin") == "null" else {}
        return 200, allowed, ""

    f = _only(_run(TestClass.CORS_MISCONFIG, null_only)[0])
    assert f.severity == Severity.LOW and _in_band(f)


# ── What the report makes of these findings ──────────────────────────────────


def _as_reported(f: RawFinding, test_class: str = "insecure_cookies") -> dict:
    n = normalize(f, "target-1")
    return {
        "title": n.title,
        "description": n.description,
        "severity": n.severity.value,
        "cwe": n.cwe,
        "cve": n.cve,
        "param": n.param,
        "endpoint": n.endpoint,
        "evidence": n.evidence,
        "remediation": "",
        "references": [],
        "test_class": test_class,
        "base_url": BASE.rstrip("/"),
        "target_hostname": HOST,
    }


def test_the_remediation_advice_still_names_the_cookies() -> None:
    from app.reporting.dataset import CWE_NAMES
    from app.reporting.mitigation import mitigation_for

    cookies = "csrftoken=x1; Path=/\nsid=x2; Secure; SameSite=Lax"
    f = _only(_run(TestClass.INSECURE_COOKIES, _page({"Set-Cookie": cookies}))[0])
    advice = mitigation_for(_as_reported(f), None, "en")
    assert "csrftoken, sid" in advice["title"]
    # … and a finding stored before the evidence was reworded is still read.
    old = {
        **_as_reported(f),
        "evidence": "Set-Cookie sid: missing Secure\nSet-Cookie cart: missing SameSite",
    }
    assert "sid, cart" in mitigation_for(old, None, "en")["title"]
    # Each weakness a cookie finding may now be filed under has a name.
    assert all(CWE_NAMES.get(cwe) for cwe in ("CWE-614", "CWE-1004", "CWE-1275"))


def test_the_advice_for_a_hashed_bundle_asks_for_the_file_that_is_served() -> None:
    from app.reporting.mitigation import mitigation_for

    found = _run(TestClass.CLIENT_SCRIPTS, _build("vendor.b71d0e44.js"))[0]
    for f in found:
        advice = mitigation_for(_as_reported(f, "client_scripts"), None, "en")
        commands = " ".join(step["run"] for step in advice["verify"])
        # A command a person can run: the file's own name, not the pattern
        # the finding is filed under.
        assert "vendor.b71d0e44.js" in commands and "*" not in commands, f.param
    # A credential found in a source map gets the advice for a credential.
    in_map = _as_reported(found[0], "client_scripts") | {
        "title": "AWS access key ID exposed in a source map the site serves",
        "endpoint": "/static/app.js.map",
        "evidence": "AKIAIO…FG (20 characters)  (in /static/app.js.map)",
        "cwe": "CWE-798",
        "param": "secret:aws_access_key",
    }
    assert (
        mitigation_for(in_map, None, "en")["source"]
        == mitigation_for(
            in_map | {"title": "AWS access key ID exposed in a script the site serves"}, None, "en"
        )["source"]
    )


def test_the_advice_for_a_banner_with_many_cves_still_names_the_component() -> None:
    from app.reporting.mitigation import mitigation_for

    ctx = CheckContext(cve_matcher=_nginx_feed(40).match)
    site = _page({"Server": "nginx/1.18.0"})
    known = run_check(TestClass.BANNER_DISCLOSURE, _client(site), BASE, ctx)[0]
    advice = mitigation_for(_as_reported(known, "banner_disclosure"), None, "en")
    assert advice["source"] == "component" and "nginx/1.18.0" in advice["title"]
