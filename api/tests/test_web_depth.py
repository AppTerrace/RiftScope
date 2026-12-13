"""What the built-in web checks learned to see in their third pass, against a
scripted target: reflections read by the context they land in, database errors,
redirects that are not in the Location header, CORS allow-lists checked the
wrong way, the scripts a site ships, forwarded-host headers, forms and cookies.

As everywhere in these tests: for each thing reported, the neighbouring thing
that must NOT be.
"""

import html
import json
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

from app.enums import (
    BASELINE_TEST_CLASSES,
    Confidence,
    ScanIntensity,
    Severity,
    TargetAuthKind,
    TestClass,
)
from app.scanning import checks as c
from app.scanning import jslibs, reflection, wordlists
from app.scanning.auth import AuthSession, AuthSpec
from app.scanning.checks import CheckContext, run_check
from app.scanning.cve_feed import CveFeed
from app.scanning.normalize import cvss_base_score
from app.scanning.planner import _INTENSITY_CHECKS, estimate_requests, login_requests
from app.scanning.transport import MAX_NEEDLESS_RELOGINS

from .test_scan_checks import HOST, _client, _page, _run
from .test_scan_engine import echo_server as _echo_server  # noqa: F401

echo_server = _echo_server  # the fixture, under the name tests ask for it by

BASE = f"https://{HOST}/"
MARKER = "riftscope-oob.example"


def _q(url: str, name: str) -> str:
    return parse_qs(urlsplit(url).query, keep_blank_values=True).get(name, [""])[0]


def _html(body: str, status: int = 200, **headers):
    return status, {"Content-Type": "text/html; charset=utf-8", **headers}, body


# ── Reflection, by context ───────────────────────────────────────────────────


def _reflecting(render):
    """A page that writes ``q`` back through ``render`` (and ignores the rest)."""

    def handler(m, u, h):
        return _html(render(_q(u, "q")))

    return handler


def _only(found):
    assert len(found) == 1, [f.title for f in found]
    return found[0]


def test_a_value_encoded_for_text_but_left_raw_in_an_attribute_is_reported() -> None:
    # < and > are encoded — which protects text, and does nothing inside
    # value="…", where the quote is what ends the context.
    def render(q):
        return (
            f'<html><input name="q" value="{q.replace("<", "&lt;").replace(">", "&gt;")}"></html>'
        )

    f = _only(_run(TestClass.INPUT_REFLECTION, _reflecting(render))[0])
    assert (f.param, f.cwe, f.confidence) == ("q", "CWE-79", Confidence.MEDIUM)
    assert 'attribute value quoted with "' in f.evidence
    assert "a quote is enough" in f.description


def test_a_value_properly_encoded_for_its_context_is_not_reported() -> None:
    cases = {
        "text": lambda q: f"<html><p>Results for {html.escape(q)}</p></html>",
        "attribute": lambda q: f'<html><input value="{html.escape(q)}"></html>',
        "single-quoted attribute": lambda q: f"<html><input value='{html.escape(q)}'></html>",
        "script string": lambda q: (
            "<script>var q = " + json.dumps(q).replace("<", "\\u003c") + ";</script>"
        ),
        # Everything special stripped: what follows the marker is the page's
        # own quote and bracket, not ours.
        "stripped": lambda q: (
            '<html><a href="/s?q=' + "".join(ch for ch in q if ch.isalnum()) + '">x</a></html>'
        ),
    }
    for name, render in cases.items():
        assert _run(TestClass.INPUT_REFLECTION, _reflecting(render))[0] == [], name


def test_a_quote_left_raw_inside_a_script_string_is_reported() -> None:
    # Encoded for HTML, placed in JavaScript: the single quote ends the string.
    def render(q):
        return "<script>var q = '" + q.replace("<", "&lt;").replace('"', "&quot;") + "';</script>"

    f = _only(_run(TestClass.INPUT_REFLECTION, _reflecting(render))[0])
    assert "inside a <script> block, in a string quoted with '" in f.evidence

    # JSON-encoded but with "<" left as it is: </script> ends the block.
    def json_only(q):
        return "<script>var q = " + json.dumps(q) + ";</script>"

    f = _only(_run(TestClass.INPUT_REFLECTION, _reflecting(json_only))[0])
    assert "<" in f.evidence.split("came back unencoded:")[1]


def test_the_context_reader() -> None:
    m = "rsRefl0a1b2c"
    p = reflection.probe(m)

    def worst(body):
        hit = reflection.worst(reflection.find(body, m))
        return (hit.context, hit.quote) if hit else None

    assert worst(f"<p>{p}</p>") == ("html", "")
    assert worst(f"<textarea>{p}</textarea>") == ("text-element", "")
    assert worst(f"<!-- {p} -->") == ("comment", "")
    assert worst(f"<a href={p}>x</a>") == ("tag", "")
    assert worst(f'<a title="{p}">x</a>') == ("attribute", '"')
    assert worst(f"<script>go({p})</script>") == ("script", "")
    # After a script has closed, the page is text again.
    assert worst(f"<script>var a = 1;</script><p>{html.escape(p)}</p>") is None
    # An echo cut short shows no character of ours — the page's own do not count.
    assert worst(f'<a title="{m}">x</a>') is None
    # The most telling place is reported when a value lands in several.
    both = f"<p>{p}</p><script>var q = '{p}';</script>"
    assert worst(both) == ("script", "'")


def test_every_reflecting_parameter_is_reported_not_only_the_first() -> None:
    def handler(m, u, h):
        qs = parse_qs(urlsplit(u).query)
        echoed = "".join(v[0] for k, v in qs.items() if k in ("q", "name", "title"))
        return _html(f"<html><p>{echoed}</p></html>")

    found, client = _run(TestClass.INPUT_REFLECTION, handler)
    assert [f.param for f in found] == ["q", "name", "title"]
    # One probe per listed name, and the page itself, read once for the
    # parameter names it shows.
    assert client.request_count == len(wordlists.DEFAULT_REFLECTION_PARAMS) + 1


# ── Database errors ──────────────────────────────────────────────────────────

MYSQL = (
    "<b>Warning</b>: You have an error in your SQL syntax; check the manual that corresponds "
    "to your MySQL server version for the right syntax to use near ''\\''' at line 1"
)


def test_a_quote_that_reaches_the_query_is_reported_as_possible_sql_injection() -> None:
    def handler(m, u, h):
        if "'" in _q(u, "id"):
            return _html(f"<html>{MYSQL}</html>")
        return _html("<html>product</html>")

    f = _only(_run(TestClass.INPUT_REFLECTION, handler)[0])
    assert (f.param, f.cwe, f.severity) == ("id", "CWE-89", Severity.HIGH)
    assert "MySQL" in f.description and "SQL syntax" in f.evidence
    assert 7.0 <= cvss_base_score(f.cvss_vector) < 9.0


def test_an_error_that_follows_the_number_of_quotes_is_established() -> None:
    """A lead confirms itself: one quote ends the string in the query's text,
    two are one character of it. An error that comes with one and not with
    two is the query's own, and no longer waits for a person to confirm."""

    def handler(m, u, h):
        if _q(u, "id").count("'") % 2:
            return _html(f"<html>{MYSQL}</html>", status=500)
        return _html("<html>product</html>")

    found, client = _run(TestClass.INPUT_REFLECTION, handler)
    f = _only(found)
    assert f.title == "SQL injection: a quote in parameter 'id' breaks the query"
    assert f.confidence is Confidence.HIGH and (f.param, f.cwe) == ("id", "CWE-89")
    assert "with two -> HTTP 200, no error" in f.evidence
    assert "nothing was read from the database" in f.description
    # The request that showed it, and the one it was compared with.
    assert [p.role for p in f.proof] == ["proof", "compared"]
    asked = [_q(r.url, "id") for r in client.records if "id=" in r.url]
    assert asked[-2:] == ["'", "''"]


def test_an_error_that_comes_with_any_quote_stays_a_lead() -> None:
    def handler(m, u, h):
        if "'" in _q(u, "id"):
            return _html(f"<html>{MYSQL}</html>")
        return _html("<html>product</html>")

    f = _only(_run(TestClass.INPUT_REFLECTION, handler)[0])
    assert f.confidence is Confidence.MEDIUM and "possible SQL injection" in f.title
    assert [p.role for p in f.proof] == ["proof", "compared"]


def test_a_database_error_behind_a_500_is_one_finding_not_two() -> None:
    def handler(m, u, h):
        if "'" in _q(u, "id"):
            return _html('ERROR:  syntax error at or near "\'" LINE 1: …', status=500)
        return _html("<html>product</html>")

    f = _only(_run(TestClass.INPUT_REFLECTION, handler)[0])
    assert f.cwe == "CWE-89" and "PostgreSQL" in f.description


def test_a_page_that_always_talks_about_sql_is_not_an_injection() -> None:
    # A tutorial page, or one that is broken for everybody: the error is there
    # without the probe too.
    always = _page(body=f"<html>{MYSQL}</html>")
    assert _run(TestClass.INPUT_REFLECTION, always)[0] == []
    prose = _page(body="<html>Learn SQL syntax in ten lessons. No error here.</html>")
    assert _run(TestClass.INPUT_REFLECTION, prose)[0] == []
    assert reflection.database_error("Read about ORA-12154 in our knowledge base") is None


# ── Open redirect: not only the Location header ──────────────────────────────


def _next(decide):
    """A page whose ``next`` parameter is handled by ``decide(value)``."""

    def handler(m, u, h):
        qs = parse_qs(urlsplit(u).query)
        if "next" in qs:
            return decide(qs["next"][0])
        return _html("<html>home</html>")

    return handler


def test_a_redirect_done_by_the_page_itself_is_an_open_redirect() -> None:
    meta = _next(lambda v: _html(f'<html><meta http-equiv="refresh" content="0; url={v}"></html>'))
    f = _only(_run(TestClass.OPEN_REDIRECT, meta)[0])
    assert (f.param, f.cwe, f.confidence) == ("next", "CWE-601", Confidence.MEDIUM)
    script = _next(lambda v: _html(f'<script>window.location.href = "{v}";</script>'))
    assert _only(_run(TestClass.OPEN_REDIRECT, script)[0]).param == "next"


def test_a_page_that_only_shows_the_address_is_not_a_redirect() -> None:
    shown = _next(
        lambda v: _html(f'<html>You asked for <a href="{html.escape(v)}">this</a></html>')
    )
    assert _run(TestClass.OPEN_REDIRECT, shown)[0] == []
    as_json = _next(
        lambda v: (200, {"Content-Type": "application/json"}, json.dumps({"location": v}))
    )
    assert _run(TestClass.OPEN_REDIRECT, as_json)[0] == []


def test_a_check_for_a_leading_slash_is_talked_round() -> None:
    # "Only paths on this site": anything that starts with "/" is followed.
    def decide(v):
        return (302, {"Location": v if v.startswith("/") else "/"}, "")

    found, client = _run(TestClass.OPEN_REDIRECT, _next(decide))
    f = _only(found)
    assert f.param == "next" and f"//{MARKER}/" in f.evidence
    assert "only looks like a path" in f.description
    # One follow-up was enough; the second form was not sent.
    assert client.request_count == len(wordlists.DEFAULT_REDIRECT_PARAMS) + 2  # + the plain page

    # The backslash form, for a filter that knows about "//".
    def knows_double_slash(v):
        ok = v.startswith("/") and not v.startswith("//")
        return (302, {"Location": v if ok else "/"}, "")

    f = _only(_run(TestClass.OPEN_REDIRECT, _next(knows_double_slash))[0])
    assert f"/\\{MARKER}/" in f.evidence


def test_a_redirector_that_really_stays_on_site_is_clean_and_costs_two_probes() -> None:
    def decide(v):
        safe = v.startswith("/") and not v.startswith(("//", "/\\"))
        return (302, {"Location": v if safe else "/"}, "")

    found, client = _run(TestClass.OPEN_REDIRECT, _next(decide))
    assert found == []
    assert client.request_count == len(wordlists.DEFAULT_REDIRECT_PARAMS) + 1 + 2


def test_a_page_that_redirects_whatever_it_is_asked_is_not_probed_further() -> None:
    # An auth wall: every request goes to /login. No parameter steers it.
    wall = lambda m, u, h: (302, {"Location": "/login"}, "")  # noqa: E731
    found, client = _run(TestClass.OPEN_REDIRECT, wall)
    assert found == []
    assert client.request_count == len(wordlists.DEFAULT_REDIRECT_PARAMS) + 1


# ── CORS: allow-lists checked the wrong way ──────────────────────────────────


def _cors(allows, credentials: bool = True):
    def handler(m, u, h):
        origin = h.get("Origin", "")
        headers = {"Content-Type": "text/html"}
        if origin and allows(origin):
            headers["Access-Control-Allow-Origin"] = origin
            if credentials:
                headers["Access-Control-Allow-Credentials"] = "true"
        return 200, headers, "<html></html>"

    return handler


def test_an_origin_check_by_prefix_or_suffix_is_bypassed() -> None:
    prefix = _cors(lambda o: o.startswith(f"https://{HOST}"))
    f = _only(_run(TestClass.CORS_MISCONFIG, prefix)[0])
    assert (f.param, f.severity) == ("origin-prefix", Severity.HIGH)
    assert f"https://{HOST}.{MARKER}" in f.evidence

    # "Ends with our domain", written without the dot that makes it a subdomain.
    suffix = _cors(lambda o: o.endswith("example.test"), credentials=False)
    f = _only(_run(TestClass.CORS_MISCONFIG, suffix)[0])
    assert (f.param, f.severity) == ("origin-suffix", Severity.MEDIUM)
    assert "https://riftscope-oobexample.test" in f.evidence


def test_a_policy_of_any_subdomain_of_ours_is_not_a_bypass() -> None:
    # Only the domain's owner can create a name under it: a look-alike glued
    # onto the whole host would be one, and would rightly be let in.
    import re

    subdomains = re.compile(r"^https://([a-z0-9-]+\.)*example\.test$")
    found, client = _run(TestClass.CORS_MISCONFIG, _cors(lambda o: bool(subdomains.match(o))))
    assert found == []
    assert client.request_count == 2 + c.CORS_LOOKALIKE_REQUESTS


def test_look_alikes_of_a_site_on_its_own_port_carry_the_port() -> None:
    suffix = _cors(lambda o: o.endswith("example.test:8443"))
    found, _ = _run(TestClass.CORS_MISCONFIG, suffix, base=f"https://{HOST}:8443/")
    f = _only(found)
    assert f.param == "origin-suffix" and "https://riftscope-oobexample.test:8443" in f.evidence


def test_one_site_written_four_ways_is_asked_about_its_look_alikes_once() -> None:
    exact = _cors(lambda o: o == f"https://{HOST}")
    client = _client(exact)
    ctx = CheckContext()
    written = (
        BASE,
        f"https://{HOST.upper()}/a",
        f"https://{HOST}:443/b",
        "https://App.Example.Test/c",
    )
    for base in written:
        assert run_check(TestClass.CORS_MISCONFIG, client, base, ctx) == []
    assert client.request_count == 2 * 4 + c.CORS_LOOKALIKE_REQUESTS


def test_an_https_site_that_trusts_its_cleartext_twin() -> None:
    twin = _cors(lambda o: o in (f"https://{HOST}", f"http://{HOST}"))
    f = _only(_run(TestClass.CORS_MISCONFIG, twin)[0])
    assert (f.param, f.severity) == ("origin-cleartext", Severity.MEDIUM)
    assert "cleartext" in f.title


def test_an_exact_allow_list_is_clean_and_asked_once_per_run() -> None:
    exact = _cors(lambda o: o in (f"https://{HOST}", "https://partner.example.test"))
    client = _client(exact)
    ctx = CheckContext()
    assert run_check(TestClass.CORS_MISCONFIG, client, BASE, ctx) == []
    assert client.request_count == 2 + c.CORS_LOOKALIKE_REQUESTS
    # The next page of the same run: the two plain questions only.
    assert run_check(TestClass.CORS_MISCONFIG, client, BASE + "account", ctx) == []
    assert client.request_count == 2 + c.CORS_LOOKALIKE_REQUESTS + 2


def test_cors_findings_carry_a_vector_that_agrees_with_their_severity() -> None:
    for site in (
        _cors(lambda o: o.startswith(f"https://{HOST}")),
        _cors(lambda o: o.endswith("example.test"), credentials=False),
        _cors(lambda o: o == f"http://{HOST}"),
        _cors(lambda o: o == f"http://{HOST}", credentials=False),
    ):
        f = _only(_run(TestClass.CORS_MISCONFIG, site)[0])
        _agrees(f)


def _band(score: float) -> Severity:
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW if score > 0 else Severity.INFO


def _agrees(f) -> None:
    assert _band(cvss_base_score(f.cvss_vector)) == f.severity, (f.title, f.cvss_vector)


# ── The scripts a site ships ─────────────────────────────────────────────────

JQUERY_BANNER = (
    "/*! jQuery v1.12.4 | (c) jQuery Foundation | jquery.org/license */\n!function(a,b){}"
)
AWS_KEY = "AKIA" + "IOSFODNN7" + "ABCDEFG"


def _files(pages: dict[str, tuple[int, dict[str, str], str]]):
    def handler(m, u, h):
        return pages.get(urlsplit(u).path, (404, {"Content-Type": "text/html"}, "<html>no</html>"))

    return handler


def _js(body: str, **headers):
    return 200, {"Content-Type": "application/javascript", **headers}, body


def test_libraries_are_recognised_by_url() -> None:
    cases = {
        "https://code.jquery.com/jquery-3.4.1.min.js": ("jquery", "3.4.1"),
        "/static/js/jquery-1.12.4.js": ("jquery", "1.12.4"),
        "https://cdnjs.cloudflare.com/ajax/libs/jquery/2.2.4/jquery.min.js": ("jquery", "2.2.4"),
        "https://cdn.jsdelivr.net/npm/jquery@3.3.1/dist/jquery.slim.min.js": ("jquery", "3.3.1"),
        "https://code.jquery.com/ui/1.12.1/jquery-ui.min.js": ("jquery-ui", "1.12.1"),
        "/js/jquery-ui-1.11.4.min.js": ("jquery-ui", "1.11.4"),
        "https://stackpath.bootstrapcdn.com/bootstrap/4.1.0/js/bootstrap.bundle.min.js": (
            "bootstrap",
            "4.1.0",
        ),
        "https://cdnjs.cloudflare.com/ajax/libs/angular.js/1.6.9/angular.min.js": (
            "angularjs",
            "1.6.9",
        ),
        "https://cdn.jsdelivr.net/npm/lodash@4.17.15/lodash.min.js": ("lodash", "4.17.15"),
        "https://cdnjs.cloudflare.com/ajax/libs/moment.js/2.24.0/moment.min.js": (
            "moment",
            "2.24.0",
        ),
        "/vendor/handlebars.min-v4.0.5.js": None,  # not a naming anyone uses: no guess
        "/js/jquery.min.js?ver=3.4.1": None,  # the query is as often the site's own version
        "/js/jquery.validate-1.19.0.min.js": None,  # another library that starts with "jquery"
        "/app/3.4.1/main.js": None,
        "/static/jquery-3.4.1.min.css": None,
    }
    for url, expected in cases.items():
        lib = jslibs.from_url(url)
        assert (lib and (lib.name, lib.version)) == expected, url


def test_libraries_are_recognised_by_their_own_banner_and_nothing_looser() -> None:
    banners = {
        "/*! jQuery v3.4.1 | (c) JS Foundation and other contributors */": ("jquery", "3.4.1"),
        "/*!\n * jQuery JavaScript Library v1.12.4\n * http://jquery.com/\n": ("jquery", "1.12.4"),
        "/*! jQuery UI - v1.12.1 - 2016-09-14\n* http://jqueryui.com": ("jquery-ui", "1.12.1"),
        "/*!\n  * Bootstrap v4.3.1 (https://getbootstrap.com/)\n": ("bootstrap", "4.3.1"),
        "/*\n AngularJS v1.6.9\n (c) 2010-2018 Google, Inc. http://angularjs.org": (
            "angularjs",
            "1.6.9",
        ),
        "/** Used as the semantic version number. */\n  var VERSION = '4.17.15';": (
            "lodash",
            "4.17.15",
        ),
        "//! moment.js\n//! version : 2.24.0\n//! authors": ("moment", "2.24.0"),
        "/**!\n\n @license\n handlebars v4.0.5\n\nCopyright (C) 2011-2015": ("handlebars", "4.0.5"),
        "//     Underscore.js 1.8.3\n//     http://underscorejs.org\n": ("underscore", "1.8.3"),
        # What a plugin says it needs is not what the page loads.
        "/* myplugin: requires jQuery v1.7 or later, tested with Bootstrap v3 */": None,
        "/* Touch Punch 0.2.3, depends on jQuery v1.9+ and Underscore.js 1.8 */": None,
    }
    for text, expected in banners.items():
        # Deep inside a bundle, where the file was pasted in — not only at its top.
        found = [(lib.name, lib.version) for lib in jslibs.from_banner("x;" * 4000 + text)]
        assert found == ([expected] if expected else []), text


def test_an_outdated_library_on_a_cdn_is_reported_without_asking_the_cdn() -> None:
    page = _html(
        '<html><script src="https://code.jquery.com/jquery-1.12.4.min.js"></script></html>'
    )
    found, client = _run(TestClass.CLIENT_SCRIPTS, _files({"/": page}))
    f = _only(found)
    assert f.title == "Known-vulnerable JavaScript library: jQuery 1.12.4"
    assert (f.param, f.cwe, f.owasp_category) == ("js-library:jquery", "CWE-1395", "A06:2021")
    assert {"CVE-2020-11022", "CVE-2015-9251", "CVE-2019-11358"} <= set(f.cve.split(", "))
    assert "CVE-2012-6708" not in f.cve  # fixed in 1.9.0
    # Another host's file is outside the scan: filed under the page, not fetched.
    assert f.endpoint == "/" and "code.jquery.com" in f.evidence
    assert [urlsplit(r.url).hostname for r in client.records] == [HOST]
    _agrees(f)


def test_a_current_library_is_not_reported() -> None:
    page = _html(
        '<html><script src="https://code.jquery.com/jquery-3.7.1.min.js"></script>'
        '<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js">'
        "</script></html>"
    )
    assert _run(TestClass.CLIENT_SCRIPTS, _files({"/": page}))[0] == []


def test_a_banner_says_what_the_file_name_does_not() -> None:
    site = _files(
        {
            "/": _html('<html><script src="/assets/vendor.js?v=9"></script></html>'),
            "/assets/vendor.js": _js(JQUERY_BANNER),
        }
    )
    f = _only(_run(TestClass.CLIENT_SCRIPTS, site)[0])
    # A version matched against a list of CVEs is a lead, however it was read
    # (docs/adr/0013-evidence-gate.md).
    assert (f.endpoint, f.confidence) == ("/assets/vendor.js", Confidence.MEDIUM)
    assert "banner" in f.evidence and "loaded by /" in f.evidence


def test_the_imported_feed_adds_newer_cves() -> None:
    feed = CveFeed(
        [
            {
                "product": "jquery",
                "cve": "CVE-2099-0001",
                "severity": "high",
                "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "summary": "A flaw found after this code was written.",
                "version_end_excluding": "3.9.0",
            }
        ]
    )
    page = _html('<html><script src="https://code.jquery.com/jquery-3.7.1.min.js"></script></html>')
    client = _client(_files({"/": page}))
    found = run_check(TestClass.CLIENT_SCRIPTS, client, BASE, CheckContext(cve_feed=feed))
    assert _only(found).cve == "CVE-2099-0001" and found[0].severity == Severity.HIGH


def test_a_credential_in_a_script_or_in_the_page_is_reported_masked() -> None:
    site = _files(
        {
            "/": _html(
                '<html><script src="/static/app.js"></script>'
                f'<script>window.cfg = {{"aws": "{AWS_KEY}"}};</script></html>'
            ),
            "/static/app.js": _js(f'const s3 = new S3({{accessKeyId: "{AWS_KEY}"}});'),
        }
    )
    found, _ = _run(TestClass.CLIENT_SCRIPTS, site)
    assert sorted((f.endpoint, f.param) for f in found) == [
        ("/", "secret:aws_access_key"),
        ("/static/app.js", "secret:aws_access_key"),
    ]
    for f in found:
        assert AWS_KEY not in f.evidence and "AKIAIO…" in f.evidence
        assert (f.cwe, f.severity) == ("CWE-798", Severity.HIGH)
        _agrees(f)
    titles = {f.endpoint: f.title for f in found}
    assert titles["/"].endswith("the page source")
    assert titles["/static/app.js"].endswith("a script the site serves")


def test_a_password_a_script_gives_a_name_to_is_reported_masked() -> None:
    """An application drawn in the browser kept a test account in its bundle
    (``testingPassword=`…```): no pattern of a vendor's key matches that, and
    nothing was said. The name ends in "password" and the value reads like
    one."""
    site = _files(
        {
            "/": _html('<html><script src="/main.js"></script></html>'),
            "/main.js": _js(
                "class L{testingUsername=`testing@shop.example`;"
                "testingPassword=`IamUsedForTesting`;login(){}}"
            ),
        }
    )
    f = _only(_run(TestClass.CLIENT_SCRIPTS, site)[0])
    assert (f.endpoint, f.param, f.cwe) == ("/main.js", "secret:script_password", "CWE-798")
    # A shape, not a proof: a lead for a person, and the value is not kept.
    assert (f.severity, f.confidence) == (Severity.MEDIUM, Confidence.LOW)
    assert "IamUsedForTesting" not in f.evidence and "testingPassword = IamUse…" in f.evidence
    assert f.title == "Password exposed in a script the site serves"
    _agrees(f)


@pytest.mark.parametrize(
    "script",
    [
        # A label, in any language; the name of a control; a translation key.
        'const t={password:"Password",password2:"Kennwort",pwd:"Contraseña"};',
        'form={password:"mat-input-3",newPassword:"newPasswordControl"};',
        'i18n={PASSWORD:"LABEL_PASSWORD_REQUIRED",password:"auth.password.label"};',
        # A word the script also uses as a name is that name.
        'var dbPassword="currentValue";state.currentValue=1;',
        # A placeholder, a pattern, a value that is built.
        'cfg={password:"********",pwd:"xxxxxxxxxx",adminPassword:"{{password}}"};',
        'x.password="changeMe123";y.password="YourPassword1";',
        # Digits alone are a number someone typed in a sample, not a secret.
        'demo.password="12345678";',
        # A sentence is a message.
        'e.password="Password must be 8 characters";',
    ],
)
def test_what_only_stands_where_a_password_would_is_not_one(script: str) -> None:
    site = _files(
        {"/": _html('<html><script src="/app.js"></script></html>'), "/app.js": _js(script)}
    )
    assert _run(TestClass.CLIENT_SCRIPTS, site)[0] == []


def test_a_catch_all_page_is_not_a_script() -> None:
    # A single-page app answers /missing.js with its HTML shell — which names
    # the key the real bundle would have carried.
    shell = _html(f'<html><script src="/gone.js"></script><!-- {AWS_KEY[:10]} --></html>')
    site = lambda m, u, h: shell  # noqa: E731
    assert _run(TestClass.CLIENT_SCRIPTS, site)[0] == []


def test_an_exposed_source_map_is_reported_and_a_missing_one_is_not() -> None:
    source_map = json.dumps(
        {
            "version": 3,
            "file": "app.js",
            "sources": ["webpack:///src/api.ts"],
            "sourcesContent": ["x"],
            "mappings": "AAAA",
        }
    )
    pages = {
        "/": _html('<html><script src="/static/app.js"></script></html>'),
        "/static/app.js": _js("console.log(1);\n//# sourceMappingURL=app.js.map\n"),
        "/static/app.js.map": (200, {"Content-Type": "application/json"}, source_map),
    }
    f = _only(_run(TestClass.CLIENT_SCRIPTS, _files(pages))[0])
    assert (f.endpoint, f.param, f.cwe) == ("/static/app.js.map", "source-map", "CWE-540")
    assert "sourcesContent" in f.evidence and "webpack" not in f.evidence
    _agrees(f)

    del pages["/static/app.js.map"]  # named, and not deployed: an HTML 404
    assert _run(TestClass.CLIENT_SCRIPTS, _files(pages))[0] == []
    # A map given in the SourceMap header counts as a reference too.
    pages["/static/app.js"] = _js("console.log(1);", SourceMap="/maps/app.map")
    pages["/maps/app.map"] = (200, {"Content-Type": "application/json"}, source_map)
    assert _only(_run(TestClass.CLIENT_SCRIPTS, _files(pages))[0]).endpoint == "/maps/app.map"


def _bundle_site(jquery: str, lodash_path: str):
    """An application whose own script bundles jQuery and Lodash, their banners
    stripped by the minifier, and whose source map the server hands out."""
    source_map = json.dumps(
        {
            "version": 3,
            "file": "app.3f9a1c2e.js",
            "sources": [
                "webpack:///./node_modules/jquery/dist/jquery.js",
                f"webpack:///./{lodash_path}",
                "webpack:///./src/main.ts",
            ],
            "sourcesContent": [
                f"/*!\n * jQuery JavaScript Library v{jquery}\n * https://jquery.com/\n */\n"
                "(function(){})();",
                "/** lodash, its banner left out of this copy */ var _ = {};",
                "import $ from 'jquery';\n$('#app').text('hi');",
            ],
            "mappings": "AAAA",
        }
    )
    return _files(
        {
            "/": _html('<html><script src="/assets/app.3f9a1c2e.js"></script></html>'),
            "/assets/app.3f9a1c2e.js": _js(
                "!function(){var a=1}();\n//# sourceMappingURL=app.3f9a1c2e.js.map\n"
            ),
            "/assets/app.3f9a1c2e.js.map": (200, {"Content-Type": "application/json"}, source_map),
        }
    )


def test_a_library_bundled_into_the_applications_own_script_is_read_from_its_source_map() -> None:
    site = _bundle_site("3.4.1", "node_modules/.pnpm/lodash@4.17.15/node_modules/lodash/lodash.js")
    found, client = _run(TestClass.CLIENT_SCRIPTS, site)
    by_param = {f.param: f for f in found}
    assert set(by_param) == {"js-library:jquery", "js-library:lodash", "source-map"}
    jquery = by_param["js-library:jquery"]
    # Filed under the script it is bundled into, as a library read from the
    # script itself is; its banner in the map is as good as the file's own.
    assert jquery.title == "Known-vulnerable JavaScript library: jQuery 3.4.1"
    assert (jquery.endpoint, jquery.confidence, jquery.cwe) == (
        "/assets/app.*.js",
        Confidence.MEDIUM,
        "CWE-1395",
    )
    assert {"CVE-2020-11022", "CVE-2020-11023"} <= set(jquery.cve.split(", "))
    assert "CVE-2019-11358" not in jquery.cve  # fixed in 3.4.0
    assert "source map /assets/app.3f9a1c2e.js.map" in jquery.evidence
    # A version the package manager wrote into a path: the confidence of a
    # version read from a file's name, a lead until someone confirms it.
    lodash = by_param["js-library:lodash"]
    assert (lodash.endpoint, lodash.confidence) == ("/assets/app.*.js", Confidence.MEDIUM)
    assert {"CVE-2020-8203", "CVE-2021-23337"} <= set(lodash.cve.split(", "))
    _agrees(jquery)
    _agrees(lodash)
    # Plain GETs of the target's own files: the page, the script, its map.
    assert [(r.method, urlsplit(r.url).path) for r in client.records] == [
        ("GET", "/"),
        ("GET", "/assets/app.3f9a1c2e.js"),
        ("GET", "/assets/app.3f9a1c2e.js.map"),
    ]


def test_a_patched_library_or_one_named_without_a_version_is_not_reported() -> None:
    site = _bundle_site("3.7.1", "node_modules/lodash/lodash.js")
    found, _ = _run(TestClass.CLIENT_SCRIPTS, site)
    assert [f.param for f in found] == ["source-map"]


def test_libraries_are_read_from_a_source_map_by_banner_and_by_versioned_path() -> None:
    def read(sources=(), contents=()):
        doc = {"version": 3, "sources": list(sources), "mappings": ""}
        if contents:
            doc["sourcesContent"] = list(contents)
        return [(x.name, x.shown, x.version) for x in jslibs.from_source_map(json.dumps(doc))]

    assert read(["../node_modules/.pnpm/@babel+core@7.22.5/node_modules/@babel/core/x.js"]) == [
        ("@babel/core", "@babel/core", "7.22.5")
    ]
    assert read([".yarn/cache/minimist-npm-1.2.5-ced0e1f617-b77b8590.zip/node_modules/x.js"]) == [
        ("minimist", "minimist", "1.2.5")
    ]
    # pnpm writes a package's peers after its version.
    assert read(["node_modules/.pnpm/angular@1.6.9_jquery@3.4.1/node_modules/angular/a.js"]) == [
        ("angularjs", "AngularJS", "1.6.9")
    ]
    assert read(["webpack:///./node_modules/jquery/dist/jquery.js"]) == []  # a name, no version
    assert read([f"node_modules/.pnpm/jquery@3.4.{'1' * 5000}/node_modules/jquery/x.js"]) == []
    # What the original text says of itself outranks a path.
    both = read(
        ["node_modules/.pnpm/jquery@3.4.0/node_modules/jquery/dist/jquery.js"],
        ["/*! jQuery v3.4.1 | (c) JS Foundation and other contributors */"],
    )
    assert both == [("jquery", "jQuery", "3.4.1")]
    assert jslibs.from_source_map("not json") == []
    assert jslibs.from_source_map('["a list"]') == []


def test_a_bundled_package_the_imported_feed_knows_is_matched_against_it() -> None:
    feed = CveFeed(
        [
            {
                "cve": "CVE-2021-44906",
                "product": "minimist",
                "severity": "critical",
                "cwe": "CWE-1321",
                "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "summary": "Minimist before 1.2.6 is vulnerable to prototype pollution.",
                "version_end_excluding": "1.2.6",
            }
        ]
    )
    for version, reported in (("1.2.5", True), ("1.2.6", False)):
        site = _files(
            {
                "/": _html('<html><script src="/main.js"></script></html>'),
                "/main.js": _js("var a;\n//# sourceMappingURL=main.js.map\n"),
                "/main.js.map": (
                    200,
                    {"Content-Type": "application/json"},
                    json.dumps(
                        {
                            "version": 3,
                            "sources": [
                                f"node_modules/.pnpm/minimist@{version}/node_modules/minimist/index.js"
                            ],
                            "mappings": "",
                        }
                    ),
                ),
            }
        )
        found = run_check(
            TestClass.CLIENT_SCRIPTS, _client(site), BASE, CheckContext(cve_feed=feed)
        )
        hits = [f for f in found if f.param == "js-library:minimist"]
        assert bool(hits) is reported, version
        if reported:
            assert hits[0].cve == "CVE-2021-44906" and hits[0].severity == Severity.CRITICAL


def test_scripts_are_read_once_per_run_and_only_so_many() -> None:
    scripts = "".join(
        f'<script src="/js/{i}.js"></script>' for i in range(c.MAX_SCRIPT_FETCHES + 6)
    )

    def site(m, u, h):
        path = urlsplit(u).path
        return _js("var a;") if path.endswith(".js") else _html(f"<html>{scripts}</html>")

    client = _client(site)
    ctx = CheckContext()
    run_check(TestClass.CLIENT_SCRIPTS, client, BASE, ctx)
    assert client.request_count == 1 + c.MAX_SCRIPT_FETCHES
    # A second page with the same scripts costs its own fetch and nothing more.
    run_check(TestClass.CLIENT_SCRIPTS, client, BASE + "about", ctx)
    assert client.request_count == 2 + c.MAX_SCRIPT_FETCHES


def test_a_finding_filed_under_a_script_or_a_map_can_be_asked_about_again() -> None:
    """A retest re-runs the check at the finding's own path: for a script or a
    map that is the file itself, with no page around it."""
    source_map = '{"version":3,"sources":["a.ts"],"mappings":"AAAA"}'
    site = _files(
        {
            "/assets/vendor.js": _js(JQUERY_BANNER + f'\nvar k="{AWS_KEY}";'),
            "/static/app.js.map": (200, {"Content-Type": "application/json"}, source_map),
        }
    )
    found, _ = _run(TestClass.CLIENT_SCRIPTS, site, base=f"https://{HOST}/assets/vendor.js")
    assert sorted((f.endpoint, f.param) for f in found) == [
        ("/assets/vendor.js", "js-library:jquery"),
        ("/assets/vendor.js", "secret:aws_access_key"),
    ]
    found, _ = _run(TestClass.CLIENT_SCRIPTS, site, base=f"https://{HOST}/static/app.js.map")
    assert [(f.endpoint, f.param) for f in found] == [("/static/app.js.map", "source-map")]


def test_a_script_may_be_read_past_the_page_cap_but_not_without_limit(
    echo_server, monkeypatch
) -> None:
    from app.scanning.transport import MAX_BODY_BYTES, MAX_LARGE_BODY_BYTES, pinned_send

    monkeypatch.setattr("app.scanning.transport._outbound_proxy_applies", lambda url: False)
    url = f"http://127.0.0.1:{echo_server}/big"
    _s, _h, text = pinned_send("GET", url, 5.0, max_body=3 * MAX_BODY_BYTES)
    assert len(text) == 3 * MAX_BODY_BYTES
    # Asking for less than a page gets a page; asking for the moon gets the limit.
    assert len(pinned_send("GET", url, 5.0, max_body=10)[2]) == MAX_BODY_BYTES
    assert c.MAX_SCRIPT_BYTES <= MAX_LARGE_BODY_BYTES


# ── Forwarded host ───────────────────────────────────────────────────────────


def test_links_built_from_a_forwarded_host_are_reported() -> None:
    def trusting(m, u, h):
        host = h.get("X-Forwarded-Host", HOST)
        return _html(
            f'<html><link rel="canonical" href="https://{host}/"><a href="/x">x</a></html>'
        )

    found, client = _run(TestClass.HOST_HEADER, trusting)
    f = _only(found)
    assert (f.param, f.cwe, f.severity) == ("x-forwarded-host", "CWE-644", Severity.MEDIUM)
    assert f"https://{MARKER}/" in f.evidence
    _agrees(f)
    # A plain request first (is the page cached?), then the probe — each to an
    # address of its own: a cache keeps the probe's answer away from visitors.
    assert client.request_count == 2
    first, second = (r.url for r in client.records)
    assert "rs-cb=" in first and "rs-cb=" in second and first != second

    redirecting = lambda m, u, h: (302, {"Location": f"https://{h.get('X-Host', HOST)}/login"}, "")  # noqa: E731
    assert "Location:" in _only(_run(TestClass.HOST_HEADER, redirecting)[0]).evidence


def test_a_site_that_ignores_forwarded_hosts_is_clean() -> None:
    def ignoring(m, u, h):
        # Echoes the header as text (a debug line), builds its links from its own name.
        seen = html.escape(h.get("X-Forwarded-Host", ""))
        return _html(f'<html><a href="https://{HOST}/x">x</a><!-- fwd: {seen} --></html>')

    assert _run(TestClass.HOST_HEADER, ignoring)[0] == []
    same_site = lambda m, u, h: (302, {"Location": f"/login?from={h.get('X-Forwarded-Host')}"}, "")  # noqa: E731
    assert _run(TestClass.HOST_HEADER, same_site)[0] == []


# ── Forms, policies given in the page, cookie prefixes ───────────────────────


def test_a_post_form_without_a_token_is_reported_and_one_with_a_token_is_not() -> None:
    bare = (
        '<form method="post" action="/account/email"><input name="email">'
        "<button>Save</button></form>"
    )
    f = _only(_run(TestClass.PAGE_CONTENT, _page(body=f"<html>{bare}</html>"))[0])
    assert (f.param, f.cwe, f.severity, f.confidence) == (
        "anti-csrf-token",
        "CWE-352",
        Severity.LOW,
        Confidence.LOW,
    )
    assert "/account/email" in f.evidence
    _agrees(f)

    quiet = [
        bare.replace(
            "<button>", '<input type="hidden" name="csrfmiddlewaretoken" value="x"><button>'
        ),
        bare.replace(
            "<button>", '<input type="hidden" name="__RequestVerificationToken" value="x"><button>'
        ),
        '<form action="/search"><input name="q"></form>',  # GET
        '<form method="post" action="https://pay.example.net/charge"><input name="amount"></form>',
    ]
    for form in quiet:
        assert _run(TestClass.PAGE_CONTENT, _page(body=f"<html>{form}</html>"))[0] == [], form


def test_a_policy_given_in_a_meta_element_counts_as_a_policy() -> None:
    def csp_findings(body: str) -> list[str]:
        found, _ = _run(TestClass.SECURITY_HEADERS, _page(body=body))
        return [f.param for f in found if "content-security-policy" in f.param]

    sound = (
        '<html><meta http-equiv="Content-Security-Policy" content="default-src \'self\'"></html>'
    )
    assert csp_findings(sound) == []
    weak = (
        '<html><meta http-equiv="content-security-policy" '
        "content=\"script-src * 'unsafe-inline'\"></html>"
    )
    assert csp_findings(weak) == ["content-security-policy (weak value)"]
    assert csp_findings("<html>no policy at all</html>") == ["content-security-policy"]
    # A policy in a <meta> cannot forbid framing: that header is still asked for.
    found, _ = _run(TestClass.SECURITY_HEADERS, _page(body=sound))
    assert "x-frame-options" in [f.param for f in found]


def test_a_cookie_that_breaks_the_promise_of_its_prefix() -> None:
    broken = "__Host-sid=abc; Secure; HttpOnly; SameSite=Lax; Path=/app; Domain=example.test"
    f = _only(_run(TestClass.INSECURE_COOKIES, _page({"Set-Cookie": broken}))[0])
    assert "__Host- forbids Domain" in f.evidence and "__Host- requires Path=/" in f.evidence
    kept = "__Host-sid=abc; Secure; HttpOnly; SameSite=Lax; Path=/"
    assert _run(TestClass.INSECURE_COOKIES, _page({"Set-Cookie": kept}))[0] == []


# ── The plan's estimate still bounds what is sent ────────────────────────────


@pytest.mark.parametrize("form_login", [False, True])
@pytest.mark.parametrize(
    "intensity", [ScanIntensity.PASSIVE, ScanIntensity.ACTIVE, ScanIntensity.THOROUGH]
)
def test_the_estimate_is_an_upper_bound_on_a_site_that_makes_every_check_work(
    intensity, form_login
) -> None:
    """A target built to draw the most requests out of each check: scripts with
    maps, a redirect parameter that steers, CORS that refuses everything — and,
    with a form login, an application that answers "logged out" for every
    path it does not serve, so that the scan logs in again as often as it may."""
    scripts = "".join(f'<script src="/js/{i}.js"></script>' for i in range(30))

    def site(m, u, h):
        parts = urlsplit(u)
        qs = parse_qs(parts.query)
        if form_login and parts.path == "/login":
            if m == "POST":
                return 302, {"Location": "/", "Set-Cookie": "sid=0123456789abcdef; Path=/"}, ""
            return _html(
                '<html><form method="post" action="/login"><input name="u">'
                '<input type="password" name="p"></form></html>'
            )
        if parts.path.endswith(".js"):
            return _js("var a;\n//# sourceMappingURL=" + parts.path.rsplit("/", 1)[-1] + ".map")
        if parts.path.endswith(".map"):
            return (
                200,
                {"Content-Type": "application/json"},
                '{"version":3,"sources":[],"mappings":""}',
            )
        if parts.path != "/":
            return (401 if form_login else 404), {"Content-Type": "text/html"}, "<html>no</html>"
        if any(k in qs for k in wordlists.DEFAULT_REDIRECT_PARAMS):
            return 302, {"Location": "/"}, ""
        return _html(f"<html>{scripts}</html>")

    client = _client(site)
    login = 0
    if form_login:
        spec = AuthSpec(
            kind=TargetAuthKind.FORM, login_url=BASE + "login", login_fields={"u": "a", "p": "b"}
        )
        client.auth = AuthSession(spec, BASE)
        client.prepare()
        # What the planner allows for the login this target is set up with.
        login = login_requests(SimpleNamespace(auth_kind=TargetAuthKind.FORM, auth_config={}))
    ctx = CheckContext(authenticated=form_login)
    selected = _INTENSITY_CHECKS[intensity]
    for tc in selected:
        if tc == TestClass.TLS_CERTIFICATE:
            continue  # handshakes, not requests through this sender
        run_check(tc, client, BASE, ctx)
    counted = [tc for tc in selected if tc != TestClass.TLS_CERTIFICATE]
    # (The passive checks ask for the well-known files, which the application
    # does not serve; the others for more than the scan logs in again for.)
    # A fresh session gets the same 401 there, so none of these logins is
    # held against the session; the client stops making them at its own cap.
    again = (
        min(c.WELL_KNOWN_REQUESTS, MAX_NEEDLESS_RELOGINS)
        if intensity == ScanIntensity.PASSIVE
        else MAX_NEEDLESS_RELOGINS
    )
    assert client.relogins == 0
    assert client._needless_relogins == (again if form_login else 0)
    assert client.request_count <= estimate_requests(
        counted, wordlists.DEFAULTS, urls=1, login=login
    )


def test_the_new_checks_sit_where_the_intensities_say() -> None:
    passive, active = (_INTENSITY_CHECKS[i] for i in (ScanIntensity.PASSIVE, ScanIntensity.ACTIVE))
    # Reading the scripts a page loads is what a browser does: passive.
    assert TestClass.CLIENT_SCRIPTS in passive
    # Sending a header of ours is a crafted request: active.
    assert TestClass.HOST_HEADER in active and TestClass.HOST_HEADER not in passive
    assert TestClass.HOST_HEADER in c.HOST_LEVEL_CHECKS
    assert TestClass.CLIENT_SCRIPTS not in c.HOST_LEVEL_CHECKS
    assert {TestClass.CLIENT_SCRIPTS, TestClass.HOST_HEADER} <= set(BASELINE_TEST_CLASSES)


def test_the_built_in_library_list_is_well_formed() -> None:
    for entry in jslibs.BUILTIN_FEED.entries:
        score = cvss_base_score(entry["cvss"])
        assert _band(score).value == entry["severity"], entry["cve"]
        assert entry["cve"] in entry["summary"]
    assert len(jslibs.BUILTIN_FEED) == len(jslibs.BUILTIN_FEED.entries) > 15


# ── End to end: a real server, a real scan, a real retest ────────────────────


class _Shop:
    """A small site with the weaknesses of this file, switchable to "fixed"."""

    fixed = False


def _shop_handler(state: type[_Shop]):
    import http.server

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, status: int, ctype: str, body: str, **headers) -> None:
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            for k, v in headers.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            parts = urlsplit(self.path)
            qs = parse_qs(parts.query)
            if parts.path == "/static/vendor.js":
                # Larger than a page is read to, with what matters at its end.
                pad = "/* padding */\n" * 9000
                banner = "/*! jQuery v3.7.1 */" if state.fixed else JQUERY_BANNER
                key = "" if state.fixed else f'var k = "{AWS_KEY}";\n'
                tail = "" if state.fixed else "//# sourceMappingURL=vendor.js.map\n"
                return self._send(200, "application/javascript", banner + "\n" + pad + key + tail)
            if parts.path == "/static/vendor.js.map" and not state.fixed:
                return self._send(
                    200, "application/json", '{"version":3,"sources":["a.ts"],"mappings":"A"}'
                )
            if parts.path != "/":
                return self._send(404, "text/html", "<html>not found</html>")
            if "'" in qs.get("id", [""])[0] and not state.fixed:
                return self._send(
                    500,
                    "text/html",
                    "<html>SQLSTATE[42000]: Syntax error or access violation: 1064 You have an "
                    "error in your SQL syntax</html>",
                )
            host = self.headers.get("X-Forwarded-Host") if not state.fixed else None
            host = host or self.headers.get("Host")
            page = (
                f'<html><link rel="canonical" href="http://{host}/">'
                '<script src="/static/vendor.js"></script><p>shop</p></html>'
            )
            self._send(200, "text/html", page)

    return Handler


@pytest.fixture
def shop():
    import http.server
    import threading

    state = type("State", (_Shop,), {})
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _shop_handler(state))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_address[1], state
    finally:
        server.shutdown()


def test_a_scan_and_a_retest_through_the_whole_engine(
    client, make_user, login, make_project, db, shop
) -> None:
    from app.rbac import Role

    from .test_scan_engine import _scan
    from .test_scans import _ready_scannable_target
    from .test_triage import _poll_status

    port, state = shop
    target = _ready_scannable_target(db, make_project, port)
    login(make_user(Role.ADMIN))
    wanted = ["client_scripts", "host_header", "input_reflection"]
    scan = _scan(client, target.id, checks=wanted)
    assert scan["status"] == "completed", scan
    assert scan["partial_reason"] == ""
    assert scan["requests_made"] <= scan["plan"]["estimated_requests"]
    for name in wanted:
        assert scan["engines"][name]["complete"] is True, scan["engines"][name]

    rows = client.get(f"/api/targets/{target.id}/findings").json()
    by_kind = {(f["cwe"], f["param"]): f for f in rows}
    assert set(by_kind) == {
        ("CWE-1395", "js-library:jquery"),
        ("CWE-798", "secret:aws_access_key"),
        ("CWE-540", "source-map"),
        ("CWE-644", "x-forwarded-host"),
        ("CWE-89", "id"),
    }
    library = by_kind[("CWE-1395", "js-library:jquery")]
    assert library["endpoint"] == "/static/vendor.js" and "CVE-2020-11022" in library["cve"]

    # Found past the first 64 kB of the file, and stored masked.
    def detail(kind) -> dict:
        return client.get(f"/api/findings/{by_kind[kind]['id']}").json()

    key = detail(("CWE-798", "secret:aws_access_key"))
    assert AWS_KEY not in key["evidence"] and "AKIA" in key["evidence"]
    assert by_kind[("CWE-540", "source-map")]["endpoint"] == "/static/vendor.js.map"
    assert "SQLSTATE" in detail(("CWE-89", "id"))["evidence"]

    # Still there: each retest reproduces, whichever file the finding is filed under.
    for kind in (("CWE-1395", "js-library:jquery"), ("CWE-540", "source-map")):
        fid = by_kind[kind]["id"]
        assert client.post(f"/api/findings/{fid}/retest", json={}).status_code == 200
        assert _poll_status(client, fid, ("reopened", "closed"))["status"] == "reopened", kind

    # Fixed: each retest looks, finds nothing, and closes.
    state.fixed = True
    for kind in by_kind:
        fid = by_kind[kind]["id"]
        assert client.post(f"/api/findings/{fid}/retest", json={}).status_code == 200
        assert _poll_status(client, fid, ("reopened", "closed"))["status"] == "closed", kind


# ── A page built to be slow to read ──────────────────────────────────────────


def test_a_page_built_to_stall_the_new_readers_costs_milliseconds() -> None:
    """The target writes the pages these checks read. Markup made to send a
    pattern down every path it has must cost what any other page costs."""
    import time

    from app import secret_patterns
    from app.scanning.transport import ScopedResponse

    def page(body: str) -> ScopedResponse:
        return ScopedResponse("u", 200, {"content-type": "text/html"}, body, 0, [])

    marker = "rsRefl0a1b2c"
    started = time.monotonic()
    # Thousands of refresh elements that never close, then the marker host.
    c._client_redirect(page(("<meta http-equiv=refresh content='" * 3000)[:64000] + MARKER))
    c._client_redirect(page(("<meta http-equiv=refresh " * 3000)[:64000] + "//" + MARKER))
    c._client_redirect(page(("location " + " " * 8) * 4000 + '"//' + MARKER))
    reflection.find((marker + "'\"<") * 5000, marker)
    reflection.database_error("error SQL syntax " * 4000)
    reflection.database_error(('near "' + "a" * 39) * 1500)
    jslibs.from_banner(("AngularJS v1.2.3" + " " * 40) * 18000)
    jslibs.from_url("https://h/" + "1." * 900 + "js")
    jslibs.source_map_reference("\n" * 4000)
    for junk in (b"eyJ" * 300000, (b".eyJ" + b"a" * 80) * 12000, (b"sk.eyJ" + b"a" * 400) * 2500):
        assert list(secret_patterns.find(junk)) == []
    assert time.monotonic() - started < 5  # measured: well under a second in all


# ── What a second reader of this code found ──────────────────────────────────


def test_a_database_error_that_is_not_a_syntax_error_is_not_sql_injection() -> None:
    """A parameterised query refuses "abc" for an integer column with the same
    exception class a broken query raises. Only a syntax error says the quote
    reached the query text."""
    others = [
        "SQLSTATE[22P02]: Invalid text representation: 7 ERROR: invalid input syntax for type "
        "integer (SQL: select * from items where id = ?)",
        "org.postgresql.util.PSQLException: ERROR: invalid input syntax for integer",
        "System.Data.SqlClient.SqlException: Conversion failed when converting the varchar value",
        "psycopg2.errors.InvalidTextRepresentation: invalid input syntax",
        "SQLSTATE[HY000] [2002] Connection refused",
        "sqlite3.OperationalError: database is locked",
    ]
    for text in others:
        assert reflection.database_error(text) is None, text

        def handler(m, u, h, text=text):
            return _html(f"<html>{text}</html>" if _q(u, "id") else "<html>product</html>")

        found, _ = _run(TestClass.INPUT_REFLECTION, handler)
        # Not an injection. (Where the text is a driver's error message it is
        # reported as that: an error with internals shown for this parameter.)
        assert [f.cwe for f in found if f.cwe != "CWE-209"] == [], text
        assert all(f.param == "id" for f in found), text
    # What SQLite stopped near is quoted as it stood — with a quote in it,
    # where the value that was sent held one; and inside a JSON answer, where
    # the driver's own quotes are escaped.
    stopped = (
        r"""{"errors":[{"message":"(sqlite3.OperationalError) near \"\"' or content = 'rs'\"\": """
        r"""syntax error\n[SQL: SELECT pastes.id FROM pastes WHERE title = 'rs'\"' ]"}]}"""
    )
    hit = reflection.database_error(stopped)
    assert hit is not None and hit[0] == "SQLite"
    # The line quoted as evidence is a line, also when the page has no line ends.
    hit = reflection.database_error(
        "<html><h1>QueryException</h1><p>SQLSTATE[42601]: Syntax error: 7 ERROR: unterminated "
        "quoted string at or near</p></html>"
    )
    assert hit is not None and hit[0] == "PostgreSQL" and "unterminated quoted string" in hit[1]


def test_a_probe_keeps_the_pages_own_parameters() -> None:
    # /item?id=5 — a page that cannot do without its id. Probed without it,
    # every parameter in the list "causes" the error the missing id causes.
    def handler(m, u, h):
        if _q(u, "id") != "5":
            return _html("<html>You have an error in your SQL syntax near ''</html>", status=500)
        return _html("<html>item five</html>")

    found, client = _run(TestClass.INPUT_REFLECTION, handler, base=f"https://{HOST}/item?id=5&x=")
    assert [f.param for f in found] == ["id"]  # only the probe that replaced it
    assert all("x=" in r.url for r in client.records)
    kept = [r.url for r in client.records if "id=5" in r.url]
    assert len(kept) == len(client.records) - 1


def test_a_page_that_refreshes_to_itself_is_not_an_open_redirect() -> None:
    def self_refresh(m, u, h):
        query = urlsplit(u).query
        return _html(f'<html><meta http-equiv="refresh" content="30; url=/status?{query}"></html>')

    assert _run(TestClass.OPEN_REDIRECT, self_refresh)[0] == []
    # …while one that goes where the parameter says, is — with or without "url=".
    for content in ("0; url={v}", "0;URL='{v}'", "0; {v}"):

        def decide(v, content=content):
            return _html(f'<meta http-equiv="refresh" content="{content.format(v=v)}">')

        assert _only(_run(TestClass.OPEN_REDIRECT, _next(decide))[0]).param == "next", content


def test_an_address_with_a_port_that_is_not_one_does_not_end_the_check() -> None:
    page = _html(
        '<html><script src="https://cdn.example.net:99999/x.js"></script>'
        '<script src="https://code.jquery.com/jquery-1.12.4.min.js"></script>'
        '<form method="post" action="https://app.example.test:99999/x"><input name="a"></form>'
        '<form method="post" action="javascript:void(0)"><input name="b"></form>'
        '<form method="post" action="/save"><input name="c"></form></html>'
    )
    site = _files({"/": page})
    assert [f.param for f in _run(TestClass.CLIENT_SCRIPTS, site)[0]] == ["js-library:jquery"]
    forms = [f for f in _run(TestClass.PAGE_CONTENT, site)[0] if f.param == "anti-csrf-token"]
    # The form a script sends and the one that posts nowhere are not reported.
    assert len(forms) == 1
    assert "/save" in forms[0].evidence and "javascript:" not in forms[0].evidence


def test_a_script_that_is_gone_is_not_a_library() -> None:
    """Its name says jQuery 1.12.4; the target answers 404. Reported, a retest
    of the finding could never come back clean."""
    gone = _files({})
    found, _ = _run(TestClass.CLIENT_SCRIPTS, gone, base=f"https://{HOST}/js/jquery-1.12.4.min.js")
    assert found == []
    # The same on the page that still names it: a file not served is not loaded.
    page = _files({"/": _html('<html><script src="/js/jquery-1.12.4.min.js"></script></html>')})
    assert _run(TestClass.CLIENT_SCRIPTS, page)[0] == []
    # Served, with nothing in it but its name: the name is what there is.
    served = _files(
        {
            "/": _html('<html><script src="/js/jquery-1.12.4.min.js"></script></html>'),
            "/js/jquery-1.12.4.min.js": _js("!function(){}();"),
        }
    )
    f = _only(_run(TestClass.CLIENT_SCRIPTS, served)[0])
    assert (f.endpoint, f.confidence) == ("/js/jquery-1.12.4.min.js", Confidence.MEDIUM)


def test_a_script_shared_by_many_pages_is_worked_through_once(monkeypatch) -> None:
    calls = []
    real = jslibs.from_banner
    monkeypatch.setattr(
        jslibs, "from_banner", lambda text, *table: calls.append(1) or real(text, *table)
    )
    site = _files(
        {
            "/": _html('<html><script src="/app.js"></script></html>'),
            "/two": _html('<html><script src="/app.js"></script></html>'),
            "/app.js": _js(JQUERY_BANNER),
        }
    )
    client = _client(site)
    ctx = CheckContext()
    first = run_check(TestClass.CLIENT_SCRIPTS, client, BASE, ctx)
    second = run_check(TestClass.CLIENT_SCRIPTS, client, BASE + "two", ctx)
    assert [f.param for f in first] == [f.param for f in second] == ["js-library:jquery"]
    assert len(calls) == 1


def test_the_context_reader_on_pages_that_fooled_it() -> None:
    m = "rsRefl0a1b2c"
    p = reflection.probe(m)
    lt_encoded = p.replace("<", "&lt;").replace(">", "&gt;")

    def worst(body):
        hit = reflection.worst(reflection.find(body, m))
        return (hit.context, hit.quote) if hit else None

    # A ">" inside an earlier attribute does not end the tag.
    assert worst(f'<a title="a > b" href="{lt_encoded}">x</a>') == ("attribute", '"')
    # An apostrophe in a comment, a quote in a regular expression: the string
    # the value sits in is the one whose quotes are on both sides of it.
    escaped = p.replace('"', '\\"').replace("<", "\\u003c")
    assert worst(f'<script>/* don\'t */ var q = "{escaped}";</script>') is None
    assert worst(f'<script>var r = /"/g, q = "{escaped}";</script>') is None
    # "a < b" in text opens no tag, so the apostrophe after it opens no attribute.
    assert worst(f"<p>if a < b then it's {html.escape(p)}</p>") is None
    # "<!--" at the top of a script is script, not a comment.
    old_style = "<script><!--\nvar q = '" + p.replace("<", "\\x3c") + "';\n//--></script>"
    assert worst(old_style) == ("script", "'")
    # A quoted attribute of the <script> tag itself is not the script's string.
    assert worst(f'<script type="text/javascript">var q = {p};</script>') == ("script", "")


def test_library_versions_at_the_edges_of_their_ranges() -> None:
    def cves(name: str, version: str) -> set[str]:
        hits = jslibs.BUILTIN_FEED.match_component((name,), version, name)
        return {h.cve for h in hits}

    # Pre-releases of a line are in it.
    assert "CVE-2019-8331" in cves("bootstrap", "4.0.0-beta.2")
    assert "CVE-2019-8331" not in cves("bootstrap", "4.3.1")
    assert "CVE-2019-8331" not in cves("bootstrap", "3.4.1")
    # Fixed in 3.0.8 for the 3.x line, in 4.3.0 for 4.x.
    assert "CVE-2019-19919" not in cves("handlebars", "3.0.8")
    assert "CVE-2019-19919" in cves("handlebars", "3.0.7")
    assert "CVE-2019-19919" in cves("handlebars", "4.2.0")
    assert "CVE-2021-23369" in cves("handlebars", "3.0.8")
    # Introduced with zipObjectDeep, in 3.7.0.
    assert "CVE-2020-8203" not in cves("lodash", "3.6.0")
    assert "CVE-2020-8203" in cves("lodash", "4.17.15")
    # Fixed, unfixed, fixed again.
    assert "CVE-2015-9251" not in cves("jquery", "1.12.1")
    assert "CVE-2015-9251" in cves("jquery", "1.12.4")
    assert "CVE-2015-9251" not in cves("jquery", "2.2.1")
    assert "CVE-2015-9251" in cves("jquery", "2.2.4")
    assert "CVE-2015-9251" not in cves("jquery", "3.0.0")
    names = {
        "/js/jquery-3.4.1.slim.js": ("jquery", "3.4.1"),
        "/js/jquery-ui-1.12.1.custom.min.js": ("jquery-ui", "1.12.1"),
        "/js/bootstrap.bundle.min.js": None,  # no version anywhere
    }
    for url, expected in names.items():
        lib = jslibs.from_url(url)
        assert (lib and (lib.name, lib.version)) == expected, url
    old_banner = "/*! jQuery v1.8.3 jquery.com | jquery.org/license */"
    assert [(x.name, x.version) for x in jslibs.from_banner(old_banner)] == [("jquery", "1.8.3")]
