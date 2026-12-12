"""The well-known-files, page-content and API-exposure checks against a scripted
target: what each reports, and what it must not."""

import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from app.enums import BASELINE_TEST_CLASSES, Confidence, ScanIntensity, Severity, TestClass
from app.rbac import Role
from app.scanning import checks, markup, wordlists
from app.scanning.checks import (
    GRAPHQL_PATHS,
    HOST_LEVEL_CHECKS,
    WELL_KNOWN_REQUESTS,
    CheckContext,
    run_check,
    sensitive_robots_paths,
)
from app.scanning.planner import _INTENSITY_CHECKS, estimate_requests

from .test_scan_checks import HOST, _client, _page, _run

BASE = f"https://{HOST}/"
NOT_FOUND = (404, {"Content-Type": "text/html"}, "<html>not found</html>")


def _site(pages: dict[str, tuple[int, dict[str, str], str]], default=NOT_FOUND):
    """A target that serves ``pages`` by path and ``default`` for everything else."""

    def handler(method, url, headers):
        return pages.get(urlsplit(url).path, default)

    return handler


def _paths(client) -> list[str]:
    return [urlsplit(r.url).path for r in client.records]


# ── security.txt ─────────────────────────────────────────────────────────────

SECURITY_TXT = "Contact: mailto:security@example.test\nExpires: 2027-01-01T00:00:00Z\n"


def test_published_security_txt_is_clean() -> None:
    site = _site({"/.well-known/security.txt": (200, {"Content-Type": "text/plain"}, SECURITY_TXT)})
    found, client = _run(TestClass.WELL_KNOWN_FILES, site)
    assert found == []
    assert _paths(client) == [
        "/crossdomain.xml",
        "/clientaccesspolicy.xml",
        "/.well-known/security.txt",
        "/robots.txt",
    ]


def test_legacy_location_and_redirects_count_as_published() -> None:
    legacy = _site({"/security.txt": (200, {"Content-Type": "text/plain"}, SECURITY_TXT)})
    found, client = _run(TestClass.WELL_KNOWN_FILES, legacy)
    assert found == [] and client.request_count == WELL_KNOWN_REQUESTS

    # One file for the whole organisation, kept on another host.
    elsewhere = {"Location": "https://www.example.test/.well-known/security.txt"}
    redirected = _site({"/.well-known/security.txt": (301, elsewhere, "")})
    assert _run(TestClass.WELL_KNOWN_FILES, redirected)[0] == []


# ── cross-domain policy files ────────────────────────────────────────────────

FLASH_ANY = (
    '<?xml version="1.0"?><cross-domain-policy>'
    '<allow-access-from domain="*" /></cross-domain-policy>'
)
FLASH_NAMED = (
    '<?xml version="1.0"?><cross-domain-policy>'
    '<allow-access-from domain="partner.example.test" /></cross-domain-policy>'
)
SILVERLIGHT_ANY = (
    '<?xml version="1.0"?><access-policy><cross-domain-access><policy>'
    '<allow-from http-request-headers="*"><domain uri="*"/></allow-from>'
    '<grant-to><resource path="/" include-subpaths="true"/></grant-to>'
    "</policy></cross-domain-access></access-policy>"
)
_PUBLISHED = {"/.well-known/security.txt": (200, {"Content-Type": "text/plain"}, SECURITY_TXT)}


def test_a_cross_domain_policy_that_lets_any_site_read_is_reported() -> None:
    xml = {"Content-Type": "text/xml"}
    site = _site(
        {
            **_PUBLISHED,
            "/crossdomain.xml": (200, xml, FLASH_ANY),
            "/clientaccesspolicy.xml": (200, xml, SILVERLIGHT_ANY),
        }
    )
    found, client = _run(TestClass.WELL_KNOWN_FILES, site)
    assert sorted(f.endpoint for f in found) == ["/clientaccesspolicy.xml", "/crossdomain.xml"]
    for f in found:
        assert f.cwe == "CWE-942" and f.severity == Severity.LOW
        assert f.confidence == Confidence.HIGH and f.param == "cross-domain-policy"
    assert 'domain="*"' in next(f for f in found if f.endpoint == "/crossdomain.xml").evidence
    # The two policies, security.txt found in its first place, robots.txt.
    assert client.request_count == WELL_KNOWN_REQUESTS - 1


def test_a_policy_that_names_its_domains_or_is_no_policy_is_not_reported() -> None:
    xml = {"Content-Type": "text/xml"}
    named = _site({**_PUBLISHED, "/crossdomain.xml": (200, xml, FLASH_NAMED)})
    assert _run(TestClass.WELL_KNOWN_FILES, named)[0] == []
    # An application that answers every path with its page has published none.
    shell = (200, {"Content-Type": "text/html"}, '<html><body domain="*">app</body></html>')
    caught = _site({**_PUBLISHED, "/crossdomain.xml": shell, "/clientaccesspolicy.xml": shell})
    assert _run(TestClass.WELL_KNOWN_FILES, caught)[0] == []
    # Refused or missing: nothing to read.
    gone = _site({**_PUBLISHED, "/crossdomain.xml": (403, xml, FLASH_ANY)})
    assert _run(TestClass.WELL_KNOWN_FILES, gone)[0] == []


def test_missing_security_txt_is_informational() -> None:
    found, client = _run(TestClass.WELL_KNOWN_FILES, _site({}))
    assert [f.title for f in found] == ["No security.txt published"]
    f = found[0]
    assert f.severity == Severity.INFO and f.param == "security.txt"
    assert f.endpoint == "/.well-known/security.txt"
    assert client.request_count == WELL_KNOWN_REQUESTS


def test_a_catch_all_page_is_not_a_security_txt() -> None:
    # An app that answers every path with its HTML shell has not published one —
    # and its shell is not a robots.txt either.
    shell = (200, {"Content-Type": "text/html"}, "<html>Contact: us! Disallow: /admin</html>")
    found, _ = _run(TestClass.WELL_KNOWN_FILES, _site({}, default=shell))
    assert [f.param for f in found] == ["security.txt"]
    # A 200 without a Contact field is not one either.
    empty = _site({"/.well-known/security.txt": (200, {"Content-Type": "text/plain"}, "hello")})
    assert [f.param for f in _run(TestClass.WELL_KNOWN_FILES, empty)[0]] == ["security.txt"]


def test_an_unreachable_target_is_not_reported_as_missing() -> None:
    def down(method, url, headers):
        raise ConnectionError("no route")

    found, client = _run(TestClass.WELL_KNOWN_FILES, down)
    assert found == [] and client.request_count == WELL_KNOWN_REQUESTS


# ── robots.txt ───────────────────────────────────────────────────────────────

ROBOTS = """User-agent: *
Disallow: /admin/
Disallow: /search
Disallow: /backup-2024/   # old dumps
Allow: /api/internal/status
Disallow: /latest/
Disallow: /blog/catalog
disallow: /Private_Files/
Disallow: /admin/
Sitemap: https://app.example.test/sitemap.xml
"""


def test_robots_txt_disclosing_sensitive_paths() -> None:
    site = _site(
        {
            "/.well-known/security.txt": (200, {"Content-Type": "text/plain"}, SECURITY_TXT),
            "/robots.txt": (200, {"Content-Type": "text/plain"}, ROBOTS),
        }
    )
    found, _ = _run(TestClass.WELL_KNOWN_FILES, site)
    assert [f.title for f in found] == ["robots.txt discloses sensitive-looking paths"]
    f = found[0]
    assert f.severity == Severity.INFO and f.endpoint == "/robots.txt" and f.param == "disallow"
    assert f.evidence.splitlines() == [
        "Disallow: /admin/",
        "Disallow: /backup-2024/",
        "Allow: /api/internal/status",
        "Disallow: /Private_Files/",
    ]
    assert "4 path(s)" in f.description


def test_ordinary_robots_txt_is_clean() -> None:
    benign = "User-agent: *\nDisallow: /search\nDisallow: /latest/\nDisallow: /blog/\nAllow: /\n"
    site = _site(
        {
            "/.well-known/security.txt": (200, {"Content-Type": "text/plain"}, SECURITY_TXT),
            "/robots.txt": (200, {"Content-Type": "text/plain"}, benign),
        }
    )
    assert _run(TestClass.WELL_KNOWN_FILES, site)[0] == []
    # Whole path segments, not substrings: "latest" is not "test", "blog" is not "log".
    assert sensitive_robots_paths(benign) == []
    assert sensitive_robots_paths("Disallow: /wp-admin/\nDisallow: /*.sql$") == [
        "Disallow: /wp-admin/"
    ]
    assert sensitive_robots_paths("Disallow: /db/dump.sql") == ["Disallow: /db/dump.sql"]
    assert sensitive_robots_paths("# Disallow: /admin/\nNoindex: /admin/") == []


# ── Page content: mixed content ──────────────────────────────────────────────


def _html(body: str, headers: dict[str, str] | None = None):
    return _page(headers, f"<html><head></head><body>{body}</body></html>")


def test_active_mixed_content_is_medium() -> None:
    page = _html(
        '<script src="http://cdn.example.test/app.js?key=SECRETKEY"></script>'
        '<img src="http://img.example.test/a.png">'
        '<img src="/local.png">'
        '<script src="//cdn.example.test/ok.js" integrity="sha384-x"></script>'
    )
    found, client = _run(TestClass.PAGE_CONTENT, page)
    mixed = [f for f in found if f.param == "mixed-content"]
    assert len(mixed) == 1 and mixed[0].severity == Severity.MEDIUM
    assert mixed[0].cwe == "CWE-319" and "1 of them active" in mixed[0].description
    assert mixed[0].evidence.splitlines() == [
        "<script> http://cdn.example.test/app.js",  # the query string stays out of evidence
        "<img> http://img.example.test/a.png",
    ]
    assert client.request_count == 1  # the page itself; nothing else is fetched


def test_passive_mixed_content_is_low_and_a_form_target_is_active() -> None:
    passive, _ = _run(TestClass.PAGE_CONTENT, _html('<img src="http://img.example.test/a.png">'))
    assert [(f.param, f.severity) for f in passive] == [("mixed-content", Severity.LOW)]
    form, _ = _run(
        TestClass.PAGE_CONTENT, _html('<form action="http://app.example.test/login"></form>')
    )
    assert [(f.param, f.severity) for f in form] == [("mixed-content", Severity.MEDIUM)]


@pytest.mark.parametrize(
    ("body", "headers", "base"),
    [
        # Everything over HTTPS, relative or scheme-relative.
        ('<script src="/a.js"></script><img src="https://app.example.test/i.png">', None, BASE),
        # Links that are not loaded as code or media.
        ('<a href="http://old.example.test/">old</a>', None, BASE),
        ('<link rel="canonical" href="http://app.example.test/">', None, BASE),
        # The browser is told to upgrade the references.
        (
            '<img src="http://img.example.test/a.png">',
            {"Content-Security-Policy": "upgrade-insecure-requests"},
            BASE,
        ),
        # A cleartext page has no "mixed" content (the transport check covers it).
        ('<img src="http://app.example.test/a.png">', None, f"http://{HOST}/"),
    ],
)
def test_no_mixed_content_finding(body, headers, base) -> None:
    found, _ = _run(TestClass.PAGE_CONTENT, _html(body, headers), base)
    assert [f for f in found if f.param == "mixed-content"] == []


# ── Page content: subresource integrity ──────────────────────────────────────


def test_cross_origin_script_and_style_without_integrity() -> None:
    page = _html(
        '<script src="https://cdn.example.net/lib.js?v=3"></script>'
        '<link rel="stylesheet" href="//fonts.example.net/css">'
        '<script src="https://cdn.example.net/lib.js?v=3"></script>'  # the same one again
        '<script src="https://cdn.example.net/pinned.js" integrity="sha384-abc"></script>'
        '<script src="/own.js"></script>'
        '<link rel="icon" href="https://cdn.example.net/favicon.ico">'
        "<script>inline()</script>"
    )
    found, _ = _run(TestClass.PAGE_CONTENT, page)
    assert [f.param for f in found] == ["subresource-integrity"]
    f = found[0]
    assert f.severity == Severity.LOW and f.cwe == "CWE-353" and f.owasp_category == "A08:2021"
    assert f.evidence.splitlines() == [
        "<script> https://cdn.example.net/lib.js",
        "<link> https://fonts.example.net/css",
    ]


def test_pinned_and_same_origin_resources_are_clean() -> None:
    page = _html(
        '<script src="https://cdn.example.net/a.js" integrity="sha384-abc"></script>'
        f'<script src="https://{HOST}/b.js"></script><link rel="stylesheet" href="c.css">'
        '<base href="/assets/"><script src="d.js"></script>'
        '<script src="data:text/javascript,1"></script>'
    )
    assert _run(TestClass.PAGE_CONTENT, page)[0] == []
    explicit_port = _html(f'<script src="https://{HOST}:443/x.js"></script>')
    assert _run(TestClass.PAGE_CONTENT, explicit_port)[0] == []
    # Another port on the same name is another origin.
    other_port = _html(f'<script src="https://{HOST}:8443/x.js"></script>')
    assert [f.param for f in _run(TestClass.PAGE_CONTENT, other_port)[0]] == [
        "subresource-integrity"
    ]


def test_a_form_without_a_token_field_on_a_page_that_sends_one_in_a_header() -> None:
    form = '<form method="post" action="/repo/star"><button>Star</button></form>'
    # Nothing on the page says how the form is protected: a lead for a person.
    found, _ = _run(TestClass.PAGE_CONTENT, _html(form))
    assert [f.param for f in found] == ["anti-csrf-token"]
    assert found[0].confidence == Confidence.LOW
    # The page hands its script a token to send in a header — each of the
    # usual ways of doing that: nothing is filed for its forms.
    for elsewhere in (
        '<meta name="csrf-token" content="t7MIPEj-x1N-rvVdD67F">',
        "<meta content='t7MIPEj-x1N-rvVdD67F' name=_csrf>",
        "<script>window.config = {csrfToken: 't7MIPEj-x1N-rvVdD67F'};</script>",
        "<script>fetch(u, {headers: {'X-CSRF-Token': token()}})</script>",
        """<body hx-headers='{"x-csrf-token": "t7MIPEj-x1N-rvVdD67F"}'>""",
    ):
        assert _run(TestClass.PAGE_CONTENT, _html(elsewhere + form))[0] == [], elsewhere
    # A word that only looks like one is not a token handed to a script.
    for not_one in ("<p>Our CSRF token policy</p>", "<script>var csrfToken = '';</script>"):
        found, _ = _run(TestClass.PAGE_CONTENT, _html(not_one + form))
        assert [f.param for f in found] == ["anti-csrf-token"], not_one


def test_only_html_pages_that_answered_are_read() -> None:
    script = '<script src="https://cdn.example.net/a.js"></script>'
    as_json = lambda m, u, h: (200, {"Content-Type": "application/json"}, json.dumps(script))  # noqa: E731
    assert _run(TestClass.PAGE_CONTENT, as_json)[0] == []
    missing = _page(body=f"<html>{script}</html>", status=404)
    assert _run(TestClass.PAGE_CONTENT, missing)[0] == []


# ── Page content: caching of a signed-in page ────────────────────────────────


def _authenticated(handler, base: str = BASE):
    client = _client(handler)
    return run_check(TestClass.PAGE_CONTENT, client, base, CheckContext(authenticated=True))


def test_signed_in_page_without_no_store() -> None:
    found = _authenticated(_page(body="<html>Your account</html>"))
    assert [f.param for f in found] == ["cache-control"]
    f = found[0]
    assert f.severity == Severity.LOW and f.cwe == "CWE-525"
    assert f.evidence == "Cache-Control: (not set)"
    public = _authenticated(_page({"Cache-Control": "public, max-age=600"}))
    assert public[0].evidence == "Cache-Control: public, max-age=600"
    # A JSON API response behind the session counts too.
    api = _authenticated(lambda m, u, h: (200, {"Content-Type": "application/json"}, "{}"))
    assert [f.param for f in api] == ["cache-control"]


@pytest.mark.parametrize("value", ["no-store", "private, max-age=0", "No-Store, no-cache"])
def test_no_store_or_private_is_clean(value: str) -> None:
    assert _authenticated(_page({"Cache-Control": value})) == []


def test_caching_is_only_judged_on_an_authenticated_scan() -> None:
    # An anonymous scan cannot tell whether a page is anyone's private data.
    assert _run(TestClass.PAGE_CONTENT, _page())[0] == []
    image = lambda m, u, h: (200, {"Content-Type": "image/png"}, "PNG")  # noqa: E731
    assert _authenticated(image) == []  # a static asset may be cached


def test_page_content_reuses_the_shared_fetch() -> None:
    client = _client(_html('<img src="http://img.example.test/a.png">'))
    ctx = CheckContext()
    run_check(TestClass.SECURITY_HEADERS, client, BASE, ctx)
    found = run_check(TestClass.PAGE_CONTENT, client, BASE, ctx)
    assert [f.param for f in found] == ["mixed-content"]
    assert client.request_count == 1


def test_markup_reader_survives_broken_html() -> None:
    doc = markup.parse(
        '<a href="/x">x<form action="/s"><input name=q><select name="lang"><<< <script src=a.js'
    )
    assert doc.links == ["/x"]
    assert [(f.action, f.method, f.fields) for f in doc.forms] == [("/s", "GET", ["q", "lang"])]
    assert markup.parse("").resources == [] and markup.parse("\x00<\x00>").links == []
    assert markup.looks_like_html("", "<!DOCTYPE html><html>") and not markup.looks_like_html(
        "application/json", "<html>"
    )


# ── API exposure: documentation ──────────────────────────────────────────────

OPENAPI = json.dumps({"openapi": "3.0.3", "info": {"title": "Shop"}, "paths": {"/orders": {}}})


def test_exposed_api_description_is_reported() -> None:
    site = _site({"/openapi.json": (200, {"Content-Type": "application/json"}, OPENAPI)})
    found, client = _run(TestClass.API_EXPOSURE, site)
    assert [f.title for f in found] == ["API documentation exposed: /openapi.json"]
    f = found[0]
    assert f.severity == Severity.LOW and f.endpoint == "/openapi.json" and f.param == "api-docs"
    assert "matched '\"paths\"'" in f.evidence
    # Every documentation path, one catch-all probe, every GraphQL endpoint — GET only.
    wl = wordlists.DEFAULTS
    assert client.request_count == len(wl.api_docs) + 1 + len(GRAPHQL_PATHS)
    assert {r.method for r in client.records} == {"GET"}


def test_swagger_ui_console_is_reported() -> None:
    ui = '<html><div id="swagger-ui"></div><script>SwaggerUIBundle({})</script></html>'
    site = _site({"/swagger-ui/": (200, {"Content-Type": "text/html"}, ui)})
    found, _ = _run(TestClass.API_EXPOSURE, site)
    assert [f.endpoint for f in found] == ["/swagger-ui/"]


def test_catch_all_page_is_not_api_documentation() -> None:
    # A single-page app serves its shell for every path; the shell bundles Swagger UI.
    shell = (200, {"Content-Type": "text/html"}, '<html><div id="swagger-ui"></div></html>')
    found, _ = _run(TestClass.API_EXPOSURE, _site({}, default=shell))
    assert found == []
    # …and a JSON API that answers 200 for everything is not documentation either.
    ok = (200, {"Content-Type": "application/json"}, '{"status": "ok", "paths": []}')
    assert _run(TestClass.API_EXPOSURE, _site({}, default=ok))[0] == []


def test_a_200_that_is_not_documentation_is_clean() -> None:
    site = _site(
        {
            "/openapi.json": (200, {"Content-Type": "application/json"}, '{"error": "sign in"}'),
            "/docs": (200, {"Content-Type": "text/html"}, "<html>User guide</html>"),
            "/api-docs": (403, {}, "forbidden"),
        }
    )
    found, client = _run(TestClass.API_EXPOSURE, site)
    assert found == []
    # Nothing looked like documentation, so the catch-all question was never asked.
    assert client.request_count == len(wordlists.DEFAULTS.api_docs) + len(GRAPHQL_PATHS)


def test_api_doc_paths_are_operator_editable() -> None:
    custom = wordlists.Wordlists(
        api_docs=(("/internal/spec", None), ("/internal/postman.json", '"item"'))
    )
    site = _site(
        {
            "/internal/spec": (200, {"Content-Type": "text/yaml"}, "openapi: 3.1.0\npaths: {}\n"),
            "/internal/postman.json": (200, {}, '{"info": {}, "item": []}'),
        }
    )
    client = _client(site)
    found = run_check(TestClass.API_EXPOSURE, client, BASE, CheckContext(wordlists=custom))
    assert [f.endpoint for f in found] == ["/internal/spec", "/internal/postman.json"]
    assert "matched 'openapi:'" in found[0].evidence
    authed = run_check(
        TestClass.API_EXPOSURE,
        _client(site),
        BASE,
        CheckContext(wordlists=custom, authenticated=True),
    )
    assert "The scan was authenticated" in authed[0].description


# ── API exposure: GraphQL introspection ──────────────────────────────────────

SCHEMA = '{"data": {"__schema": {"queryType": {"name": "Query"}}}}'


def _graphql(answer, path: str = "/api/graphql"):
    seen: list[tuple[str, str]] = []

    def handler(method, url, headers):
        parts = urlsplit(url)
        seen.append((method, parts.path))
        if parts.path == path and "query" in parse_qs(parts.query):
            return answer(parse_qs(parts.query)["query"][0])
        return NOT_FOUND

    return handler, seen


def test_graphql_introspection_enabled() -> None:
    handler, seen = _graphql(lambda q: (200, {"Content-Type": "application/json"}, SCHEMA))
    found, client = _run(TestClass.API_EXPOSURE, handler)
    assert [f.title for f in found] == ["GraphQL introspection is enabled"]
    f = found[0]
    assert f.endpoint == "/api/graphql" and f.param == "introspection"
    assert f.severity == Severity.LOW and "{__schema{queryType{name}}}" in f.evidence
    # A read-only question, asked with GET; the endpoints after the hit are not asked.
    assert {m for m, _ in seen} == {"GET"}
    asked = [p for _, p in seen if p in GRAPHQL_PATHS]
    assert asked == ["/graphql", "/api/graphql"]
    sent = next(r.url for r in client.records if urlsplit(r.url).path == "/api/graphql")
    assert parse_qs(urlsplit(sent).query) == {"query": ["{__schema{queryType{name}}}"]}


@pytest.mark.parametrize(
    "answer",
    [
        # Introspection switched off.
        lambda q: (200, {}, '{"errors": [{"message": "introspection is not allowed"}]}'),
        lambda q: (400, {}, '{"errors": [{"message": "GET query missing."}]}'),
        lambda q: (405, {}, "Method Not Allowed"),
        # A page that merely echoes the query back is not an answer to it.
        lambda q: (
            200,
            {"Content-Type": "text/html"},
            f'<html>No results for {q} — try "__schema" or "queryType"</html>',
        ),
    ],
)
def test_graphql_without_introspection_is_clean(answer) -> None:
    handler, seen = _graphql(answer)
    found, _ = _run(TestClass.API_EXPOSURE, handler)
    assert found == []
    assert [p for _, p in seen if p in GRAPHQL_PATHS] == list(GRAPHQL_PATHS)


# ── Registration: a check is listed everywhere, or it is not a check ─────────

NEW = (TestClass.WELL_KNOWN_FILES, TestClass.PAGE_CONTENT, TestClass.API_EXPOSURE)


def test_every_built_in_check_is_registered_everywhere() -> None:
    from app import findings_scope

    # The built-in checks, the two of a port scan and the approved input
    # tests: run by the same loop, but the last three never part of an
    # intensity, a custom selection or Scan configuration.
    from app.enums import INPUT_TEST_CLASSES, NETWORK_TEST_CLASSES
    from app.routers.system import _CHECK_LABELS

    assert set(checks.CHECKS) == (
        set(BASELINE_TEST_CLASSES) | set(NETWORK_TEST_CLASSES) | set(INPUT_TEST_CLASSES)
    )
    assert not set(NETWORK_TEST_CLASSES) & set(BASELINE_TEST_CLASSES)
    assert not set(INPUT_TEST_CLASSES) & set(BASELINE_TEST_CLASSES)
    assert set(_CHECK_LABELS) == {t.value for t in BASELINE_TEST_CLASSES}
    assert {t.value for t in HOST_LEVEL_CHECKS} == findings_scope._HOST_LEVEL
    # Thorough runs everything; each preset contains the one before it.
    assert set(_INTENSITY_CHECKS[ScanIntensity.THOROUGH]) == set(BASELINE_TEST_CLASSES)
    passive, active = (_INTENSITY_CHECKS[i] for i in (ScanIntensity.PASSIVE, ScanIntensity.ACTIVE))
    assert set(passive) < set(active) < set(_INTENSITY_CHECKS[ScanIntensity.THOROUGH])
    assert {TestClass.WELL_KNOWN_FILES, TestClass.PAGE_CONTENT} <= set(passive)
    assert TestClass.API_EXPOSURE in active and TestClass.API_EXPOSURE not in passive
    assert {TestClass.WELL_KNOWN_FILES, TestClass.API_EXPOSURE} <= HOST_LEVEL_CHECKS
    assert TestClass.PAGE_CONTENT not in HOST_LEVEL_CHECKS  # it reads each page


def test_web_app_lists_every_built_in_check() -> None:
    web = Path(__file__).resolve().parents[2] / "web" / "src"
    if not web.is_dir():
        pytest.skip("the web app is not checked out beside the API")
    for rel in ("lib/labels.ts", "lib/types.ts", "features/scans/useScanForm.ts"):
        text = (web / rel).read_text()
        for tc in BASELINE_TEST_CLASSES:
            assert f'"{tc.value}"' in text or f"{tc.value}:" in text, f"{tc.value} missing in {rel}"


def test_estimate_covers_the_new_checks() -> None:
    wl = wordlists.DEFAULTS
    assert estimate_requests([TestClass.WELL_KNOWN_FILES], wl, urls=4) == WELL_KNOWN_REQUESTS
    # The documents, the page a document may name, the GraphQL addresses, and
    # a description found once read again whole (its functions are places);
    # then the handshakes of the WebSocket addresses the scripts name, and
    # the versioned addresses the run knows, asked at older versions.
    from app.scanning import api_versions, websockets

    assert estimate_requests([TestClass.API_EXPOSURE], wl, urls=4) == (
        len(wl.api_docs)
        + 1
        + len(GRAPHQL_PATHS)
        + 1
        + websockets.REQUEST_BOUND
        + api_versions.REQUEST_BOUND
    )
    # Page content reads the shared fetch: one GET per page (two at most, when
    # the first goes unanswered) and the page's own redirects, which it follows
    # as the header check does — once between them.
    from app.scanning.checks import MAX_PAGE_ATTEMPTS, MAX_REDIRECT_HOPS

    each = MAX_PAGE_ATTEMPTS + MAX_REDIRECT_HOPS
    assert estimate_requests([TestClass.PAGE_CONTENT], wl, urls=3) == 3 * each
    both = [TestClass.PAGE_CONTENT, TestClass.SECURITY_HEADERS]
    assert estimate_requests(both, wl, urls=3) == 3 * each
    # The banner check reads the page as it answered: no redirect is followed.
    assert estimate_requests([TestClass.BANNER_DISCLOSURE], wl, urls=3) == 3 * MAX_PAGE_ATTEMPTS


# ── Through the API ──────────────────────────────────────────────────────────


def test_api_doc_wordlist_category(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    url = "/api/system/scan-wordlists"
    cats = {c["category"]: c for c in client.get(url).json()["categories"]}
    assert cats["api_doc"]["label"] == "API documentation paths" and cats["api_doc"]["hint"]
    assert "/openapi.json" in cats["api_doc"]["defaults"]

    r = client.post(
        url, json={"category": "api_doc", "value": "/internal/spec.json", "signature": '"paths"'}
    )
    assert r.status_code == 201 and r.json()["signature"] == '"paths"'
    assert client.post(url, json={"category": "api_doc", "value": "spec.json"}).status_code == 422
    r = client.put(
        f"{url}/default", json={"category": "api_doc", "value": "/docs", "enabled": False}
    )
    cat = next(c for c in r.json()["categories"] if c["category"] == "api_doc")
    assert "/docs" not in cat["effective"] and "/internal/spec.json" in cat["effective"]


def test_scan_runs_the_new_checks_and_stays_within_its_estimate(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    import time

    from .test_scans import _ready_scannable_target

    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.LEAD))
    body = {"checks": [c.value for c in NEW], "rate_per_second": 50}
    scan = client.post(f"/api/targets/{target.id}/scans", json=body).json()
    assert scan["test_classes"] == [c.value for c in NEW]
    client.post(f"/api/scans/{scan['id']}/approve", json={})
    deadline = time.time() + 30
    while time.time() < deadline:
        scan = client.get(f"/api/scans/{scan['id']}").json()
        if scan["status"] in ("completed", "failed", "killed"):
            break
        time.sleep(0.1)
    assert scan["status"] == "completed", scan
    cov = scan["engines"]
    assert all(cov[c.value]["complete"] for c in NEW)
    assert cov["well_known_files"]["requests"] == WELL_KNOWN_REQUESTS
    assert cov["page_content"]["requests"] == 1  # the page fetch, made by this check here
    assert scan["requests_made"] <= scan["plan"]["estimated_requests"]
    reqs = client.get(f"/api/scans/{scan['id']}/requests").json()
    assert {r["method"] for r in reqs} == {"GET"}
    # The local test app answers every unknown path with its home page: no
    # security.txt there (reported), and no API documentation (not reported).
    titles = [f["title"] for f in client.get(f"/api/targets/{target.id}/findings").json()]
    assert titles == ["No security.txt published"]
