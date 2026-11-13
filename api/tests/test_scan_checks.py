"""The built-in checks against a scripted target: what each one reports, and
(as important for a scanner people act on) what it must NOT report."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlsplit

from app.enums import Severity, TestClass
from app.scanning.auth import split_set_cookie
from app.scanning.checks import run_check, weak_header_value
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import ScopedHttpClient

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
HOST = "app.example.test"

# (method, url, request headers) -> (status, response headers, body)
Handler = Callable[[str, str, dict[str, str]], tuple[int, dict[str, str], str]]


def _client(handler: Handler) -> ScopedHttpClient:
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
    )


def _run(tc: TestClass, handler: Handler, base: str = f"https://{HOST}/"):
    client = _client(handler)
    return run_check(tc, client, base), client


def _page(headers: dict[str, str] | None = None, body: str = "<html>ok</html>", status: int = 200):
    return lambda m, u, h: (status, {"Content-Type": "text/html", **(headers or {})}, body)


# ── Cookies ──────────────────────────────────────────────────────────────────


def test_split_set_cookie_handles_both_joinings() -> None:
    folded = "a=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Secure, b=2; Path=/"
    assert [c.split("=")[0] for c in split_set_cookie(folded)] == ["a", "b"]
    assert [c.split("=")[0] for c in split_set_cookie("a=1; Secure\nb=2")] == ["a", "b"]


def test_a_flagged_cookie_does_not_hide_a_bare_one() -> None:
    cookies = "csrf=x; Secure; HttpOnly; SameSite=Strict\nsid=abc123; Path=/"
    found, _ = _run(TestClass.INSECURE_COOKIES, _page({"Set-Cookie": cookies}))
    assert len(found) == 1
    assert "sid" in found[0].description and "csrf" not in found[0].description
    assert found[0].severity == Severity.MEDIUM  # no Secure on an HTTPS origin
    assert "abc123" not in found[0].evidence  # the value is a credential


def test_cookie_named_secure_is_not_a_secure_cookie() -> None:
    found, _ = _run(TestClass.INSECURE_COOKIES, _page({"Set-Cookie": "secure_httponly_samesite=1"}))
    assert len(found) == 1 and "Secure" in found[0].description


def test_fully_flagged_and_deleted_cookies_are_clean() -> None:
    cookies = "sid=1; Secure; HttpOnly; SameSite=Lax\nold=; Max-Age=0"
    found, _ = _run(TestClass.INSECURE_COOKIES, _page({"Set-Cookie": cookies}))
    assert found == []


def test_samesite_none_without_secure_is_reported() -> None:
    found, _ = _run(
        TestClass.INSECURE_COOKIES, _page({"Set-Cookie": "sid=1; HttpOnly; SameSite=None"})
    )
    assert "SameSite=None requires Secure" in found[0].description


# ── CORS ─────────────────────────────────────────────────────────────────────


def test_cors_reflected_origin_with_credentials_is_high() -> None:
    def reflect(m, u, h):
        return (
            200,
            {
                "Access-Control-Allow-Origin": h.get("Origin", ""),
                "Access-Control-Allow-Credentials": "true",
            },
            "",
        )

    found, client = _run(TestClass.CORS_MISCONFIG, reflect)
    assert len(found) == 1 and found[0].severity == Severity.HIGH
    assert "reflects the Origin" in found[0].title
    assert client.request_count == 1


def test_cors_reflected_origin_without_credentials_is_rated_as_the_wildcard_is() -> None:
    # Echoing every origin, with no credentials allowed, grants exactly what
    # "*" grants: an anonymous visitor's view. One exposure, one rating.
    reflected, _ = _run(
        TestClass.CORS_MISCONFIG,
        lambda m, u, h: (200, {"Access-Control-Allow-Origin": h.get("Origin", "")}, ""),
    )
    wildcard, _ = _run(
        TestClass.CORS_MISCONFIG, lambda m, u, h: (200, {"Access-Control-Allow-Origin": "*"}, "")
    )
    assert reflected[0].severity == wildcard[0].severity == Severity.LOW
    assert reflected[0].cvss_vector == wildcard[0].cvss_vector


def test_cors_null_origin_is_reported() -> None:
    def null_only(m, u, h):
        allowed = {"Access-Control-Allow-Origin": "null"} if h.get("Origin") == "null" else {}
        return 200, allowed, ""

    found, client = _run(TestClass.CORS_MISCONFIG, null_only)
    assert len(found) == 1 and "null origin" in found[0].title
    assert client.request_count == 2


def test_cors_wildcard_stays_low_and_fixed_allowlist_is_clean() -> None:
    wildcard, _ = _run(TestClass.CORS_MISCONFIG, _page({"Access-Control-Allow-Origin": "*"}))
    assert len(wildcard) == 1 and wildcard[0].severity == Severity.LOW
    # A fixed trusted origin, whatever Origin was sent, is a correct policy.
    fixed, _ = _run(
        TestClass.CORS_MISCONFIG,
        _page({"Access-Control-Allow-Origin": "https://partner.example.test"}),
    )
    assert fixed == []


# ── Open redirect ────────────────────────────────────────────────────────────


def _redirector(build_location: Callable[[str], str]) -> Handler:
    def handler(m, u, h):
        qs = parse_qs(urlsplit(u).query)
        if "next" in qs:
            return 302, {"Location": build_location(qs["next"][0])}, ""
        return 200, {}, "home"

    return handler


def test_open_redirect_when_location_is_the_offsite_host() -> None:
    found, _ = _run(TestClass.OPEN_REDIRECT, _redirector(lambda v: v))
    assert len(found) == 1 and found[0].param == "next"
    scheme_relative, _ = _run(
        TestClass.OPEN_REDIRECT, _redirector(lambda v: "//" + urlsplit(v).netloc + "/")
    )
    assert len(scheme_relative) == 1


def test_same_site_redirect_carrying_the_value_is_not_an_open_redirect() -> None:
    # e.g. an auth wall: /login?return=<whatever was asked for>
    found, _ = _run(
        TestClass.OPEN_REDIRECT, _redirector(lambda v: f"https://{HOST}/login?return={v}")
    )
    assert found == []
    relative, _ = _run(TestClass.OPEN_REDIRECT, _redirector(lambda v: f"/login?return={v}"))
    assert relative == []


# ── Reflection ───────────────────────────────────────────────────────────────


def _echo(content_type: str) -> Handler:
    def handler(m, u, h):
        q = parse_qs(urlsplit(u).query).get("q", [""])[0]
        return 200, {"Content-Type": content_type}, f"you searched {q}"

    return handler


def test_reflection_in_html_is_flagged_but_not_in_json() -> None:
    html, _ = _run(TestClass.INPUT_REFLECTION, _echo("text/html; charset=utf-8"))
    assert len(html) == 1 and html[0].cwe == "CWE-79"
    json_api, _ = _run(TestClass.INPUT_REFLECTION, _echo("application/json"))
    assert json_api == []


# ── Sensitive files ──────────────────────────────────────────────────────────


def test_json_catch_all_is_not_a_sensitive_file() -> None:
    """An API answering 200 with the same JSON for every unknown path exposes nothing."""

    def api(m, u, h):
        return 200, {"Content-Type": "application/json"}, '{"error":"not found","path":"x"}'

    found, _ = _run(TestClass.SENSITIVE_FILES, api)
    assert found == []


def test_real_file_is_still_found_next_to_a_real_404() -> None:
    def site(m, u, h):
        if urlsplit(u).path == "/.env":
            return 200, {"Content-Type": "text/plain"}, "DB_PASSWORD=s3cr3t\nAPP_KEY=abc\n"
        return 404, {}, "not found"

    found, _ = _run(TestClass.SENSITIVE_FILES, site)
    assert [f.endpoint for f in found] == ["/.env"]


# ── Security header values ───────────────────────────────────────────────────


def test_weak_header_values() -> None:
    assert weak_header_value("strict-transport-security", "max-age=31536000") is None
    assert "max-age=0" in (weak_header_value("strict-transport-security", "max-age=0") or "")
    assert "180 days" in (weak_header_value("strict-transport-security", "max-age=3600") or "")
    assert weak_header_value("x-content-type-options", "nosniff") is None
    assert weak_header_value("x-content-type-options", "none") is not None
    assert weak_header_value("x-frame-options", "SAMEORIGIN") is None
    assert weak_header_value("x-frame-options", "ALLOWALL") is not None
    assert weak_header_value("referrer-policy", "unsafe-url") is not None
    assert weak_header_value("referrer-policy", "strict-origin-when-cross-origin") is None


def test_weak_csp() -> None:
    weak = weak_header_value
    assert weak("content-security-policy", "default-src 'self'") is None
    assert "'unsafe-inline'" in (
        weak("content-security-policy", "script-src 'self' 'unsafe-inline'") or ""
    )
    assert weak("content-security-policy", "default-src *") is not None
    assert weak("content-security-policy", "frame-ancestors 'none'") is not None  # no script policy
    # A nonce makes browsers ignore 'unsafe-inline' and host sources: this is strict.
    strict = "script-src 'nonce-r4nd0m' 'strict-dynamic' 'unsafe-inline' https:"
    assert weak("content-security-policy", strict) is None


def test_present_but_weak_header_is_reported_separately_from_missing() -> None:
    headers = {
        "Strict-Transport-Security": "max-age=60",
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=()",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
    }
    found, _ = _run(TestClass.SECURITY_HEADERS, _page(headers))
    assert [f.title for f in found] == ["Weak security header: strict-transport-security"]
    assert found[0].severity == Severity.LOW
    assert found[0].param != "strict-transport-security"  # its own fingerprint


# ── HTTP methods ─────────────────────────────────────────────────────────────


def test_http_methods_reads_the_allow_header_only() -> None:
    def site(m, u, h):
        assert m == "OPTIONS"  # nothing is sent with the risky methods themselves
        return 200, {"Allow": "GET, HEAD, OPTIONS, TRACE, PUT, DELETE"}, ""

    found, client = _run(TestClass.HTTP_METHODS, site)
    titles = [f.title for f in found]
    assert "TRACE method enabled" in titles
    assert any("DELETE, PUT" in t for t in titles)
    assert client.request_count == 1
    clean, _ = _run(TestClass.HTTP_METHODS, lambda m, u, h: (200, {"Allow": "GET, HEAD"}, ""))
    assert clean == []


# ── Transport security ───────────────────────────────────────────────────────


def test_https_site_that_also_serves_http_is_reported() -> None:
    def site(m, u, h):
        return 200, {}, "<html>welcome</html>"

    found, _ = _run(TestClass.TRANSPORT_SECURITY, site)
    assert [f.title for f in found] == ["HTTP is not redirected to HTTPS"]


def test_https_site_that_redirects_http_is_clean() -> None:
    def site(m, u, h):
        if u.startswith("http://"):
            return 301, {"Location": f"https://{HOST}/"}, ""
        return 200, {}, "ok"

    found, _ = _run(TestClass.TRANSPORT_SECURITY, site)
    assert found == []


def test_http_target_is_cleartext() -> None:
    found, _ = _run(TestClass.TRANSPORT_SECURITY, _page(), base=f"http://{HOST}/")
    assert len(found) == 1 and found[0].cwe == "CWE-319"
    assert "answers over HTTPS" in found[0].description


def test_probe_headers_never_replace_the_session_credentials() -> None:
    from app.enums import TargetAuthKind
    from app.scanning.auth import AuthSession, build_auth_spec

    seen: dict[str, str] = {}

    def site(m, u, h):
        seen.update(h)
        return 200, {}, ""

    spec = build_auth_spec(
        kind=TargetAuthKind.HEADER,
        config={"header_name": "Authorization"},
        secret={"header_value": "Bearer real"},
    )
    client = _client(site)
    client.auth = AuthSession(spec)
    client.get(f"https://{HOST}/", {"Authorization": "Bearer forged", "Origin": "https://x.test"})
    assert seen["Authorization"] == "Bearer real" and seen["Origin"] == "https://x.test"


# ── What the November 2026 review found the checks getting wrong ─────────────


def _by_path(pages: dict[str, tuple[int, dict[str, str], str]], default=(404, {}, "not found")):
    def handler(method, url, headers):
        return pages.get(urlsplit(url).path, default)

    return handler


def test_an_api_that_echoes_the_path_in_its_not_found_is_not_eleven_exposed_files() -> None:
    """Every path answers 200 with JSON naming the path: no two bodies are the
    same letter for letter, and each used to be reported as an exposed secret."""

    def handler(method, url, headers):
        path = urlsplit(url).path
        body = f'{{"error": "not found", "path": "{path}", "status": 404}}'
        return 200, {"Content-Type": "application/json"}, body

    found, _ = _run(TestClass.SENSITIVE_FILES, handler)
    assert found == []


def test_a_catch_all_page_that_happens_to_hold_a_signature_is_not_that_file() -> None:
    shell = (
        "<!doctype html><html><head><title>Acme</title></head><body>"
        "<h1>Our services: hosting, support</h1><div id=app></div></body></html>"
    )
    found, _ = _run(TestClass.SENSITIVE_FILES, lambda m, u, h: (200, {}, shell))
    assert found == []  # was: /docker-compose.yml exposed ("services:")


def test_an_exposed_file_is_reported_without_its_contents() -> None:
    """The first lines of a credentials file are the credentials. The evidence
    said them, and the redactor did not recognise them inside a quoted string."""
    aws = (
        "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
        "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
    )
    htpasswd = "admin:$apr1$Yk3x9R0p$Zs1vVxSecretHashGoesHere0\n"
    pages = {
        "/.aws/credentials": (200, {"Content-Type": "text/plain"}, aws),
        "/.htpasswd": (200, {"Content-Type": "text/plain"}, htpasswd),
    }
    found, _ = _run(TestClass.SENSITIVE_FILES, _by_path(pages))
    assert sorted(f.endpoint for f in found) == ["/.aws/credentials", "/.htpasswd"]
    for f in found:
        assert f.severity == Severity.HIGH
        for secret in ("wJalrXUtnFEMI", "AKIAIOSFODNN7", "$apr1$", "SecretHash"):
            assert secret not in f.evidence, f.evidence
        assert "HTTP 200" in f.evidence and "SHA-256" in f.evidence
    by_path = {f.endpoint: f for f in found}
    assert "contains 'aws_access_key_id'" in by_path["/.aws/credentials"].evidence
    assert f"{len(htpasswd)} characters" in by_path["/.htpasswd"].evidence


def test_a_redirect_is_not_judged_for_document_headers_but_the_page_it_leads_to_is() -> None:
    """The root answers 302 to /login. Eight "missing header" findings about the
    redirect were noise; the login page is what a visitor gets."""
    good = {
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "same-origin",
        "Strict-Transport-Security": "max-age=31536000",
        "Permissions-Policy": "geolocation=()",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
    }
    pages = {
        "/": (302, {"Location": "/login"}, ""),
        "/login": (200, {"Content-Type": "text/html", **good}, "<html>sign in</html>"),
    }
    found, client = _run(TestClass.SECURITY_HEADERS, _by_path(pages))
    assert found == [] and client.request_count == 2

    # The landing page lacks them: reported, at the path that was scanned, and
    # the evidence says where they were looked for.
    pages["/login"] = (200, {"Content-Type": "text/html"}, "<html>sign in</html>")
    found, _ = _run(TestClass.SECURITY_HEADERS, _by_path(pages))
    assert {f.param for f in found} >= {"content-security-policy", "x-content-type-options"}
    assert all(f.endpoint == "/" for f in found)
    assert all("/login" in f.evidence for f in found)

    # HSTS on the redirect itself counts: it is about the connection.
    pages["/"] = (302, {"Location": "/login", "Strict-Transport-Security": "max-age=31536000"}, "")
    found, _ = _run(TestClass.SECURITY_HEADERS, _by_path(pages))
    assert "strict-transport-security" not in {f.param for f in found}

    # A redirect off this site is followed nowhere and judged for HSTS only.
    off = {"/": (301, {"Location": "https://www.other.example/"}, "")}
    found, client = _run(TestClass.SECURITY_HEADERS, _by_path(off))
    assert [f.param for f in found] == ["strict-transport-security"]
    assert client.request_count == 1


def test_a_header_sent_twice_is_read_as_a_browser_reads_it() -> None:
    assert weak_header_value("x-content-type-options", "nosniff, nosniff") is None
    assert weak_header_value("x-content-type-options", "nosniff") is None
    assert weak_header_value("x-content-type-options", "sniff, nosniff") is not None
    assert weak_header_value("x-frame-options", "SAMEORIGIN, SAMEORIGIN") is None
    assert weak_header_value("x-frame-options", "DENY, SAMEORIGIN") is None
    assert weak_header_value("x-frame-options", "ALLOW-FROM https://a.example") is not None
    assert weak_header_value("x-frame-options", "ALLOWALL, DENY") is not None


def test_only_strict_dynamic_makes_host_sources_harmless() -> None:
    csp = "content-security-policy"
    # A nonce turns off 'unsafe-inline' — not a wildcard beside it.
    assert "*" in (weak_header_value(csp, "script-src 'nonce-abc' *") or "")
    assert "https:" in (weak_header_value(csp, "script-src 'nonce-abc' https:") or "")
    assert weak_header_value(csp, "script-src 'nonce-abc' 'strict-dynamic' https: *") is None
    assert weak_header_value(csp, "script-src 'nonce-abc' 'unsafe-inline'") is None
    assert weak_header_value(csp, "script-src 'self'") is None
    assert weak_header_value(csp, "script-src 'self' 'unsafe-inline'") is not None
    # Two policies: a resource must pass both, so the strict one decides.
    assert weak_header_value(csp, "script-src * 'unsafe-inline', script-src 'self'") is None
    assert weak_header_value(csp, "script-src *, default-src *") is not None


def test_a_page_that_is_down_is_not_a_parameter_that_breaks_it() -> None:
    down = lambda m, u, h: (503, {"Content-Type": "text/html"}, "<html>maintenance</html>")  # noqa: E731
    found, _ = _run(TestClass.INPUT_REFLECTION, down)
    assert found == []

    def breaks_on_quote(method, url, headers):
        if "id=" in url and ("%22" in url or '"' in url):
            return 500, {"Content-Type": "text/html"}, "<html>error</html>"
        return 200, {"Content-Type": "text/html"}, "<html>ok</html>"

    found, _ = _run(TestClass.INPUT_REFLECTION, breaks_on_quote)
    assert [f.title for f in found] == ["Parameter 'id' triggers a server error"]


def test_a_cookie_removed_with_a_past_expiry_is_not_a_cookie_being_set() -> None:
    cookies = (
        "sid=1; Secure; HttpOnly; SameSite=Lax\n"
        "old=gone; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/"
    )
    found, _ = _run(TestClass.INSECURE_COOKIES, _page({"Set-Cookie": cookies}))
    assert found == []
    # A real expiry in the future is still a cookie being set.
    live = "pref=1; Expires=Wed, 21 Oct 2099 07:28:00 GMT"
    found, _ = _run(TestClass.INSECURE_COOKIES, _page({"Set-Cookie": live}))
    assert len(found) == 1


def test_severity_and_cvss_say_the_same_thing() -> None:
    """A report that says "High" beside a 6.5, or "Low" beside a 5.3, has to be
    explained to its reader. Every finding the checks make against a target
    with something wrong everywhere must agree with its own vector."""
    from cvss import CVSS3

    def band(score: float) -> str:
        for name, top in (("info", 0.0), ("low", 3.9), ("medium", 6.9), ("high", 8.9)):
            if score <= top:
                return name
        return "critical"

    def everything_wrong(method, url, headers):
        path = urlsplit(url).path
        origin = headers.get("Origin", "")
        base = {
            "Content-Type": "text/html",
            "Server": "Apache/2.4.49 (Unix) OpenSSL/1.0.1e PHP/5.4.1",
            "Set-Cookie": "sid=abc123456",
            "Allow": "GET, PUT, DELETE, TRACE",
        }
        if origin:
            base["Access-Control-Allow-Origin"] = origin
            base["Access-Control-Allow-Credentials"] = "true"
        if path in ("/swagger.json", "/openapi.json"):
            return 200, {"Content-Type": "application/json"}, '{"openapi":"3.0.0","paths":{}}'
        if path == "/.env":
            return 200, {"Content-Type": "text/plain"}, "DB_PASSWORD=hunter2\n"
        if path == "/graphql":
            return 200, {"Content-Type": "application/json"}, '{"data":{"__schema":{"types":[]}}}'
        if path not in ("/", ""):
            return 404, {"Content-Type": "text/html"}, "<html>Traceback (most recent call last)"
        body = '<html><script src="https://cdn.other.example/a.js"></script></html>'
        return 200, base, body

    wrong: list[str] = []
    seen = 0
    for tc in TestClass:
        if tc.value in ("nuclei", "zap", "tls_certificate"):
            continue
        for f in _run(tc, everything_wrong)[0]:
            seen += 1
            if not f.cvss_vector:
                continue
            score = float(CVSS3(f.cvss_vector).scores()[0])
            if band(score) != f.severity.value:
                wrong.append(f"{f.title}: {f.severity.value} with {score} ({f.cvss_vector})")
    assert seen >= 15, seen
    assert wrong == []
