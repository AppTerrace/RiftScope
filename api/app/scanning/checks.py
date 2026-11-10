"""Deterministic baseline checks. All are non-destructive (GET only) and flag,
never exploit. Each yields RawFinding objects the normalizer turns into Findings.

A benign marker that is reflected or an error signature only *flags* an issue for
a human to confirm; nothing here proves exploitation.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from dataclasses import field as dc_field
from urllib.parse import urlencode, urlsplit, urlunsplit

from app.enums import Confidence, Severity, TestClass
from app.scanning.auth import _split_set_cookie
from app.scanning.cve_feed import CveHit
from app.scanning.header_rules import DEFAULT_HEADER_RULES, HeaderRule
from app.scanning.normalize import RawFinding
from app.scanning.transport import EgressDenied, RequestFailed, ScopedHttpClient, ScopedResponse
from app.scanning.wordlists import DEFAULTS, Wordlists


@dataclass(frozen=True)
class CheckContext:
    """Per-scan knobs the deterministic checks read: the (possibly operator-tuned)
    probe wordlists and security-header rules, and an optional CVE matcher from
    the imported NVD feed."""

    wordlists: Wordlists = DEFAULTS
    header_rules: tuple[HeaderRule, ...] = DEFAULT_HEADER_RULES
    cve_matcher: Callable[[str], list[CveHit]] | None = None
    # Plain GETs already made in this run, by URL. The header-reading checks
    # (security headers, banner, cookies, CORS) all look at the same response,
    # so the page is fetched once per run instead of once per check. Never
    # shared between runs: build a fresh context for each scan or retest.
    pages: dict[str, ScopedResponse | None] = dc_field(default_factory=dict, compare=False)


# Checks whose probes are host-wide (fixed paths under the origin), so running
# them again for each Focus-scoped endpoint would only repeat identical requests.
HOST_LEVEL_CHECKS = frozenset(
    {TestClass.VERBOSE_ERRORS, TestClass.DIRECTORY_LISTING, TestClass.SENSITIVE_FILES}
)

_VERSION_RE = re.compile(r"\d+\.\d+(\.\d+)?")

# A small, illustrative map of banner substrings to known-critical CVEs. A real
# deployment would use a maintained CPE/CVE feed; this shows the escalation path.
_KNOWN_VULNERABLE = [
    (
        "Apache/2.4.49",
        "CVE-2021-41773",
        Severity.CRITICAL,
        "CWE-22",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "Apache 2.4.49 is vulnerable to path traversal and RCE (CVE-2021-41773).",
    ),
    (
        "Apache/2.4.50",
        "CVE-2021-42013",
        Severity.CRITICAL,
        "CWE-22",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "Apache 2.4.50 is vulnerable to path traversal and RCE (CVE-2021-42013).",
    ),
    (
        "OpenSSL/1.0.1",
        "CVE-2014-0160",
        Severity.HIGH,
        "CWE-125",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "OpenSSL 1.0.1 before 1.0.1g is vulnerable to Heartbleed (CVE-2014-0160).",
    ),
    (
        "nginx/1.3.9",
        "CVE-2013-2028",
        Severity.HIGH,
        "CWE-120",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H",
        "nginx 1.3.9-1.4.0 has a stack buffer overflow in chunked decoding (CVE-2013-2028).",
    ),
    (
        "PHP/5.4.1",
        "CVE-2012-1823",
        Severity.CRITICAL,
        "CWE-78",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "PHP CGI before 5.3.12/5.4.2 allows argument injection leading to RCE (CVE-2012-1823).",
    ),
]
_DIRLIST_SIGNATURES = ["<title>Index of /", "<h1>Index of /", "Directory listing for"]
# A benign off-site marker; a Location pointing here proves an open redirect.
_REDIRECT_MARKER = "riftscope-oob.example"


def _safe_get(
    client: ScopedHttpClient, url: str, headers: dict[str, str] | None = None
) -> ScopedResponse | None:
    try:
        return client.get(url, headers) if headers else client.get(url)
    except (RequestFailed, EgressDenied):
        return None


def _page(client: ScopedHttpClient, url: str, ctx: CheckContext) -> ScopedResponse | None:
    """The plain GET of ``url``, fetched at most once per run."""
    if url not in ctx.pages:
        ctx.pages[url] = _safe_get(client, url)
    return ctx.pages[url]


def _with_query(base_url: str, params: dict[str, str]) -> str:
    parts = urlsplit(base_url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", urlencode(params), ""))


def check_security_headers(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    resp = _page(client, base_url, ctx)
    if resp is None:
        return
    headers = resp.headers
    is_https = base_url.lower().startswith("https://")
    # CSP frame-ancestors substitutes for X-Frame-Options.
    csp = headers.get("content-security-policy", "")
    for rule in ctx.header_rules:
        if rule.requires_https and not is_https:
            continue
        if rule.header == "x-frame-options" and "frame-ancestors" in csp:
            continue
        if rule.header not in headers:
            yield RawFinding(
                title=rule.effective_title,
                description=rule.description,
                severity=rule.severity,
                confidence=Confidence.HIGH,
                cwe=rule.cwe,
                owasp_category=rule.owasp,
                cvss_vector=rule.cvss,
                endpoint=urlsplit(base_url).path or "/",
                param=rule.header,
                evidence=f"Response headers present: {', '.join(sorted(headers)) or '(none)'}",
            )


def check_banner_disclosure(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    resp = _page(client, base_url, ctx)
    if resp is None:
        return
    for header in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        value = resp.headers.get(header, "")
        seen_cves: set[str] = set()
        for needle, cve, sev, cwe, cvss, why in _KNOWN_VULNERABLE:
            if needle in value:
                seen_cves.add(cve)
                yield RawFinding(
                    title=f"Known-vulnerable version: {needle} ({cve})",
                    description=why,
                    severity=sev,
                    confidence=Confidence.MEDIUM,
                    cwe=cwe,
                    owasp_category="A06:2021",
                    cvss_vector=cvss,
                    endpoint=urlsplit(base_url).path or "/",
                    param=cve,
                    evidence=f"{header}: {value}",
                    cve=cve,
                )
        # Widen with the imported NVD feed, skipping CVEs the built-in list already hit.
        if ctx.cve_matcher is not None and value:
            for hit in ctx.cve_matcher(value):
                if hit.cve in seen_cves:
                    continue
                seen_cves.add(hit.cve)
                yield RawFinding(
                    title=f"Known-vulnerable version: {hit.needle} ({hit.cve})",
                    description=hit.summary,
                    severity=hit.severity,
                    confidence=Confidence.MEDIUM,
                    cwe=hit.cwe or "CWE-1395",
                    owasp_category="A06:2021",
                    cvss_vector=hit.cvss,
                    endpoint=urlsplit(base_url).path or "/",
                    param=hit.cve,
                    evidence=f"{header}: {value}",
                    cve=hit.cve,
                )
        if value and _VERSION_RE.search(value):
            yield RawFinding(
                title=f"Version disclosure in {header} header",
                description=(
                    f"The {header} header reveals a specific software version "
                    f"({value!r}), which helps an attacker match known CVEs."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                cwe="CWE-200",
                owasp_category="A05:2021",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                endpoint=urlsplit(base_url).path or "/",
                param=header,
                evidence=f"{header}: {value}",
            )


def check_verbose_errors(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    probe_path = f"/riftscope-probe-{secrets.token_hex(4)}"
    parts = urlsplit(base_url)
    probe_url = urlunsplit((parts.scheme, parts.netloc, probe_path, "id=%27%22", ""))
    resp = _safe_get(client, probe_url)
    if resp is None:
        return
    for sig in ctx.wordlists.error_signatures:
        if sig in resp.text:
            idx = resp.text.find(sig)
            snippet = resp.text[max(0, idx - 40) : idx + 160]
            yield RawFinding(
                title="Verbose error message exposes internals",
                description=(
                    "A request to a non-existent path returned a stack trace or framework "
                    "error, leaking implementation details."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                cwe="CWE-209",
                owasp_category="A05:2021",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                endpoint="(non-existent path)",
                param="",
                evidence=f"GET {probe_path} -> HTTP {resp.status}; matched {sig!r}\n{snippet}",
            )
            return


def check_directory_listing(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    parts = urlsplit(base_url)
    for d in ctx.wordlists.dirs:
        url = urlunsplit((parts.scheme, parts.netloc, d, "", ""))
        resp = _safe_get(client, url)
        if resp is None or resp.status != 200:
            continue
        if any(sig in resp.text for sig in _DIRLIST_SIGNATURES):
            yield RawFinding(
                title=f"Directory listing enabled at {d}",
                description=f"The server returns an automatic index of files at {d}.",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                cwe="CWE-548",
                owasp_category="A05:2021",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                endpoint=d,
                param="",
                evidence=f"HTTP 200 with a directory index at {d}",
            )


def check_input_reflection(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    marker = f"rsRefl{secrets.token_hex(3)}"
    probe = f'{marker}"<x>'  # benign marker with telltale specials; no script
    for field in ctx.wordlists.reflection_params:
        url = _with_query(base_url, {field: probe})
        resp = _safe_get(client, url)
        if resp is None:
            continue
        if probe in resp.text:
            yield RawFinding(
                title=f"Unescaped reflection of parameter '{field}'",
                description=(
                    f"The value of '{field}' is reflected into the response without "
                    "HTML-encoding, including < > and quotes. This may be exploitable as "
                    "reflected XSS — a human must confirm."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.LOW,
                cwe="CWE-79",
                owasp_category="A03:2021",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                endpoint=urlsplit(base_url).path or "/",
                param=field,
                evidence=f"Sent {field}={probe!r}; the raw marker appeared unescaped in the body.",
            )
            return
        if resp.status >= 500:
            yield RawFinding(
                title=f"Parameter '{field}' triggers a server error",
                description=(
                    f"Supplying special characters in '{field}' caused an HTTP {resp.status}. "
                    "This may indicate missing input validation — a human must confirm."
                ),
                severity=Severity.LOW,
                confidence=Confidence.LOW,
                cwe="CWE-20",
                owasp_category="A03:2021",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
                endpoint=urlsplit(base_url).path or "/",
                param=field,
                evidence=f"Sent {field}={probe!r}; server returned HTTP {resp.status}.",
            )
            return


def _cookie_flags(raw: str) -> list[tuple[str, list[str]]]:
    """(cookie name, missing flags) for each cookie in a Set-Cookie header value.

    Each cookie is judged on its own attributes: a flag on one cookie says
    nothing about another, and a cookie *named* ``secure_token`` is not Secure."""
    out: list[tuple[str, list[str]]] = []
    for cookie in _split_set_cookie(raw):
        crumb, *attrs = cookie.split(";")
        name = crumb.partition("=")[0].strip()
        if not name or "=" not in crumb:
            continue
        present = {a.partition("=")[0].strip().lower() for a in attrs}
        missing = [f for f in ("secure", "httponly", "samesite") if f not in present]
        out.append((name, missing))
    return out


def check_insecure_cookies(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    resp = _page(client, base_url, ctx)
    if resp is None:
        return
    raw = resp.headers.get("set-cookie", "")
    if not raw:
        return
    weak = [(name, missing) for name, missing in _cookie_flags(raw) if missing]
    if not weak:
        return
    missing_any = [f for f in ("secure", "httponly", "samesite") if any(f in m for _, m in weak)]
    on_https = base_url.lower().startswith("https://")
    # Missing Secure on an HTTPS origin is the worst case (cleartext leak).
    sev = Severity.MEDIUM if (on_https and "secure" in missing_any) else Severity.LOW
    # Names and missing attributes only — a cookie's value is never evidence.
    detail = "; ".join(f"{name} (missing {', '.join(m)})" for name, m in weak[:20])
    yield RawFinding(
        title="Cookie set without Secure/HttpOnly/SameSite flags",
        description=(
            f"{len(weak)} cookie(s) are set without " + ", ".join(missing_any) + ". "
            "Without HttpOnly a cookie is readable from JavaScript (XSS → session theft); "
            "without Secure it can travel over cleartext; without SameSite it rides CSRF requests."
        ),
        severity=sev,
        confidence=Confidence.HIGH,
        cwe="CWE-614",
        owasp_category="A05:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        endpoint=urlsplit(base_url).path or "/",
        param="set-cookie",
        evidence=f"Cookies set by the response: {detail}",
    )


def check_sensitive_files(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    parts = urlsplit(base_url)
    for path, signature in ctx.wordlists.sensitive_files:
        url = urlunsplit((parts.scheme, parts.netloc, path, "", ""))
        resp = _safe_get(client, url)
        if resp is None or resp.status != 200:
            continue
        body = resp.text or ""
        if signature is not None:
            if signature not in body:
                continue
        else:
            # No signature: accept any non-empty, non-HTML 200 so an app's catch-all
            # HTML page (which serves a 200 for every path) doesn't false-positive.
            head = body[:256].lower()
            if not body.strip() or "<html" in head or "<!doctype" in head:
                continue
        yield RawFinding(
            title=f"Sensitive file exposed: {path}",
            description=(
                f"{path} is reachable and returns its real contents. Such files routinely "
                "leak credentials, source, or VCS history and should never be web-served."
            ),
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            cwe="CWE-538",
            owasp_category="A05:2021",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            endpoint=path,
            param="",
            evidence=f"GET {path} -> HTTP 200; body starts: {body[:120]!r}",
        )


def check_open_redirect(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    target = f"https://{_REDIRECT_MARKER}/"
    for field in ctx.wordlists.redirect_params:
        url = _with_query(base_url, {field: target})
        resp = _safe_get(client, url)
        if resp is None:
            continue
        location = resp.headers.get("location", "")
        if 300 <= resp.status < 400 and _REDIRECT_MARKER in location:
            yield RawFinding(
                title=f"Open redirect via parameter '{field}'",
                description=(
                    f"Supplying an absolute off-site URL in '{field}' makes the server issue an "
                    f"HTTP {resp.status} redirect to it. Attackers abuse open redirects for "
                    "phishing and to bypass allow-list-based SSO/OAuth return checks."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                cwe="CWE-601",
                owasp_category="A01:2021",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                endpoint=urlsplit(base_url).path or "/",
                param=field,
                evidence=f"GET ?{field}={target} -> HTTP {resp.status}; Location: {location[:200]}",
            )
            return


def check_cors_misconfig(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    """Two looks at the CORS policy: the static wildcard, and whether the server
    reflects whatever Origin it is sent (which, unlike ``*``, browsers honour
    together with credentials). Reports the worse of the two."""
    resp = _page(client, base_url, ctx)
    if resp is None:
        return
    probe_origin = f"https://{_REDIRECT_MARKER}"
    probe = _safe_get(client, base_url, {"Origin": probe_origin})

    def policy(r: ScopedResponse | None) -> tuple[str, bool]:
        if r is None:
            return "", False
        acao = r.headers.get("access-control-allow-origin", "").strip()
        acac = r.headers.get("access-control-allow-credentials", "").strip().lower()
        return acao, acac == "true"

    acao, credentialed = policy(resp)
    reflected_acao, reflected_creds = policy(probe)
    reflected = reflected_acao.rstrip("/") == probe_origin

    if reflected and (reflected_creds or acao != "*"):
        sev = Severity.HIGH if reflected_creds else Severity.LOW
        extra = (
            " It also sends Access-Control-Allow-Credentials: true, so a malicious site can "
            "read authenticated responses with the victim's cookies."
            if reflected_creds
            else ""
        )
        yield RawFinding(
            title="CORS policy reflects an arbitrary Origin",
            description=(
                "The server copies the request's Origin header into "
                "Access-Control-Allow-Origin, so any website is allowed to read its "
                "responses cross-origin." + extra
            ),
            severity=sev,
            confidence=Confidence.HIGH,
            cwe="CWE-942",
            owasp_category="A05:2021",
            cvss_vector=(
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"
                if reflected_creds
                else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
            ),
            endpoint=urlsplit(base_url).path or "/",
            param="access-control-allow-origin",
            evidence=(
                f"Sent Origin: {probe_origin}; got Access-Control-Allow-Origin: {reflected_acao}"
                + ("; Access-Control-Allow-Credentials: true" if reflected_creds else "")
            ),
        )
        return

    if acao != "*":
        return
    # Wildcard + credentials is the dangerous combination (any site reads authed data).
    sev = Severity.HIGH if credentialed else Severity.LOW
    extra = (
        " It is also sent with Access-Control-Allow-Credentials: true, so any origin can read "
        "authenticated responses."
        if credentialed
        else ""
    )
    yield RawFinding(
        title="Permissive CORS policy (Access-Control-Allow-Origin: *)",
        description=(
            "The response advertises a wildcard CORS policy, letting any website issue "
            "cross-origin reads against this origin." + extra
        ),
        severity=sev,
        confidence=Confidence.HIGH,
        cwe="CWE-942",
        owasp_category="A05:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        endpoint=urlsplit(base_url).path or "/",
        param="access-control-allow-origin",
        evidence=f"Access-Control-Allow-Origin: {acao}"
        + ("; Access-Control-Allow-Credentials: true" if credentialed else ""),
    )


CHECKS = {
    TestClass.SECURITY_HEADERS: check_security_headers,
    TestClass.BANNER_DISCLOSURE: check_banner_disclosure,
    TestClass.VERBOSE_ERRORS: check_verbose_errors,
    TestClass.DIRECTORY_LISTING: check_directory_listing,
    TestClass.INPUT_REFLECTION: check_input_reflection,
    TestClass.INSECURE_COOKIES: check_insecure_cookies,
    TestClass.SENSITIVE_FILES: check_sensitive_files,
    TestClass.OPEN_REDIRECT: check_open_redirect,
    TestClass.CORS_MISCONFIG: check_cors_misconfig,
}


def iter_check(
    test_class: TestClass,
    client: ScopedHttpClient,
    base_url: str,
    ctx: CheckContext | None = None,
) -> Iterator[RawFinding]:
    """Run one check, yielding each finding as it is produced — so a run that is
    halted part-way through keeps what the check had already found."""
    fn = CHECKS.get(test_class)
    if fn is None:
        return
    # No context given: built-in defaults, with a page cache of its own.
    for rf in fn(client, base_url, ctx if ctx is not None else CheckContext()):
        rf.test_class = test_class.value  # stamp so a retest can re-run just this check
        yield rf


def run_check(
    test_class: TestClass,
    client: ScopedHttpClient,
    base_url: str,
    ctx: CheckContext | None = None,
) -> list[RawFinding]:
    return list(iter_check(test_class, client, base_url, ctx))
