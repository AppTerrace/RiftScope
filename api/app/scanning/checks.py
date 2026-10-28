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
from urllib.parse import urlencode, urlsplit, urlunsplit

from app.enums import Confidence, Severity, TestClass
from app.scanning.cve_feed import CveHit
from app.scanning.normalize import RawFinding
from app.scanning.transport import EgressDenied, RequestFailed, ScopedHttpClient, ScopedResponse
from app.scanning.wordlists import DEFAULTS, Wordlists


@dataclass(frozen=True)
class CheckContext:
    """Per-scan knobs the deterministic checks read: the (possibly operator-tuned)
    probe wordlists, and an optional CVE matcher from the imported NVD feed."""

    wordlists: Wordlists = DEFAULTS
    cve_matcher: Callable[[str], list[CveHit]] | None = None


DEFAULT_CONTEXT = CheckContext()

# (header, severity, cwe, owasp, cvss, why)
SECURITY_HEADERS = [
    (
        "content-security-policy",
        Severity.MEDIUM,
        "CWE-1021",
        "A05:2021",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "No Content-Security-Policy, so injected content is not constrained by the browser.",
    ),
    (
        "x-frame-options",
        Severity.LOW,
        "CWE-1021",
        "A05:2021",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "No X-Frame-Options or frame-ancestors, so the page can be framed (clickjacking).",
    ),
    (
        "x-content-type-options",
        Severity.LOW,
        "CWE-693",
        "A05:2021",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "No X-Content-Type-Options: nosniff, so browsers may MIME-sniff responses.",
    ),
    (
        "referrer-policy",
        Severity.LOW,
        "CWE-200",
        "A05:2021",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "No Referrer-Policy, so full URLs may leak to third parties via the Referer header.",
    ),
    (
        "permissions-policy",
        Severity.LOW,
        "CWE-693",
        "A05:2021",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "No Permissions-Policy, so powerful browser features (camera, geolocation) are open.",
    ),
    (
        "cross-origin-opener-policy",
        Severity.LOW,
        "CWE-1021",
        "A05:2021",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "No Cross-Origin-Opener-Policy, so cross-origin openers share the browsing-context group.",
    ),
    (
        "cross-origin-resource-policy",
        Severity.LOW,
        "CWE-1021",
        "A05:2021",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "No Cross-Origin-Resource-Policy, so the resource can be embedded cross-origin.",
    ),
]
HSTS = (
    "strict-transport-security",
    Severity.MEDIUM,
    "CWE-319",
    "A02:2021",
    "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
    "No HSTS on an HTTPS origin, so clients can be downgraded to cleartext.",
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
_ERROR_SIGNATURES = [
    "Traceback (most recent call last)",
    "Exception in thread",
    "java.lang.",
    "org.springframework",
    "System.Web",
    "ASP.NET",
    ".php on line",
    "Warning: ",
    "Fatal error:",
    "Notice: Undefined",
    "ORA-0",
    "SQLSTATE[",
    "SQL syntax",
    "You have an error in your SQL",
    "psycopg2.",
    "MongoError",
    "StackTrace",
    "NullPointerException",
    "undefined method",
    "Uncaught Error",
    "nginx/",
    "Whitelabel Error Page",
    "DEBUG = True",
]
_DIRLIST_SIGNATURES = ["<title>Index of /", "<h1>Index of /", "Directory listing for"]
# A benign off-site marker; a Location pointing here proves an open redirect.
_REDIRECT_MARKER = "riftscope-oob.example"


def _safe_get(client: ScopedHttpClient, url: str) -> ScopedResponse | None:
    try:
        return client.get(url)
    except (RequestFailed, EgressDenied):
        return None


def _with_query(base_url: str, params: dict[str, str]) -> str:
    parts = urlsplit(base_url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", urlencode(params), ""))


def check_security_headers(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    resp = _safe_get(client, base_url)
    if resp is None:
        return
    headers = resp.headers
    checks = list(SECURITY_HEADERS)
    if base_url.lower().startswith("https://"):
        checks.append(HSTS)
    # CSP frame-ancestors substitutes for X-Frame-Options.
    csp = headers.get("content-security-policy", "")
    for header, sev, cwe, owasp, cvss, why in checks:
        if header == "x-frame-options" and "frame-ancestors" in csp:
            continue
        if header not in headers:
            yield RawFinding(
                title=f"Missing security header: {header}",
                description=why,
                severity=sev,
                confidence=Confidence.HIGH,
                cwe=cwe,
                owasp_category=owasp,
                cvss_vector=cvss,
                endpoint=urlsplit(base_url).path or "/",
                param=header,
                evidence=f"Response headers present: {', '.join(sorted(headers)) or '(none)'}",
            )


def check_banner_disclosure(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    resp = _safe_get(client, base_url)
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
    for sig in _ERROR_SIGNATURES:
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


def check_insecure_cookies(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    resp = _safe_get(client, base_url)
    if resp is None:
        return
    raw = resp.headers.get("set-cookie", "")
    if not raw:
        return
    low = raw.lower()
    missing = [flag for flag in ("secure", "httponly") if flag not in low]
    if not missing and "samesite" in low:
        return
    if "samesite" not in low:
        missing.append("samesite")
    on_https = base_url.lower().startswith("https://")
    # Missing Secure on an HTTPS origin is the worst case (cleartext leak).
    sev = Severity.MEDIUM if (on_https and "secure" not in low) else Severity.LOW
    yield RawFinding(
        title="Cookie set without Secure/HttpOnly/SameSite flags",
        description=(
            "A Set-Cookie response is missing " + ", ".join(missing) + ". "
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
        evidence=f"Set-Cookie: {raw[:200]}; missing: {', '.join(missing)}",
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
    resp = _safe_get(client, base_url)
    if resp is None:
        return
    acao = resp.headers.get("access-control-allow-origin", "").strip()
    if acao != "*":
        return
    acac = resp.headers.get("access-control-allow-credentials", "").strip().lower()
    credentialed = acac == "true"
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


def run_check(
    test_class: TestClass,
    client: ScopedHttpClient,
    base_url: str,
    ctx: CheckContext = DEFAULT_CONTEXT,
) -> list[RawFinding]:
    fn = CHECKS.get(test_class)
    if fn is None:
        return []
    out = list(fn(client, base_url, ctx))
    for rf in out:
        rf.test_class = test_class.value  # stamp so a retest can re-run just this check
    return out
