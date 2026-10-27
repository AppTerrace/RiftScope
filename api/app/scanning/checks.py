"""Deterministic baseline checks. All are non-destructive (GET only) and flag,
never exploit. Each yields RawFinding objects the normalizer turns into Findings.

A benign marker that is reflected or an error signature only *flags* an issue for
a human to confirm; nothing here proves exploitation.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Iterator
from urllib.parse import urlencode, urlsplit, urlunsplit

from app.enums import Confidence, Severity, TestClass
from app.scanning.normalize import RawFinding
from app.scanning.transport import EgressDenied, RequestFailed, ScopedHttpClient, ScopedResponse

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
]
_DIRLIST_SIGNATURES = ["<title>Index of /", "<h1>Index of /", "Directory listing for"]
COMMON_DIRS = ["/", "/images/", "/static/", "/assets/", "/uploads/", "/files/", "/backup/"]


def _safe_get(client: ScopedHttpClient, url: str) -> ScopedResponse | None:
    try:
        return client.get(url)
    except (RequestFailed, EgressDenied):
        return None


def _with_query(base_url: str, params: dict[str, str]) -> str:
    parts = urlsplit(base_url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", urlencode(params), ""))


def check_security_headers(client: ScopedHttpClient, base_url: str) -> Iterator[RawFinding]:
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


def check_banner_disclosure(client: ScopedHttpClient, base_url: str) -> Iterator[RawFinding]:
    resp = _safe_get(client, base_url)
    if resp is None:
        return
    for header in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        value = resp.headers.get(header, "")
        for needle, cve, sev, cwe, cvss, why in _KNOWN_VULNERABLE:
            if needle in value:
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


def check_verbose_errors(client: ScopedHttpClient, base_url: str) -> Iterator[RawFinding]:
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


def check_directory_listing(client: ScopedHttpClient, base_url: str) -> Iterator[RawFinding]:
    parts = urlsplit(base_url)
    for d in COMMON_DIRS:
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


def check_input_reflection(client: ScopedHttpClient, base_url: str) -> Iterator[RawFinding]:
    marker = f"rsRefl{secrets.token_hex(3)}"
    probe = f'{marker}"<x>'  # benign marker with telltale specials; no script
    for field in ("q", "search", "name", "id"):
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


CHECKS = {
    TestClass.SECURITY_HEADERS: check_security_headers,
    TestClass.BANNER_DISCLOSURE: check_banner_disclosure,
    TestClass.VERBOSE_ERRORS: check_verbose_errors,
    TestClass.DIRECTORY_LISTING: check_directory_listing,
    TestClass.INPUT_REFLECTION: check_input_reflection,
}


def run_check(test_class: TestClass, client: ScopedHttpClient, base_url: str) -> list[RawFinding]:
    fn = CHECKS.get(test_class)
    if fn is None:
        return []
    out = list(fn(client, base_url))
    for rf in out:
        rf.test_class = test_class.value  # stamp so a retest can re-run just this check
    return out
