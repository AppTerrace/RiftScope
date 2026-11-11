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
from app.scanning.auth import split_set_cookie
from app.scanning.cve_feed import CveHit
from app.scanning.header_rules import DEFAULT_HEADER_RULES, HeaderRule
from app.scanning.normalize import RawFinding
from app.scanning.tls_check import check_tls_certificate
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
    # Whether the run carries a logged-in session. Some observations only mean
    # something then (a signed-in page that caches may store account data).
    authenticated: bool = False
    # Plain GETs already made in this run, by URL. The header-reading checks
    # (security headers, banner, cookies) all look at the same response, so the
    # page is fetched once per run instead of once per check. Never shared
    # between runs: build a fresh context for each scan or retest.
    pages: dict[str, ScopedResponse | None] = dc_field(default_factory=dict, compare=False)


# Checks whose probes are host-wide (fixed paths under the origin, or a property
# of the site as a whole), so running them again for each Focus-scoped endpoint
# would only repeat identical requests.
HOST_LEVEL_CHECKS = frozenset(
    {
        TestClass.VERBOSE_ERRORS,
        TestClass.DIRECTORY_LISTING,
        TestClass.SENSITIVE_FILES,
        TestClass.TRANSPORT_SECURITY,
        TestClass.TLS_CERTIFICATE,
    }
)

_VERSION_RE = re.compile(r"\d+\.\d+(\.\d+)?")
_SEVERITY_ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]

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


def _safe_request(client: ScopedHttpClient, method: str, url: str) -> ScopedResponse | None:
    try:
        return client.request(method, url)
    except (RequestFailed, EgressDenied):
        return None


def _is_markup(resp: ScopedResponse) -> bool:
    """Whether a browser would render this response as a document. A marker
    echoed inside JSON or plain text is not script-injectable."""
    ctype = resp.headers.get("content-type", "").lower()
    return not ctype or any(t in ctype for t in ("html", "xml", "svg"))


def _same_page(a: str, b: str) -> bool:
    """Whether two bodies are the same page, give or take the request path a
    catch-all handler echoes back."""
    if a == b:
        return True
    if not a or not b:
        return False
    longest = max(len(a), len(b))
    return abs(len(a) - len(b)) <= max(64, longest // 20) and a[:200] == b[:200]


def _with_query(base_url: str, params: dict[str, str]) -> str:
    parts = urlsplit(base_url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", urlencode(params), ""))


_HSTS_MIN_AGE = 15_552_000  # 180 days, the shortest max-age commonly recommended
_MAX_AGE_RE = re.compile(r"max-age\s*=\s*\"?(\d+)", re.IGNORECASE)


def _csp_directives(value: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for part in value.split(";"):
        tokens = part.split()
        if tokens:
            out.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    return out


def _weak_csp(value: str) -> str | None:
    directives = _csp_directives(value)
    name = "script-src" if "script-src" in directives else "default-src"
    sources = directives.get(name)
    if sources is None:
        return "it sets neither script-src nor default-src, so script sources are unrestricted"
    # A nonce, hash or 'strict-dynamic' makes browsers ignore 'unsafe-inline' and
    # host/scheme sources, so the policy is strict despite them.
    strict = any(
        t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) or t == "'strict-dynamic'"
        for t in sources
    )
    problems: list[str] = []
    if "'unsafe-inline'" in sources and not strict:
        problems.append("'unsafe-inline'")
    if "'unsafe-eval'" in sources:
        problems.append("'unsafe-eval'")
    if not strict:
        problems += [t for t in ("*", "http:", "https:", "data:") if t in sources]
    if not problems:
        return None
    return f"{name} allows {', '.join(problems)}, so injected script still runs"


def weak_header_value(header: str, value: str) -> str | None:
    """Why a security header that IS present still fails to protect, or None when
    its value is sound. Covers the built-in headers; an operator's own rule is
    checked for presence only."""
    v = value.strip()
    low = v.lower()
    if header == "strict-transport-security":
        m = _MAX_AGE_RE.search(v)
        if m is None:
            return "it has no max-age, so browsers ignore it"
        age = int(m.group(1))
        if age == 0:
            return "max-age=0 tells browsers to forget HSTS for this host"
        if age < _HSTS_MIN_AGE:
            return f"max-age={age} is under 180 days, leaving frequent windows for a downgrade"
        return None
    if header == "x-content-type-options":
        return None if low == "nosniff" else f"only 'nosniff' is valid; {v!r} is ignored"
    if header == "x-frame-options":
        if low in ("deny", "sameorigin"):
            return None
        return f"{v!r} is not honored by current browsers (only DENY and SAMEORIGIN are)"
    if header == "referrer-policy":
        policies = [p.strip() for p in low.split(",")]
        if policies and policies[-1] == "unsafe-url":
            return "'unsafe-url' sends the full URL, query string included, to every other site"
        return None
    if header == "content-security-policy":
        return _weak_csp(v)
    return None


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
        if rule.header in headers:
            # Present is not the same as effective: a header with a value the
            # browser ignores, or one that permits what it should block, is
            # reported under the same rule (and so the same operator tuning).
            weakness = weak_header_value(rule.header, headers[rule.header])
            if weakness is not None:
                yield RawFinding(
                    title=f"Weak security header: {rule.header}",
                    description=(
                        f"The {rule.header} header is set, but {weakness}. "
                        "It gives little of the protection it is there for."
                    ),
                    # No stronger than the rule for the header being absent.
                    severity=min(rule.severity, Severity.LOW, key=_SEVERITY_ORDER.index)
                    if rule.header != "content-security-policy"
                    else rule.severity,
                    confidence=Confidence.HIGH,
                    cwe=rule.cwe,
                    owasp_category=rule.owasp,
                    cvss_vector=rule.cvss,
                    endpoint=urlsplit(base_url).path or "/",
                    # A distinct fingerprint from the "missing" finding for this header.
                    param=f"{rule.header} (weak value)",
                    evidence=f"{rule.header}: {headers[rule.header][:300]}",
                )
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
        # Echoed into JSON or plain text is not script injection; keep looking.
        if probe in resp.text and _is_markup(resp):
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


def _cookie_gaps(cookie: str, on_https: bool) -> tuple[str, list[str]] | None:
    """(name, missing protections) for one Set-Cookie value, or None when the
    cookie is fully flagged or is only being deleted."""
    crumb, _, rest = cookie.partition(";")
    name, sep, value = crumb.partition("=")
    name = name.strip()
    if not sep or not name:
        return None
    # Attribute names only: a cookie *named* "secure_token" is not a Secure cookie.
    attrs: dict[str, str] = {}
    for part in rest.split(";"):
        key, _, val = part.partition("=")
        if key.strip():
            attrs[key.strip().lower()] = val.strip().lower()
    if not value.strip() or attrs.get("max-age") == "0":
        return None  # a deletion, not a session being issued
    missing = [
        label
        for flag, label in (("secure", "Secure"), ("httponly", "HttpOnly"))
        if flag not in attrs
    ]
    if "samesite" not in attrs:
        missing.append("SameSite")
    elif attrs["samesite"] == "none" and "secure" not in attrs:
        missing.append("SameSite=None requires Secure")
    # Over plain HTTP a Secure cookie could never be set; don't ask for one.
    if not on_https and "Secure" in missing and name.startswith(("__Host-", "__Secure-")):
        missing.remove("Secure")
    return (name, missing) if missing else None


def check_insecure_cookies(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    resp = _page(client, base_url, ctx)
    if resp is None:
        return
    raw = resp.headers.get("set-cookie", "")
    if not raw:
        return
    on_https = base_url.lower().startswith("https://")
    # Each cookie is judged on its own: one well-flagged cookie must not hide a
    # bare session cookie set in the same response.
    gaps = [g for g in (_cookie_gaps(c, on_https) for c in split_set_cookie(raw)) if g]
    if not gaps:
        return
    missing = sorted({m for _, ms in gaps for m in ms})
    # Missing Secure on an HTTPS origin is the worst case (cleartext leak).
    sev = Severity.MEDIUM if (on_https and "Secure" in missing) else Severity.LOW
    names = ", ".join(name for name, _ in gaps)
    yield RawFinding(
        title="Cookie set without Secure/HttpOnly/SameSite flags",
        description=(
            f"{len(gaps)} cookie(s) ({names}) are set without: " + ", ".join(missing) + ". "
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
        # Names and gaps only; a cookie's value is a credential and stays out.
        evidence="\n".join(f"Set-Cookie {name}: missing {', '.join(ms)}" for name, ms in gaps[:20]),
    )


def check_sensitive_files(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    parts = urlsplit(base_url)
    # What this server says for a path that cannot exist, fetched on first need.
    # Unset = not asked yet; None = it answers a real 404 (or didn't answer).
    catch_all: list[str | None] = []

    def is_catch_all(body: str) -> bool:
        if not catch_all:
            probe = urlunsplit(
                (
                    parts.scheme,
                    parts.netloc,
                    f"/riftscope-absent-{secrets.token_hex(4)}.txt",
                    "",
                    "",
                )
            )
            miss = _safe_get(client, probe)
            catch_all.append(miss.text or "" if miss is not None and miss.status == 200 else None)
        return catch_all[0] is not None and _same_page(body, catch_all[0])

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
            # An API that answers 200 with the same JSON/text for every unknown
            # path is a catch-all too, just not an HTML one.
            if is_catch_all(body):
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


def _leaves_for_marker(location: str) -> bool:
    """Whether a Location header sends the browser to the marker host. The host
    must BE the marker: a same-site redirect that merely carries our value along
    in its query (``/login?next=https://marker/``) is not an open redirect."""
    loc = location.strip().replace("\\", "/")
    if loc.startswith("//"):  # scheme-relative: the browser keeps the page's scheme
        loc = "https:" + loc
    try:
        host = urlsplit(loc).hostname or ""
    except ValueError:
        return False
    return host.lower() == _REDIRECT_MARKER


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
        if 300 <= resp.status < 400 and _leaves_for_marker(location):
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


def _cors_finding(
    base_url: str, title: str, description: str, severity: Severity, param: str, evidence: str
) -> RawFinding:
    return RawFinding(
        title=title,
        description=description,
        severity=severity,
        confidence=Confidence.HIGH,
        cwe="CWE-942",
        owasp_category="A05:2021",
        cvss_vector=(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"
            if severity == Severity.HIGH
            else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
        ),
        endpoint=urlsplit(base_url).path or "/",
        param=param,
        evidence=evidence,
    )


def check_cors_misconfig(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    """Ask as a foreign origin and read what the policy grants it.

    Three outcomes, worst first: the server echoes whatever Origin it is sent
    (any site is trusted — with credentials, any site reads a signed-in user's
    data); it trusts the ``null`` origin (reachable from a sandboxed iframe); or
    it answers with a wildcard, which exposes unauthenticated responses only."""
    foreign = f"https://{_REDIRECT_MARKER}"
    resp = _safe_get(client, base_url, {"Origin": foreign})
    if resp is None:
        return

    def grant(r: ScopedResponse) -> tuple[str, bool]:
        return (
            r.headers.get("access-control-allow-origin", "").strip(),
            r.headers.get("access-control-allow-credentials", "").strip().lower() == "true",
        )

    acao, credentialed = grant(resp)
    with_creds = "; Access-Control-Allow-Credentials: true" if credentialed else ""
    if acao.lower() == foreign:
        yield _cors_finding(
            base_url,
            "CORS policy trusts any origin (reflects the Origin header)",
            "The server copies the request's Origin into Access-Control-Allow-Origin, so every "
            "website is an allowed origin."
            + (
                " It also sends Access-Control-Allow-Credentials: true, so any site a signed-in "
                "user visits can read their authenticated responses."
                if credentialed
                else " Without credentials this exposes only what an anonymous visitor can see."
            ),
            Severity.HIGH if credentialed else Severity.MEDIUM,
            "origin",
            f"Sent Origin: {foreign} -> Access-Control-Allow-Origin: {acao}{with_creds}",
        )
        return
    if acao == "*":
        yield _cors_finding(
            base_url,
            "Permissive CORS policy (Access-Control-Allow-Origin: *)",
            "The response advertises a wildcard CORS policy, letting any website issue "
            "cross-origin reads against this origin."
            + (
                " It is also sent with Access-Control-Allow-Credentials: true; browsers refuse "
                "that pairing, so signed-in data is not exposed, but it shows the policy was "
                "never restricted."
                if credentialed
                else ""
            ),
            Severity.LOW,
            "access-control-allow-origin",
            f"Access-Control-Allow-Origin: {acao}{with_creds}",
        )
        return
    # Not reflected and not a wildcard: is the special "null" origin trusted?
    null_resp = _safe_get(client, base_url, {"Origin": "null"})
    if null_resp is None:
        return
    acao, credentialed = grant(null_resp)
    if acao.lower() == "null":
        with_creds = "; Access-Control-Allow-Credentials: true" if credentialed else ""
        yield _cors_finding(
            base_url,
            "CORS policy trusts the null origin",
            "The server allows Origin: null. Any page can send that origin from a sandboxed "
            "iframe, so it is as broad as trusting every site."
            + (
                " With credentials allowed, signed-in responses are readable."
                if credentialed
                else ""
            ),
            Severity.HIGH if credentialed else Severity.MEDIUM,
            "origin-null",
            f"Sent Origin: null -> Access-Control-Allow-Origin: {acao}{with_creds}",
        )


# Methods that change or expose state. Advertising them on a web root is worth a
# look; TRACE/TRACK additionally echo request headers back (cross-site tracing).
_RISKY_METHODS = ("PUT", "DELETE", "PATCH", "CONNECT")
_TRACE_METHODS = ("TRACE", "TRACK")


def check_http_methods(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    """One OPTIONS request: which methods does the server say it accepts?

    Only reads what is advertised. Nothing is sent with those methods, so this
    flags for a human to confirm; a method listed in Allow may still be refused."""
    resp = _safe_request(client, "OPTIONS", base_url)
    if resp is None:
        return
    allow = resp.headers.get("allow", "")
    advertised = {m.strip().upper() for m in allow.split(",") if m.strip()}
    endpoint = urlsplit(base_url).path or "/"
    trace = sorted(advertised.intersection(_TRACE_METHODS))
    if trace:
        yield RawFinding(
            title=f"{'/'.join(trace)} method enabled",
            description=(
                f"The server advertises {', '.join(trace)}, which echoes the request back to "
                "the caller, headers included. Combined with a script-injection flaw this "
                "exposes cookies and credentials that HttpOnly would otherwise protect."
            ),
            severity=Severity.LOW,
            confidence=Confidence.MEDIUM,
            cwe="CWE-693",
            owasp_category="A05:2021",
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
            endpoint=endpoint,
            param="TRACE",
            evidence=f"OPTIONS {endpoint} -> HTTP {resp.status}; Allow: {allow[:200]}",
        )
    risky = sorted(advertised.intersection(_RISKY_METHODS))
    if risky:
        yield RawFinding(
            title=f"State-changing HTTP methods advertised: {', '.join(risky)}",
            description=(
                f"The server lists {', '.join(risky)} as allowed on this path. That is expected "
                "on an API endpoint and a misconfiguration on a static site or web root, where "
                "it can allow content to be replaced or removed. Nothing was sent with these "
                "methods — a human must confirm whether they are actually accepted."
            ),
            severity=Severity.INFO,
            confidence=Confidence.LOW,
            cwe="CWE-650",
            owasp_category="A05:2021",
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
            endpoint=endpoint,
            param="Allow",
            evidence=f"OPTIONS {endpoint} -> HTTP {resp.status}; Allow: {allow[:200]}",
        )


def check_transport_security(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    """Is the site reachable in cleartext?

    An HTTPS target is asked once over plain HTTP on the same host: it should
    refuse the connection or redirect to HTTPS, not serve the page. A target
    registered as http:// is cleartext by definition."""
    parts = urlsplit(base_url)
    # A property of the site, not of one path: reported once, at the root.
    endpoint = "/"
    host = parts.hostname or ""
    if ":" in host:  # an IPv6 literal goes back in brackets
        host = f"[{host}]"
    if parts.scheme.lower() != "https":
        # Does the same host answer over HTTPS? Then the fix is a redirect, not a rollout.
        tls = _safe_get(client, urlunsplit(("https", host, endpoint, "", "")))
        yield RawFinding(
            title="Site served over cleartext HTTP",
            description=(
                "The target is addressed over plain HTTP, so everything exchanged with it, "
                "sign-in credentials and session cookies included, can be read or altered by "
                "anyone on the network path. "
                + (
                    "The same host answers over HTTPS; redirect HTTP there and assess that origin."
                    if tls is not None
                    else "The host did not answer over HTTPS on the default port."
                )
            ),
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            cwe="CWE-319",
            owasp_category="A02:2021",
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
            endpoint=endpoint,
            param="scheme",
            evidence=f"Target base URL: {parts.scheme}://{parts.netloc}; HTTPS on the same host: "
            + (f"HTTP {tls.status}" if tls is not None else "no answer"),
        )
        return
    # Same host, default HTTP port; the egress policy scopes by host.
    plain = urlunsplit(("http", host, endpoint, "", ""))
    resp = _safe_get(client, plain)
    if resp is None:
        return  # port 80 closed or filtered: nothing is served in cleartext
    location = resp.headers.get("location", "")
    if 300 <= resp.status < 400 and location.lower().startswith("https://"):
        return
    if resp.status >= 400:
        return  # refuses to serve content over HTTP
    yield RawFinding(
        title="HTTP is not redirected to HTTPS",
        description=(
            "The site also answers over plain HTTP without sending the browser to HTTPS. A "
            "visitor who types the bare hostname or follows an http:// link stays on a "
            "connection that can be read and altered, and HSTS is never delivered."
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        cwe="CWE-319",
        owasp_category="A02:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
        endpoint=endpoint,
        param="http-redirect",
        evidence=f"GET {plain} -> HTTP {resp.status}"
        + (f"; Location: {location[:200]}" if location else "; no redirect"),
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
    TestClass.HTTP_METHODS: check_http_methods,
    TestClass.TRANSPORT_SECURITY: check_transport_security,
    TestClass.TLS_CERTIFICATE: check_tls_certificate,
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
