"""Deterministic baseline checks. All are non-destructive (GET, HEAD, OPTIONS,
or a TLS handshake) and flag, never exploit. Each yields RawFinding objects the
normalizer turns into Findings.

A benign marker that is reflected or an error signature only *flags* an issue for
a human to confirm; nothing here proves exploitation.
"""

from __future__ import annotations

import difflib
import hashlib
import re
import secrets
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from dataclasses import field as dc_field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from urllib.parse import quote, urlencode, urljoin, urlsplit, urlunsplit

from app.enums import Confidence, Severity, TestClass
from app.scanning import markup
from app.scanning.auth import split_set_cookie
from app.scanning.cve_feed import CveFeed, CveHit
from app.scanning.header_rules import DEFAULT_HEADER_RULES, HeaderRule
from app.scanning.normalize import RawFinding
from app.scanning.tls_check import check_tls_certificate
from app.scanning.transport import EgressDenied, RequestFailed, ScopedHttpClient, ScopedResponse
from app.scanning.wordlists import API_DOC_MARKERS, DEFAULTS, Wordlists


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
    # What a check could not look at although its requests were answered (a TLS
    # handshake refused before any certificate was shown). A check appends its
    # reason here and the runner records the check as not complete, so that
    # "reported nothing" is never read as "nothing there".
    gaps: list[str] = dc_field(default_factory=list, compare=False)
    # How often the shared fetch of a page went unanswered in this run.
    page_failures: dict[str, int] = dc_field(default_factory=dict, compare=False)


# How often a page that does not answer is asked for in one run (the planner's
# request estimate counts this).
MAX_PAGE_ATTEMPTS = 2

# Checks for which a request that gets no answer *is* the answer: the transport
# check asks the host over the other scheme, and a closed port is what a site
# that serves one scheme only looks like. For every other check an unanswered
# request is something it could not look at.
SILENCE_IS_AN_ANSWER = frozenset({TestClass.TRANSPORT_SECURITY})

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
        TestClass.WELL_KNOWN_FILES,
        TestClass.API_EXPOSURE,
    }
)

_VERSION_RE = re.compile(r"\d+\.\d+(\.\d+)?")
_SEVERITY_ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]

# A few versions the banner check knows by heart, so that a critical one is
# named even with no CVE feed imported. Same shape as the imported feed
# (scanning/cve_feed.py) and matched the same way: by product and version
# *range*, never by substring — "PHP/5.4.16" contains "PHP/5.4.1" and was fixed
# long before it.
_VECTOR_RCE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
_BUILTIN_FEED = CveFeed(
    [
        {
            "product": "apache httpd",
            "cve": "CVE-2021-41773",
            "severity": "critical",
            "cwe": "CWE-22",
            "cvss": _VECTOR_RCE,
            "summary": "Apache 2.4.49 is vulnerable to path traversal and RCE (CVE-2021-41773).",
            "affected": ["2.4.49"],
        },
        {
            "product": "apache httpd",
            "cve": "CVE-2021-42013",
            "severity": "critical",
            "cwe": "CWE-22",
            "cvss": _VECTOR_RCE,
            "summary": (
                "Apache 2.4.49 and 2.4.50 are vulnerable to path traversal and RCE: the fix "
                "for CVE-2021-41773 in 2.4.50 was incomplete (CVE-2021-42013)."
            ),
            "affected": ["2.4.49", "2.4.50"],
        },
        {
            "product": "openssl",
            "cve": "CVE-2014-0160",
            "severity": "high",
            "cwe": "CWE-125",
            "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "summary": "OpenSSL 1.0.1 before 1.0.1g is vulnerable to Heartbleed (CVE-2014-0160).",
            "version_start_including": "1.0.1",
            "version_end_excluding": "1.0.1g",
        },
        {
            "product": "nginx",
            "cve": "CVE-2013-2028",
            "severity": "high",
            # (The CWE is part of a finding's identity: left as it has been filed.)
            "cwe": "CWE-120",
            "cvss": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "summary": (
                "nginx 1.3.9 to 1.4.0 has a stack buffer overflow in chunked decoding "
                "(CVE-2013-2028)."
            ),
            "version_start_including": "1.3.9",
            "version_end_including": "1.4.0",
        },
        {
            "product": "php",
            "cve": "CVE-2012-1823",
            "severity": "critical",
            "cwe": "CWE-78",
            "cvss": _VECTOR_RCE,
            "summary": (
                "PHP before 5.3.12, and 5.4 before 5.4.2, allows argument injection leading "
                "to RCE when run as CGI (CVE-2012-1823)."
            ),
            "version_start_including": "5.4.0",
            "version_end_excluding": "5.4.2",
        },
        {
            "product": "php",
            "cve": "CVE-2012-1823",
            "severity": "critical",
            "cwe": "CWE-78",
            "cvss": _VECTOR_RCE,
            "summary": (
                "PHP before 5.3.12, and 5.4 before 5.4.2, allows argument injection leading "
                "to RCE when run as CGI (CVE-2012-1823)."
            ),
            "version_end_excluding": "5.3.12",
        },
    ]
)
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
    """The plain GET of ``url``, fetched once per run — or, when it does not
    answer, asked for once more by the next check that reads it. After that it
    is taken as down for this run, and each check that needed it says so
    (``ctx.gaps``): remembered as "nothing there", one timeout silenced every
    check that reads the page, each of them "complete" without having looked."""
    page = ctx.pages.get(url)
    if page is not None:
        return page
    if ctx.page_failures.get(url, 0) >= MAX_PAGE_ATTEMPTS:
        ctx.gaps.append(f"{urlsplit(url).path or '/'} did not answer earlier in this run")
        return None
    page = _safe_get(client, url)
    if page is None:
        ctx.page_failures[url] = ctx.page_failures.get(url, 0) + 1
    else:
        ctx.pages[url] = page
    return page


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
    """Whether two bodies are the same page, give or take what a catch-all
    handler varies between requests (a request id, a timestamp, the path —
    which :class:`_CatchAll` takes out before asking)."""
    if a == b:
        return True
    if not a or not b:
        return False
    longest = max(len(a), len(b))
    if abs(len(a) - len(b)) > max(64, longest // 20):
        return False
    if a[:200] == b[:200]:
        return True
    # Not letter for letter, but nine parts in ten the same text.
    return difflib.SequenceMatcher(None, a[:1500], b[:1500], autojunk=False).ratio() >= 0.9


class _CatchAll:
    """What this server answers for a path that cannot exist — asked once, on
    first need. A site that answers 200 to everything (a single-page app's
    shell, an API's ``{"error": "not found", "path": …}``) serves that same
    page at every path a check probes; it is not the file that was asked for,
    whatever words it happens to contain."""

    def __init__(self, client: ScopedHttpClient, base_url: str, suffix: str = "") -> None:
        self._client = client
        self._parts = urlsplit(base_url)
        self._path = f"/riftscope-absent-{secrets.token_hex(4)}{suffix}"
        self._asked = False
        self._body: str | None = None  # None: a real 404 (or no answer)

    @staticmethod
    def _without(body: str, path: str) -> str:
        """``body`` with the request path it echoes taken out."""
        for form in (path, quote(path), path.lstrip("/")):
            if form:
                body = body.replace(form, "")
        return body

    def matches(self, body: str, path: str) -> bool:
        """Whether ``body``, served at ``path``, is the page served everywhere."""
        if not self._asked:
            self._asked = True
            probe = urlunsplit((self._parts.scheme, self._parts.netloc, self._path, "", ""))
            miss = _safe_get(self._client, probe)
            if miss is not None and miss.status == 200:
                self._body = self._without(miss.text or "", self._path)
        return self._body is not None and _same_page(self._without(body, path), self._body)


def _body_facts(body: str) -> str:
    """What can be said of a response body without quoting it: an exposed
    credentials file is evidence by existing, and its first lines are the
    credentials. The digest lets two observations be told apart or matched."""
    digest = hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest()[:16]
    return f"{len(body)} characters, SHA-256 {digest}…"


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


def _weak_csp_policy(value: str) -> str | None:
    """Why one policy does not hold script back, or None when it does."""
    directives = _csp_directives(value)
    name = "script-src" if "script-src" in directives else "default-src"
    sources = directives.get(name)
    if sources is None:
        return "it sets neither script-src nor default-src, so script sources are unrestricted"
    # A nonce or hash makes browsers ignore 'unsafe-inline'. Only
    # 'strict-dynamic' makes them ignore host and scheme sources as well:
    # "script-src 'nonce-x' *" still loads script from anywhere.
    strict_dynamic = "'strict-dynamic'" in sources
    pinned = strict_dynamic or any(
        t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for t in sources
    )
    problems: list[str] = []
    if "'unsafe-inline'" in sources and not pinned:
        problems.append("'unsafe-inline'")
    if "'unsafe-eval'" in sources:
        problems.append("'unsafe-eval'")
    if not strict_dynamic:
        problems += [t for t in ("*", "http:", "https:", "data:") if t in sources]
    if not problems:
        return None
    return f"{name} allows {', '.join(problems)}, so injected script still runs"


def _weak_csp(value: str) -> str | None:
    """A response may carry several policies (repeated headers reach us joined
    by commas). A resource must pass every one of them, so the protection is
    that of the strictest: weak only when none of them is sound."""
    policies = [p for p in value.split(",") if p.strip()] or [value]
    weaknesses = [_weak_csp_policy(p) for p in policies]
    return None if any(w is None for w in weaknesses) else weaknesses[0]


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
    # A header sent twice reaches us as one value, comma-joined — which is also
    # how a browser reads it.
    values = {p.strip() for p in low.split(",") if p.strip()}
    if header == "x-content-type-options":
        # Browsers take the first value: "nosniff, nosniff" is nosniff.
        first = low.split(",")[0].strip()
        return None if first == "nosniff" else f"only 'nosniff' is valid; {v!r} is ignored"
    if header == "x-frame-options":
        # Several values that are each DENY or SAMEORIGIN still forbid framing
        # by other sites (browsers then take the stricter reading).
        if values and values <= {"deny", "sameorigin"}:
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


# How far the header check follows a page's own redirects (the planner's
# request estimate counts them).
MAX_REDIRECT_HOPS = 3


def _is_redirect(resp: ScopedResponse) -> bool:
    return resp.status in (301, 302, 303, 307, 308) and bool(resp.headers.get("location"))


def _landing_page(
    client: ScopedHttpClient, url: str, ctx: CheckContext, first: ScopedResponse
) -> tuple[ScopedResponse, str]:
    """The page ``url`` leads to: ``first`` itself, or what its redirects end at
    while they stay on this origin (MAX_REDIRECT_HOPS at most). Returns the response
    and the path it was found at ("" when there was no redirect to follow). Each
    hop is the shared page fetch, so it is scope-checked and made once."""
    resp, here, landed = first, url, ""
    origin = _origin(url)
    for _ in range(MAX_REDIRECT_HOPS):
        if not _is_redirect(resp):
            break
        target = urljoin(here, resp.headers["location"])
        if _origin(target) != origin or target == here:
            break  # off this site: not ours to judge (or to request)
        nxt = _page(client, target, ctx)
        if nxt is None:
            break
        resp, here, landed = nxt, target, urlsplit(target).path or "/"
    return resp, landed


def check_security_headers(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    first = _page(client, base_url, ctx)
    if first is None:
        return
    # A redirect is not a page: nothing renders it, so the headers that protect
    # a document (CSP, framing, sniffing, referrer…) mean nothing on it and
    # eight "missing header" findings about a 302 to /login are noise. The page
    # it leads to, on this site, is what a visitor gets — judge that. HSTS is
    # the exception: it is about the connection and counts on any response.
    resp, landed = _landing_page(client, base_url, ctx, first)
    redirect_only = _is_redirect(resp)
    via = f" (reached from {urlsplit(base_url).path or '/'} by redirect)" if landed else ""
    is_https = base_url.lower().startswith("https://")
    for rule in ctx.header_rules:
        if rule.requires_https and not is_https:
            continue
        on_connection = rule.header == "strict-transport-security"
        headers = first.headers if on_connection and rule.header in first.headers else resp.headers
        if redirect_only and not on_connection:
            continue  # it redirects off this site (or in a loop): no page to judge
        # CSP frame-ancestors substitutes for X-Frame-Options.
        csp = headers.get("content-security-policy", "")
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
                    evidence=f"{rule.header}: {headers[rule.header][:300]}{via}",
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
                evidence=(
                    f"Response headers present: {', '.join(sorted(headers)) or '(none)'}"
                    + (f" — on {landed}{via}" if landed else "")
                ),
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
        # The versions known by heart first, then the imported NVD feed: a CVE
        # both name is reported once.
        hits = _BUILTIN_FEED.match(value)
        if ctx.cve_matcher is not None and value:
            hits = hits + ctx.cve_matcher(value)
        for hit in hits:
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
            # Only if the page works without the probe: one that answers 503 to
            # everyone is down, not tripped up by a quote in a parameter.
            plain = _page(client, base_url, ctx)
            if plain is None or plain.status >= 500:
                continue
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
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L",
                endpoint=urlsplit(base_url).path or "/",
                param=field,
                evidence=f"Sent {field}={probe!r}; server returned HTTP {resp.status}.",
            )
            return


def _already_expired(attrs: dict[str, str]) -> bool:
    """A cookie sent with an ``Expires`` in the past is being removed (the usual
    way: ``Expires=Thu, 01 Jan 1970 00:00:00 GMT``), unless ``Max-Age`` — which
    takes precedence — says otherwise."""
    if "max-age" in attrs or not attrs.get("expires"):
        return False
    try:
        when = parsedate_to_datetime(attrs["expires"])
    except (TypeError, ValueError):
        return False
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return when < datetime.now(UTC)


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
    if not value.strip() or attrs.get("max-age") == "0" or _already_expired(attrs):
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
        cvss_vector=(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
            if sev == Severity.MEDIUM
            else "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"
        ),
        endpoint=urlsplit(base_url).path or "/",
        param="set-cookie",
        # Names and gaps only; a cookie's value is a credential and stays out.
        evidence="\n".join(f"Set-Cookie {name}: missing {', '.join(ms)}" for name, ms in gaps[:20]),
    )


def check_sensitive_files(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    parts = urlsplit(base_url)
    catch_all = _CatchAll(client, base_url, ".txt")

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
        # The page this server gives for any path is not this file — signature
        # or not: a shell that says "Our services:" is not a docker-compose.yml,
        # and an API's "not found" JSON is not eleven exposed secrets.
        if catch_all.matches(body, path):
            continue
        matched = f"; contains {signature!r}" if signature is not None else ""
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
            # Never the contents: this file is the secret.
            evidence=(
                f"GET {path} -> HTTP 200 ({resp.headers.get('content-type', 'no content type')})"
                f"; {_body_facts(body)}{matched}. The contents are not kept here: "
                "fetch the file to see what it exposes."
            ),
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
        # A vector that says what the severity says: with credentials another
        # site reads and acts as the signed-in user; without, it reads what
        # anyone can; a bare wildcard needs more than the header to matter.
        cvss_vector={
            Severity.HIGH: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
            Severity.MEDIUM: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        }.get(severity, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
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
            # Advertised, not shown to be accepted: no impact is claimed.
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N",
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


# ── Well-known files: security.txt and robots.txt ────────────────────────────

# security.txt in its standard place, then the legacy one; and robots.txt.
WELL_KNOWN_REQUESTS = 3
_NO_IMPACT_CVSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
# Path words that say "not for the public". Matched against whole path segments
# (and as the start of one), so "/latest/" is not "test" and "/blog/" is not "log".
_ROBOTS_SENSITIVE = frozenset(
    {
        "admin", "administrator", "backup", "backups", "bak", "config", "conf", "private",
        "secret", "secrets", "internal", "staging", "debug", "tmp", "temp", "old", "logs",
        "log", "db", "database", "sql", "dump", "dumps", "passwords", "credentials", ".git",
        ".svn", ".env", "phpmyadmin", "cgi-bin", "install", "setup", "console", "wp-admin",
        "phpinfo", "server-status", "actuator", "export", "exports", "keys",
    }
)  # fmt: skip
_ROBOTS_SENSITIVE_PREFIXES = ("admin", "backup", "secret", "private", "internal")
_ROBOTS_RULE_RE = re.compile(r"^\s*(dis)?allow\s*:\s*(\S+)", re.IGNORECASE)
_PATH_TOKEN_RE = re.compile(r"[/?&=*$]+")


def _origin(base_url: str) -> str:
    parts = urlsplit(base_url)
    return f"{parts.scheme}://{parts.netloc}"


def _is_security_txt(resp: ScopedResponse) -> bool:
    """A served security.txt (RFC 9116: a Contact field is mandatory), or a
    redirect to one — sites commonly keep a single file on another host."""
    if 300 <= resp.status < 400:
        return "security.txt" in resp.headers.get("location", "").lower()
    if resp.status != 200 or markup.looks_like_html(
        resp.headers.get("content-type", ""), resp.text
    ):
        return False
    return any(line.strip().lower().startswith("contact:") for line in resp.text.splitlines())


def sensitive_robots_paths(body: str) -> list[str]:
    """The Allow/Disallow rules of a robots.txt that point at sensitive-looking
    places, as written (``Disallow: /admin/``), without repeats."""
    hits: list[str] = []
    for line in body.splitlines():
        m = _ROBOTS_RULE_RE.match(line.split("#", 1)[0])
        if m is None:
            continue
        path = m.group(2)
        tokens = [t.lower() for t in _PATH_TOKEN_RE.split(path) if t]
        if any(t in _ROBOTS_SENSITIVE or t.startswith(_ROBOTS_SENSITIVE_PREFIXES) for t in tokens):
            rule = f"{'Disallow' if m.group(1) else 'Allow'}: {path[:200]}"
            if rule not in hits:
                hits.append(rule)
    return hits


def check_well_known_files(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    """The two files a site publishes about itself: is there a security.txt
    telling researchers where to report a problem, and does robots.txt hand out
    a map of the places the owner would rather nobody looked?"""
    origin = _origin(base_url)
    published = False
    answered = False
    for path in ("/.well-known/security.txt", "/security.txt"):
        resp = _safe_get(client, origin + path)
        if resp is None:
            continue
        answered = True
        if _is_security_txt(resp):
            published = True
            break
    # No answer at all is not "missing": the target was not reachable.
    if answered and not published:
        yield RawFinding(
            title="No security.txt published",
            description=(
                "The site has no /.well-known/security.txt (RFC 9116). Someone who finds a "
                "vulnerability has no stated way to report it, so reports go to the wrong "
                "inbox, get published, or are never sent."
            ),
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            cwe="CWE-0",  # an absent courtesy, not a weakness class
            owasp_category="",
            cvss_vector=_NO_IMPACT_CVSS,
            endpoint="/.well-known/security.txt",
            param="security.txt",
            evidence="Neither /.well-known/security.txt nor /security.txt serves a file with a "
            "Contact field.",
        )

    robots = _page(client, origin + "/robots.txt", ctx)
    if robots is None or robots.status != 200:
        return
    body = robots.text or ""
    if markup.looks_like_html(robots.headers.get("content-type", ""), body):
        return  # an HTML page answering for /robots.txt is not a robots file
    rules = sensitive_robots_paths(body)
    if rules:
        yield RawFinding(
            title="robots.txt discloses sensitive-looking paths",
            description=(
                f"robots.txt names {len(rules)} path(s) that look like administrative, backup "
                "or internal areas. The file is public and is the first thing an attacker "
                "reads: hiding a path from search engines here advertises it to everyone "
                "else. A human should check that each path is protected by authentication."
            ),
            severity=Severity.INFO,
            confidence=Confidence.MEDIUM,
            cwe="CWE-200",
            owasp_category="A05:2021",
            cvss_vector=_NO_IMPACT_CVSS,
            endpoint="/robots.txt",
            param="disallow",
            evidence="\n".join(rules[:15])
            + (f"\n… and {len(rules) - 15} more" if len(rules) > 15 else ""),
        )


# ── Page content: mixed content, subresource integrity, caching ──────────────

# Loaded over HTTP these can rewrite the page (or receive what it submits).
_ACTIVE_MIXED = frozenset({"script", "iframe", "frame", "object", "embed", "form"})


def _without_query(url: str) -> str:
    """A resource URL for evidence: query strings often carry API keys."""
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def _resource_url(page_url: str, doc: markup.Document, raw: str) -> str | None:
    """The absolute http(s) URL a resource reference resolves to, or None for
    data:, javascript:, mailto: and the like (or an unparsable reference)."""
    try:
        resolved = urljoin(urljoin(page_url, doc.base_href) if doc.base_href else page_url, raw)
        scheme = urlsplit(resolved).scheme.lower()
    except ValueError:
        return None
    return resolved if scheme in ("http", "https") else None


def check_page_content(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    """What the page itself gives away, read from the fetch the header checks
    already made (this check sends nothing of its own):

    - an HTTPS page that loads scripts, styles, frames or images over HTTP;
    - scripts and styles from another origin with no ``integrity`` attribute,
      so whoever controls that origin controls the page;
    - on an authenticated scan, a page served without ``Cache-Control:
      no-store`` or ``private``, which a shared cache or the browser may keep."""
    resp = _page(client, base_url, ctx)
    if resp is None or resp.status != 200:
        return
    endpoint = urlsplit(base_url).path or "/"
    ctype = resp.headers.get("content-type", "")
    body = resp.text or ""
    is_html = markup.looks_like_html(ctype, body)

    if is_html:
        doc = markup.parse(body)
        page = urlsplit(base_url)
        csp = resp.headers.get("content-security-policy", "").lower()
        upgraded = "upgrade-insecure-requests" in csp or "block-all-mixed-content" in csp
        if page.scheme.lower() == "https" and not upgraded:
            insecure: list[tuple[str, str]] = []
            for res in doc.resources:
                # Only a reference that says http:// outright: a relative or
                # scheme-relative one inherits the page's HTTPS.
                if not res.url.lower().startswith("http://"):
                    continue
                if res.tag == "link" and not res.is_stylesheet:
                    continue  # rel=canonical, alternate, icon …: not loaded as code
                item = (res.tag, _without_query(res.url))
                if item not in insecure:
                    insecure.append(item)
            if insecure:
                active = [i for i in insecure if i[0] in _ACTIVE_MIXED or i[0] == "link"]
                yield RawFinding(
                    title="Mixed content: HTTPS page loads resources over HTTP",
                    description=(
                        f"The page is served over HTTPS but references {len(insecure)} "
                        "resource(s) over plain HTTP"
                        + (
                            f", {len(active)} of them active content (scripts, styles, frames "
                            "or a form target). Anyone on the network path can replace that "
                            "content and take over the page; browsers block most of it, which "
                            "breaks the page instead."
                            if active
                            else ". They are passive (images or media): they can be swapped "
                            "or observed on the network, and browsers mark the page not secure."
                        )
                    ),
                    severity=Severity.MEDIUM if active else Severity.LOW,
                    confidence=Confidence.HIGH,
                    cwe="CWE-319",
                    owasp_category="A02:2021",
                    cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
                    endpoint=endpoint,
                    param="mixed-content",
                    evidence="\n".join(f"<{tag}> {url[:200]}" for tag, url in insecure[:10]),
                )

        def host_port(u) -> tuple[str, int]:
            return (u.hostname or "").lower(), u.port or (80 if u.scheme == "http" else 443)

        own = host_port(page)
        unpinned: list[str] = []
        for res in doc.resources:
            if not (res.tag == "script" or res.is_stylesheet):
                continue
            target = _resource_url(base_url, doc, res.url)
            if target is None:
                continue
            if host_port(urlsplit(target)) == own:
                continue  # same host: not a third party's to change
            if res.attrs.get("integrity", "").strip():
                continue
            shown = f"<{res.tag}> {_without_query(target)[:200]}"
            if shown not in unpinned:
                unpinned.append(shown)
        if unpinned:
            yield RawFinding(
                title="Cross-origin scripts or styles loaded without Subresource Integrity",
                description=(
                    f"The page loads {len(unpinned)} script(s) or stylesheet(s) from another "
                    "origin with no integrity attribute. If that origin (a CDN, an analytics "
                    "vendor) is compromised or serves a changed file, the new code runs in "
                    "this site's pages with full access to them."
                ),
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                cwe="CWE-353",
                owasp_category="A08:2021",
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
                endpoint=endpoint,
                param="subresource-integrity",
                evidence="\n".join(unpinned[:10])
                + (f"\n… and {len(unpinned) - 10} more" if len(unpinned) > 10 else ""),
            )

    # Only an authenticated run can say the page was served to a signed-in user.
    if ctx.authenticated and (is_html or "json" in ctype.lower() or "xml" in ctype.lower()):
        cache_control = resp.headers.get("cache-control", "")
        directives = {d.strip().split("=")[0].lower() for d in cache_control.split(",")}
        if not directives & {"no-store", "private"}:
            yield RawFinding(
                title="Authenticated page served without Cache-Control: no-store",
                description=(
                    "This response was fetched with the scan's signed-in session and does not "
                    "say no-store or private, so a shared proxy or CDN may keep it and serve "
                    "it to someone else, and the browser keeps a copy after sign-out. A human "
                    "must confirm the page shows account data — a public page behind the same "
                    "session is fine to cache."
                ),
                severity=Severity.LOW,
                confidence=Confidence.LOW,
                cwe="CWE-525",
                owasp_category="A04:2021",
                cvss_vector="CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                endpoint=endpoint,
                param="cache-control",
                evidence=f"Cache-Control: {cache_control[:200] or '(not set)'}",
            )


# ── API exposure: documentation and GraphQL introspection ────────────────────

# Common GraphQL endpoints. Asked with GET only: a POST is a state-changing
# method and is refused on a non-destructive scan by design.
GRAPHQL_PATHS: tuple[str, ...] = (
    "/graphql",
    "/api/graphql",
    "/v1/graphql",
    "/graphql/v1",
    "/gql",
    "/query",
)
# The smallest introspection query: asks only for the name of the query type.
_INTROSPECTION_QUERY = "{__schema{queryType{name}}}"


def check_api_exposure(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    """Is the API's own description of itself public?

    Fetches the usual Swagger / OpenAPI locations (an editable probe list) and
    asks the common GraphQL endpoints one read-only introspection question."""
    origin = _origin(base_url)
    session = (
        " The scan was authenticated: check whether it is also served without signing in."
        if ctx.authenticated
        else ""
    )
    catch_all = _CatchAll(client, base_url)

    for path, signature in ctx.wordlists.api_docs:
        resp = _safe_get(client, origin + path)
        if resp is None or resp.status != 200:
            continue
        body = resp.text or ""
        if signature is not None:
            matched = signature if signature in body else None
        else:
            matched = next((m for m in API_DOC_MARKERS if m in body), None)
        # A single-page app answers every path with its shell; if that shell
        # happens to carry the marker, it is still not documentation at this path.
        if matched is None or catch_all.matches(body, path):
            continue
        yield RawFinding(
            title=f"API documentation exposed: {path}",
            description=(
                f"{path} serves the API's description or its interactive console. It lists "
                "every endpoint, parameter and data model, which is the map an attacker "
                "would otherwise have to work out by guessing. That is intended for a public "
                "API and an exposure for an internal one — a human must decide which this is."
                + session
            ),
            severity=Severity.LOW,
            confidence=Confidence.MEDIUM,
            cwe="CWE-200",
            owasp_category="A05:2021",
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
            endpoint=path,
            param="api-docs",
            evidence=f"GET {path} -> HTTP 200; matched {matched!r}; body starts: {body[:120]!r}",
        )

    query = urlencode({"query": _INTROSPECTION_QUERY})
    for path in GRAPHQL_PATHS:
        resp = _safe_get(client, f"{origin}{path}?{query}")
        if resp is None or resp.status != 200:
            continue
        body = resp.text or ""
        # The answer to the question asked — not a page that merely echoes it.
        if '"__schema"' not in body or '"queryType"' not in body or "{__schema{" in body:
            continue
        yield RawFinding(
            title="GraphQL introspection is enabled",
            description=(
                f"The GraphQL endpoint at {path} answers introspection queries, so anyone who "
                "can reach it can download the whole schema: every type, field, query and "
                "mutation, including ones no client uses. Useful in development; in "
                "production it hands over the map of the API." + session
            ),
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            cwe="CWE-200",
            owasp_category="A05:2021",
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
            endpoint=path,
            param="introspection",
            evidence=f"GET {path}?query={_INTROSPECTION_QUERY} -> HTTP 200; "
            f"body starts: {body[:160]!r}",
        )
        return  # one endpoint answering is the finding; the rest need not be asked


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
    TestClass.WELL_KNOWN_FILES: check_well_known_files,
    TestClass.PAGE_CONTENT: check_page_content,
    TestClass.API_EXPOSURE: check_api_exposure,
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
