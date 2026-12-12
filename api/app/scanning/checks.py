"""Deterministic baseline checks. All are non-destructive (GET, HEAD, OPTIONS,
or a TLS handshake) and flag, never exploit. Each yields RawFinding objects the
normalizer turns into Findings.

A benign marker that is reflected or an error signature only *flags* an issue for
a human to confirm; nothing here proves exploitation.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import re
import secrets
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from dataclasses import field as dc_field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlsplit, urlunsplit

from app import crypto_inventory, secret_patterns
from app.enums import Confidence, Severity, TestClass
from app.scanning import (
    access_matrix,
    active_probes,
    api_versions,
    content_discovery,
    exchanges,
    graphql_check,
    impact,
    input_tests,
    jslibs,
    markup,
    netcreds,
    netprobe,
    netscan,
    reflection,
    serialized,
    session_checks,
    ssh_algorithms,
    storage_names,
    web_messaging,
    websockets,
)
from app.scanning import products as products_mod
from app.scanning.actions import action_word, sends_a_message
from app.scanning.auth import split_set_cookie
from app.scanning.cve_feed import CveFeed, CveHit
from app.scanning.header_rules import DEFAULT_HEADER_RULES, HeaderRule
from app.scanning.normalize import RawFinding, cvss_base_score
from app.scanning.policy import normalize_host
from app.scanning.tls_check import check_tls_certificate
from app.scanning.transport import (
    ICMP_ANSWERED,
    MAX_BODY_BYTES,
    MAX_LARGE_BODY_BYTES,
    EgressDenied,
    RequestFailed,
    ScanHalted,
    ScopedHttpClient,
    ScopedResponse,
    url_port,
)
from app.scanning.wordlists import (
    API_DOC_MARKERS,
    DEFAULTS,
    SENSITIVE_FILE_SEVERITY,
    Wordlists,
)


@dataclass(frozen=True)
class _ScriptFacts:
    libraries: tuple[jslibs.Library, ...]
    credentials: tuple[tuple[str, str], ...]  # (kind, masked value)
    source_map: str  # the reference as the script gives it ("" = none)


@dataclass(frozen=True)
class _Landing:
    """Where a URL leads: the page a visitor ends up on."""

    first: ScopedResponse  # what the URL itself answered
    page: ScopedResponse  # … and what its redirects (on this site) end at
    url: str  # the address of that page
    path: str  # its path ("" when there was no redirect to follow)
    # Every answer on the way, the first and the last included.
    chain: tuple[ScopedResponse, ...]
    # A hop on the way that did not answer ("" = all did).
    unanswered: str = ""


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
    # The imported CVE feed, for the versions of the script libraries a page
    # loads (the built-in list is always consulted).
    cve_feed: CveFeed | None = None
    # How products and their versions are recognised (app/scanning/products.py):
    # the installed catalogue, or the built-in table.
    products: products_mod.Catalogue = products_mod.BUILTIN
    # Script files read in this run, by URL (None: asked for, and not usable).
    # A site's pages share their scripts: each file is fetched once per run.
    scripts: dict[str, ScopedResponse | None] = dc_field(default_factory=dict, compare=False)
    # What was read out of each of them (libraries, masked credentials, the
    # source map it names): worked out once, however many pages load the file.
    script_facts: dict[str, _ScriptFacts] = dc_field(default_factory=dict, compare=False)
    # What the run has spent of its per-run allowances ("scripts", "maps").
    spent: dict[str, int] = dc_field(default_factory=dict, compare=False)
    # Probes that are about the site, not the page: made once per run, at the
    # first page the check visits.
    once: set[str] = dc_field(default_factory=set, compare=False)
    # Pages whose body filled the read limit: what lies past it was not seen.
    cut_short: set[str] = dc_field(default_factory=set, compare=False)
    # Where each URL leads once its own redirects are followed, worked out
    # once per run for every check that judges the page a visitor gets.
    landings: dict[str, _Landing] = dc_field(default_factory=dict, compare=False)
    # Whether the parameter probes also use the names a page shows for its
    # own address. A retest asks about one parameter, the finding's: it
    # switches this off, so it sends what it was asked to send and no more.
    page_params: bool = True
    # A scan visits many pages of one site, and a site sends the same headers,
    # banner and cookies with all of them. With this set — by whoever runs a
    # whole scan with one context — what the first page a check visits showed
    # is not filed again for each later page that shows the same; a page that
    # differs is filed. Off by default: a retest asks about one page, and must
    # hear about it whatever the base page says.
    site_wide_once: bool = False
    # Per check: the first page it judged, and the site-wide facts found there.
    site_first: dict[str, str] = dc_field(default_factory=dict, compare=False)
    site_facts: dict[str, set] = dc_field(default_factory=dict, compare=False)
    # An approved input-test plan (app/scanning/input_tests.py), and what
    # running it found: each test's outcome, and per field ("path name") the
    # tests that were sent and judged — what a later run's "no longer
    # observed" rests on.
    input_tests: dict = dc_field(default_factory=dict, compare=False)
    input_results: list = dc_field(default_factory=list, compare=False)
    input_asked: dict = dc_field(default_factory=dict, compare=False)
    # The forms whose page's own values were sent again after their tests.
    input_put_back: list = dc_field(default_factory=list, compare=False)
    # The pages the valid submissions of forms sent by POST led to
    # (``{"url", "form", "html"}``): read by the run like a page of its crawl.
    input_led: list = dc_field(default_factory=list, compare=False)
    # What the plan froze of content discovery
    # (app/scanning/content_discovery.py: ``Limits``); None: none of it.
    discovery: Any = dc_field(default=None, compare=False)
    # The machine-readable description of its API the target served the
    # API-exposure check (``{"path", "text"}``, the first one): kept with the
    # scan, for a person to send to the Function Catalog.
    found_specs: list = dc_field(default_factory=list, compare=False)
    # The GraphQL endpoint the GraphQL check found, and how it asked its
    # fields (``{"path", "asked_by"}``: "GET", "POST", or "" where it could
    # only be asked by POST and the run may send none). Empty: none found.
    graphql: dict = dc_field(default_factory=dict, compare=False)
    # The mutations this run's plan lists, and the pages read again for what
    # one of them stored (``{"mutations", "pages"}``,
    # app/scanning/graphql_mutations.py). Empty: no mutation is sent.
    graphql_listed: dict = dc_field(default_factory=dict, compare=False)
    # The GraphQL schema kept with the target as a file a person approved
    # (app/specs/graphql_sdl.py), in the shape an introspection answer has.
    # The GraphQL check works from it where the endpoint gives no schema of
    # its own. None: there is none.
    graphql_schema: Any = dc_field(default=None, compare=False)
    # The network checks (netscan.py). The TCP ports the plan lists; for a
    # target that is a network range, the range; and what host discovery
    # found in it ("live": the hosts) — absent until it has run, which the
    # services check reads as "nobody looked", not as "nobody there".
    ports: tuple[int, ...] = ()
    network: str = ""
    # What the plan says of a port scan beyond the connection attempts
    # (netprobe.py, netcreds.py): the UDP ports sent one query each; whether
    # an open TCP port that did not name itself is asked what it is; whether
    # a range's hosts are also looked for by ICMP echo; and whether the
    # built-in default credentials are tried at the services found, which
    # also takes both keys of the destructive authorization. A plan made
    # before plans said these has none of them, and a run of it sends what
    # it always sent.
    udp_ports: tuple[int, ...] = ()
    service_probes: bool = False
    icmp_discovery: bool = False
    network_logins: bool = False
    discovered: dict[str, list[str]] = dc_field(default_factory=dict, compare=False)
    # The parameter names this page is known to take, beyond those it shows
    # itself: what a crawl saw (a link, a form, a request the rendered page
    # made), or — in a retest — the finding's own. The active probes
    # (active_probes.py) ask about these and the page's own, not about a list.
    found_params: tuple[str, ...] = ()
    # The run's out-of-band session (app/oast/session.py): addresses to hand
    # the target and what was heard at them. None: no callback is configured.
    oob: Any = dc_field(default=None, compare=False)
    # The addresses the target's host answered from, for telling whether a
    # callback came from the target itself.
    target_ips: set[str] = dc_field(default_factory=set, compare=False)
    # The accounts of this run that carry a session, the scan's own among
    # them (app/scanning/access_matrix.py: ``Account``), for the checks that
    # ask as an account; how far each of them is crawled as; and what the
    # access matrix asked, for the run's coverage.
    accounts: list = dc_field(default_factory=list, compare=False)
    account_pages: int = access_matrix.DEFAULT_PAGES
    account_depth: int = access_matrix.DEFAULT_DEPTH
    matrix_asked: Any = dc_field(default_factory=access_matrix.Asked, compare=False)
    # The approved functions of a scan that is scoped to some
    # (app/scanning/api_attacks.py: ``ApiFunction``): the access matrix asks
    # for the objects under them as it asks for pages.
    functions: list = dc_field(default_factory=list, compare=False)
    # The rules the target's design document states, approved and resolved
    # (app/design/rules.py), for the check that asks them of the target
    # (app/scanning/design_checks.py); and what that check said of each, by
    # the rule's id, for the rule ledger.
    design_rules: list = dc_field(default_factory=list, compare=False)
    rule_verdicts: dict = dc_field(default_factory=dict, compare=False)
    # Per function that writes to an object: the properties its object shows
    # that its specification does not offer (app/scanning/api_properties.py)
    # — names, kept with the scan for a later plan to list.
    unoffered: list = dc_field(default_factory=list, compare=False)
    # Logout links the run's crawl came across and left alone.
    logout_links: list = dc_field(default_factory=list, compare=False)
    # The run's browser (app/scanning/render.py), once it is started: held in
    # a list because the context is made before the browser is.
    browser: list = dc_field(default_factory=list, compare=False)
    # What a check could not ask of this target as it is set up (no account
    # that signs in through a form, no logged-in check): the check is then
    # not complete, and says why — but the run was refused nothing, and is
    # not called cut short for it. (``gaps`` is for what a run was refused.)
    limits: list[str] = dc_field(default_factory=list, compare=False)
    # The parts of a check that ran in this run, by check: what the coverage
    # catalog reads for a part that runs only where the target offers it
    # (app/methodology.py, ``SUBTESTS``).
    ran_parts: dict[str, set[str]] = dc_field(default_factory=dict, compare=False)
    # The cloud storage addresses the pages and scripts of this run named
    # (app/scanning/storage_names.py): by address, the service and where it
    # was named. Kept as facts of the run.
    storage: dict = dc_field(default_factory=dict, compare=False)
    # The public-key algorithms the checks of this run saw the target use,
    # by the check that saw them (app/crypto_inventory.py): kept with the
    # scan for the report's cryptographic inventory. Never a finding.
    crypto: crypto_inventory.Notebook = dc_field(
        default_factory=crypto_inventory.Notebook, compare=False
    )


# How often a page that does not answer is asked for in one run (the planner's
# request estimate counts this).
MAX_PAGE_ATTEMPTS = 2

# Checks for which a request that gets no answer *is* the answer: the transport
# check asks the host over the other scheme, and a closed port is what a site
# that serves one scheme only looks like. For every other check an unanswered
# request is something it could not look at.
# The network checks likewise: a port that drops packets is filtered, which is
# what most ports of most hosts are.
SILENCE_IS_AN_ANSWER = frozenset(
    {TestClass.TRANSPORT_SECURITY, TestClass.HOST_DISCOVERY, TestClass.NETWORK_SERVICES}
)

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
        TestClass.HOST_HEADER,
        TestClass.GRAPHQL,
        TestClass.HOST_DISCOVERY,
        TestClass.NETWORK_SERVICES,
        # Its tests name their own forms: run once, from the base URL.
        TestClass.INPUT_VALIDATION,
        # They crawl and sign in themselves: once, from the base URL.
        TestClass.ACCESS_MATRIX,
        TestClass.SESSION_MANAGEMENT,
    }
)

# The host-wide checks that ask addresses of their own choosing — fixed paths
# under the origin, the other scheme, the usual places of an API description
# or a GraphQL endpoint. A Focus scan is of the functions a person approved:
# it leaves these out unless its plan names them (planner.build_plan). The
# other host-level checks work from the functions themselves (the checks that
# ask as an account, the input tests) or send nothing to a path (the TLS
# handshakes).
FOCUS_LEAVES_OUT = frozenset(
    {
        TestClass.VERBOSE_ERRORS,
        TestClass.DIRECTORY_LISTING,
        TestClass.SENSITIVE_FILES,
        TestClass.TRANSPORT_SECURITY,
        TestClass.WELL_KNOWN_FILES,
        TestClass.API_EXPOSURE,
        TestClass.HOST_HEADER,
        TestClass.GRAPHQL,
    }
)

# How much of a page is read. The transport's default suits a probe's answer;
# a page is read far enough to reach what sits at its end — the scripts before
# </body>, a search form's echo, the footer's links.
MAX_PAGE_BYTES = 1024 * 1024

# How much of a header value is looked at: a banner is a few words, and a
# target must not be able to buy seconds of matching with a long one.
MAX_BANNER_CHARS = 512
# A version as a banner states it. The runs are bounded and must not start in
# the middle of a number, so a long row of digits is passed over once.
_VERSION_RE = re.compile(r"(?<![\d.])\d{1,9}\.\d{1,9}(?:\.\d{1,9})?")
# "Jetty(9.4.43.v20210629)": the version in brackets, written the usual way
# ("Jetty/9.4.43") for the matchers that expect a slash or a space.
_BRACKETED_VERSION_RE = re.compile(
    r"\b([A-Za-z][A-Za-z0-9_+-]{0,40})\((\d{1,9}(?:\.\d{1,9}){1,3})[^()]{0,40}\)"
)
# Numbers in a banner that are a protocol's version, not the software's:
# "Microsoft-HTTPAPI/2.0" and "Apache-Coyote/1.1" name an HTTP connector, and
# "1.1 varnish" is the form of a Via header.
_PROTOCOL_VERSION_RE = re.compile(
    r"(?i)\b(?:microsoft-httpapi|apache-coyote)/\d\.\d\b|(?<![\d.])\d\.\d\s+varnish\b"
)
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
# What an automatic index says of itself, lower-cased (servers differ in the
# case of their tags): Apache and nginx, Python's http.server and Tomcat,
# IIS, Jetty.
_DIRLIST_SIGNATURES = (
    "<title>index of /",
    "<h1>index of /",
    "directory listing for",
    "[to parent directory]",
    "<title>directory: /",
    "<h1>directory: /",
    # serve-index, which Express applications list a folder with.
    "<title>listing directory /",
)
# Folders a robots.txt asks robots to stay out of that the directory check
# asks for beside its own list: what a site hides from a search engine is
# where a tester looks.
MAX_ROBOTS_DIRS = 10
# A benign off-site marker; a Location pointing here proves an open redirect.
_REDIRECT_MARKER = "riftscope-oob.example"


def _safe_get(
    client: ScopedHttpClient,
    url: str,
    headers: dict[str, str] | None = None,
    max_body: int = 0,
) -> ScopedResponse | None:
    try:
        if max_body:
            return client.get(url, headers, max_body=max_body)
        return client.get(url, headers) if headers else client.get(url)
    except (RequestFailed, EgressDenied):
        return None


def _filled(resp: ScopedResponse, limit: int) -> bool:
    """Whether a body came back as long as the read limit allows — that is,
    whether there was probably more of it. The limit counts bytes and the
    body is text, so a body that is not ASCII is measured again as bytes
    (unless it was sent in a charset where that would say nothing)."""
    text = resp.text or ""
    if len(text) >= limit - 4:
        return True
    if len(text) * 4 < limit:
        return False
    ctype = resp.headers.get("content-type", "").lower()
    if "charset=" in ctype and "utf-8" not in ctype:
        return False
    return len(text.encode("utf-8", "replace")) >= limit - 4


def _probe_page(client: ScopedHttpClient, url: str, cut: list[str]) -> ScopedResponse | None:
    """A probe whose answer is a page to be read to its end, like the page
    itself. One that filled the read limit is noted in ``cut`` (by path), for
    the check to say once what it could not read."""
    resp = _safe_get(client, url, max_body=MAX_PAGE_BYTES)
    if resp is not None and _filled(resp, MAX_PAGE_BYTES):
        path = urlsplit(url).path or "/"
        if path not in cut:
            cut.append(path)
    return resp


def _say_cut(ctx: CheckContext, paths: list[str]) -> None:
    for path in paths:
        ctx.gaps.append(
            f"an answer at {path} is longer than {MAX_PAGE_BYTES // 1024} kB: what lies "
            "past that was not read"
        )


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
    page = _safe_get(client, url, max_body=MAX_PAGE_BYTES)
    if page is None:
        ctx.page_failures[url] = ctx.page_failures.get(url, 0) + 1
    else:
        ctx.pages[url] = page
        if _filled(page, MAX_PAGE_BYTES):
            ctx.cut_short.add(url)
    return page


def _body_not_whole(ctx: CheckContext, url: str) -> None:
    """For a check that reads the page's body: say so when the page was longer
    than what is read of it, so that "nothing found" is not taken for the
    whole page."""
    if url in ctx.cut_short:
        ctx.gaps.append(
            f"{urlsplit(url).path or '/'} is longer than {MAX_PAGE_BYTES // 1024} kB: what "
            "lies past that was not read"
        )


def _site_fact_is_new(ctx: CheckContext, url: str, check: str, fact: tuple) -> bool:
    """Whether a site-wide fact seen on ``url`` is to be filed: always on the
    first page a check judges, and on a later page only when the first did not
    show the same (see ``CheckContext.site_wide_once``)."""
    if not ctx.site_wide_once:
        return True
    facts = ctx.site_facts.setdefault(check, set())
    if ctx.site_first.setdefault(check, url) == url:
        facts.add(fact)
        return True
    return fact not in facts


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

    def __init__(
        self, client: ScopedHttpClient, base_url: str, suffix: str = "", path: str = ""
    ) -> None:
        self._client = client
        self._parts = urlsplit(base_url)
        # ``path``: the made-up path to ask for, when its shape matters.
        self._path = path or f"/riftscope-absent-{secrets.token_hex(4)}{suffix}"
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
    """``base_url`` with ``params`` set in its query. The page's own parameters
    stay: /item?id=5 probed for "q" is /item?id=5&q=…, or the answer is what
    the page says when its id is missing, and gets blamed on "q"."""
    parts = urlsplit(base_url)
    kept = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k not in params]
    query = urlencode([*kept, *params.items()])
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", query, ""))


_HSTS_MIN_AGE = 15_552_000  # 180 days, the shortest max-age commonly recommended
# (Fifteen digits at most: thousands of them are not an age, and Python
# refuses to make a number of them.)
_MAX_AGE_RE = re.compile(r"max-age\s*=\s*\"?(\d{1,15})", re.IGNORECASE)
# A source that names every host of a scheme: "https://*", "http://*:8080".
_ANY_HOST_SOURCE_RE = re.compile(r"(?:https?|wss?)://\*(?::(?:\*|\d{1,5}))?/?")
_SCRIPT_HASHES = ("'nonce-", "'sha256-", "'sha384-", "'sha512-")
# A vector for a weakness rated Low whose rule carries one that scores higher.
_LOW_CVSS = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"
# The score a severity stands for (CVSS 3.1 qualitative scale).
_SEVERITY_BAND: dict[Severity, tuple[float, float]] = {
    Severity.INFO: (0.0, 0.0),
    Severity.LOW: (0.1, 3.9),
    Severity.MEDIUM: (4.0, 6.9),
    Severity.HIGH: (7.0, 8.9),
    Severity.CRITICAL: (9.0, 10.0),
}


def _in_band(severity: Severity, vector: str) -> bool:
    low, high = _SEVERITY_BAND[severity]
    return low <= cvss_base_score(vector) <= high


def _csp_directives(value: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for part in value.split(";"):
        tokens = part.split()
        if tokens:
            out.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    return out


# Hosts on which anyone can publish a file and have it served as it is: a
# paste, a repository, a package, a site of one's own. A policy that lets
# script in from one of them lets it in from whoever opens an account there.
# (Sites that serve their visitors' files are many; these are the ones an
# allowlist most often names. A wildcard of a hosting platform counts where
# the platform gives every customer a name under it.)
_ANYONES_HOSTS = frozenset(
    {
        "pastebin.com",
        "hastebin.com",
        "gist.githubusercontent.com",
        "raw.githubusercontent.com",
        "cdn.jsdelivr.net",
        "unpkg.com",
        "cdn.rawgit.com",
        "rawgit.com",
        "codepen.io",
        "jsfiddle.net",
        "jsbin.com",
        "storage.googleapis.com",
        "s3.amazonaws.com",
    }
)
_ANYONES_SUFFIXES = (
    ".github.io",
    ".herokuapp.com",
    ".netlify.app",
    ".vercel.app",
    ".pages.dev",
    ".web.app",
    ".firebaseapp.com",
    ".appspot.com",
    ".glitch.me",
    ".s3.amazonaws.com",
    ".blob.core.windows.net",
    ".cloudfront.net",
)


def _anyones_host(source: str) -> bool:
    """Whether a host source of a policy names a host anyone can publish on."""
    if source.startswith("'") or source.endswith(":"):
        return False
    rest = source.split("://", 1)[-1]
    if rest.partition("/")[2]:
        return False  # one path of it: the file its owner chose, not the host
    host = rest.split("/", 1)[0].rsplit(":", 1)[0].lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    if host in _ANYONES_HOSTS:
        return True
    # "*.github.io" names every site there; "team.github.io" names one, which
    # is its owner's to answer for.
    return host.startswith("*.") and any(host[1:] == suffix for suffix in _ANYONES_SUFFIXES)


def _loose_script_sources(sources: list[str]) -> list[str]:
    """The sources of one script directive that let injected script run."""
    # A nonce or hash makes browsers ignore 'unsafe-inline'. Only
    # 'strict-dynamic' makes them ignore host and scheme sources as well:
    # "script-src 'nonce-x' *" still loads script from anywhere.
    strict_dynamic = "'strict-dynamic'" in sources
    pinned = strict_dynamic or any(t.startswith(_SCRIPT_HASHES) for t in sources)
    problems: list[str] = []
    if "'unsafe-inline'" in sources and not pinned:
        problems.append("'unsafe-inline'")
    if "'unsafe-eval'" in sources:
        problems.append("'unsafe-eval'")
    if not strict_dynamic:
        problems += [t for t in ("*", "http:", "https:", "data:") if t in sources]
        # Every host of a scheme is every host: "https://*" is "https:".
        problems += [t for t in sources if _ANY_HOST_SOURCE_RE.fullmatch(t) and t not in problems]
        open_hosts = [t for t in sources if _anyones_host(t)]
        if open_hosts:
            problems.append(
                "script from "
                + ", ".join(open_hosts[:4])
                + (" …" if len(open_hosts) > 4 else "")
                + (" (hosts" if len(open_hosts) > 1 else " (a host")
                + " anyone can publish on)"
            )
    return problems


def _weak_csp_policy(value: str) -> str | None:
    """Why one policy does not hold script back, or None when it does."""
    directives = _csp_directives(value)
    name = "script-src" if "script-src" in directives else "default-src"
    sources = directives.get(name)
    if sources is None and "script-src-elem" not in directives:
        return "it sets neither script-src nor default-src, so script sources are unrestricted"
    found: list[str] = []
    if sources is not None:
        problems = _loose_script_sources(sources)
        if problems:
            found.append(f"{name} allows {', '.join(problems)}")
    # script-src-elem, where given, is what governs <script> elements: a strict
    # script-src beside "script-src-elem *" restricts nothing a page loads.
    if "script-src-elem" in directives:
        problems = _loose_script_sources(directives["script-src-elem"])
        if problems:
            found.append(f"script-src-elem allows {', '.join(problems)}")
    if not found:
        return None
    return f"{' and '.join(found)}, so injected script still runs"


def _restricts_framing(csp: str) -> bool:
    """Whether a Content-Security-Policy header says who may frame the page:
    a frame-ancestors of 'none', 'self' or named hosts. "frame-ancestors *"
    (or a bare scheme) names everybody, and stands in for nothing."""
    for policy in csp.split(","):
        sources = _csp_directives(policy).get("frame-ancestors")
        if sources is None:
            continue
        if not sources:
            return True  # an empty list is 'none'
        if not any(
            t == "*" or t.endswith(":") or _ANY_HOST_SOURCE_RE.fullmatch(t) for t in sources
        ):
            return True
    return False


# The values a Referrer-Policy may take. Browsers use the last one they know
# of a list, so that a newer policy can be offered with an older fallback.
_REFERRER_POLICIES = frozenset(
    {
        "no-referrer",
        "no-referrer-when-downgrade",
        "origin",
        "origin-when-cross-origin",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
        "unsafe-url",
    }
)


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
        known = [p.strip() for p in low.split(",") if p.strip() in _REFERRER_POLICIES]
        if known and known[-1] == "unsafe-url":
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


def _same_site(a: str, b: str) -> bool:
    """Whether two URLs are on one origin, however each writes it: the scheme
    and host in any letter case, the default port given or left out."""
    try:
        pa, pb = urlsplit(a), urlsplit(b)
        return pa.scheme.lower() == pb.scheme.lower() and _host_port(pa) == _host_port(pb)
    except ValueError:
        return False


def _landing(client: ScopedHttpClient, url: str, ctx: CheckContext) -> _Landing | None:
    """The page ``url`` leads to: its own answer, or what its redirects end at
    while they stay on this origin (MAX_REDIRECT_HOPS at most). None when the
    URL itself gave no answer. Each hop is the shared page fetch, so it is
    scope-checked and made once; where the hops led is kept for the run, so
    every check that judges "the page a visitor gets" judges the same one."""
    known = ctx.landings.get(url)
    if known is not None:
        if known.unanswered:
            ctx.gaps.append(f"{known.unanswered} did not answer earlier in this run")
        return known
    first = _page(client, url, ctx)
    if first is None:
        return None
    resp, here, landed, unanswered = first, url, "", ""
    chain = [first]
    for _ in range(MAX_REDIRECT_HOPS):
        if not _is_redirect(resp):
            break
        # A Location is the target's to write, and need not be an address.
        try:
            target = urljoin(here, resp.headers["location"]).split("#", 1)[0]
        except ValueError:
            break
        if not _same_site(target, url) or target == here:
            break  # off this site: not ours to judge (or to request)
        nxt = _page(client, target, ctx)
        if nxt is None:
            unanswered = urlsplit(target).path or "/"
            break
        resp, here, landed = nxt, target, urlsplit(target).path or "/"
        chain.append(nxt)
    found = _Landing(first, resp, here, landed, tuple(chain), unanswered)
    ctx.landings[url] = found
    return found


# The headers that protect a document a browser renders. On a response that
# is not one (an API's JSON, an image, an empty 204) they do nothing, and
# their absence is not a finding. The others — HSTS, nosniff, the resource
# policy — are about the connection or about any response.
_DOCUMENT_HEADERS = frozenset(
    {
        "content-security-policy",
        "x-frame-options",
        "referrer-policy",
        "permissions-policy",
        "cross-origin-opener-policy",
    }
)


def check_security_headers(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    landing = _landing(client, base_url, ctx)
    if landing is None:
        return
    # A redirect is not a page: nothing renders it, so the headers that protect
    # a document (CSP, framing, sniffing, referrer…) mean nothing on it and
    # eight "missing header" findings about a 302 to /login are noise. The page
    # it leads to, on this site, is what a visitor gets — judge that. HSTS is
    # the exception: it is about the connection and counts on any response.
    first, resp, landed = landing.first, landing.page, landing.path
    redirect_only = _is_redirect(resp)
    is_document = markup.looks_like_html(resp.headers.get("content-type", ""), resp.text or "")
    via = f" (reached from {urlsplit(base_url).path or '/'} by redirect)" if landed else ""
    is_https = base_url.lower().startswith("https://")
    # A policy may be given in the page instead of on the response:
    # <meta http-equiv="Content-Security-Policy">. Browsers enforce it (all but
    # frame-ancestors, sandbox and reporting), so a page that carries one is
    # not a page without a policy.
    meta_csp = ""
    if "content-security-policy" not in resp.headers and is_document:
        meta_csp = markup.parse(resp.text or "").http_equiv.get("content-security-policy", "")
    for rule in ctx.header_rules:
        if rule.requires_https and not is_https:
            continue
        on_connection = rule.header == "strict-transport-security"
        headers = first.headers if on_connection and rule.header in first.headers else resp.headers
        if redirect_only and not on_connection:
            continue  # it redirects off this site (or in a loop): no page to judge
        if rule.header in _DOCUMENT_HEADERS and not is_document:
            continue  # nothing a browser renders: these headers have nothing to protect
        # CSP frame-ancestors substitutes for X-Frame-Options — when it names
        # who may frame the page.
        csp = headers.get("content-security-policy", "")
        if rule.header == "x-frame-options" and _restricts_framing(csp):
            continue
        if rule.header in headers:
            # Present is not the same as effective: a header with a value the
            # browser ignores, or one that permits what it should block, is
            # reported under the same rule (and so the same operator tuning).
            weakness = weak_header_value(rule.header, headers[rule.header])
            if weakness is not None and _site_fact_is_new(
                ctx, base_url, "headers", ("weak", rule.header, headers[rule.header])
            ):
                # No stronger than the rule for the header being absent.
                severity = (
                    min(rule.severity, Severity.LOW, key=_SEVERITY_ORDER.index)
                    if rule.header != "content-security-policy"
                    else rule.severity
                )
                yield RawFinding(
                    title=f"Weak security header: {rule.header}",
                    description=(
                        f"The {rule.header} header is set, but {weakness}. "
                        "It gives little of the protection it is there for."
                    ),
                    severity=severity,
                    confidence=Confidence.HIGH,
                    cwe=rule.cwe,
                    owasp_category=rule.owasp,
                    # The rule's vector says what the header's absence is rated;
                    # a weakness rated below that carries one that scores so.
                    cvss_vector=rule.cvss
                    if severity != Severity.LOW or _in_band(severity, rule.cvss)
                    else _LOW_CVSS,
                    endpoint=urlsplit(base_url).path or "/",
                    # A distinct fingerprint from the "missing" finding for this header.
                    param=f"{rule.header} (weak value)",
                    evidence=f"{rule.header}: {headers[rule.header][:300]}{via}",
                    check="security_headers.weak_value",
                )
            continue
        if rule.header == "content-security-policy" and meta_csp:
            weakness = _weak_csp(meta_csp)
            if weakness is not None and _site_fact_is_new(
                ctx, base_url, "headers", ("weak-meta", rule.header, meta_csp)
            ):
                yield RawFinding(
                    title=f"Weak security header: {rule.header}",
                    description=(
                        "The page sets a Content-Security-Policy in a <meta> element, but "
                        f"{weakness}. It gives little of the protection it is there for."
                    ),
                    severity=rule.severity,
                    confidence=Confidence.HIGH,
                    cwe=rule.cwe,
                    owasp_category=rule.owasp,
                    cvss_vector=rule.cvss,
                    endpoint=urlsplit(base_url).path or "/",
                    param=f"{rule.header} (weak value)",
                    evidence=f'<meta http-equiv="Content-Security-Policy" content="'
                    f'{meta_csp[:300]}">{via}',
                    check="security_headers.weak_value",
                )
            continue
        if rule.header not in headers and _site_fact_is_new(
            ctx, base_url, "headers", ("missing", rule.header)
        ):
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
                check="security_headers.missing",
            )


def check_banner_disclosure(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    resp = _page(client, base_url, ctx)
    if resp is None:
        return
    endpoint = urlsplit(base_url).path or "/"
    # The CVEs reported here by reading banners: the catalogue's reading of
    # the same answer (below) does not report one again.
    reported: set[str] = set()
    # The headers the product catalogue names (app/scanning/products.py).
    for header in banner_headers(ctx.products):
        # A banner is short. What is matched is its beginning, with a version
        # written in brackets put the way the matchers read one.
        value = resp.headers.get(header, "")[:MAX_BANNER_CHARS]
        if not value:
            continue
        by_version = banner_versions(value, ctx.cve_matcher)
        reported.update(h.cve for found in by_version.values() for h in found)
        for (product, version), found in by_version.items():
            cves = [h.cve for h in found]
            if not _site_fact_is_new(ctx, base_url, "banner", (header, product, version, *cves)):
                continue
            yield banner_finding(header, value, endpoint, product, found)
        # A protocol version in a connector's name is not the software's.
        if _VERSION_RE.search(_PROTOCOL_VERSION_RE.sub(" ", value)) and _site_fact_is_new(
            ctx, base_url, "banner", (header, value)
        ):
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
                endpoint=endpoint,
                param=header,
                evidence=f"{header}: {value}",
                check="banner_disclosure.version_in_header",
            )
    yield from _catalogue_versions(resp, base_url, endpoint, ctx, reported)


# What the banner check reads when a catalogue names no header at all.
_BANNER_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-generator")


def banner_headers(products: products_mod.Catalogue) -> tuple[str, ...]:
    """The headers the banner check reads a product and a version from."""
    return tuple(products.headers or _BANNER_HEADERS)


def banner_versions(
    value: str, cve_matcher: Callable[[str], list[CveHit]] | None
) -> dict[tuple[str, str], list[CveHit]]:
    """What is known of each product and version a banner names, the most
    severe first: the versions known by heart, then the imported feed's (a
    CVE both name counts once). A version written in brackets is read the way
    the matchers expect one."""
    readable = _BRACKETED_VERSION_RE.sub(r"\1/\2", value)
    hits = _BUILTIN_FEED.match(readable)
    if cve_matcher is not None:
        hits = hits + cve_matcher(readable)
    by_version: dict[tuple[str, str], list[CveHit]] = {}
    for hit in hits:
        known = by_version.setdefault((hit.product, hit.version), [])
        if hit.cve not in {h.cve for h in known}:
            known.append(hit)
    for found in by_version.values():
        found.sort(key=lambda h: -_SEVERITY_ORDER.index(h.severity))
    return by_version


def builtin_cves(value: str) -> frozenset[str]:
    """The CVEs a banner matches by the versions known by heart alone."""
    return frozenset(h.cve for found in banner_versions(value, None).values() for h in found)


def banner_param(product: str) -> str:
    """The key of the finding a product's known-vulnerable version is."""
    return f"banner:{product}"


def banner_finding(
    header: str, value: str, endpoint: str, product: str, found: list[CveHit]
) -> RawFinding:
    """One finding per product and version, listing what is known of it: a
    feed with forty CVEs for one nginx release describes one thing to do —
    upgrade it — not forty. ``found`` is the most severe first. Built here for
    the scan and for a newer feed held against a banner on record
    (app/scanning/rematch.py), so the two file the same finding."""
    top = found[0]
    cves = [h.cve for h in found]
    return RawFinding(
        title=f"Known-vulnerable version: {top.needle} ({top.cve}"
        + (f" and {len(cves) - 1} more)" if len(cves) > 1 else ")"),
        description=(
            top.summary
            if len(cves) == 1
            else f"The {header} header names {top.needle}, which {len(cves)} known "
            f"vulnerabilities affect ({', '.join(cves[:6])}{'…' if len(cves) > 6 else ''}"
            f"). The most severe: {top.summary}"
        ),
        severity=top.severity,
        confidence=Confidence.MEDIUM,
        # Filed as the outdated component, not as one of its CVEs: the
        # finding stays the same one when the feed learns of another.
        cwe="CWE-1395",
        owasp_category="A06:2021",
        cvss_vector=top.cvss,
        endpoint=endpoint,
        param=banner_param(product),
        evidence=f"{header}: {value}"
        + (
            "\n"
            + "\n".join(f"{h.cve} ({h.severity.value}): {h.summary[:200]}" for h in found[:8])
            + (f"\n… and {len(found) - 8} more" if len(found) > 8 else "")
            if len(cves) > 1
            else ""
        ),
        cve=", ".join(cves),
        check="banner_disclosure.known_vulnerable_version",
    )


def _catalogue_versions(
    resp: ScopedResponse, base_url: str, endpoint: str, ctx: CheckContext, reported: set[str]
) -> Iterator[RawFinding]:
    """Products the catalogue reads a version of in the same answer — where a
    banner names none the generic reading can place (``X-AspNet-Version:
    4.0.30319``), or the page names its generator — matched against the
    built-in list and the imported feed by the product's own names. A version
    less precise than a feed's range places nothing; a CVE already reported
    here is not reported again. No version, or no match, no finding."""
    body = (resp.text or "")[:MAX_PAGE_BYTES]
    for seen in products_mod.recognise(ctx.products, resp.headers, body):
        product = seen.product
        if not seen.version or not product.cve_names:
            continue
        hits = _BUILTIN_FEED.match_component(
            product.cve_names, seen.version, product.name, whole=False
        )
        if ctx.cve_feed is not None:
            known = {h.cve for h in hits}
            hits += [
                h
                for h in ctx.cve_feed.match_component(
                    product.cve_names, seen.version, product.name, whole=False
                )
                if h.cve not in known
            ]
        hits = [h for h in hits if h.cve not in reported]
        if not hits:
            continue
        hits.sort(key=lambda h: -_SEVERITY_ORDER.index(h.severity))
        top = hits[0]
        cves = [h.cve for h in hits]
        if not _site_fact_is_new(ctx, base_url, "banner", ("product", product.id, *cves)):
            continue
        reported.update(cves)
        yield RawFinding(
            title=f"Known-vulnerable version: {product.name} {seen.version} ({top.cve}"
            + (f" and {len(cves) - 1} more)" if len(cves) > 1 else ")"),
            description=(
                top.summary
                if len(cves) == 1
                else f"The site names {product.name} {seen.version}, which {len(cves)} known "
                f"vulnerabilities affect ({', '.join(cves[:6])}{'…' if len(cves) > 6 else ''}"
                f"). The most severe: {top.summary}"
            )
            + " The version is what the site says of itself: a human confirms it.",
            severity=top.severity,
            confidence=Confidence.MEDIUM,
            cwe="CWE-1395",
            owasp_category="A06:2021",
            cvss_vector=top.cvss,
            endpoint=endpoint,
            param=f"product:{product.key}",
            evidence=seen.shown
            + "\n"
            + "\n".join(f"{h.cve} ({h.severity.value}): {h.summary[:200]}" for h in hits[:8])
            + (f"\n… and {len(hits) - 8} more" if len(hits) > 8 else ""),
            cve=", ".join(cves),
            check="banner_disclosure.known_vulnerable_version",
        )


def _error_signature(body: str, ctx: CheckContext, plain: str | None) -> tuple[str, str] | None:
    """(the signature, the text around it) for the first error signature in
    ``body`` that ``plain`` — the page as it is without the probe — does not
    carry as well: a page that always says "java.lang." (a link in its menu,
    an error reporter in its inline script) is not showing an error."""
    for sig in ctx.wordlists.error_signatures:
        idx = body.find(sig)
        if idx == -1 or (plain is not None and sig in plain):
            continue
        return sig, body[max(0, idx - 40) : idx + 160]
    return None


def check_verbose_errors(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    probe_path = f"/riftscope-probe-{secrets.token_hex(4)}"
    parts = urlsplit(base_url)
    probe_url = urlunsplit((parts.scheme, parts.netloc, probe_path, "id=%27%22", ""))
    resp = _safe_get(client, probe_url)
    if resp is None:
        return
    body = resp.text or ""
    if not any(sig in body for sig in ctx.wordlists.error_signatures):
        return
    # What the site's own page says too is part of the site, not of an error.
    plain = _page(client, base_url, ctx)
    matched = _error_signature(body, ctx, plain.text or "" if plain is not None else None)
    if matched is None:
        return
    # A site that answers 200 to every path with one page (a single-page
    # app's shell) gave that page here as well: it is not an error message.
    if resp.status == 200 and _CatchAll(client, base_url).matches(body, probe_path):
        return
    sig, snippet = matched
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
        check="verbose_errors.internals_exposed",
    )


def robots_directories(body: str, limit: int = MAX_ROBOTS_DIRS) -> list[str]:
    """The places a robots.txt asks robots to stay out of, as paths that can
    be asked for: a plain path, not a pattern, not the whole site and not a
    file by its extension. ``limit`` at most, in the file's order."""
    out: list[str] = []
    for line in body.splitlines():
        m = _ROBOTS_RULE_RE.match(line.split("#", 1)[0])
        if m is None or not m.group(1):
            continue  # an Allow line is the crawl's to follow
        path = m.group(2)[:300]
        if not path.startswith("/") or path == "/" or any(c in path for c in "*$?#"):
            continue
        last = path.rstrip("/").rsplit("/", 1)[-1]
        if "." in last.lstrip("."):
            continue  # a file: the sensitive-files check has its own list
        if path not in out:
            out.append(path)
        if len(out) >= limit:
            break
    return out


def check_directory_listing(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    parts = urlsplit(base_url)
    asked = list(ctx.wordlists.dirs)
    # …and the folders the site's own robots.txt keeps robots out of.
    robots = _page(client, urlunsplit((parts.scheme, parts.netloc, "/robots.txt", "", "")), ctx)
    if (
        robots is not None
        and robots.status == 200
        and not markup.looks_like_html(robots.headers.get("content-type", ""), robots.text or "")
    ):
        known = {d.rstrip("/") for d in asked}
        asked += [d for d in robots_directories(robots.text or "") if d.rstrip("/") not in known]
    answered: list[tuple[str, ScopedResponse]] = []
    for d in asked:
        url = urlunsplit((parts.scheme, parts.netloc, d, "", ""))
        resp = _safe_get(client, url)
        if resp is None or resp.status != 200:
            continue
        answered.append((d, resp))
        listing = (resp.text or "").lower()
        if any(sig in listing for sig in _DIRLIST_SIGNATURES):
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
                check="directory_listing.enabled",
            )
    # …and, where the plan says so, one level beneath those that answered.
    yield from content_discovery.directories_below(client, base_url, ctx, answered)


# Findings one parameter check reports for one page. The probes go on after a
# hit — the second parameter that reflects is a second finding, and a database
# error on "id" must not go unseen because "q" was echoed first.
MAX_PARAM_FINDINGS = 6


def _reflection_finding(base_url: str, field: str, sent: str, hit: reflection.Reflection):
    in_page_text = hit.context == "html"
    in_script = hit.context == "script" or hit.handler
    if in_page_text:
        consequence = "Markup placed in the parameter would be parsed as part of the page. "
    elif hit.context == "script" and not hit.quote and hit.bare:
        consequence = (
            "It is written into the script as code, not into a string: no quote is needed "
            "to leave it, so encoding quotes and angle brackets does not help there. "
        )
    elif hit.address and not (hit.quote and hit.quote in hit.raw):
        consequence = (
            "The value is where the address begins, so the sender chooses its scheme: a "
            "javascript: address there runs as script when the link is followed or the form "
            "sent, with every quote and angle bracket encoded. "
        )
    elif hit.context == "tag" and hit.attr:
        consequence = (
            "With no quotes around the value, a space ends it and what follows is read as a "
            "new attribute — an event handler, for one. HTML encoding leaves spaces alone. "
        )
    elif hit.handler and not (hit.quote and hit.quote in hit.raw):
        consequence = (
            "The browser decodes character references in an event handler before it runs "
            "the value as script, so HTML encoding does not keep a quote inside the "
            "script's string. "
        )
    elif hit.context in ("attribute", "script") and "<" not in hit.raw:
        consequence = (
            "Encoding < and > alone does not help there: a quote is enough to leave "
            "the value and add an attribute or script of the sender's choosing. "
        )
    else:
        consequence = "A value crafted for that context would be parsed as markup or script. "
    # The context was read, and what ends it came back: more than "the marker
    # is somewhere in the body". Less sure where leaving it takes characters
    # the probe does not carry (a comment's "-->", a space).
    unsure = hit.context in ("comment", "text-element") or (
        hit.context == "tag" and bool(hit.attr) and not hit.raw
    )
    return RawFinding(
        title=f"Unescaped reflection of parameter '{field}'",
        description=(
            f"The value of '{field}' is written back into the response "
            f"{hit.describe().split(';')[0]}"
            + (
                ", with the characters that end that context left as they were sent. "
                if hit.raw and not (in_script and not hit.quote and hit.bare)
                else ". "
            )
            + consequence
            + "This may be exploitable as reflected XSS — a human must confirm."
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.LOW if unsure else Confidence.MEDIUM,
        cwe="CWE-79",
        owasp_category="A03:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        endpoint=urlsplit(base_url).path or "/",
        param=field,
        evidence=f"Sent {field}={sent!r}; the marker came back {hit.describe()}.",
        check="input_reflection.unescaped_reflection",
    )


def _action_link(client: ScopedHttpClient, base_url: str, ctx: CheckContext) -> bool:
    """Whether ``base_url`` is a link that changes something each time it is
    asked for (/cart/add?item=5), on a scan that may not change anything. A
    parameter probe keeps the page's own parameters, so each of its requests
    would repeat that change: the page is left alone, and the check says so."""
    if impact.may_write(client):
        return False
    word = action_word(base_url, getattr(client, "action_words", ()))
    if word is None:
        return False
    ctx.gaps.append(
        f"{urlsplit(base_url).path or '/'} looks like a link that changes something when it is "
        f'requested ("{word}"): its parameters were not probed, so that the change is not '
        "repeated with every probe"
    )
    return True


_PARAM_NAME_OK = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.[]")
# Parameter names taken from the page itself for its probes (the planner's
# request estimate counts them): as many as the crawl keeps for a page.
MAX_PAGE_PARAMS = 10


def _page_params(client: ScopedHttpClient, base_url: str, ctx: CheckContext) -> list[str]:
    """The parameter names the page itself shows for its own address: the
    fields of its GET forms and the query names of its links, where form or
    link leads back to this very page (a search box that submits to the page
    it is on, "?page=2", "?lang=de"). A site's own names are likelier to be
    read by it than any list's. Names that belong to another address are that
    page's — the crawl, when asked for, probes them there."""
    page = _page(client, base_url, ctx)
    if page is None or page.status != 200:
        return []
    body = page.text or ""
    if not markup.looks_like_html(page.headers.get("content-type", ""), body):
        return []
    doc = markup.parse(body)
    own_path = urlsplit(base_url).path or "/"
    found: list[str] = []

    def note(ref: str, names: list[str]) -> None:
        target = _resource_url(base_url, doc, ref or base_url)
        if target is None or not _same_site(target, base_url):
            return
        try:
            parts = urlsplit(target)
            names = [*(n for n, _ in parse_qsl(parts.query, keep_blank_values=True)), *names]
        except ValueError:
            return
        if (parts.path or "/") != own_path:
            return
        for name in names:
            if (
                name
                and len(name) <= 100
                and set(name) <= _PARAM_NAME_OK
                and name not in found
                and len(found) < MAX_PAGE_PARAMS
            ):
                found.append(name)

    note(base_url, [])  # the names the address itself carries
    for form in doc.forms:
        # (Not a form that would send a mail or a message each time: its
        # fields are not probed — see app/scanning/actions.py.)
        if form.method == "GET" and not sends_a_message(
            (name, kind) for name, kind, _value in form.inputs
        ):
            note(form.action, list(form.fields))
    for href in doc.links[:2000]:
        note(href, [])
    return found


def _with_page_params(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext, listed: tuple[str, ...]
) -> list[str]:
    """The parameter names to probe on a page: the list's, then the page's own
    — unless the run asks about the list's alone (``CheckContext.page_params``)."""
    if not ctx.page_params:
        return list(listed)
    return [*listed, *(n for n in _page_params(client, base_url, ctx) if n not in listed)]


def check_input_reflection(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    """One benign value per parameter — a marker and the characters that end a
    context (no script) — and four readings of the answer: where the value
    was written back and what of it survived; whether a database complained
    about the quote; whether the page showed a stack trace; whether the server
    fell over."""
    if _action_link(client, base_url, ctx):
        return
    # All lower case, and looked for in any case: an application that
    # lower-cases what it echoes (or shouts it) has changed no letter of it.
    marker = f"rsrefl{secrets.token_hex(3)}"
    probe = reflection.probe(marker)
    endpoint = urlsplit(base_url).path or "/"
    reported = 0
    cut: list[str] = []
    # What each parameter of the page's own address holds: what a quote is
    # written after when a database's complaint is asked about once more.
    try:
        own_values = dict(parse_qsl(urlsplit(base_url).query, keep_blank_values=True))
    except ValueError:
        own_values = {}
    # What any request carrying the probe is answered with, whatever the
    # parameter (a filter in front that refuses a quote): asked once, the
    # first time a probe gets an error, with a parameter that cannot exist.
    control_asked = control_failed = control_trace = False
    try:
        for field in _with_page_params(client, base_url, ctx, ctx.wordlists.reflection_params):
            if reported >= MAX_PARAM_FINDINGS:
                return
            url = _with_query(base_url, {field: probe})
            resp = _probe_page(client, url, cut)
            if resp is None:
                continue
            body = resp.text or ""
            # Echoed into JSON or plain text is not script injection; keep looking.
            if marker in body.lower() and _is_markup(resp):
                hit = reflection.worst(reflection.find(body, marker))
                if hit is not None:
                    reported += 1
                    yield _reflection_finding(base_url, field, probe, hit)
            # A database error that the page does not show without the probe: the
            # quote reached the query text.
            db_error = reflection.database_error(body)
            if db_error is not None:
                plain = _page(client, base_url, ctx)
                if plain is not None and reflection.database_error(plain.text or "") is None:
                    dbms, line = db_error
                    reported += 1
                    # A lead confirms itself: a quote ends a string in the
                    # text of a query, and the same quote written twice is
                    # one character of that string. An error that follows
                    # the number of quotes is the query's own.
                    held = own_values.get(field, "")
                    once = _probe_page(client, _with_query(base_url, {field: held + "'"}), cut)
                    twice = _probe_page(client, _with_query(base_url, {field: held + "''"}), cut)
                    established = (
                        once is not None
                        and twice is not None
                        and reflection.database_error(once.text or "") is not None
                        and reflection.database_error(twice.text or "") is None
                    )
                    yield RawFinding(
                        title=(
                            f"SQL injection: a quote in parameter '{field}' breaks the query"
                            if established
                            else f"Parameter '{field}' causes a database error "
                            "(possible SQL injection)"
                        ),
                        description=(
                            f"A quote character in '{field}' made the page show a syntax error "
                            f"from {dbms}, which it does not show otherwise. "
                            + (
                                "Asked again, the error came with one quote and not with two: "
                                "the value is placed into the text of a query, where a doubled "
                                "quote is one character of a string and a single one ends it. "
                                "Whoever can end the string can write the rest of the query. "
                                "Nothing was sent beyond the quotes, and nothing was read from "
                                "the database."
                                if established
                                else "The value is then being placed into the text of a query "
                                "rather than passed as a parameter — the condition SQL "
                                "injection needs. Nothing was sent beyond the quote: a human "
                                "must confirm what can be done with it."
                            )
                        ),
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH if established else Confidence.MEDIUM,
                        cwe="CWE-89",
                        owasp_category="A03:2021",
                        # AC:H: seen, not exploited.
                        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
                        endpoint=endpoint,
                        param=field,
                        evidence=(
                            f"Sent {field}={probe!r} -> HTTP {resp.status}; the response "
                            f"carries a syntax error from {dbms} that the page without the "
                            f"parameter does not:\n{line}"
                            + (
                                f"\nWith one quote after the value -> HTTP {once.status}, the "
                                f"error again; with two -> HTTP {twice.status}, no error."
                                if established and once is not None and twice is not None
                                else ""
                            )
                        ),
                        proof=(
                            exchanges.proof(once, "one quote: the database complains")
                            + exchanges.compared(twice, "two quotes: it does not")
                            if established
                            else exchanges.proof(resp, "the quote", around=line[:60])
                            + exchanges.compared(plain, "the page as it is")
                        ),
                        check="input_reflection.sql_error",
                    )
                    continue  # the error is the finding; the status adds nothing
            failed = resp.status >= 500
            shows_error = any(sig in body for sig in ctx.wordlists.error_signatures)
            if not failed and not shows_error:
                continue
            # Only if the page works without the probe: one that answers 503 to
            # everyone is down, not tripped up by a quote in a parameter.
            plain = _page(client, base_url, ctx)
            if plain is None or plain.status >= 500:
                continue
            trace = _error_signature(body, ctx, plain.text or "")
            if not failed and trace is None:
                continue
            if not control_asked:
                control_asked = True
                absent = f"rs-absent-{secrets.token_hex(4)}"
                control = _probe_page(client, _with_query(base_url, {absent: probe}), cut)
                if control is not None:
                    control_failed = control.status >= 500
                    control_trace = (
                        _error_signature(control.text or "", ctx, plain.text or "") is not None
                    )
                    if (failed and control_failed) or (trace is not None and control_trace):
                        reported += 1
                        yield _any_parameter_error(
                            base_url, absent, probe, control, control_trace, ctx
                        )
            # Said once, for the request, when a made-up parameter is answered
            # the same way: it is not this parameter's doing.
            if control_trace if trace is not None else control_failed:
                continue
            reported += 1
            if trace is not None:
                sig, snippet = trace
                yield RawFinding(
                    title=f"Verbose error message exposes internals: parameter '{field}'",
                    description=(
                        f"Supplying special characters in '{field}' made the page answer with "
                        "a stack trace or framework error that it does not show otherwise. "
                        "The message gives away implementation details, and the value "
                        "reached code that did not expect it — a human must confirm what "
                        "else it can be made to do."
                    ),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    cwe="CWE-209",
                    owasp_category="A05:2021",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                    endpoint=endpoint,
                    param=field,
                    evidence=(
                        f"Sent {field}={probe!r} -> HTTP {resp.status}; matched {sig!r}\n{snippet}"
                    ),
                    check="input_reflection.verbose_error",
                )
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
                endpoint=endpoint,
                param=field,
                evidence=f"Sent {field}={probe!r}; server returned HTTP {resp.status}.",
                check="input_reflection.server_error",
            )
    finally:
        _say_cut(ctx, cut)


def _any_parameter_error(
    base_url: str,
    absent: str,
    probe: str,
    control: ScopedResponse,
    with_trace: bool,
    ctx: CheckContext,
) -> RawFinding:
    """The one finding for a site that answers the probe with an error in
    whatever parameter it arrives — a parameter that does not exist included.
    That is the request being refused or mishandled as a whole (a filter in
    front of the application, as a rule), not a flaw in each parameter."""
    shown = _error_signature(control.text or "", ctx, None) if with_trace else None
    return RawFinding(
        title="Verbose error message exposes internals: special characters in any parameter"
        if shown is not None
        else "Special characters in any parameter trigger a server error",
        description=(
            "A request carrying a quote and angle brackets is answered with "
            + (
                "a stack trace or framework error"
                if shown is not None
                else f"HTTP {control.status}"
            )
            + " whichever parameter carries them — one the application cannot know included. "
            "That is usually a filter in front of the application refusing the request; where "
            "it is the application itself, every parameter shares one unhandled error. It is "
            "reported once, for the request, and the parameters are not each blamed for it."
        ),
        severity=Severity.MEDIUM if shown is not None else Severity.LOW,
        confidence=Confidence.LOW,
        cwe="CWE-209" if shown is not None else "CWE-20",
        owasp_category="A05:2021" if shown is not None else "A03:2021",
        cvss_vector=(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
            if shown is not None
            else "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L"
        ),
        endpoint=urlsplit(base_url).path or "/",
        param="(any parameter)",
        evidence=(
            f"Sent {absent}={probe!r} (a parameter name made up for this request) -> "
            f"HTTP {control.status}"
            + (f"; matched {shown[0]!r}\n{shown[1]}" if shown is not None else "")
        ),
        check="input_reflection.any_parameter_error",
    )


def _max_age(attrs: dict[str, str]) -> int | None:
    """A cookie's Max-Age in seconds, or None when it has none a browser
    would read (not a number: the attribute is ignored)."""
    value = attrs.get("max-age", "")
    if not re.fullmatch(r"-?\d{1,18}", value):
        return None
    return int(value)


def _already_expired(attrs: dict[str, str]) -> bool:
    """A cookie sent with an ``Expires`` in the past is being removed (the usual
    way: ``Expires=Thu, 01 Jan 1970 00:00:00 GMT``), unless ``Max-Age`` — which
    takes precedence — says otherwise."""
    if _max_age(attrs) is not None or not attrs.get("expires"):
        return False
    try:
        when = parsedate_to_datetime(attrs["expires"])
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        return when < datetime.now(UTC)
    except (TypeError, ValueError, OverflowError):
        return False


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
    age = _max_age(attrs)
    if not value.strip() or (age is not None and age <= 0) or _already_expired(attrs):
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
    if not on_https and "Secure" in missing:
        missing.remove("Secure")
    # A name prefix is a promise the browser holds the cookie to: one that
    # breaks it is refused outright, and the protection the prefix was chosen
    # for (no other host or path can set it) is not there.
    if name.startswith("__Host-"):
        if "domain" in attrs:
            missing.append("__Host- forbids Domain")
        if attrs.get("path") != "/":
            missing.append("__Host- requires Path=/")
    return (name, missing) if missing else None


_COOKIE_FLAGS = ("Secure", "HttpOnly", "SameSite")


def _cookie_line(name: str, missing: list[str]) -> str:
    """One cookie's gaps as evidence: its name and what it lacks — never its
    value. Worded so that a name such as "csrftoken" or "auth_token" does not
    read as a secret being assigned, which the redactor would strike out."""
    flags = [m for m in missing if m in _COOKIE_FLAGS]
    other = [m for m in missing if m not in _COOKIE_FLAGS]
    said = [f"lacks {', '.join(flags)}"] if flags else []
    return f'cookie "{name}" ' + "; ".join([*said, *other])


def _cookie_cwe(missing: list[str]) -> str:
    """The weakness a cookie finding is filed under: that of the most serious
    protection missing — Secure, then HttpOnly, then SameSite."""
    if "HttpOnly" in missing and "Secure" not in missing:
        return "CWE-1004"
    if "SameSite" in missing and "Secure" not in missing:
        return "CWE-1275"
    return "CWE-614"


def check_insecure_cookies(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    landing = _landing(client, base_url, ctx)
    if landing is None:
        return
    on_https = base_url.lower().startswith("https://")
    # (where it was set, the Set-Cookie value): the URL's own answer and every
    # page its redirects lead through — a site whose "/" sends the visitor to
    # /login sets its session cookie there — and, on an authenticated scan,
    # what the login itself set: the session cookie, of all cookies the one
    # that matters, is never set again on a page the scan reads. (Once per
    # run, with the first page the check visits: the login is the site's.)
    seen: list[tuple[str, str]] = []
    for resp in landing.chain:
        seen += [("", c) for c in split_set_cookie(resp.headers.get("set-cookie", ""))]
    at_login = getattr(getattr(client, "auth", None), "login_set_cookies", None) or ()
    if at_login and "login-cookies" not in ctx.once:
        ctx.once.add("login-cookies")
        for raw in at_login:
            seen += [(" (set at login)", c) for c in split_set_cookie(str(raw))]
    # Each cookie is judged on its own: one well-flagged cookie must not hide a
    # bare session cookie set in the same response.
    gaps: list[tuple[str, list[str], str]] = []
    for where, cookie in seen:
        gap = _cookie_gaps(cookie, on_https)
        if gap is None or any(g[0] == gap[0] and g[1] == gap[1] for g in gaps):
            continue
        if _site_fact_is_new(ctx, base_url, "cookies", (gap[0], *gap[1])):
            gaps.append((*gap, where))
    if not gaps:
        return
    missing = sorted({m for _, ms, _ in gaps for m in ms})
    # Missing Secure on an HTTPS origin is the worst case (cleartext leak).
    sev = Severity.MEDIUM if (on_https and "Secure" in missing) else Severity.LOW
    names = ", ".join(name for name, _, _ in gaps)
    yield RawFinding(
        title="Cookie set without Secure/HttpOnly/SameSite flags",
        description=(
            f"{len(gaps)} cookie(s) ({names}) are set without: " + ", ".join(missing) + ". "
            "Without HttpOnly a cookie is readable from JavaScript (XSS → session theft); "
            "without Secure it can travel over cleartext; without SameSite it rides CSRF requests."
        ),
        severity=sev,
        confidence=Confidence.HIGH,
        cwe=_cookie_cwe(missing),
        owasp_category="A05:2021",
        cvss_vector=(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
            if sev == Severity.MEDIUM
            else "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"
        ),
        endpoint=urlsplit(base_url).path or "/",
        param="set-cookie",
        # Names and gaps only; a cookie's value is a credential and stays out.
        evidence="\n".join(_cookie_line(name, ms) + where for name, ms, where in gaps[:20]),
        check="insecure_cookies.missing_flags",
    )


# Made-up names asked for in one run to learn what the server gives for a
# file that is not there (the planner's request estimate counts them).
MAX_SENSITIVE_CATCH_ALLS = 8

_ENV_LINE_RE = re.compile(r"(?m)^[ \t]*(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_.]{0,80}[ \t]*=")
_HTPASSWD_LINE_RE = re.compile(r"(?m)^[^\s:<>]{1,80}:(?:\$|\{SHA\}|[A-Za-z0-9./]{13}\s*$)")
_INI_LINE_RE = re.compile(r"(?m)^[ \t]*[@/A-Za-z_][^\s=<>]{0,120}[ \t]*=")
_GIT_LOG_LINE_RE = re.compile(r"(?m)^[0-9a-f]{40} [0-9a-f]{40} ")
_YAML_LINE_RE = re.compile(r"(?m)^[ \t]*-?[ \t]*[A-Za-z_][\w.-]{0,80}:(?:[ \t]|$)")


# What is served at one of those paths and is no file a deploy left behind:
# said as what it is — (title, description, CWE) by path, lower-cased.
_SERVED_AS: dict[str, tuple[str, str, str]] = {
    "/metrics": (
        "Application metrics are served to anyone: /metrics",
        "/metrics answers anyone with what the application counts about itself for a "
        "monitoring system (Prometheus's text format): its routes and how often each is "
        "asked for, the versions of its runtime and libraries, memory, queues and error "
        "counts. It tells a visitor which functions exist — the ones no page links to "
        "among them — and when the application is under strain. Serve it on an internal "
        "address or port only, or behind authentication.",
        # System information given to whoever asks, not a file left where it is served.
        "CWE-497",
    ),
}


def _looks_like_the_file(path: str, content_type: str, body: str) -> bool:
    """Whether a 200 for a sensitive path that has no signature of its own
    holds what such a file holds. "Any answer that is not HTML" took a
    firewall's one-line refusal for eight exposed files."""
    if not body.strip() or markup.looks_like_html(content_type, body):
        return False
    start = body.lstrip()[:1]
    leaf = path.rsplit("/", 1)[-1].lower()
    if leaf == ".ds_store":
        return "Bud1" in body[:64]  # the file's magic
    if start == "<":
        return False  # markup of some kind: an error fragment, not a dotfile
    if leaf.startswith(".env"):
        return _ENV_LINE_RE.search(body) is not None
    if leaf == ".htpasswd":
        return _HTPASSWD_LINE_RE.search(body) is not None
    if leaf == ".npmrc":
        return _INI_LINE_RE.search(body) is not None
    if path.lower().endswith("/logs/head"):
        return _GIT_LOG_LINE_RE.search(body) is not None
    if leaf.endswith(".json"):
        if start not in "{[":
            return False
        try:
            json.loads(body)
        except ValueError:
            # Not the whole of it, perhaps: a long file is read in part.
            return len(body) >= 32 * 1024
        return True
    if leaf.endswith((".yml", ".yaml")):
        return start not in "{[" and _YAML_LINE_RE.search(body) is not None
    return True


def _absent_twin(path: str, token: str) -> str:
    """A path that cannot exist, shaped like ``path``: the same directory, a
    leading dot where it has one, the same extension. A server (or what stands
    in front of it) may treat dot-names, or one directory, or one file type
    differently from everything else."""
    directory, _, leaf = path.rpartition("/")
    dot = "." if leaf.startswith(".") else ""
    rest = leaf[1:] if dot else leaf
    extension = "." + rest.rsplit(".", 1)[1] if "." in rest else ""
    return f"{directory}/{dot}riftscope-absent-{token}{extension}"


def check_sensitive_files(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    parts = urlsplit(base_url)
    token = secrets.token_hex(4)
    # What the server answers for a made-up name of each shape, asked on first
    # need. Past the allowance, the first one asked for stands in for the rest.
    catch_alls: dict[str, _CatchAll] = {}

    def catch_all_for(path: str) -> _CatchAll:
        twin = _absent_twin(path, token)
        if twin not in catch_alls and len(catch_alls) >= MAX_SENSITIVE_CATCH_ALLS:
            twin = next(iter(catch_alls))
        if twin not in catch_alls:
            catch_alls[twin] = _CatchAll(client, base_url, path=twin)
        return catch_alls[twin]

    for path, signature in ctx.wordlists.sensitive_files:
        url = urlunsplit((parts.scheme, parts.netloc, path, "", ""))
        resp = _safe_get(client, url)
        if resp is None or resp.status != 200:
            continue
        body = resp.text or ""
        if signature is not None:
            if signature not in body:
                continue
        elif not _looks_like_the_file(path, resp.headers.get("content-type", ""), body):
            continue
        # The page this server gives for any such path is not this file —
        # signature or not: a shell that says "Our services:" is not a
        # docker-compose.yml, and an API's "not found" JSON, or a firewall's
        # refusal of every dot-name, is not eleven exposed secrets.
        if catch_all_for(path).matches(body, path):
            continue
        matched = f"; contains {signature!r}" if signature is not None else ""
        severity = SENSITIVE_FILE_SEVERITY.get(path.lower(), Severity.HIGH)
        title, description, cwe = _SERVED_AS.get(
            path.lower(),
            (
                f"Sensitive file exposed: {path}",
                f"{path} is reachable and returns its real contents. Such files routinely "
                "leak credentials, source, or VCS history and should never be web-served.",
                "CWE-538",
            ),
        )
        yield RawFinding(
            title=title,
            description=description,
            severity=severity,
            confidence=Confidence.MEDIUM,
            cwe=cwe,
            owasp_category="A05:2021",
            # A vector that says what the severity says: not every file that
            # should not be served holds a secret.
            cvss_vector={
                Severity.MEDIUM: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                Severity.LOW: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
            }.get(severity, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
            endpoint=path,
            param="",
            # Never the contents: this file is the secret.
            evidence=(
                f"GET {path} -> HTTP 200 ({resp.headers.get('content-type', 'no content type')})"
                f"; {_body_facts(body)}{matched}. The contents are not kept here: "
                "fetch the file to see what it exposes."
            ),
            check="sensitive_files.served",
        )
    # …and, where the plan says so, the copies left beside the files this run read.
    yield from content_discovery.backup_copies(client, base_url, ctx)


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


# A redirect the page performs itself, once loaded: <meta http-equiv="refresh">
# or a script that assigns the location. Matched with the marker host as the
# destination — the value we sent, where a browser would go.
_MARKER_URL = r"(?:https?:)?//" + re.escape(_REDIRECT_MARKER)
# A refresh's content is "<seconds>; url=<destination>" (read from the parsed
# page: a pattern over raw markup can be made to take minutes). The marker must
# BE the destination: a page that refreshes to itself and keeps its query
# carries our value along, and goes nowhere.
_REFRESH_RE = re.compile(
    r"^\s{0,8}[\d.]{0,8}\s{0,8}[;,]?\s{0,8}(?:url\s{0,8}=\s{0,8})?['\"]?\s{0,8}" + _MARKER_URL,
    re.IGNORECASE,
)
_LOCATION_SINK = (
    r"(?:location(?:\.href)?\s{0,8}=|location\.(?:replace|assign)\s{0,8}\(|window\.open\s{0,8}\()"
)
_SCRIPT_REDIRECT_RE = re.compile(
    _LOCATION_SINK + r"\s{0,8}[\"']" + _MARKER_URL,
    re.IGNORECASE,
)
# The marker address kept in a variable first: ``var dest = "https://…";``.
# Whether the page then goes there depends on what it does with the variable.
# (Found from the address backwards: a pattern that starts at every word of a
# long script can be made to take seconds.)
_QUOTED_MARKER_RE = re.compile(r"[\"']" + _MARKER_URL, re.IGNORECASE)
_ASSIGNED_NAME_RE = re.compile(r"([A-Za-z_$][\w$]{0,40})\s{0,8}[=:]\s{0,8}$")
# Forms of an off-site address that pass a check for "starts with /": the
# browser reads both as another host. Tried only on a parameter that turned
# out to steer a redirect, and on this many of them per page.
_REDIRECT_BYPASSES = (f"//{_REDIRECT_MARKER}/", f"/\\{_REDIRECT_MARKER}/")
MAX_REDIRECT_BYPASS_PARAMS = 2


def _client_redirect(resp: ScopedResponse) -> str:
    """The piece of a page that sends the browser to the marker host ("" when
    the page does not)."""
    text = resp.text or ""
    if not (200 <= resp.status < 300) or not _is_markup(resp) or _REDIRECT_MARKER not in text:
        return ""
    refresh = markup.parse(text).http_equiv.get("refresh", "")[:2000]
    if _REFRESH_RE.match(refresh):
        return f'<meta http-equiv="refresh" content="{refresh[:160]}">'
    # A script may write the address with its slashes escaped ("https:\/\/…",
    # as json_encode does): to the browser that is the same string.
    text = text.replace("\\/", "/")
    m = _SCRIPT_REDIRECT_RE.search(text)
    return text[m.start() : m.end() + 20].strip()[:200] if m is not None else ""


def _indirect_redirect(resp: ScopedResponse) -> str:
    """The piece of a page's script that puts the marker address in a variable
    and then sets the location from that variable ("" when it does neither).
    Two statements read apart, not a script understood: a weaker sign than
    the address written straight into the assignment."""
    text = resp.text or ""
    if not (200 <= resp.status < 300) or not _is_markup(resp) or _REDIRECT_MARKER not in text:
        return ""
    text = text.replace("\\/", "/")
    for _, m in zip(range(20), _QUOTED_MARKER_RE.finditer(text), strict=False):
        named = _ASSIGNED_NAME_RE.search(text[max(0, m.start() - 60) : m.start()])
        if named is None:
            continue
        name = named.group(1)
        if name.lower() in ("href", "location"):
            continue  # that is the direct form, read by _client_redirect
        sink = re.search(
            _LOCATION_SINK + r"\s{0,8}" + re.escape(name) + r"(?![\w$])",
            text[m.end() : m.end() + 20_000],
            re.IGNORECASE,
        )
        if sink is not None:
            assigned = f"{named.group().strip()} {text[m.start() : m.end() + 20].strip()}"
            return f"{assigned[:120]} … {sink.group().strip()[:80]}"
    return ""


def check_open_redirect(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    """Does a parameter decide where the visitor is sent?

    Each candidate parameter is given an absolute off-site URL. A redirect to
    it — in the Location header, or by the page itself (a meta refresh, a
    script) — is the finding. A parameter that does steer a redirect but
    refused the absolute URL is then asked with the two forms a "must start
    with /" check lets through."""
    target = f"https://{_REDIRECT_MARKER}/"
    endpoint = urlsplit(base_url).path or "/"
    reported = 0
    steering: list[str] = []  # parameters that made a page redirect on this site
    redirects_anyway: bool | None = None  # the page without any parameter (None: not asked)

    def finding(field: str, sent: str, how: str, evidence: str, confidence: Confidence):
        return RawFinding(
            title=f"Open redirect via parameter '{field}'",
            description=(
                f"Supplying an off-site address in '{field}' makes the server {how}. "
                "Attackers abuse open redirects for phishing and to bypass allow-list-based "
                "SSO/OAuth return checks."
            ),
            severity=Severity.MEDIUM,
            confidence=confidence,
            cwe="CWE-601",
            owasp_category="A01:2021",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            endpoint=endpoint,
            param=field,
            evidence=f"GET ?{field}={sent} -> {evidence}",
            check="open_redirect.via_parameter",
        )

    if _action_link(client, base_url, ctx):
        return
    cut: list[str] = []
    for field in _with_page_params(client, base_url, ctx, ctx.wordlists.redirect_params):
        if reported >= MAX_PARAM_FINDINGS:
            break
        resp = _probe_page(client, _with_query(base_url, {field: target}), cut)
        if resp is None:
            continue
        location = resp.headers.get("location", "")
        if 300 <= resp.status < 400 and _leaves_for_marker(location):
            reported += 1
            yield finding(
                field,
                target,
                f"issue an HTTP {resp.status} redirect to it",
                f"HTTP {resp.status}; Location: {location[:200]}",
                Confidence.HIGH,
            )
            continue
        # A Refresh header is the meta refresh, sent as a header.
        refresh = resp.headers.get("refresh", "")[:2000]
        if 200 <= resp.status < 300 and _REFRESH_RE.match(refresh):
            reported += 1
            yield finding(
                field,
                target,
                "answer with a Refresh header that sends the browser there",
                f"HTTP {resp.status}; Refresh: {refresh[:200]}",
                Confidence.MEDIUM,
            )
            continue
        snippet = _client_redirect(resp)
        if snippet:
            reported += 1
            yield finding(
                field,
                target,
                "answer with a page that sends the browser there itself (a meta refresh or a "
                "script that sets the location)",
                f"HTTP {resp.status}; the page redirects by itself: {snippet}",
                Confidence.MEDIUM,
            )
            continue
        snippet = _indirect_redirect(resp)
        if snippet:
            reported += 1
            yield finding(
                field,
                target,
                "answer with a page whose script keeps the address in a variable and then "
                "sets the location from it — read from the script's text, not by running it: "
                "a human must confirm that the page does go there",
                f"HTTP {resp.status}; the page's script: {snippet}",
                Confidence.LOW,
            )
            continue
        if _is_redirect(resp) and len(steering) < MAX_REDIRECT_BYPASS_PARAMS:
            # It redirects — somewhere on this site. Because of the parameter?
            # Only if the page does not redirect anyway (asked once).
            if redirects_anyway is None:
                plain = _page(client, base_url, ctx)
                redirects_anyway = plain is None or _is_redirect(plain)
            if not redirects_anyway:
                steering.append(field)

    _say_cut(ctx, cut)
    for field in steering if reported < MAX_PARAM_FINDINGS else ():
        for form in _REDIRECT_BYPASSES:
            resp = _safe_get(client, _with_query(base_url, {field: form}))
            if resp is None:
                continue
            location = resp.headers.get("location", "")
            if 300 <= resp.status < 400 and _leaves_for_marker(location):
                yield finding(
                    field,
                    form,
                    f"issue an HTTP {resp.status} redirect that browsers follow to another "
                    "host: the address is refused when written out in full, and accepted in a "
                    "form that only looks like a path on this site",
                    f"HTTP {resp.status}; Location: {location[:200]} (the absolute form "
                    f"{target} was not followed)",
                    Confidence.HIGH,
                )
                break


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
        check="cors_misconfig.origin_trusted",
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
            # Without credentials, echoing every origin grants what "*" grants:
            # rated as the wildcard is.
            Severity.HIGH if credentialed else Severity.LOW,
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
    if acao.lower() != "null":
        yield from _cors_lookalikes(client, base_url, ctx, grant)
        return
    with_creds = "; Access-Control-Allow-Credentials: true" if credentialed else ""
    yield _cors_finding(
        base_url,
        "CORS policy trusts the null origin",
        "The server allows Origin: null. Any page can send that origin from a sandboxed "
        "iframe, so it is as broad as trusting every site."
        + (" With credentials allowed, signed-in responses are readable." if credentialed else ""),
        Severity.HIGH if credentialed else Severity.LOW,
        "origin-null",
        f"Sent Origin: null -> Access-Control-Allow-Origin: {acao}{with_creds}",
    )


# Origins asked about once the plain questions came back clean: (how the origin
# is made from the site's own, the finding's param, what a match means).
CORS_LOOKALIKE_REQUESTS = 3


def _cors_lookalikes(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext, grant
) -> Iterator[RawFinding]:
    """An allow-list that is checked the wrong way trusts more than it lists.

    The site's own name is sent with something of ours attached — after it
    (``https://site.riftscope-oob.example``: a check for "starts with") and
    before it (``https://riftscope-oobsite``: a check for "ends with") — and,
    for an HTTPS site, its own origin over plain HTTP. An origin granted here
    is one somebody else can register or stand in for. Asked once per run:
    the policy is the site's, not the page's."""
    parts = urlsplit(base_url)
    host = (parts.hostname or "").lower()
    if not host or ":" in host:
        return  # an IPv6 literal has no look-alikes
    try:
        port = parts.port
    except ValueError:
        return
    # One site, however its address is written (letter case, a default port).
    scheme = parts.scheme.lower()
    key = f"cors-lookalikes:{scheme}://{host}:{port or (80 if scheme == 'http' else 443)}"
    if key in ctx.once:
        return
    ctx.once.add(key)
    # The site's own origin ends with its port, when it names one: so does
    # the allow-list entry a suffix check is made against.
    with_port = f":{port}" if port else ""
    authority = host + with_port
    slug = _REDIRECT_MARKER.split(".")[0]
    labels = host.split(".")
    numeric = all(label.isdigit() for label in labels)
    candidates = [
        (
            f"https://{host}.{_REDIRECT_MARKER}",
            "origin-prefix",
            "an origin that merely starts with the site's name",
            "anyone can register such a name",
        ),
    ]
    if len(labels) >= 2 and not numeric:
        # Glued onto the last two labels: a different domain, which anyone can
        # register. Glued onto the whole of app.example.com it would be one
        # more name under example.com — which only its owner can create, and
        # which a policy of "any subdomain of ours" rightly lets in.
        candidates.append(
            (
                f"https://{slug}{'.'.join(labels[-2:])}{with_port}",
                "origin-suffix",
                "an origin that merely ends with the site's domain",
                "anyone can register such a name",
            )
        )
    if scheme == "https":
        candidates.append(
            (
                f"http://{authority}",
                "origin-cleartext",
                "its own origin over plain HTTP",
                "anyone on the network path can answer for http:// and so act as that origin",
            )
        )
    for origin, param, what, why in candidates:
        resp = _safe_get(client, base_url, {"Origin": origin})
        if resp is None:
            continue
        acao, credentialed = grant(resp)
        if acao.lower() != origin:
            continue
        cleartext = param == "origin-cleartext"
        with_creds = "; Access-Control-Allow-Credentials: true" if credentialed else ""
        yield _cors_finding(
            base_url,
            "CORS policy trusts the site's own origin over cleartext HTTP"
            if cleartext
            else "CORS origin check can be bypassed with a look-alike origin",
            f"The server allows {what} ({origin}); {why}."
            + (
                " With Access-Control-Allow-Credentials: true, that origin reads a signed-in "
                "user's responses."
                if credentialed
                else " Without credentials this exposes only what an anonymous visitor can see."
            ),
            # Over cleartext it takes a position on the network, not a web page.
            (Severity.MEDIUM if cleartext else Severity.HIGH)
            if credentialed
            else (Severity.LOW if cleartext else Severity.MEDIUM),
            param,
            f"Sent Origin: {origin} -> Access-Control-Allow-Origin: {acao}{with_creds}",
        )
        if not cleartext:
            return  # one look-alike accepted is the finding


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
            check="http_methods.trace_enabled",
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
            check="http_methods.state_changing_advertised",
        )


def _in_scope(client: ScopedHttpClient, url: str) -> bool:
    """Whether ``url`` names a host and port this scan may ask — so that a
    redirect leading elsewhere is not followed into a refusal. (The egress
    policy decides every request all the same; this only saves asking.)"""
    scope = getattr(client, "ctx", None)
    if scope is None:
        return True
    if normalize_host(urlsplit(url).hostname or "") not in scope.allowed_hosts:
        return False
    return scope.allowed_ports is None or url_port(url) in scope.allowed_ports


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
            check="transport_security.cleartext_http",
        )
        return
    # Same host, default HTTP port; the egress policy scopes by host.
    plain = urlunsplit(("http", host, endpoint, "", ""))
    resp = _safe_get(client, plain)
    if resp is None:
        return  # port 80 closed or filtered: nothing is served in cleartext
    location = resp.headers.get("location", "")
    via = ""
    if 300 <= resp.status < 400 and location.lower().startswith("http://"):
        # Still cleartext — to the site's canonical name first, as a rule
        # (host -> www.host), which then goes on to HTTPS. Followed once, on a
        # host this scan may ask; elsewhere it is not ours to follow, and
        # where it ends is not known.
        try:
            onward = urljoin(plain, location)
            onward_host = urlsplit(onward).netloc
            in_scope = _in_scope(client, onward)
        except ValueError:
            onward, onward_host, in_scope = "", "", False
        if onward and onward != plain:
            if not in_scope:
                ctx.gaps.append(
                    f"{plain} redirects to {onward_host[:120]}, which is outside this scan's "
                    "scope: whether that leads on to HTTPS was not followed"
                )
                return
            nxt = _safe_get(client, onward)
            if nxt is None:
                ctx.gaps.append(
                    f"{plain} redirects to {onward[:120]}, which did not answer: whether "
                    "that leads on to HTTPS is not known"
                )
                return
            via = f"GET {plain} -> HTTP {resp.status}; Location: {location[:200]}\n"
            plain, resp = onward, nxt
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
        evidence=f"{via}GET {plain[:200]} -> HTTP {resp.status}"
        + (f"; Location: {location[:200]}" if location else "; no redirect"),
        check="transport_security.no_redirect_to_https",
    )


# ── Well-known files: security.txt and robots.txt ────────────────────────────

# security.txt in its standard place, then the legacy one; robots.txt; and
# the two cross-domain policy files.
WELL_KNOWN_REQUESTS = 5
_NO_IMPACT_CVSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
# Path words that say "not for the public". Matched against whole path segments
# and the whole words of one, so "/latest/" is not "test", "/blog/" is not "log"
# and "/secretary-of-state/" is not "secret".
_ROBOTS_SENSITIVE = frozenset(
    {
        "admin", "administrator", "backup", "backups", "bak", "config", "conf", "private",
        "secret", "secrets", "internal", "staging", "debug", "tmp", "temp", "old", "logs",
        "log", "db", "database", "sql", "dump", "dumps", "passwords", "credentials", ".git",
        ".svn", ".env", "phpmyadmin", "cgi-bin", "install", "setup", "console", "wp-admin",
        "phpinfo", "server-status", "actuator", "export", "exports", "keys", "admins",
        "administration",
    }
)  # fmt: skip
_ROBOTS_RULE_RE = re.compile(r"^\s*(dis)?allow\s*:\s*(\S+)", re.IGNORECASE)
_PATH_TOKEN_RE = re.compile(r"[/?&=*$]+")
# The words of one segment: /db_backup.sql is "db", "backup" and "sql".
_PATH_WORD_RE = re.compile(r"[^a-z0-9]+")
# Segments of more words than this are prose (an article's address), where
# "setup" or "old" is a word of the title and not what the place is.
_MAX_NAME_WORDS = 3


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


def _names_something_sensitive(path: str) -> bool:
    """Whether a robots.txt path names a place that is "not for the public":
    one of its segments whole (".git", "wp-admin"), or one of the words a
    segment is made of (/db_backup.sql, /site.bak, /old-site/). Whole words
    only — "secretary" is not "secret" — and only in a name: a pattern
    ("/*.sql$") names no place."""
    path = path.lower()
    if any(t in _ROBOTS_SENSITIVE for t in _PATH_TOKEN_RE.split(path) if t):
        return True
    for segment in path.split("?", 1)[0].split("/"):
        if not segment or "*" in segment or "$" in segment:
            continue
        words = [w for w in _PATH_WORD_RE.split(segment) if w]
        if len(words) <= _MAX_NAME_WORDS and any(w in _ROBOTS_SENSITIVE for w in words):
            return True
    return False


def _security_txt_expiry(body: str) -> datetime | None:
    """When a security.txt says it stops being valid (RFC 9116 ``Expires``),
    or None when it does not say, or not readably."""
    for line in body.splitlines():
        name, _, value = line.partition(":")
        if name.strip().lower() != "expires":
            continue
        try:
            when = datetime.fromisoformat(value.strip()[:40])
        except ValueError:
            return None
        return when if when.tzinfo is not None else when.replace(tzinfo=UTC)
    return None


def sensitive_robots_paths(body: str) -> list[str]:
    """The Allow/Disallow rules of a robots.txt that point at sensitive-looking
    places, as written (``Disallow: /admin/``), without repeats."""
    hits: list[str] = []
    for line in body.splitlines():
        m = _ROBOTS_RULE_RE.match(line.split("#", 1)[0])
        if m is None:
            continue
        path = m.group(2)
        if _names_something_sensitive(path[:2000]):
            rule = f"{'Disallow' if m.group(1) else 'Allow'}: {path[:200]}"
            if rule not in hits:
                hits.append(rule)
    return hits


# A cross-domain policy that lets any site read: Flash's crossdomain.xml
# (``<allow-access-from domain="*">``) and Silverlight's clientaccesspolicy.xml
# (``<domain uri="*"/>``). Read as text, never parsed as XML.
_CROSS_DOMAIN_FILES = (
    (
        "/crossdomain.xml",
        re.compile(r"""<allow-access-from\b[^>]{0,500}?\bdomain\s*=\s*["']\*["']""", re.I),
    ),
    (
        "/clientaccesspolicy.xml",
        re.compile(r"""<domain\b[^>]{0,500}?\buri\s*=\s*["']\*["']""", re.I),
    ),
)
_CROSS_DOMAIN_MAX = 200_000


def _cross_domain_policies(client: ScopedHttpClient, origin: str) -> Iterator[RawFinding]:
    """The two cross-domain policy files, where one lets any domain read the
    site's answers. A policy that names its domains is a person's to judge:
    nothing is said of it."""
    for path, any_domain in _CROSS_DOMAIN_FILES:
        resp = _safe_get(client, origin + path)
        if resp is None or resp.status != 200:
            continue
        body = (resp.text or "")[:_CROSS_DOMAIN_MAX]
        if markup.looks_like_html(resp.headers.get("content-type", ""), body):
            continue  # an HTML page answering for the file is not a policy
        found = any_domain.search(body)
        if found is None:
            continue
        yield RawFinding(
            title=f"Cross-domain policy lets any site read the site's answers ({path[1:]})",
            description=(
                f"{path} allows every domain. A browser plugin or another client that "
                "honours the file (Flash, Silverlight, some document readers) may then "
                "load this site's pages from any other site, with the visitor's cookies, "
                "and read what they say. Those plugins are retired, so few clients still "
                "do: remove the file, or name the domains that need it."
            ),
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            cwe="CWE-942",
            owasp_category="A05:2021",
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
            endpoint=path,
            param="cross-domain-policy",
            evidence=f"GET {path} -> HTTP 200\n{found.group(0)[:200]}",
            check="well_known_files.cross_domain_policy",
        )


def check_well_known_files(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    """The files a site publishes about itself: is there a security.txt
    telling researchers where to report a problem, does robots.txt hand out
    a map of the places the owner would rather nobody looked, and does a
    cross-domain policy let any site read the site's answers?"""
    origin = _origin(base_url)
    yield from _cross_domain_policies(client, origin)
    published = False
    answered = False
    for path in ("/.well-known/security.txt", "/security.txt"):
        resp = _safe_get(client, origin + path)
        if resp is None:
            continue
        answered = True
        if _is_security_txt(resp):
            published = True
            expiry = _security_txt_expiry(resp.text or "") if resp.status == 200 else None
            if expiry is not None and expiry < datetime.now(UTC):
                yield RawFinding(
                    title="security.txt has expired",
                    description=(
                        f"The site's security.txt says it was valid until {expiry.date()}. "
                        "RFC 9116 tells a researcher not to rely on an expired file: the "
                        "contact in it may no longer be read, so a report may reach nobody. "
                        "Check the contact details and publish the file with a new Expires "
                        "date (at most a year ahead)."
                    ),
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    cwe="CWE-0",  # an out-of-date courtesy, not a weakness class
                    owasp_category="",
                    cvss_vector=_NO_IMPACT_CVSS,
                    endpoint=path,
                    param="security.txt-expires",
                    evidence=f"GET {path} -> HTTP 200; Expires: {expiry.isoformat()}",
                    check="well_known_files.security_txt_expired",
                )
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
            check="well_known_files.security_txt_missing",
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
            check="well_known_files.robots_sensitive_paths",
        )


# ── Page content: mixed content, subresource integrity, caching ──────────────

# Loaded over HTTP these can rewrite the page (or receive what it submits).
_ACTIVE_MIXED = frozenset({"script", "iframe", "frame", "object", "embed", "form"})
# What the name of a hidden anti-CSRF field contains, across frameworks
# (csrfmiddlewaretoken, authenticity_token, __RequestVerificationToken,
# _wpnonce, _csrf, XSRF-TOKEN …).
_CSRF_TOKEN_WORDS = ("csrf", "xsrf", "token", "nonce", "authenticity")
# A page that hands its script an anti-CSRF token to send in a request header:
# a meta tag of the kind Rails, Laravel and Django's documentation use, a
# variable of that name in an inline script, the header's own name, or htmx's
# attribute for headers. A form of such a page that has no token field is
# sent with the token all the same, by the script.
_CSRF_TOKEN_ELSEWHERE = re.compile(
    r"""<meta[^>]+name\s*=\s*["']?(?:csrf-token|csrf_token|_csrf|csrf-param|xsrf-token)\b"""
    r"""|\bcsrf_?token["']?\s*[:=]\s*["'][^"']{8,}"""
    r"""|\bX-(?:CSRF|XSRF)-Token\b"""
    r"""|\bhx-headers\s*=\s*["'][^"'>]*csrf""",
    re.IGNORECASE,
)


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
    - forms that post to the application with no anti-CSRF token field;
    - on an authenticated scan, a page served without ``Cache-Control:
      no-store`` or ``private``, which a shared cache or the browser may keep."""
    # The page a visitor gets: a base URL that redirects to /login on this
    # site is judged by its login page, as the header check judges it.
    landing = _landing(client, base_url, ctx)
    if landing is None or landing.page.status != 200:
        return
    resp = landing.page
    endpoint = urlsplit(base_url).path or "/"
    # References in the page are relative to where it was served from.
    page_url = landing.url
    ctype = resp.headers.get("content-type", "")
    body = resp.text or ""
    is_html = markup.looks_like_html(ctype, body)
    # A serialized object of the application's own language in a cookie the
    # page sets or a parameter of its address: recognised by how it begins,
    # and filed as a lead (scanning/serialized.py). Nothing is sent for it.
    set_cookies = "\n".join(r.headers.get("set-cookie", "") for r in landing.chain)
    yield from serialized.findings(
        endpoint, serialized.held_by(base_url, set_cookies, [], []), ctx.once
    )

    if is_html:
        _body_not_whole(ctx, page_url)
        doc = markup.parse(body)
        # …and in a hidden field of the page, or a parameter of a link on it.
        hidden = [
            (name, value)
            for form in doc.forms
            for name, kind, value in form.inputs
            if kind == "hidden" and name
        ]
        yield from serialized.findings(
            endpoint, serialized.held_by(page_url, "", hidden, doc.links), ctx.once
        )
        page = urlsplit(base_url)
        # The policy may be given in the page instead of on the response;
        # browsers honour upgrade-insecure-requests from either.
        csp = (
            resp.headers.get("content-security-policy", "")
            + ";"
            + doc.http_equiv.get("content-security-policy", "")
        ).lower()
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
                    check="page_content.mixed_content",
                )

        host_port = _host_port
        own = host_port(page)
        unpinned: list[str] = []
        for res in doc.resources:
            if not (res.tag == "script" or res.is_stylesheet):
                continue
            target = _resource_url(page_url, doc, res.url)
            if target is None:
                continue
            if host_port(urlsplit(target)) == own:
                continue  # same host: not a third party's to change
            if res.attrs.get("integrity", "").strip():
                continue
            shown = f"<{res.tag}> {_without_query(target)[:200]}"
            if shown not in unpinned:
                unpinned.append(shown)
        # A site's pages load the same libraries from the same places: what
        # the first page showed is not filed again for every other.
        unpinned = [u for u in unpinned if _site_fact_is_new(ctx, base_url, "sri", (u,))]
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
                check="page_content.no_subresource_integrity",
            )

        unprotected: list[str] = []
        # A page that gives its script a token to send in a header says which
        # way its forms are protected: a passive check has nothing to add to
        # that, and what would refuse a forged form is the cross-site test's
        # to try (app/scanning/input_tests.py), which sends one.
        by_header = bool(_CSRF_TOKEN_ELSEWHERE.search(resp.text or ""))
        for form in doc.forms if not by_header else ():
            if form.method != "POST":
                continue  # a GET form changes nothing (or should not)
            action = _resource_url(page_url, doc, form.action or page_url)
            if action is None:
                continue  # action="javascript:…": a script sends it, not the form
            if host_port(urlsplit(action)) != own:
                continue  # posts to another site: not this application's to protect
            if any(any(w in name.lower() for w in _CSRF_TOKEN_WORDS) for name in form.fields):
                continue
            shown = (
                f'<form method="post" action="{(form.action or endpoint)[:120]}"> — fields: '
                + (", ".join(form.fields[:8]) or "(none named)")
            )
            if shown not in unprotected:
                unprotected.append(shown)
        if unprotected:
            yield RawFinding(
                title="Form submits without an anti-CSRF token",
                description=(
                    f"{len(unprotected)} form(s) on this page post to the application and "
                    "carry no field that looks like an anti-CSRF token. If the request they "
                    "send is authenticated by a cookie alone, another site can submit the same "
                    "form in a signed-in visitor's name. The token may travel another way (a "
                    "request header set by script, a SameSite cookie): a human must confirm "
                    "that the request is refused when it comes from elsewhere."
                ),
                severity=Severity.LOW,
                confidence=Confidence.LOW,
                cwe="CWE-352",
                owasp_category="A01:2021",
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
                endpoint=endpoint,
                param="anti-csrf-token",
                evidence="\n".join(unprotected[:8])
                + (f"\n… and {len(unprotected) - 8} more" if len(unprotected) > 8 else ""),
                check="page_content.form_without_csrf_token",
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
                check="page_content.cacheable_signed_in_page",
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


def _refuses_get_graphql(resp: ScopedResponse, path: str) -> bool:
    """Whether a refusal is a GraphQL server's own: an errors list in JSON, a
    message about the query or the method, or "POST only" at a path that is
    named for GraphQL."""
    body = (resp.text or "")[:4000].lower()
    named = "graphql" in path.lower() or "gql" in path.lower()
    speaks_of_it = any(w in body for w in ("graphql", "query", "operation"))
    if resp.status in (400, 403, 405, 415, 422) and '"errors"' in body:
        return named or speaks_of_it
    if resp.status == 405:
        return named and "post" in resp.headers.get("allow", "").lower()
    return resp.status == 400 and ("graphql" in body or "must provide query" in body)


# The most of a served specification that is kept with a scan.
MAX_FOUND_SPEC_CHARS = 2_000_000


def _is_a_specification(body: str) -> bool:
    """Whether what was served is the API's description itself — an OpenAPI
    or Swagger document, as JSON — and not the page that shows one: only
    that can be read for the functions it lists."""
    if len(body) > MAX_FOUND_SPEC_CHARS or body.lstrip()[:1] != "{":
        return False
    try:
        doc = json.loads(body)
    except (ValueError, RecursionError):
        return False
    return (
        isinstance(doc, dict)
        and ("openapi" in doc or "swagger" in doc)
        and isinstance(doc.get("paths"), dict)
        and bool(doc["paths"])
    )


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
        if not ctx.found_specs:
            whole = body
            if _filled(resp, MAX_BODY_BYTES):
                # A description of a real API is longer than a page is read
                # to: cut short it is not a document, and was never kept.
                # Asked for once more, to its end.
                again = _safe_get(client, origin + path, max_body=MAX_LARGE_BODY_BYTES)
                if again is not None and again.status == 200:
                    whole = again.text or body
            if _is_a_specification(whole):
                ctx.found_specs.append({"path": path, "text": whole})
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
            check="api_exposure.documentation",
        )

    query = urlencode({"query": _INTROSPECTION_QUERY})
    for path in GRAPHQL_PATHS:
        # The header tells Apollo Server that this is not a cross-site form
        # post in disguise; without it, it refuses every GET.
        resp = _safe_get(client, f"{origin}{path}?{query}", {"Apollo-Require-Preflight": "true"})
        if resp is None:
            continue
        body = resp.text or ""
        if resp.status != 200:
            if _refuses_get_graphql(resp, path):
                # There, and not asked: introspection goes by POST on such a
                # server, and a POST is not sent on a non-destructive scan.
                ctx.gaps.append(
                    f"a GraphQL endpoint was found at {path} that does not answer a GET "
                    f"(HTTP {resp.status}): whether it allows introspection is not testable "
                    "by GET"
                )
            continue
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
            check="api_exposure.graphql_introspection",
        )
        break  # one endpoint answering is the finding; the rest need not be asked

    # The WebSocket endpoints the run's pages and scripts name: whether each
    # checks the origin of a handshake (scanning/websockets.py).
    yield from websockets.check_origin(client, base_url, ctx)
    # The versioned addresses the run knows, asked one version down
    # (scanning/api_versions.py).
    yield from api_versions.check(client, base_url, ctx)


# ── Client scripts: outdated libraries, credentials, source maps ─────────────

# Distinct script files of the target read in one run, whatever the number of
# pages (a site's pages share their bundles), and source maps asked for.
MAX_SCRIPT_FETCHES = 12
MAX_SOURCE_MAP_PROBES = 3
# How much of one script is read: a bundle is far larger than a page, and an
# application drawn in the browser is one bundle of a megabyte or two — a
# credential or a library's banner past the first megabyte was never seen.
MAX_SCRIPT_BYTES = MAX_LARGE_BODY_BYTES
# …and of a source map.
MAX_SOURCE_MAP_BYTES = 2 * 1024 * 1024
MAX_SCRIPTS_PER_PAGE = 40


def _host_port(u) -> tuple[str, int]:
    """(host, port) of a split URL. A port that is not one ("…:99999") makes
    it nobody's: -1, which matches no site."""
    try:
        port = u.port
    except ValueError:
        return (u.hostname or "").lower(), -1
    return (u.hostname or "").lower(), port or (80 if u.scheme.lower() == "http" else 443)


def _script(client: ScopedHttpClient, url: str, ctx: CheckContext) -> ScopedResponse | None:
    """One script file of the target, read once per run, or None: not served,
    not a script (a catch-all page answers for a missing file with HTML), or
    past the run's allowance of files."""
    if url in ctx.scripts:
        return ctx.scripts[url]
    if ctx.spent.get("scripts", 0) >= MAX_SCRIPT_FETCHES:
        return None
    ctx.spent["scripts"] = ctx.spent.get("scripts", 0) + 1
    resp: ScopedResponse | None
    try:
        resp = client.get(url, max_body=MAX_SCRIPT_BYTES)
    except (RequestFailed, EgressDenied):
        resp = None
    if resp is not None and (
        resp.status != 200
        or not (resp.text or "").strip()
        or markup.looks_like_html(resp.headers.get("content-type", ""), resp.text or "")
        or (resp.text or "").lstrip()[:1] == "<"
    ):
        resp = None
    ctx.scripts[url] = resp
    return resp


# Distinct credentials kept from one file. A file that holds more is not a
# list of secrets but of things shaped like them, and reading on costs time.
MAX_CREDENTIALS_PER_FILE = 200


def _credentials_in(text: str) -> list[tuple[str, str]]:
    """(kind, masked value) for the credential-shaped strings in ``text``,
    each once, the first MAX_CREDENTIALS_PER_FILE of them."""
    found: dict[tuple[str, str], None] = {}
    for kind, value in secret_patterns.find(text.encode("utf-8", "replace")):
        found.setdefault((kind, secret_patterns.mask(value)))
        if len(found) >= MAX_CREDENTIALS_PER_FILE:
            break
    return list(found)


# A password a script gives a name to: ``testingPassword="…"``,
# ``db_password: '…'``. The name ends in the word; the value is one quoted
# string without a blank in it.
_PASSWORD_ASSIGNED = re.compile(
    r"""(?<![\w$])((?:[A-Za-z_$][\w$]{0,40}?)?(?:[Pp]assword|[Pp]asswd|PASSWORD|[Pp]wd))"""
    r"""["']?\s*[:=]\s*(["'`])([^"'`\\\s]{8,64})\2"""
)
# Values a script writes there that are no password: a name of something (a
# control's id, a translation key, a class), a placeholder, a pattern.
_NAME_LIKE = re.compile(r"^(?:[a-z0-9]+(?:[-_.:][a-z0-9]+)*|[A-Z0-9]+(?:[_.][A-Z0-9]+)*)$")
_NOT_A_PASSWORD = re.compile(
    r"pass|pwd|secret|required|invalid|example|change|your|enter|confirm|repeat|{|}|\(|\)|<|>|="
    r"|^[#./$%&@*]|\*{3}|x{4}",
    re.I,
)
MAX_SCRIPT_PASSWORDS = 5
# What a password found that way is called and how it is rated. A rule of
# this check's own: the kinds of app/secret_patterns.py are those a byte
# pattern finds in any file, an app's as well, and this is read off a
# script's text alone.
_SCRIPT_RULES: dict[str, secret_patterns.SecretRule] = {
    "script_password": secret_patterns.SecretRule(
        "password",
        Severity.MEDIUM,
        Confidence.LOW,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        'A name that ends in "password" is given a value in the script. If it is an '
        "account's — a test account's, a service's — anyone who reads the file can sign in "
        "with it. (A shape, not a proof: check what it is the password of.)",
        "Take the password out of what is sent to the browser, and change it: it has been "
        "published.",
    )
}


def _passwords_in(text: str) -> list[tuple[str, str]]:
    """("script_password", "<name> = <masked value>") for each password a
    script assigns under a name, the first few. A shape, like every
    credential here: the name ends in "password" and the value reads like
    one — letters of both cases or letters and digits, not the name of
    something, and not a word the script also uses as a name."""
    found: dict[str, str] = {}
    for m in _PASSWORD_ASSIGNED.finditer(text):
        name, value = m.group(1), m.group(3)
        if _NOT_A_PASSWORD.search(value) or _NAME_LIKE.match(value):
            continue
        # Letters and a digit, or a capital inside the word: "Kennwort" is a
        # label in another language, "IamUsedForTesting" is not a word.
        letters = any(c.isalpha() for c in value)
        mixed = any(c.isupper() for c in value[1:]) and any(c.islower() for c in value)
        if not letters or not (mixed or any(c.isdigit() for c in value)) or len(set(value)) < 6:
            continue
        # A word the script also uses as a name (a property, a function, a
        # key) is a reference to that, not a secret.
        if re.search(r"(?<![\w$])" + re.escape(value) + r"\s*(?:[:=(]|\.[A-Za-z_$])", text) or (
            re.search(r"\." + re.escape(value) + r"(?![\w$])", text)
        ):
            continue
        found.setdefault(value, f"{name} = {secret_patterns.mask(value.encode())}")
        if len(found) >= MAX_SCRIPT_PASSWORDS:
            break
    return [("script_password", shown) for shown in found.values()]


# A content hash in a file name, as build tools write one: eight or more hex
# digits (letters and digits both), or the eight mixed-case characters Vite
# and esbuild use, between separators. It changes with every build.
_HEX_HASH = r"(?=[0-9a-fA-F]*\d)(?=[0-9a-fA-F]*[a-fA-F])[0-9a-fA-F]{8,64}(?=[.\-_])"
_MIXED_HASH = (
    r"(?=[A-Za-z0-9_-]*[a-z])(?=[A-Za-z0-9_-]*[A-Z])[A-Za-z0-9_-]{8}"
    r"(?=\.[A-Za-z0-9]{1,5}(?:\.map)?$)"
)
_CONTENT_HASH_RE = re.compile(r"(?<=[.\-_~])(?:" + _HEX_HASH + "|" + _MIXED_HASH + ")")


def _stable_path(path: str) -> str:
    """``path`` with the content hash in its file name replaced by "*":
    /assets/vendor.3f9a1c2e.js and, after the next deploy,
    /assets/vendor.b71d0e44.js are one file to a person, and a finding filed
    under either must be the same finding."""
    directory, _, leaf = path.rpartition("/")
    if not leaf or len(leaf) > 300:
        return path
    return f"{directory}/{_CONTENT_HASH_RE.sub('*', leaf)}"


def _facts_of(client: ScopedHttpClient, url: str, ctx: CheckContext) -> _ScriptFacts | None:
    """What one script of the target's holds, worked out the first time it is
    read in a run. None when it could not be read (see :func:`_script`)."""
    known = ctx.script_facts.get(url)
    if known is not None:
        return known
    script = _script(client, url, ctx)
    if script is None:
        return None
    text = script.text or ""
    found = [*_credentials_in(text), *_passwords_in(text)]
    ref = (
        script.headers.get("sourcemap")
        or script.headers.get("x-sourcemap")
        or jslibs.source_map_reference(text)
    )
    if ref is None and len(text) >= MAX_SCRIPT_BYTES - 4:
        # Cut off before its last line, where the reference would be: ask at
        # the conventional place instead.
        ref = (urlsplit(url).path.rsplit("/", 1)[-1] or "script.js") + ".map"
    facts = _ScriptFacts(
        tuple(jslibs.from_banner(text, ctx.products.libraries)), tuple(found), (ref or "").strip()
    )
    ctx.script_facts[url] = facts
    return facts


def _messaging_and_sockets(
    page_url: str, endpoint: str, body: str, scripts: list[tuple[str, str, str]], ctx: CheckContext
) -> Iterator[RawFinding]:
    """What a page's inline scripts (``body``) and the target's own script
    files it loads (``scripts``: where a finding of the file is filed, the
    file as served, its text) say of web messaging, and the cleartext
    WebSocket addresses they name."""
    yield from web_messaging.check(endpoint, body, scripts, ctx)
    sockets = [
        n
        for inline in web_messaging.inline_scripts(body)
        for n in websockets.named(inline, page_url, endpoint)
    ]
    for where, _served, text in scripts:
        sockets += websockets.named(text, page_url, where)
    yield from websockets.cleartext(page_url, sockets, ctx)


def _vulnerabilities(lib: jslibs.Library, feed: CveFeed | None) -> list[CveHit]:
    """Known CVEs of one library version: the built-in list, then the imported
    feed (a CVE both name is reported once), worst first."""
    names = (lib.name, *lib.aliases)
    hits = jslibs.BUILTIN_FEED.match_component(names, lib.version, lib.shown)
    if feed is not None:
        seen = {h.cve for h in hits}
        hits += [
            h for h in feed.match_component(names, lib.version, lib.shown) if h.cve not in seen
        ]
    return sorted(hits, key=lambda h: -_SEVERITY_ORDER.index(h.severity))


def check_client_scripts(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    """What the site sends every visitor to run, read the way a browser loads
    it: the page (already fetched) and the script files it names.

    - **Libraries with known vulnerabilities**, by the version in a script's
      URL (a CDN's too — nothing is requested from another host), in the
      banner of a file served by the target, or in the source map such a file
      names (a banner in the original text it carries, a version a package
      manager wrote into a path): a library bundled into the application's
      own file is found that way. Matched against the built-in list and the
      imported feed; a library whose version cannot be read is no finding.
    - **Credentials** written into the page source, a script of the target or
      a source map it serves.
    - **Source maps** a script points to, when the target serves them.

    Only files on the target's own origin are fetched: plain GETs of what the
    page itself loads, a bounded number per run.

    A finding about a file is filed under the file's path with the content
    hash in its name left out (``/assets/vendor.*.js``): the name changes
    with every build, the finding should not. The evidence names the file as
    it was served."""
    page = urlsplit(base_url)
    endpoint = page.path or "/"
    # (library, where the finding is filed) -> (what was identified, the
    # script's address)
    libraries: dict[tuple[str, str], tuple[jslibs.Library, str]] = {}
    # (kind, where the finding is filed) -> the masked values found there,
    # and the file as it was served
    credentials: dict[tuple[str, str], list[str]] = {}
    served_as: dict[str, str] = {}
    # (the map's URL, the script that names it — "" when asked for directly)
    maps: list[tuple[str, str]] = []
    in_maps: set[str] = set()  # the places (as filed) that are source maps

    def note_credential(kind: str, masked: str, path: str) -> None:
        where = _stable_path(path)
        served_as.setdefault(where, path)
        found = credentials.setdefault((kind, where), [])
        if masked not in found and len(found) < 10:
            found.append(masked)

    def is_own(parts) -> bool:
        return parts.scheme == page.scheme and _host_port(parts) == _host_port(page)

    def read_script(target: str) -> bool | None:
        """One script of the target's own: its banner, its strings, its map.
        True when it was read, False when the target does not serve it, None
        when it was not asked for (the run's allowance of files is spent)."""
        facts = _facts_of(client, target, ctx)
        if facts is None:
            return False if target in ctx.scripts else None
        path = urlsplit(target).path or "/"
        # What the file says of itself outranks what its name suggests.
        for lib in facts.libraries:
            libraries[(lib.name, _stable_path(path))] = (lib, path)
        for kind, masked in facts.credentials:
            note_credential(kind, masked, path)
        if facts.source_map:
            try:
                map_url = urljoin(target, facts.source_map)
                own_map = is_own(urlsplit(map_url))
            except ValueError:
                return True
            if own_map:
                maps.append((map_url, path))
        return True

    loaded_by = ""
    if "*" in endpoint and endpoint.lower().endswith((".js", ".mjs", ".map")):
        # A finding's place, not a file: the name of the file it stands for
        # changes with each build, and is found through the page that loads
        # it. Asked for as written, it would be "not there" — and read as gone.
        ctx.gaps.append(
            f"{endpoint} stands for a file whose name changes with each build: it is looked "
            "for on the pages that load it, not asked for by this name"
        )
        return
    if endpoint.lower().endswith(".map"):
        # A finding filed under a source map is retested by asking for the map.
        maps.append((base_url, ""))
    elif endpoint.lower().endswith((".js", ".mjs")):
        # … and one filed under a script, by reading that script.
        # Only a file that is there: the name of one that is gone says nothing
        # (and a retest of its finding must be able to come back clean).
        named = jslibs.from_url(base_url, ctx.products.libraries)
        was_read = read_script(base_url) is True
        if was_read and named is not None:
            libraries.setdefault((named.name, _stable_path(endpoint)), (named, endpoint))
        if was_read and (held := ctx.scripts.get(base_url)) is not None:
            # A finding of the script's own text is retested by reading it.
            yield from _messaging_and_sockets(
                base_url, endpoint, "", [(_stable_path(endpoint), endpoint, held.text or "")], ctx
            )
    else:
        # The page a visitor gets: a base URL that redirects to /login on
        # this site is read through its login page.
        landing = _landing(client, base_url, ctx)
        if landing is None or landing.page.status != 200:
            return
        body = landing.page.text or ""
        if not markup.looks_like_html(landing.page.headers.get("content-type", ""), body):
            return
        _body_not_whole(ctx, landing.url)
        loaded_by = endpoint
        doc = markup.parse(body)
        for kind, masked in _credentials_in(body):
            note_credential(kind, masked, endpoint)
        visited: list[str] = []
        for res in doc.resources:
            if res.tag != "script":
                continue
            target = _resource_url(landing.url, doc, res.url)
            if target is None:
                continue
            target = target.split("#", 1)[0]
            if target in visited:
                continue
            if len(visited) >= MAX_SCRIPTS_PER_PAGE:
                break
            visited.append(target)
            parts = urlsplit(target)
            own = is_own(parts)
            named = jslibs.from_url(target, ctx.products.libraries)
            # A file the target does not serve is not loaded, whatever it is
            # called; one that was not asked for is taken by its name.
            served = read_script(target) if own else None
            if named is not None and served is not False:
                # The target's own file is one finding wherever it is loaded;
                # another host's file is outside this scan, and is filed under
                # the page that loads it. The banner, when read, stands.
                where = _stable_path(parts.path or "/") if own else endpoint
                libraries.setdefault(
                    (named.name, where),
                    (named, (parts.path or "/") if own else _without_query(target)),
                )
        # Where the site keeps its things, as the page and the target's own
        # scripts name it: storage addresses, and names of the target's own
        # domain that lead nowhere (scanning/storage_names.py). Read from
        # what this run already holds; nothing is asked of another host.
        # A site's pages share their scripts: each file is read through once
        # a run, at the first page that loads it.
        read_here: list[tuple[str, str]] = []
        for address in visited:
            script = ctx.scripts.get(address)
            if script is not None and f"storage-read:{address}" not in ctx.once:
                ctx.once.add(f"storage-read:{address}")
                read_here.append((urlsplit(address).path or "/", script.text or ""))
        yield from storage_names.check(client, landing.url, endpoint, body, doc, read_here, ctx)
        # What the page's scripts say of web messaging and of WebSockets
        # (scanning/web_messaging.py, websockets.py): read from the same
        # text, nothing sent. A file is filed under its name without the
        # build's hash, and read through once a run.
        own_scripts = [
            (_stable_path(urlsplit(a).path or "/"), urlsplit(a).path or "/", held.text or "")
            for a in visited
            if (held := ctx.scripts.get(a)) is not None
        ]
        yield from _messaging_and_sockets(landing.url, endpoint, body, own_scripts, ctx)

    def known_vulnerable(
        found: dict[tuple[str, str], tuple[jslibs.Library, str]], read_from: str = ""
    ) -> Iterator[RawFinding]:
        """A finding for each library a version of which a known vulnerability
        affects. ``read_from``: the source map the libraries were read from."""
        for (_name, where), (lib, address) in sorted(found.items()):
            hits = _vulnerabilities(lib, ctx.cve_feed)
            if not hits:
                continue
            # Filed under the page that loads it (another host's file): the same
            # library from the same place on a later page is the same fact.
            if where == loaded_by and not _site_fact_is_new(
                ctx, base_url, "cdn-library", (lib.name, lib.version, address)
            ):
                continue
            top = hits[0]
            cves = [h.cve for h in hits]
            yield RawFinding(
                title=f"Known-vulnerable JavaScript library: {lib.shown} {lib.version}",
                description=(
                    f"The site loads {lib.shown} {lib.version}, which "
                    + (
                        f"{len(hits)} known vulnerabilities affect"
                        if len(hits) > 1
                        else "a known vulnerability affects"
                    )
                    + f" ({', '.join(cves[:6])}{'…' if len(cves) > 6 else ''}). "
                    + top.summary.strip()
                    + " Whether the site can be attacked through it depends on whether its own "
                    "code uses the affected part of the library: the version says the flaw is "
                    "present, not that it is reachable — a human must confirm."
                ),
                severity=top.severity,
                # A version read from a file is a match against a list of
                # CVEs, whichever way it was read: a lead until a person
                # signs it off (app/triage.py).
                confidence=Confidence.MEDIUM,
                cwe="CWE-1395",
                owasp_category="A06:2021",
                cvss_vector=top.cvss,
                endpoint=where,
                param=f"js-library:{lib.name}",
                evidence=(
                    f"<script> {address} — {lib.shown} {lib.version}, read from {lib.source}"
                    + (f" ({read_from})" if read_from else "")
                    + (f"; loaded by {loaded_by}" if loaded_by else "")
                    + "\n"
                    + "\n".join(
                        f"{h.cve} ({h.severity.value}): {h.summary[:200]}" for h in hits[:8]
                    )
                ),
                cve=", ".join(cves),
                remediation=(
                    f"Upgrade {lib.shown} to a release none of these affect"
                    + (f" ({top.fixed_in} or later for {top.cve})" if top.fixed_in else "")
                    + ", or remove it if nothing uses it any more. Load the new file with a "
                    "Subresource Integrity attribute when it comes from a CDN."
                ),
                check="client_scripts.known_vulnerable_library",
            )

    yield from known_vulnerable(libraries)

    # The maps are read before the credentials are reported: a map carries the
    # original source, and what was left in that is found the same way.
    map_findings: list[RawFinding] = []
    for map_url, script_path in maps:
        key = f"map:{map_url}"
        if key in ctx.once:
            continue
        if ctx.spent.get("maps", 0) >= MAX_SOURCE_MAP_PROBES:
            break
        ctx.once.add(key)
        ctx.spent["maps"] = ctx.spent.get("maps", 0) + 1
        # A map is larger than its script: read as far as a file is read.
        answer = _safe_get(client, map_url, max_body=MAX_SOURCE_MAP_BYTES)
        if answer is None or answer.status != 200:
            continue
        text = answer.text or ""
        if not jslibs.looks_like_source_map(text):
            continue
        path = urlsplit(map_url).path or "/"
        with_source = '"sourcesContent"' in text
        # The libraries its script was built from, with the versions the map
        # gives: one bundled into the application's own file, its banner
        # stripped, is seen this way. Filed under that script, as one read from
        # the script itself; one the script or its name already gave stands.
        owner = script_path or path
        yield from known_vulnerable(
            {
                (lib.name, _stable_path(owner)): (lib, owner)
                for lib in jslibs.from_source_map(text, ctx.products.libraries)
                if (lib.name, _stable_path(owner)) not in libraries
            },
            f"source map {path}",
        )
        for kind, masked in _credentials_in(text):
            note_credential(kind, masked, path)
            in_maps.add(_stable_path(path))
        map_findings.append(
            RawFinding(
                title=f"Source map exposed: {_stable_path(path)}",
                description=(
                    f"{script_path or 'A script of this site'} points to a source map and the "
                    "server hands it out. A source "
                    "map lists the files the script was built from"
                    + (
                        " and, here, carries their original text: the application's "
                        "client-side source code, with its comments, internal paths and "
                        "whatever was left in it."
                        if with_source
                        else ": the names and layout of the application's source files."
                    )
                    + " That is the map an attacker would otherwise have to work out from the "
                    "minified code."
                ),
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                cwe="CWE-540",
                owasp_category="A05:2021",
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                endpoint=_stable_path(path),
                param="source-map",
                evidence=(
                    f"GET {path} -> HTTP 200; a source map"
                    + (" with sourcesContent (the original source text)" if with_source else "")
                    + (f", referenced by {script_path}" if script_path else "")
                    + f"; {_body_facts(text)}"
                ),
                remediation=(
                    "Do not deploy source maps with the production build, or serve them only to "
                    "your own network. If they are uploaded to an error-reporting service, that "
                    "is enough: the browser does not need them."
                ),
                check="client_scripts.source_map",
            )
        )

    for (kind, where), found in sorted(credentials.items()):
        rule = secret_patterns.RULES.get(kind) or _SCRIPT_RULES.get(kind)
        if rule is None:
            continue
        in_page = where == loaded_by
        file = served_as.get(where, where)
        if in_page:
            place, written = "the page source", "the source of this page"
        elif where in in_maps:
            place = "a source map the site serves"
            written = f"{file}, a source map this site serves (the original source text)"
        else:
            place, written = "a script the site serves", f"{file}, a script this site serves"
        yield RawFinding(
            title=f"{rule.label[:1].upper()}{rule.label[1:]} exposed in {place}",
            description=(
                f"A {rule.label} is written into {written}"
                ". Everything sent to a browser is public: anyone can read it there, signed "
                f"in or not, and it stays in caches and archives. {rule.risk}"
            ),
            severity=rule.severity,
            confidence=rule.confidence,
            cwe="CWE-798",
            owasp_category="A07:2021",
            cvss_vector=rule.cvss,
            endpoint=where,
            param=f"secret:{kind}",
            # Masked: the evidence says where to look, it is not another copy.
            evidence="\n".join(f"{m}  (in {file})" for m in found),
            remediation=(
                "Treat the credential as published: revoke or rotate it first, then take it "
                "out of everything sent to the browser and make the calls that need it from "
                "the server. A key that is meant to be public (a maps or analytics key) "
                "should be restricted to this site and to the one API it is for."
            ),
            check="client_scripts.secret",
        )

    yield from map_findings


# ── Forwarded host: links built from a header the client sets ────────────────

_FORWARDED_URL_RE = re.compile(_MARKER_URL + r"[^\s\"'<>]{0,80}", re.IGNORECASE)


# Response headers by which a cache says the answer came out of its store.
_CACHE_HIT_HEADERS = (
    "x-cache",
    "x-cache-status",
    "cf-cache-status",
    "x-proxy-cache",
    "x-cache-lookup",
    "x-drupal-cache",
    "x-varnish-cache",
    "cdn-cache",
    "x-litespeed-cache",
    "x-nginx-cache",
    "x-fastcgi-cache",
)
_CACHE_HIT_RE = re.compile(r"(?i)\bhit\b|\bstale\b|\bupdating\b|\brevalidated\b")


def _served_from_cache(resp: ScopedResponse) -> str:
    """The header that says a response came out of a cache ("" when none
    does): an Age above zero, a cache's own HIT, Varnish naming two requests."""
    age = resp.headers.get("age", "").strip()
    if age.isdecimal() and len(age) < 12 and int(age) > 0:
        return f"Age: {age}"
    for name in _CACHE_HIT_HEADERS:
        value = resp.headers.get(name, "")[:200]
        if value and _CACHE_HIT_RE.search(value.replace("_", " ")):
            return f"{name}: {value[:60]}"
    hits = resp.headers.get("x-cache-hits", "").strip()
    if hits and any(h.strip().isdecimal() and int(h.strip()[:9]) > 0 for h in hits.split(",")):
        return f"x-cache-hits: {hits[:60]}"
    if len(resp.headers.get("x-varnish", "").split()) >= 2:
        return f"x-varnish: {resp.headers['x-varnish'][:60]}"
    return ""


def check_host_header(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    """Does the application build its own addresses from a forwarded-host
    header that any client can send?

    One GET carrying the headers a reverse proxy would set, with a host of
    ours in them. If that host comes back in the redirect or in the page's
    links, the application trusts the header. The request goes to an address
    of its own (a random query parameter), so a cache in front keeps the
    answer under a key no visitor asks for — and it is sent only after a
    plain request to that address has shown that no cache answers for it."""
    parts = urlsplit(base_url)

    def fresh() -> tuple[str, str]:
        """The page's address with a query parameter nobody has asked for."""
        buster = f"rs-cb={secrets.token_hex(6)}"
        query = "&".join(x for x in (parts.query, buster) if x)
        return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", query, "")), buster

    sent = {
        "X-Forwarded-Host": _REDIRECT_MARKER,
        "X-Host": _REDIRECT_MARKER,
        "X-Forwarded-Server": _REDIRECT_MARKER,
        "Forwarded": f"host={_REDIRECT_MARKER}",
    }
    # First the same address with nothing added: is the answer one a cache
    # kept? An address nobody has asked for can only come out of a cache that
    # leaves the query out of its key — and such a cache would keep the answer
    # to the probe under the page's own key, for every visitor after us.
    plain = _safe_get(client, fresh()[0])
    if plain is None:
        return
    cached = _served_from_cache(plain)
    if cached:
        ctx.gaps.append(
            f"{parts.path or '/'} is served from a cache that does not tell addresses apart "
            f"by their query ({cached}): the forwarded-host probe was not sent, so that its "
            "answer could not be stored and handed to other visitors"
        )
        return
    # (An address of its own again: the plain answer may now be in a cache.)
    url, buster = fresh()
    resp = _safe_get(client, url, sent)
    if resp is None:
        return
    location = resp.headers.get("location", "")
    if _leaves_for_marker(location):
        seen = f"Location: {location[:200]}"
        where = "the redirect it answers with"
    else:
        m = _FORWARDED_URL_RE.search(resp.text or "")
        if m is None:
            return
        start = max(0, m.start() - 60)
        seen = (resp.text or "")[start : m.end()].strip()
        where = "the addresses in the page it returns"
    yield RawFinding(
        title="Forwarded host header is trusted (links are built from X-Forwarded-Host)",
        description=(
            "The application takes its own host name from a forwarded-host header and uses it "
            f"in {where}. Any client can send that header. Where a cache sits in front, one "
            "such request can make the cache hand every later visitor a page whose links, "
            "scripts or redirect point at another host (web cache poisoning); where the "
            "application mails links built the same way — a password reset, an invitation — "
            "the link in the mail leads to the attacker's host and brings the token with it. "
            "A human must confirm which of these applies: whether the proxy in front "
            "overwrites the header for real visitors, and what else is built from it."
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        cwe="CWE-644",
        owasp_category="A05:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        endpoint=urlsplit(base_url).path or "/",
        param="x-forwarded-host",
        evidence=(
            f"GET {parts.path or '/'}?{buster} with X-Forwarded-Host, X-Host, "
            f"X-Forwarded-Server and Forwarded naming {_REDIRECT_MARKER} -> "
            f"HTTP {resp.status}; {seen}"
        ),
        check="host_header.forwarded_host_trusted",
    )


def _address_order(host: str) -> tuple:
    try:
        return (0, int(netscan.ipaddress.ip_address(host)))
    except ValueError:
        return (1, host)


def _refused_note(seen: netscan.Sweep) -> str:
    return (
        f"{seen.refused} connection attempt(s) were refused by the egress policy "
        f"({seen.why_refused[:160]})"
    )


def check_host_discovery(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    """Which addresses of a network range have a host behind them: each is
    asked on a few TCP ports most hosts answer one way or the other, and is
    there if any of them is accepted or actively refused. Where the plan
    says so, each is also sent an ICMP echo and one query on a few UDP ports:
    an echo reply, a UDP answer or the host's own "port unreachable" shows a
    host as well."""
    if not ctx.network:
        return  # a target with an address of its own: there is nothing to find
    network = netscan.parse_network(ctx.network)
    hosts = netscan.range_hosts(network)
    rate_key = f"net:{ctx.network}"
    seen = netscan.Sweep(open={}, answered=set())
    echoed: set[str] = set()
    by_udp = netprobe.UdpSweep(found={}, answered=set(), silent={})
    ways = ["a TCP connection on ports " + ", ".join(map(str, netscan.DISCOVERY_PORTS))]
    halt: ScanHalted | None = None
    try:
        netscan.sweep(client, hosts, netscan.DISCOVERY_PORTS, rate_key=rate_key, into=seen)
        if ctx.icmp_discovery:
            answers, why_not = client.icmp_sweep(hosts, rate_key=rate_key)
            if why_not:
                ctx.limits.append(
                    "ICMP echo was not used to find hosts: this process may not open an "
                    f"ICMP socket ({why_not[:80]}). ARP is not used at all"
                )
            else:
                echoed = {h for h, state in answers.items() if state == ICMP_ANSWERED}
                ways.append("an ICMP echo")
        udp_asked = tuple(p for p in netprobe.UDP_DISCOVERY_PORTS if p in ctx.udp_ports)
        if udp_asked:
            netprobe.udp_sweep(client, hosts, udp_asked, rate_key, into=by_udp)
            ways.append("a UDP query on ports " + ", ".join(map(str, udp_asked)))
    except ScanHalted as e:
        halt = e  # what was found so far is still filed, then the halt goes on
    live = sorted(seen.answered | echoed | by_udp.answered, key=_address_order)
    ctx.discovered["live"] = live
    if seen.refused or by_udp.refused:
        seen.refused += by_udp.refused
        seen.why_refused = seen.why_refused or by_udp.why_refused
        ctx.gaps.append(_refused_note(seen))
    if not live:
        if halt is not None:
            raise halt
        return
    lines = []
    for host in live:
        accepted = sorted(p.port for p in seen.open.get(host, []))
        how = [f"accepts {', '.join(map(str, accepted))}"] if accepted else []
        if not accepted and host in seen.answered:
            how.append("refuses, and so is there")
        if host in echoed:
            how.append("answers an ICMP echo")
        if host in by_udp.answered:
            how.append("answers on UDP")
        lines.append(f"{host}  " + "; ".join(how))
    yield RawFinding(
        title=f"{len(live)} host(s) answer in {ctx.network}",
        description=(
            f"Each of the {len(hosts)} address(es) of {ctx.network} was asked by "
            f"{', by '.join(ways)}. These answered at least one of them — by accepting, "
            "by refusing, or by replying. A host that drops every one of these is not "
            "on this list, so the list is a lower bound."
        ),
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        cwe="CWE-200",
        owasp_category="A05:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
        endpoint=ctx.network,
        param="hosts",
        evidence="\n".join(lines[:400])
        + (f"\n… and {len(lines) - 400} more" if len(lines) > 400 else ""),
        remediation=(
            "Compare the list with the inventory of this network: a host nobody "
            "knows of is the first thing to look into."
        ),
        check="host_discovery.hosts_answer",
    )
    if halt is not None:
        raise halt


def _service_cves(ctx: CheckContext) -> Callable[[str], list[CveHit]]:
    """The versions known by heart, then the imported feed — as for a web
    server's banner."""

    def match(software: str) -> list[CveHit]:
        hits = _BUILTIN_FEED.match(software)
        if ctx.cve_matcher is not None:
            hits = hits + ctx.cve_matcher(software)
        return hits

    return match


def check_network_services(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    """Which of the plan's ports answer — on the target's host or, for a
    network range, on each host discovery found — and what answers there
    (app/scanning/netscan.py has the order): a TCP connection to each listed
    port, opened, listened to and closed; then, as far as the plan says, a
    greeting to each open port that did not name itself, one query to each
    listed UDP port, and — in a scan that holds both keys of the destructive
    authorization — the built-in default credentials at the services found.
    A service that announces itself as SSH gets one more connection, on
    which the algorithm lists it sends unasked are read
    (app/scanning/ssh_algorithms.py); the scanner's SSH identification line
    is sent on it only where the installation is set to
    (``RS_SCAN_SSH_IDENTIFICATION``)."""
    if not ctx.ports:
        ctx.gaps.append("the plan lists no ports to ask")
        return
    if ctx.network:
        if "live" not in ctx.discovered:
            ctx.gaps.append("host discovery did not run, so no host was asked")
            return
        hosts, rate_key = list(ctx.discovered["live"]), f"net:{ctx.network}"
    else:
        host = urlsplit(base_url).hostname or ""
        hosts, rate_key = [host], host
    if not hosts:
        return
    seen = netscan.Sweep(open={}, answered=set())
    by_udp = netprobe.UdpSweep(found={}, answered=set(), silent={})
    tried: list[RawFinding] = []
    halt: ScanHalted | None = None
    try:
        netscan.sweep(client, hosts, ctx.ports, rate_key=rate_key, into=seen)
        if ctx.service_probes:
            ctx.limits.extend(netscan.ask(client, seen, ctx.ports, rate_key))
        # Not a finding: the algorithm lists of each SSH service found, for
        # the report's cryptographic inventory.
        ssh_algorithms.list_offers(client, seen.open, ctx.ports, rate_key, ctx.crypto)
        if ctx.udp_ports:
            netprobe.udp_sweep(client, hosts, ctx.udp_ports, rate_key, into=by_udp)
        if ctx.network_logins:
            _network_logins(client, ctx, hosts, seen, rate_key, tried)
    except ScanHalted as e:
        # A run that is cut short keeps what it found: the ports seen open by
        # then are filed (as "of the ports asked", which was fewer), and the
        # halt goes on from here.
        halt = e
    if seen.refused or by_udp.refused:
        seen.refused += by_udp.refused
        seen.why_refused = seen.why_refused or by_udp.why_refused
        ctx.gaps.append(_refused_note(seen))
    matcher = _service_cves(ctx)
    for host in sorted({*seen.open, *by_udp.found}, key=_address_order):
        yield from netscan.findings_for(host, seen.open.get(host, []), len(ctx.ports), matcher)
        yield from netscan.udp_findings_for(
            host, by_udp.found.get(host, []), len(ctx.udp_ports), matcher
        )
    yield from tried
    if halt is not None:
        raise halt


def _network_logins(
    client: ScopedHttpClient,
    ctx: CheckContext,
    hosts: list[str],
    seen: netscan.Sweep,
    rate_key: str,
    into: list[RawFinding],
) -> None:
    """The built-in default credentials at the services a sweep found
    (app/scanning/netcreds.py), where the scan may send them: findings are
    added to ``into`` as they are made, so a halt keeps what was found."""
    if not impact.may_write(client):
        ctx.limits.append(
            "default credentials were not tried at the network services: that takes both "
            "keys of the destructive authorization, and this scan does not hold them"
        )
        return
    tally = netcreds.Tally()
    leave_alone = frozenset(
        str(name).lower() for name in getattr(client, "account_names", lambda: set())()
    )
    udp_listed = frozenset(ctx.udp_ports)
    for host in hosts:
        services = netcreds.candidates(
            [(p.port, p.service) for p in sorted(seen.open.get(host, []), key=lambda p: p.port)],
            ctx.udp_ports,
        )
        for port, name, service in services:
            if tally.services >= netcreds.MAX_SERVICES_PER_RUN:
                tally.note(
                    f"default credentials were tried at {netcreds.MAX_SERVICES_PER_RUN} "
                    "services, the most one run tries; the rest were not tried"
                )
                break
            tally.services += 1
            into.extend(
                netcreds.try_service(
                    client,
                    host,
                    port,
                    name,
                    service,
                    ports=udp_listed if service == "snmp" else frozenset(ctx.ports),
                    rate_key=rate_key,
                    tally=tally,
                    leave_alone=leave_alone,
                )
            )
    ctx.limits.extend(tally.notes)
    ctx.limits.append(netcreds.NOT_TRIED)
    if tally.refused:
        ctx.gaps.append(f"{tally.refused} sign-in(s) at network services were not sent")


def check_input_validation(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    """The approved input tests of the plan (app/scanning/input_tests.py).

    Where the run's callback listener is there to hear it, a field that asks
    for an address is handed one of its in the form's valid submission, and
    a call that came back is a finding of this check: the server fetched
    what a visitor typed."""
    oob = ctx.oob
    callback: input_tests.Callback | None = None
    if oob is not None and oob.listening():

        def give(endpoint: str, name: str) -> str:
            return oob.plant(
                endpoint, name, f"the form's field {name}={{url}}", owner=_INPUT_TESTS_OWN
            ).url

        callback = input_tests.Callback(give)
    yield from input_tests.check_input_validation(
        client,
        base_url,
        ctx.input_tests,
        ctx.wordlists.error_signatures,
        ctx.input_results,
        ctx.input_asked,
        ctx.gaps,
        ctx.input_put_back,
        # The run's browser, where it has one, for forms a script sends.
        ctx.browser[0] if ctx.browser else None,
        callback,
        ctx.input_led,
    )
    if oob is None or callback is None or not callback.handed:
        return
    ctx.target_ips.update(callback.ips)
    if oob.unanswered_of(_INPUT_TESTS_OWN):
        oob.wait()
    for planted, hits in oob.heard(_INPUT_TESTS_OWN, settled=True, target_ips=ctx.target_ips):
        rf = active_probes._oob_finding(
            planted, hits, ctx.target_ips, stage=TestClass.INPUT_VALIDATION.value
        )
        rf.test_class = TestClass.INPUT_VALIDATION.value
        yield rf


# Whose the callback addresses the input tests hand out are (app/oast/session.py).
_INPUT_TESTS_OWN = "input tests"


def check_access_matrix(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    """What one account, and nobody, reaches of what another account is shown
    (app/scanning/access_matrix.py). Without an account that carries a
    session there is nothing to compare, and nothing is sent."""
    yield from access_matrix.check(
        client,
        base_url,
        list(ctx.accounts),
        max_pages=ctx.account_pages,
        max_depth=ctx.account_depth,
        cache=ctx.pages,
        asked=ctx.matrix_asked,
        gaps=ctx.gaps,
        # What its crawls find of logout links serves the session checks,
        # which run after it.
        logout_links=ctx.logout_links,
        limits=ctx.limits,
    )
    if ctx.design_rules:
        # What the application's design says of who may reach what, asked
        # exactly: as the account a rule names, and as the others. Before
        # the question below, which guesses whose an object is: where both
        # find the same thing, the finding that quotes the rule is the one
        # that is kept.
        from app.scanning import design_checks

        yield from design_checks.check(
            client,
            base_url,
            ctx.design_rules,
            list(ctx.accounts),
            ctx.functions,
            verdicts=ctx.rule_verdicts,
            limits=ctx.limits,
        )
    if ctx.functions:
        # …and the same question of an API: an object under an approved
        # function, asked for as another account. GET only, as above.
        from app.scanning import api_objects

        yield from api_objects.check_reads(
            client, base_url, ctx.functions, list(ctx.accounts), limits=ctx.limits
        )
        # …and what the objects show beside what their writes offer: noted,
        # names only, for a later plan to list (scanning/api_properties.py).
        from app.scanning import api_properties

        ctx.unoffered.extend(
            api_properties.note(client, base_url, ctx.functions, list(ctx.accounts))
        )


def check_session_management(
    client: ScopedHttpClient, base_url: str, ctx: CheckContext
) -> Iterator[RawFinding]:
    """How the target renews and ends a session, and what its tokens say of
    themselves (app/scanning/session_checks.py)."""
    yield from session_checks.check(
        client,
        base_url,
        list(ctx.accounts),
        logout_links=list(ctx.logout_links),
        gaps=ctx.gaps,
        limits=ctx.limits,
        ran=ctx.ran_parts.setdefault(TestClass.SESSION_MANAGEMENT.value, set()),
        crypto=ctx.crypto,
    )


# The checks every rule of which is rated Medium or below, and whose requests
# feed no other check. A Quick scan keeps High and Critical findings only, so
# these could add nothing to it: it does not run them (planner.build_plan),
# and says so in its plan. Each is a check whose severities are written out
# in its own code; one that takes a severity from a rule, a feed or a
# variable is not here, whatever it usually reports, nor is one that others
# read from (the page content, the files a site publishes, the error page,
# a served API description). tests/test_quick_floor.py holds this list to
# the code.
NEVER_ABOVE_MEDIUM = frozenset(
    {
        TestClass.HTTP_METHODS,
        TestClass.HOST_HEADER,
        TestClass.TRANSPORT_SECURITY,
        TestClass.OPEN_REDIRECT,
        TestClass.DIRECTORY_LISTING,
    }
)

CHECKS = {
    TestClass.HOST_DISCOVERY: check_host_discovery,
    TestClass.NETWORK_SERVICES: check_network_services,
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
    TestClass.CLIENT_SCRIPTS: check_client_scripts,
    TestClass.HOST_HEADER: check_host_header,
    TestClass.INJECTION_PROBES: active_probes.check_injection_probes,
    TestClass.OUT_OF_BAND: active_probes.check_out_of_band,
    TestClass.GRAPHQL: graphql_check.check_graphql,
    TestClass.INPUT_VALIDATION: check_input_validation,
    TestClass.ACCESS_MATRIX: check_access_matrix,
    TestClass.SESSION_MANAGEMENT: check_session_management,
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
