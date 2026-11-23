"""Deterministic scan planner.

Turns a (profile, intensity) choice into a concrete plan a human can review
before anything runs. No AI: the plan is a pure function of the inputs.

  - profile  -> what to report: Quick = High/Critical only, Full = everything,
                Focus = scoped to approved spec functions (Phase 4).
  - intensity -> how hard to probe: Passive (header reads), Active (adds error
                and reflection probes), Thorough (adds directory enumeration).
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from app import target_auth
from app.enums import (
    ACCOUNT_TEST_CLASSES,
    BASELINE_TEST_CLASSES,
    DestructiveClass,
    ScanIntensity,
    ScanProfile,
    Severity,
    TargetAuthKind,
    TargetType,
    TestClass,
)
from app.models import Target
from app.scanning import (
    access_matrix,
    active_probes,
    api_attacks,
    api_objects,
    api_properties,
    api_registration,
    attacks,
    dom_xss,
    flows,
    focus,
    graphql_check,
    input_tests,
    netscan,
    session_checks,
    target_settings,
    xss_confirm,
    zap,
    zap_rules,
)
from app.scanning import crawl as crawling
from app.scanning import destructive as destructive_checks
from app.scanning import graphql_mutations as graphql_mutation_tests
from app.scanning import render as rendering
from app.scanning import settings as scan_settings
from app.scanning.auth import MAX_LOGIN_REDIRECTS
from app.scanning.checks import (
    CORS_LOOKALIKE_REQUESTS,
    GRAPHQL_PATHS,
    MAX_PAGE_ATTEMPTS,
    MAX_PAGE_PARAMS,
    MAX_REDIRECT_BYPASS_PARAMS,
    MAX_REDIRECT_HOPS,
    MAX_ROBOTS_DIRS,
    MAX_SCRIPT_FETCHES,
    MAX_SENSITIVE_CATCH_ALLS,
    MAX_SOURCE_MAP_PROBES,
    WELL_KNOWN_REQUESTS,
)
from app.scanning.settings import ScanSettings, format_duration
from app.scanning.tls_check import MAX_PROBES as TLS_MAX_PROBES
from app.scanning.transport import (
    MAX_LOGIN_PAGE_LOOKUPS,
    MAX_NEEDLESS_RELOGINS,
    MAX_RELOGINS,
)
from app.scanning.wordlists import DEFAULTS as DEFAULT_WORDLISTS
from app.scanning.wordlists import Wordlists

# intensity -> which baseline checks run
# Passive = reads of the base URL's response only, nothing crafted.
_PASSIVE_CHECKS = [
    TestClass.SECURITY_HEADERS,
    TestClass.BANNER_DISCLOSURE,
    TestClass.INSECURE_COOKIES,
    TestClass.CORS_MISCONFIG,
    TestClass.TRANSPORT_SECURITY,
    # Handshakes only: reads the certificate and which protocol versions answer.
    TestClass.TLS_CERTIFICATE,
    # The two files a site publishes for crawlers and researchers.
    TestClass.WELL_KNOWN_FILES,
    # Reads the page already fetched: sends nothing of its own.
    TestClass.PAGE_CONTENT,
    # The script files the page itself loads, from the target only: what a
    # browser fetches on its first visit, nothing crafted.
    TestClass.CLIENT_SCRIPTS,
]
# Active = passive plus benign probes that send crafted parameters/paths.
_ACTIVE_CHECKS = [
    *_PASSIVE_CHECKS,
    TestClass.VERBOSE_ERRORS,
    TestClass.INPUT_REFLECTION,
    TestClass.OPEN_REDIRECT,
    TestClass.HTTP_METHODS,
    TestClass.API_EXPOSURE,
    # One GET with forwarded-host headers naming a host of ours.
    TestClass.HOST_HEADER,
    # The parameters a page is known to take: arithmetic in template syntax,
    # a line break, a path to a world-readable file.
    TestClass.INJECTION_PROBES,
    # An address of the callback listener handed to the target. Planned only
    # while a callback address is configured.
    TestClass.OUT_OF_BAND,
    # The fields of a GraphQL endpoint's query type, each with a quote in a
    # string argument. Queries only, by GET.
    TestClass.GRAPHQL,
    # What one account of the target, and nobody, reaches of what another is
    # shown; and how a session is renewed and ended. GET, and the logins of
    # the accounts. Planned only for a target the scan signs in to.
    TestClass.ACCESS_MATRIX,
    TestClass.SESSION_MANAGEMENT,
]
# Thorough = active plus wider enumeration (directories, sensitive files).
_THOROUGH_CHECKS = [
    *_ACTIVE_CHECKS,
    TestClass.DIRECTORY_LISTING,
    TestClass.SENSITIVE_FILES,
]

_INTENSITY_CHECKS: dict[ScanIntensity, list[TestClass]] = {
    ScanIntensity.PASSIVE: _PASSIVE_CHECKS,
    ScanIntensity.ACTIVE: _ACTIVE_CHECKS,
    ScanIntensity.THOROUGH: _THOROUGH_CHECKS,
    ScanIntensity.SAFE: _ACTIVE_CHECKS,  # back-compat alias for ACTIVE
}

# profile -> only findings at or above this severity are kept
_PROFILE_FLOOR: dict[ScanProfile, Severity] = {
    ScanProfile.QUICK: Severity.HIGH,
    ScanProfile.FULL: Severity.INFO,
    ScanProfile.FOCUS: Severity.INFO,
}

# The header-reading checks all look at one shared GET of the page.
_PAGE_CHECKS = frozenset(
    {
        TestClass.SECURITY_HEADERS,
        TestClass.BANNER_DISCLOSURE,
        TestClass.INSECURE_COOKIES,
        TestClass.PAGE_CONTENT,
        TestClass.CLIENT_SCRIPTS,
    }
)
# Those of them that judge the page a visitor ends up on, and so follow the
# page's own redirects (once per run between them).
_LANDING_CHECKS = frozenset(
    {
        TestClass.SECURITY_HEADERS,
        TestClass.INSECURE_COOKIES,
        TestClass.PAGE_CONTENT,
        TestClass.CLIENT_SCRIPTS,
    }
)
# The checks that read the page as it is without a probe, to see what a probe
# changed (an error, a database message, a redirect) or what the page itself
# already says (its parameter names, the words of an error message).
_PLAIN_PAGE_CHECKS = frozenset(
    {TestClass.INPUT_REFLECTION, TestClass.OPEN_REDIRECT, TestClass.VERBOSE_ERRORS}
)
# The checks that probe a page's parameters, and read the page for their names.
_PARAM_CHECKS = frozenset(
    {
        TestClass.INPUT_REFLECTION,
        TestClass.OPEN_REDIRECT,
        TestClass.INJECTION_PROBES,
        TestClass.OUT_OF_BAND,
    }
)


def login_requests(target: Target) -> int:
    """An upper bound on the requests one login takes (0 for a target whose
    session is never asked about): for a form login the login page read for
    its hidden fields, the credentials sent and the logged-in check; for a
    pasted header, cookie or key the logged-in check alone, when one is set —
    each with the redirects it may be answered with. Read from the target's
    stored login settings; the secret is not needed for it."""
    kind = getattr(target, "auth_kind", TargetAuthKind.NONE)
    config = getattr(target, "auth_config", None) or {}
    if kind in (None, TargetAuthKind.NONE):
        return 0
    if kind == TargetAuthKind.BROWSER:
        # What the browser may ask for while it signs in (render_page.cjs,
        # ``login``), and the logged-in check the scan's client then makes.
        return rendering.MAX_REQUESTS_PER_PAGE * 4 + MAX_LOGIN_REDIRECTS + 1
    if kind != TargetAuthKind.FORM:
        # Nothing is sent to log in; only a session with a check is watched.
        checked = (config.get("logged_in_url") or "").strip()
        return MAX_LOGIN_REDIRECTS + 1 if checked else 0
    legs = 1  # the credentials
    if config.get("prefetch_login", True) and (config.get("login_format") or "form") != "json":
        legs += 1  # the login page, read first
    if (config.get("logged_in_url") or "").strip():
        legs += 1  # the logged-in check
    # A password on a page of its own, and a one-time code on one.
    legs += bool(config.get("two_page_login"))
    legs += bool(config.get("totp_field")) and (config.get("totp_step") or "next") == "next"
    return legs * (MAX_LOGIN_REDIRECTS + 1)


def estimate_requests(
    checks: list[TestClass],
    wordlists: Wordlists,
    urls: int,
    crawl_pages: int = 0,
    login: int = 0,
    render: bool = False,
) -> int:
    """An upper bound on the requests the built-in checks send.

    ``urls`` is how many URLs the per-page checks visit (the base URL plus each
    Focus-scoped endpoint). Host-wide checks run once whatever that number is.
    The parameter probes stop at their first hit, so real traffic is often lower.

    ``crawl_pages`` is the page cap of an opted-in crawl (0 = no crawl). The
    crawl fetches at most that many pages plus its seed files; each page then
    gets the per-page checks, and the parameter names found on it (a bounded
    number) join its reflection and redirect probes.

    ``login`` is what one form login may take (:func:`login_requests`; 0 for
    a scan that does not log in through a form). The scan logs in once before
    it starts, and again each time the target answers as logged out — up to
    MAX_RELOGINS times, each followed by the request that was answered so.

    ``render`` says the crawl's pages are opened in a browser too: each may
    then make a bounded number of requests of its own."""
    present = set(checks)
    per_url = 0
    if present & _PAGE_CHECKS:
        per_url += MAX_PAGE_ATTEMPTS  # one shared GET, asked again once if unanswered
    if present & _LANDING_CHECKS:
        per_url += MAX_REDIRECT_HOPS  # a page that redirects is followed, on its site
    if TestClass.CORS_MISCONFIG in present:
        per_url += 2  # a foreign Origin, then a null one
    if TestClass.HTTP_METHODS in present:
        per_url += 1  # one OPTIONS
    if TestClass.INPUT_REFLECTION in present:
        # Each listed name and each the page itself shows, and one request
        # with a made-up name when a probe is answered with an error.
        per_url += len(wordlists.reflection_params) + MAX_PAGE_PARAMS + 1
    if TestClass.OPEN_REDIRECT in present:
        per_url += len(wordlists.redirect_params) + MAX_PAGE_PARAMS
        # A parameter that steers a redirect is asked again, in two more forms.
        per_url += 2 * MAX_REDIRECT_BYPASS_PARAMS
    if TestClass.INJECTION_PROBES in present:
        # Each parameter the page is known to take (a bounded number): the
        # template value, the line break, and two paths where it names a file.
        per_url += active_probes.MAX_INJECTION_PARAMS * active_probes.INJECTION_REQUESTS_PER_PARAM
    if TestClass.OUT_OF_BAND in present:
        per_url += active_probes.MAX_OOB_PARAMS  # each parameter that names an address
    if present & _PARAM_CHECKS and not (present & _PAGE_CHECKS):
        # The page without the probe, to see what the parameter changed (an
        # error, a database message, a redirect). Shared between the two.
        per_url += MAX_PAGE_ATTEMPTS
    host = 0
    if TestClass.CORS_MISCONFIG in present:
        host += CORS_LOOKALIKE_REQUESTS  # look-alike origins: once per run
    if TestClass.CLIENT_SCRIPTS in present:
        # The target's own script files and their source maps: a number per
        # run, however many pages name them.
        host += MAX_SCRIPT_FETCHES + MAX_SOURCE_MAP_PROBES
    if TestClass.HOST_HEADER in present:
        host += 2  # a plain request (is the page cached?), then the probe
    if TestClass.OUT_OF_BAND in present:
        host += active_probes.OOB_HOST_REQUESTS  # the request headers, once per run
    if TestClass.GRAPHQL in present:
        # The usual paths, the schema, and a bounded number of query fields.
        host += graphql_check.request_bound(len(GRAPHQL_PATHS))
    if TestClass.VERBOSE_ERRORS in present:
        host += 2  # the probe, and a made-up path when the probe was answered 200
        if not present & (_PAGE_CHECKS | _PLAIN_PAGE_CHECKS - {TestClass.VERBOSE_ERRORS}):
            host += MAX_PAGE_ATTEMPTS  # the site's own page, to compare with
    if TestClass.TRANSPORT_SECURITY in present:
        # The same host over the other scheme, and where that sends the
        # visitor when it is still cleartext (host -> www.host).
        host += 2
    if TestClass.TLS_CERTIFICATE in present:
        host += TLS_MAX_PROBES  # handshakes: the certificate, then each legacy version
    if TestClass.WELL_KNOWN_FILES in present:
        host += WELL_KNOWN_REQUESTS  # security.txt in its two places, robots.txt
    if TestClass.API_EXPOSURE in present:
        # each documentation path, one catch-all probe, each GraphQL endpoint
        host += len(wordlists.api_docs) + 1 + len(GRAPHQL_PATHS)
    if TestClass.DIRECTORY_LISTING in present:
        # Its own list, robots.txt, and the folders that file keeps robots out of.
        host += len(wordlists.dirs) + 1 + MAX_ROBOTS_DIRS
    if TestClass.SENSITIVE_FILES in present:
        # Each path, and a made-up name of the same shape for those that
        # answered with what looks like the file (a bounded number).
        host += len(wordlists.sensitive_files) + min(
            len(wordlists.sensitive_files), MAX_SENSITIVE_CATCH_ALLS
        )
    total = per_url * max(urls, 1) + host
    if crawl_pages > 0:
        total += crawl_pages + crawling.SEED_REQUESTS  # the crawl's own fetches
        if render:
            total += crawl_pages * rendering.MAX_REQUESTS_PER_PAGE  # what each page asks for
            if TestClass.INPUT_REFLECTION in present:
                # The browser is asked whether a reflection it finds runs, and
                # whether a page's own script writes a parameter as markup.
                total += xss_confirm.request_bound() + dom_xss.request_bound()
        total += per_url * crawl_pages  # the per-page checks on what it found
        probes = (TestClass.INPUT_REFLECTION in present) + (TestClass.OPEN_REDIRECT in present)
        total += probes * crawling.MAX_PARAMS_PER_PAGE * crawl_pages  # discovered parameters
    if login > 0:
        # The login before the first probe; then each login again and the
        # request that is repeated after it — for a session that was lost, and
        # for a path that turns out to answer a fresh session the same way;
        # and the pages a redirect leads to, read once each to see whether
        # they are the login.
        total += login + (MAX_RELOGINS + MAX_NEEDLESS_RELOGINS) * (login + 1)
        total += MAX_LOGIN_PAGE_LOOKUPS
    return total


# ZAP's spider sends what the site's links lead it to: its real request count
# can't be known ahead of time. A nominal figure keeps the reviewer's estimate
# above a baseline scan's. (Nuclei's part of the estimate is the most it can
# send — its rate times its time limit — which is what a full library needs.)
_ZAP_NOMINAL_REQUESTS = 200


@dataclass
class ScanPlan:
    test_classes: list[TestClass]
    severity_floor: Severity
    scope_hosts: list[str]
    estimated_requests: int
    rate_per_second: float
    # Focus profile: list of {function_id, path, method, name}; empty otherwise.
    scoped_endpoints: list[dict] = field(default_factory=list)
    # Destructive classes, only populated when a destructive scan is authorized.
    destructive_classes: list[DestructiveClass] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    # Engine settings frozen at plan time, so the run matches what was approved.
    timeout_seconds: float = scan_settings.DEFAULTS.request_timeout_seconds
    max_requests: int = scan_settings.DEFAULTS.max_requests_per_scan
    user_agent: str = scan_settings.DEFAULTS.user_agent
    nuclei_rate_limit: int = scan_settings.DEFAULTS.nuclei_rate_limit
    nuclei_timeout_seconds: int = scan_settings.DEFAULTS.nuclei_timeout_seconds
    zap_timeout_seconds: int = scan_settings.DEFAULTS.zap_timeout_seconds
    # ZAP's active scan: whether this plan runs it, and — frozen with the
    # plan — the rules it runs and whether the persistent-XSS ones are among
    # them (app/scanning/zap_rules.py).
    zap_active: bool = False
    zap_active_stored_xss: bool = False
    zap_active_rules: list[int] = field(default_factory=list)
    # Checks the intensity would run but Scan configuration has switched off.
    skipped_checks: list[TestClass] = field(default_factory=list)
    # True when the approval policy requires someone other than the requester.
    second_approver_required: bool = False
    # An opted-in crawl, and the caps it runs with (frozen like the other settings).
    crawl: bool = False
    crawl_max_pages: int = scan_settings.DEFAULTS.crawl_max_pages
    crawl_max_depth: int = scan_settings.DEFAULTS.crawl_max_depth
    # The crawl's pages are rendered in a browser as well.
    crawl_render: bool = False
    # A port scan: the TCP ports it asks, frozen here; and, for a target that
    # is a network range, the range whose hosts are found first.
    ports: list[int] = field(default_factory=list)
    network: str = ""
    # Approved input tests (app/scanning/input_tests.py): the forms, and the
    # tests each of their fields is sent; those the plan cannot run, and why.
    input_tests: dict = field(default_factory=dict)
    # Pages an earlier round of a pentest was served, which the destructive
    # classes of this plan are given beside the base address: ``{"url",
    # "path", "params"}`` each. Empty for a plan that crawls (it finds its
    # own) and for one that attacks nothing.
    pages: list[dict] = field(default_factory=list)
    # The accounts the checks that ask as an account will ask as, beside
    # nobody: ``{"label", "rank"}`` each, the scan's own first.
    accounts: list[dict] = field(default_factory=list)
    # Properties the objects of approved functions show and their writes'
    # specifications do not offer, which this plan sends changed
    # (app/scanning/api_properties.py): ``{"function", "properties"}`` each.
    # What an earlier run noted; nothing that is not listed here is sent.
    unoffered_properties: list[dict] = field(default_factory=list)
    # The one flow this plan walks or tests (app/flows.py): for a test, every
    # request of every test, and the print of what it was made for.
    flow: dict = field(default_factory=dict)
    # The approved functions handed to the checks that ask as an account, in
    # a plan that is scoped to none (a round of a pentest): their objects are
    # asked for as its pages are. Nothing else of the plan is about them.
    account_functions: list[dict] = field(default_factory=list)
    # The GraphQL mutations this plan sends, each by name with the test and
    # the arguments it is sent for, and the pages read again for what one of
    # them stored (app/scanning/graphql_mutations.py): ``{"mutations",
    # "pages"}``. What an earlier run noted; nothing that is not listed here
    # is sent.
    graphql_mutations: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "test_classes": [t.value for t in self.test_classes],
            "severity_floor": self.severity_floor.value,
            "scope_hosts": self.scope_hosts,
            "estimated_requests": self.estimated_requests,
            "rate_per_second": self.rate_per_second,
            "scoped_endpoints": self.scoped_endpoints,
            "destructive_classes": [d.value for d in self.destructive_classes],
            "notes": self.notes,
            "timeout_seconds": self.timeout_seconds,
            "max_requests": self.max_requests,
            "user_agent": self.user_agent,
            "nuclei_rate_limit": self.nuclei_rate_limit,
            "nuclei_timeout_seconds": self.nuclei_timeout_seconds,
            "zap_timeout_seconds": self.zap_timeout_seconds,
            # Only where it is so: a plan without it reads as it always has.
            **(
                {
                    "zap_active": True,
                    "zap_active_stored_xss": self.zap_active_stored_xss,
                    "zap_active_rules": self.zap_active_rules,
                }
                if self.zap_active
                else {}
            ),
            "skipped_checks": [t.value for t in self.skipped_checks],
            "second_approver_required": self.second_approver_required,
            "crawl": self.crawl,
            "crawl_max_pages": self.crawl_max_pages,
            "crawl_max_depth": self.crawl_max_depth,
            # Only where it is so: a plan without it reads as it always has.
            **({"crawl_render": True} if self.crawl_render else {}),
            # Only where there is one: a plan without a port scan reads as it
            # always has.
            **({"ports": self.ports} if self.ports else {}),
            **({"network": self.network} if self.network else {}),
            **({"input_tests": self.input_tests} if self.input_tests else {}),
            **({"pages": self.pages} if self.pages else {}),
            **({"accounts": self.accounts} if self.accounts else {}),
            **(
                {"unoffered_properties": self.unoffered_properties}
                if self.unoffered_properties
                else {}
            ),
            **({"flow": self.flow} if self.flow else {}),
            **({"account_functions": self.account_functions} if self.account_functions else {}),
            **({"graphql_mutations": self.graphql_mutations} if self.graphql_mutations else {}),
        }


def _zap_active_notes(cfg: ScanSettings, rate: float) -> list[str]:
    """What a reviewer is told about a plan in which ZAP attacks."""
    zap_rate = max(1, math.floor(rate))
    rules = zap_rules.enabled(cfg.zap_active_stored_xss)
    never = len(zap_rules.NEVER)
    return [
        "ZAP: an ACTIVE scan — ZAP sends attack requests. It attacks what this plan hands "
        "it and nothing it finds by itself: its spider does not run; each page of the run, "
        "each form and link of those pages as a browser would send it, and each approved "
        f"function is requested once (up to {zap.MAX_SEEDS}), and ZAP then writes its attack "
        "values into the parameters of exactly those requests — of the address and of the "
        "body, not of the path, a header or a cookie. A login, a form that sends a file, a "
        "logout and anything named for what sending it does (delete, cancel, pay) are not "
        "handed over, by the rules the built-in attack classes keep. A form sent by POST is "
        "sent many times over, each time doing what it does: what it creates stays. "
        f"At most {zap_rate} request(s)/second for at most "
        f"{format_duration(cfg.zap_active_timeout_seconds)}; its requests are not counted "
        "against this plan's request budget",
        f"ZAP: only vetted rules run — {len(rules)} of them, by id: "
        + ", ".join(str(r.id) for r in rules)
        + ". Every other rule of the installed ZAP is switched off, so one a newer ZAP adds "
        f"does not run until it is vetted. {never} rule(s) never run whatever is switched "
        "on: those that try to exhaust or crash the target, read memory out of it, send "
        "DELETE or PUT, upload files, or need a service outside the target. "
        + (
            "Persistent cross-site scripting IS among the rules of this plan (switched on in "
            "Scan configuration): it writes script text into whatever the target keeps, and "
            "that stays there"
            if cfg.zap_active_stored_xss
            else "Persistent cross-site scripting is not among them: it leaves script text "
            "on the target, and is off unless an Admin switches it on in Scan configuration"
        ),
        "ZAP: a pause ZAP reports — a request it says took longer because of a value it "
        f"wrote into a parameter — is asked again by the scan's own client, up to "
        f"{zap.MAX_TIMING_CLAIMS} of them: the request as ZAP sent it and with a plain value, "
        "twice each. One that is there both times stays a finding; one that is not was a slow "
        "answer and is not filed, and the run names it. What ZAP rates as information and no "
        "risk is listed with the run and is not a finding either",
        "ZAP: inside HTTPS the scope proxy sees which host ZAP talks to, not which path — "
        "the excluded paths and the list of what to attack bind ZAP through its own "
        "configuration, not through the proxy. The host, the port, the window and the "
        "kill switch are held by the proxy as for everything else",
    ]


def _zap_notes(
    cfg: ScanSettings,
    tsettings: target_settings.TargetScanSettings,
    scoped: list[dict],
    rate: float,
) -> list[str]:
    """What a reviewer is told about a plan that includes ZAP."""
    zap_rate = max(1, math.floor(rate))
    limits = (
        f"At most {zap_rate} request(s)/second for at most "
        f"{format_duration(cfg.zap_timeout_seconds)}, through the same scope proxy; its "
        "requests are not counted against this plan's request budget"
    )
    if scoped:
        notes = [
            "ZAP: a passive scan of the approved function paths this scan is scoped to — "
            "each is requested once (GET) and ZAP reads the responses for what they give "
            "away; its spider does not run and no attack requests are sent. " + limits
        ]
    else:
        notes = [
            "ZAP: a passive scan — its spider follows the site's links and GET forms (POST "
            "forms are not submitted, logout links are left alone) and ZAP reads the "
            "responses for what they give away; no attack requests are sent. " + limits
        ]
    if rate < 1:
        notes.append(
            f"ZAP cannot send fewer than 1 request/second: it runs at 1, above this plan's "
            f"rate of {rate:g} — leave ZAP out if that is too fast for this target"
        )
    if tsettings.excluded_paths:
        # Said plainly, as for Nuclei: the scope proxy tunnels HTTPS and sees
        # host and port, not paths, so this rests on ZAP doing as it is told.
        notes.append(
            "ZAP is told to leave this target's excluded paths alone (they are outside "
            "what its spider may follow), but nothing below ZAP enforces it as the "
            "built-in checks' transport does — leave ZAP out if those paths must not be "
            "requested under any circumstances"
        )
    return notes


def normalize_intensity(intensity: ScanIntensity) -> ScanIntensity:
    return ScanIntensity.ACTIVE if intensity == ScanIntensity.SAFE else intensity


_SENDS_ITS_OWN_LOGIN = (TargetAuthKind.FORM,)


def _sign_in_sql_note(target: Target, further: Sequence[Any], signs_in: bool) -> str:
    """What the SQL injection class sends the target's own sign-in
    (``signin_tests.check_sql``)."""
    sends_its_own = getattr(target, "auth_kind", None) in _SENDS_ITS_OWN_LOGIN or any(
        getattr(a, "auth_kind", None) in _SENDS_ITS_OWN_LOGIN for a in further
    )
    if not signs_in or not sends_its_own:
        return ""  # nothing is sent there, and the class's own notes say what is
    return (
        "Destructive: the target's own sign-in is sent sign-ins as a user that does not "
        "exist, with a quote, two quotes and a pause in each database's syntax written into "
        "the user name, and then into the password, to see whether what is typed there "
        "reaches a database query. Each is a failed sign-in for no account of the target: "
        "no condition is sent that could be true, nothing that could sign anyone in, and "
        f"nothing is read from the database. At most {attacks.SIGN_IN_SQL_REQUESTS} "
        "request(s), within the class's bound"
    )


def _sign_in_tests_note(
    target: Target,
    further: Sequence[Any],
    tsettings: target_settings.TargetScanSettings,
    signs_in: bool,
) -> str:
    """What the brute-force class sends the target's own sign-in, and for
    which account (scanning/signin_tests.py)."""
    reset = (
        f"The password-reset form at {tsettings.reset_url} is sent twice — for a name that "
        f"does not exist and for the account '{tsettings.reset_account}', which the target's "
        "settings name as one whose mailbox the tester owns: ONE RESET MAIL IS SENT, to that "
        "account, and nothing in it is used"
        if tsettings.has_reset_test
        else "No password-reset form is sent: the target's settings name none"
    )
    if not signs_in:
        return (
            "Destructive: the target's own sign-in is not tested for telling user names "
            "apart — the scan does not sign in, so it knows no account that exists. " + reset
        )
    usable = sorted(
        (
            (int(a.rank), str(a.label), a)
            for a in further
            if getattr(a, "auth_kind", None) in _SENDS_ITS_OWN_LOGIN
        ),
        key=lambda t: t[:2],
    )
    if usable:
        who, holder = f"the account '{usable[0][1]}'", usable[0][2]
    elif getattr(target, "auth_kind", None) in _SENDS_ITS_OWN_LOGIN:
        who, holder = (
            "THE SCAN'S OWN ACCOUNT (the target has no further account that signs in with a "
            "form: add one under Login to spare this one)",
            target,
        )
    else:
        return (
            "Destructive: the target's own sign-in is not tested for telling user names "
            "apart — no account of the target signs in with a form or a JSON login the scan "
            "sends itself. " + reset
        )
    config = getattr(holder, "auth_config", None) or {}
    coded = str(config.get("totp_step") or "") == "next"
    return (
        "Destructive: the target's own sign-in is sent "
        f"{attacks.SIGN_IN_WRONG_PASSWORDS} wrong passwords for a user name that does not "
        f"exist and {attacks.SIGN_IN_WRONG_PASSWORDS} for {who}, turn about, and that "
        "account is then signed in once, properly. No password that could be right is "
        "guessed. "
        + (
            f"The account '{usable[0][1]}' is then sent {attacks.SIGN_IN_PASSWORD_TRIES} more "
            "wrong passwords in a row and signed in once more, to see whether the sign-in "
            "ever limits them: IF IT LOCKS AN ACCOUNT, THAT ACCOUNT IS LOCKED AND THE RUN "
            "CANNOT UNLOCK IT. "
            if usable
            else "Wrong passwords in a row are not sent: the scan's own account is spared, "
            "and the target has no further account that signs in with a form. "
        )
        + (
            "Its login asks for a one-time code on a step of its own: a second session of "
            f"the account is sent up to {attacks.SIGN_IN_WRONG_CODES} wrong codes, and then "
            "the right one. "
            if coded
            else ""
        )
        + reset
        + f". At most {attacks.SIGN_IN_TEST_REQUESTS} request(s), within the class's bound"
    )


def build_plan(
    profile: ScanProfile,
    intensity: ScanIntensity,
    target: Target,
    scoped_endpoints: list[dict] | None = None,
    destructive: bool = False,
    wordlists: Wordlists | None = None,
    use_nuclei: bool = False,
    nuclei_available: bool = False,
    settings: ScanSettings | None = None,
    only_checks: list[TestClass] | None = None,
    rate_per_second: float | None = None,
    crawl: bool = False,
    use_zap: bool = False,
    zap_available: bool = False,
    zap_active: bool = False,
    port_scan: bool = False,
    ports: tuple[int, ...] | None = None,
    oob_available: bool = False,
    render: bool = False,
    render_available: bool = False,
    input_test_plan: dict | None = None,
    attack_classes: bool = True,
    attack_only: list[DestructiveClass] | None = None,
    pages: list[dict] | None = None,
    accounts: Sequence[Any] = (),
    unoffered: Any = None,
    flow: dict | None = None,
    account_functions: list[dict] | None = None,
    graphql_mutations: Any = None,
    graphql_pages: list[dict] | None = None,
) -> ScanPlan:
    """Resolve a scan request into the concrete plan a human reviews.

    ``oob_available`` says a callback address is configured (app/oast):
    without one the out-of-band check has nothing to hand the target and is
    left out of the plan. ``render`` asks for the crawl's pages to be rendered
    in a browser as well (app/scanning/render.py); it is honoured for a plan
    that crawls, where a browser is installed (``render_available``).

    ``only_checks`` narrows the run to those built-in checks (a custom
    selection instead of the intensity's preset); ``rate_per_second`` overrides
    the intensity's configured rate for this one scan; ``crawl`` adds a bounded
    same-origin crawl whose pages get the per-page checks.

    ``port_scan`` adds a scan of the host's network services over ``ports``
    (the common preset when none are given). The caller has checked that the
    project's Rules of Engagement authorize one. A target that is a network
    range gets nothing else: its plan is host discovery and the services of
    the hosts found (:func:`_range_plan`).

    ``input_test_plan`` is a set of input tests a person approved for the
    target's inputs (app/scanning/input_tests.py): it adds the input
    validation check, which sends them. Its POST forms are kept only in a
    ``destructive`` plan. ``attack_classes`` False keeps the destructive
    classes out of a ``destructive`` plan: it is authorized for
    state-changing requests (an input-test plan's POST forms) and attacks
    nothing. ``attack_only`` narrows the classes of a ``destructive`` plan to
    those named (a round of a pentest holds the classes that were chosen for
    it); it adds none. ``pages`` are pages an earlier round was served, which
    the classes are given beside the base address — the target's own only,
    and only for a plan that attacks and does not crawl. ``accounts`` are the
    target's further accounts that have a login (app/target_identities.py):
    the checks that ask as an account ask as each of them, as the scan's own
    and as nobody. Those checks are planned only for a target the scan signs
    in to.

    ``graphql_mutations`` is what an earlier run noted of the mutations of
    the target's GraphQL API (app/scanning/graphql_mutations.py): the plan
    lists them — each by name — only where it is ``destructive`` and holds
    the GraphQL check, and the run sends nothing that is not listed. The
    ``pages`` are then also the ones read again for a value one of them
    stored — or ``graphql_pages`` where those are given: a plan that
    crawls is handed no ``pages``, and still has to say which pages it reads
    again."""
    cfg = settings or scan_settings.DEFAULTS
    wl = wordlists or DEFAULT_WORDLISTS
    port_list = tuple(ports) if ports else netscan.COMMON_PORTS
    if getattr(target, "type", None) == TargetType.NETWORK_RANGE:
        return _range_plan(profile, intensity, target, cfg, port_list, rate_per_second)
    if only_checks is not None:
        wanted = set(only_checks)
        selected = [c for c in BASELINE_TEST_CLASSES if c in wanted]
    else:
        # Copy: _INTENSITY_CHECKS holds shared module lists we must not mutate.
        selected = list(_INTENSITY_CHECKS[intensity])
    # Out of band needs somewhere for the target to call. Without it the
    # check is not part of the plan — said below when it was asked for by name.
    oob_left_out = TestClass.OUT_OF_BAND in selected and not oob_available
    if oob_left_out:
        selected = [c for c in selected if c != TestClass.OUT_OF_BAND]
    # The checks that ask as an account need one: without a login there is
    # nobody to ask as, and they are not part of the plan.
    signs_in = getattr(target, "auth_kind", None) not in (None, TargetAuthKind.NONE)
    accounts_left_out = not signs_in and any(c in ACCOUNT_TEST_CLASSES for c in selected)
    if not signs_in:
        selected = [c for c in selected if c not in ACCOUNT_TEST_CLASSES]
    skipped = [c for c in selected if c in cfg.disabled]
    checks = [c for c in selected if c not in cfg.disabled]
    # The Nuclei engine is added only when requested AND actually runnable
    # (binary present and templates imported).
    run_nuclei = use_nuclei and nuclei_available
    # ZAP likewise: only when asked for and installed.
    run_zap = use_zap and zap_available
    # ZAP attacks only in a scan that may send what an attack sends: both
    # keys. Asked for without them, ZAP reads passively — the caller has
    # refused the request before it got here; this is the second lock.
    run_zap_active = run_zap and zap_active and destructive
    floor = _PROFILE_FLOOR[profile]
    scoped = scoped_endpoints or []
    # A Focus scan stays on the functions a human approved; a crawl would widen it.
    run_crawl = crawl and profile != ScanProfile.FOCUS
    # Rendering is a way of crawling: without a crawl there are no pages to render.
    run_render = render and run_crawl and render_available
    login = login_requests(target)
    est = estimate_requests(
        checks,
        wl,
        urls=1 + len(scoped),
        crawl_pages=cfg.crawl_max_pages if run_crawl else 0,
        login=login,
        render=run_render,
    )
    # The query parameters a specification names for a scoped function join
    # that function's reflection and redirect probes, as a crawl's do a page's.
    spec_names = sum(len(focus.query_names(ep)) for ep in scoped)
    est += spec_names * (
        (TestClass.INPUT_REFLECTION in checks) + (TestClass.OPEN_REDIRECT in checks)
    )
    # Approved input tests: what the plan may send of them is what it runs.
    input_plan = (
        input_tests.for_destructive(input_test_plan, destructive) if input_test_plan else {}
    )
    input_forms, input_cases = input_tests.counts(input_plan)
    input_left_out = len(input_plan.get("left_out") or []) if input_plan else 0
    run_inputs = input_cases > 0 and TestClass.INPUT_VALIDATION not in cfg.disabled
    if run_inputs:
        checks.append(TestClass.INPUT_VALIDATION)
        est += input_tests.request_bound(input_plan)
        # Forms a page's script sends are read in the scan's browser: each
        # load of their page may ask for a page's allowance of requests.
        est += input_tests.browser_loads(input_plan) * rendering.MAX_REQUESTS_PER_PAGE
    # Destructive classes ride on top of the baseline plan and are only ever added
    # here when the caller has already verified the two-key authorization.
    destructive_classes = (
        destructive_checks.planned(bool(scoped)) if destructive and attack_classes else []
    )
    if attack_only is not None:
        destructive_classes = [d for d in destructive_classes if d in attack_only]
    # A plan for a flow runs that flow and nothing else — and only with both
    # keys, which the caller holds and the transport holds again.
    flow_plan = dict(flow) if flow and destructive else {}
    if flow:
        destructive_classes = [DestructiveClass.BUSINESS_FLOW] if flow_plan else []
    further = [a for a in accounts if getattr(a, "auth_kind", None) != TargetAuthKind.NONE]
    asks_as_accounts = [c for c in checks if c in ACCOUNT_TEST_CLASSES]
    # The class that sends an API's functions that write as another account
    # (scanning/api_objects.py) asks as the accounts too, where there are any.
    writes_as_accounts = (
        signs_in
        and bool(scoped)
        and bool(further)
        and DestructiveClass.API_ACCESS_CONTROL in destructive_classes
        and destructive_checks.is_implemented(DestructiveClass.API_ACCESS_CONTROL)
    )
    # …and so does the class that sends the target's own sign-in wrong
    # sign-ins (scanning/signin_tests.py): for the lowest-ranked further
    # account, or the scan's own where there is none.
    tests_sign_ins = signs_in and any(
        destructive_checks.uses_the_sign_in(d) for d in destructive_classes
    )
    # The functions whose objects the account checks ask for: those the scan
    # is scoped to, or — in a round of a pentest that is scoped to none —
    # the target's approved functions, handed to those checks alone.
    for_accounts = scoped or (
        list(account_functions or []) if TestClass.ACCESS_MATRIX in checks else []
    )
    functions = api_attacks.functions_of(for_accounts) if for_accounts else []
    listed: list[dict] = []
    if asks_as_accounts or writes_as_accounts or tests_sign_ins:
        listed = [
            {"label": access_matrix.PRIMARY_LABEL, "rank": target_auth.rank_of(target)},
            *({"label": str(a.label), "rank": int(a.rank)} for a in further),
        ]
        # Each further account signs in once before the checks.
        est += sum(login_requests(a) for a in further)
    if TestClass.ACCESS_MATRIX in checks:
        est += access_matrix.request_bound(1 + len(further), cfg.crawl_max_pages)
        # …and the objects under the approved functions, asked for the same way.
        est += api_objects.request_bound(1 + len(further), functions)
        # …and read once each for what they show beside what their writes offer.
        est += api_properties.note_bound(1 + len(further), functions)
    # Of what an earlier run noted of those objects, what this plan sends
    # changed: only with the class that writes as an account, and a further
    # account to write as.
    listed_properties = api_properties.planned(unoffered, functions) if writes_as_accounts else []
    if TestClass.SESSION_MANAGEMENT in checks:
        est += session_checks.request_bound(max([login, *(login_requests(a) for a in further)]))
    if port_scan:
        # Run with the built-in checks, before the engines: it goes through
        # the scan's own client, not the scope proxy.
        checks.append(TestClass.NETWORK_SERVICES)
        est += len(port_list)
    if run_nuclei:
        checks.append(TestClass.NUCLEI)
    if run_zap:
        checks.append(TestClass.ZAP)
    rate = rate_per_second if rate_per_second is not None else cfg.rate_for(intensity)
    # The target's own scan settings. Its rate ceiling caps whatever the
    # intensity or the requester asked for, and the external engine with it.
    tsettings = target_settings.load(target)
    asked_rate = rate
    rate = tsettings.cap_rate(rate)
    nuclei_rate = tsettings.cap_engine_rate(cfg.nuclei_rate_limit)
    # Pages to go back to: for the classes, where no crawl finds them anew.
    given_pages = (
        _own_pages(target, pages, cfg.crawl_max_pages)
        # …and for ZAP, where it attacks: what it is handed is read off them.
        if (destructive_classes or run_zap_active) and not run_crawl
        else []
    )
    if destructive:
        method_note = (
            "DESTRUCTIVE: state-changing methods permitted — requires explicit "
            "project + scan authorization; still scope- and window-enforced"
        )
    elif run_nuclei or run_zap:
        # The built-in checks' transport refuses any other method. Nothing
        # refuses one inside an engine's HTTPS connection, so what holds an
        # engine to it is said in that engine's own note, not promised here.
        method_note = (
            "Non-destructive: the built-in checks send GET/HEAD/OPTIONS only and all "
            "traffic is scope-enforced; what holds an external engine to those methods "
            "is said in its own note"
        )
    else:
        method_note = "Non-destructive: GET/HEAD/OPTIONS only, all traffic scope-enforced"
    selection = "custom selection" if only_checks is not None else "intensity"
    notes = [
        f"{profile.value.title()} profile — "
        + ("report High/Critical only" if floor == Severity.HIGH else "report all severities"),
        f"{normalize_intensity(intensity).value.title()} {selection} — "
        f"{len(checks)} check types at {rate:g} requests/second",
        method_note,
    ]
    if skipped:
        notes.append(
            "Switched off in Scan configuration, not run: "
            + ", ".join(c.value.replace("_", " ") for c in skipped)
        )
    if rate < asked_rate:
        notes.append(
            f"Rate capped at {rate:g} requests/second by this target's scan settings "
            f"(the plan asked for {asked_rate:g})"
        )
    if tsettings.excluded_paths:
        shown = ", ".join(tsettings.excluded_paths[:5])
        more = len(tsettings.excluded_paths) - 5
        notes.append(
            "Target scan settings: never requested — "
            + shown
            + (f" and {more} more" if more > 0 else "")
        )
    if tsettings.extra_headers:
        notes.append(
            "Target scan settings: extra request header(s) on every request — "
            + ", ".join(tsettings.extra_headers)
        )
    if tsettings.accept_invalid_certificate:
        notes.append(
            "Target scan settings: this target's certificate is accepted without "
            "verification (the TLS check still reports what is wrong with it)"
        )
    if profile == ScanProfile.FOCUS and scoped:
        notes.append(f"Focus: scoped to {len(scoped)} approved spec function(s)")
    if TestClass.INJECTION_PROBES in checks:
        notes.append(
            "Injection probes: each parameter a page is known to take (up to "
            f"{active_probes.MAX_INJECTION_PARAMS} a page) is sent a multiplication in "
            "template syntax and a line break; one that names a file is also asked for "
            "/etc/passwd and win.ini by a climbing path — files every user of their system "
            "may read, of which one line is kept as evidence. GET only; nothing is changed"
        )
    if TestClass.OUT_OF_BAND in checks:
        notes.append(
            "Out of band: parameters that name an address (up to "
            f"{active_probes.MAX_OOB_PARAMS} a page), and two request headers once, are "
            "handed an address of RiftScope's callback listener; a request arriving there "
            "shows that the server fetches what it is handed. The listener answers every "
            "request with two bytes and serves nothing else"
        )
    if TestClass.ACCESS_MATRIX in checks:
        named = ", ".join(f"'{a['label']}'" for a in listed)
        most = access_matrix.request_bound(len(listed), cfg.crawl_max_pages)
        notes.append(
            f"Access matrix: the site is crawled once more as each account ({named}) and as "
            f"a visitor without a session — up to {cfg.crawl_max_pages} page(s) each, GET "
            f"only — and up to {access_matrix.MAX_ASKED} pages one of them is shown are asked "
            "for as the accounts below it, as those of the same rank, and as nobody. Nothing "
            f"is changed; at most {most:,} request(s)"
            + (
                ""
                if further
                else ". This target has one account: only what it is shown is asked for, "
                "and only as nobody — add accounts under Login to ask as another"
            )
        )
        named_objects = [f for f in functions if f.method == "GET" and f.placeholders]
        if named_objects:
            notes.append(
                f"Access matrix: of the approved functions, the {len(named_objects)} that name "
                "an object in their path (GET) are asked for an object of one account — found "
                "in what the function's list shows that account — as that account, twice, and "
                "then as the accounts of the same rank and below and as nobody (up to "
                f"{api_objects.MAX_READ_FUNCTIONS} functions; at most "
                f"{api_objects.request_bound(len(listed), functions):,} request(s)). GET only"
            )
        noting = api_properties.note_bound(len(listed), functions)
        if noting:
            notes.append(
                "Access matrix: for the approved functions that write to an object (PUT, "
                f"PATCH; up to {api_properties.MAX_FUNCTIONS}), an object of the lowest-ranked "
                "account is read once, and the properties it shows that the write's "
                "specification does not offer are kept with the scan — their names, no value "
                f"(at most {noting:,} request(s)). GET only: nothing is sent changed. A later "
                "plan that holds both keys lists them, and sends only what it lists"
            )
    if TestClass.SESSION_MANAGEMENT in checks:
        notes.append(
            "Session handling: one account is signed in a second time, in a session of its "
            "own, and that session is signed out by the target's own logout address (a "
            "further account where there is one, otherwise the scan's own account — its "
            "running session is not the one signed out). For a login that asks for a "
            "one-time code on a page of its own, the steps before the code are sent once "
            "more and the code is not. Tokens are read without sending anything"
        )
    if accounts_left_out and only_checks is not None:
        notes.append(
            "Access matrix and session handling not included: this target has no login, so "
            "there is no account to ask as"
        )
    listed_mutations: dict = {}
    mutations_held_back = 0
    if destructive and TestClass.GRAPHQL in checks:
        sent, mutations_held_back = graphql_mutation_tests.with_listener(
            graphql_mutation_tests.planned(graphql_mutations), oob_available
        )
        if sent:
            read_again: list[str] = []
            if any(e["test"] == graphql_mutation_tests.STORED for e in sent):
                most = graphql_mutation_tests.MAX_SWEEP_PAGES
                # The base address is read first, whatever a crawl found.
                known = graphql_pages if graphql_pages is not None else pages
                given = [str(p["url"]) for p in _own_pages(target, known, most)]
                read_again = list(dict.fromkeys([target.base_url, *given]))[:most]
            listed_mutations = {"mutations": sent, "pages": read_again}
            est += graphql_mutation_tests.request_bound(sent, len(read_again), render_available)
    if TestClass.GRAPHQL in checks:
        notes.append(
            "GraphQL: where an endpoint gives its schema, up to "
            f"{graphql_check.MAX_FIELDS} fields of its query type are asked with a quote in a "
            "string argument, and the answer read for a database error or a stack trace. "
            + (
                "These are queries; the mutations this plan sends are the ones it lists "
                "by name, below — "
                if listed_mutations
                else "Queries only — never a mutation — "
            )
            + (
                "by POST where the endpoint takes one, as an application's own pages ask "
                "(this scan is authorized for it), else by GET"
                if destructive
                else "and by GET only: an endpoint that takes only POST, or whose fields "
                "answer nothing but an error to a GET, is reported as not tested"
            )
            + ". Where an endpoint is found, its address and "
            f"{len(graphql_check.CONSOLE_PATHS)} usual addresses of a console for trying "
            "queries are each asked for once as a page, without the scan's session"
        )
        notes.extend(
            graphql_mutation_tests.plan_notes(
                listed_mutations.get("mutations") or [],
                len(listed_mutations.get("pages") or []),
                browser=render_available,
                held_back=mutations_held_back,
            )
        )
    if run_inputs:
        posted = sum(1 for f in input_plan.get("forms") or [] if input_tests.is_post(f))
        own_values = sum(
            len(f.get("samples") or {}) + sum(1 for c in f.get("cases") or [] if "value" in c)
            for f in input_plan.get("forms") or []
        )
        notes.append(
            f"Input tests: {input_cases} test(s) on {input_forms} form(s), chosen for this "
            "target's inputs and approved with this plan. Each form's page is read and the "
            "form sent as a browser would send it, once with valid values and then once per "
            "test with one field breaking a rule the page states (required, length, pattern, "
            "type, range, the choices it offers) or holding what a field of its kind should "
            "not (an amount of zero, a date that does not exist); where a submission "
            "redirects on the "
            f"target's own site, that is followed (up to {input_tests.MAX_FOLLOW} steps). At "
            f"most {input_tests.request_bound(input_plan):,} request(s). A form named for what "
            "it does (delete, cancel, purchase), a login and a file upload are left alone, and "
            "the tests of a form whose valid submission is refused are not sent"
        )
        notes.append(
            "Input tests: the engine makes the values it sends from the page's own rules"
            + (
                f"; {own_values} value(s) are the plan's own — each at most "
                f"{input_tests.MAX_PROPOSED_CHARS} letters, digits and plain separators, checked "
                "against the rule it is for, and listed with the plan's tests"
                if own_values
                else ""
            )
        )
        if posted:
            notes.append(
                f"Input tests: {posted} of the forms are sent by POST — each submission does "
                "what the form does, once with valid values and once per test. A form that "
                "makes something new (an account registered, a message sent) makes one each "
                "time, and what that leaves on the target stays there. A form whose page "
                "shows what is kept (a profile, settings) is sent back as its page shows it, "
                "without a password or another secret in it, and once more when its tests "
                "are done, to put back what they changed — which a scan stopped in between "
                "cannot do"
            )
        if input_tests.asks_browser(input_plan):
            asked = sum(
                1
                for form in input_plan.get("forms") or []
                for case in input_tests.asked_cases(form)
                if input_tests.TESTS[str(case.get("test"))].asked
            )
            notes.append(
                f"Input tests: {asked} of the tests are of rules only a page's script would "
                "know (an empty value, a single character, a very long one, where the "
                "page's markup states no rule). Before any is sent, a browser inside the "
                "scanner opens the form's page, types each value into its field and has "
                "the form submitted with nothing allowed out: every request the page then "
                "makes is stopped in the browser, a GET as well. A value is sent to the "
                "target — by the engine, as every other test — only where the page was "
                "seen to refuse it; the others are listed as not sent. The target's "
                "scripts run in a browser inside the scanner"
                + (
                    ""
                    if input_tests.has_browser()
                    else ". No browser is installed on this host: these tests will not be sent"
                )
            )
        scripted = input_tests.script_forms_of(input_plan)
        if scripted:
            notes.append(
                f"Input tests: {len(scripted)} of the forms are sent by their page's own "
                "script, not by the browser. For each, a browser inside the scanner opens "
                "the page, types the engine's values into the form and submits it once — to "
                "see the request the script makes. That request is stopped in the browser, "
                "which sends nothing that is not a GET; the engine then sends it itself, "
                "through this scan's own checks, once valid and once per test with one field "
                "changed, and each time it does what the form does. Up to "
                f"{input_tests.browser_loads(input_plan)} page load(s) in that browser, each "
                "request of which is asked of this scan first. The target's scripts run in "
                "a browser inside the scanner"
                + (
                    ""
                    if input_tests.has_browser()
                    else ". No browser is installed on this host: these forms will not be tested"
                )
            )
        planned_forms = [f for f in input_plan.get("forms") or [] if isinstance(f, dict)]
        kept_fields = [
            f"{c.get('name', '')}"
            for f in planned_forms
            for c in f.get("cases") or []
            if isinstance(c, dict) and c.get("test") in input_tests.KEPT_TESTS
        ]
        if kept_fields:
            named = ", ".join(dict.fromkeys(kept_fields[:8]))
            notes.append(
                f"Input tests: {len(kept_fields)} test(s) change a field its page keeps from "
                f"the visitor — hidden, read-only or disabled ({named}"
                + (", …" if len(set(kept_fields)) > 8 else "")
                + "): the form is sent with another value of the same kind there (a number one "
                "lower, a yes for a no). Where the application takes it, what the page fixed "
                "is changed — a price, a state — until the form's own values are put back; a "
                "form that makes something new keeps what it made"
            )
        forged = sum(1 for f in planned_forms if f.get("form_tests"))
        if forged:
            notes.append(
                f"Input tests: {forged} of the forms sent by POST are also sent as another "
                "site would send them — without their anti-forgery token, with another site "
                f"named as where the request comes from ({input_tests.FOREIGN_SITE}), and "
                "both: up to three submissions more a form, each doing what the form does. "
                "Nothing is sent to another site"
            )
        swept = len(input_tests.sweep_pages(input_plan))
        if swept:
            notes.append(
                f"Input tests: when the tests are done, {swept} page(s) of the target are read "
                "once more, to see whether a marked value a form kept is written back there "
                "unescaped. The value is a marker and four characters, not a script"
            )
        if getattr(target, "auth_kind", None) not in (None, TargetAuthKind.NONE):
            notes.append(
                "Input tests: this scan signs in, and what a form does it does to the account "
                "it signs in with — so no password is sent with a form (one that sets a "
                "password is not tested), and a field that holds the name the scan signs in "
                "with is left as it is"
            )
    elif input_cases and TestClass.INPUT_VALIDATION in cfg.disabled:
        notes.append(
            "Input tests not included: input validation is switched off in Scan configuration"
        )
    if input_left_out:
        notes.append(
            f"Input tests: {input_left_out} test(s) left out of this plan — "
            + "; ".join(
                dict.fromkeys(str(x.get("reason", "")) for x in input_plan.get("left_out") or [])
            )
        )
    if oob_left_out and only_checks is not None and TestClass.OUT_OF_BAND not in checks:
        notes.append(
            "Out of band not included: no callback address is configured "
            "(RS_OAST_PUBLIC_URL), so there is nothing to hand the target to fetch"
        )
    if port_scan:
        notes.append(
            f"Network services: a TCP connection to {netscan.describe_ports(port_list)} of "
            f"{target.hostname} — beyond the port its application is on. {_TCP_NOTE} "
            f"About {format_duration(_sweep_seconds(len(port_list), rate))} at this plan's "
            "rate; these attempts are in the estimate and are not counted against the "
            "request budget"
        )
    if run_crawl:
        notes.append(
            f"Crawl included: up to {cfg.crawl_max_pages} same-origin page(s), "
            f"{cfg.crawl_max_depth} link(s) deep, GET only — the per-page checks run on "
            "each page found, and the estimate allows for all of them"
        )
    elif crawl:
        notes.append("Crawl not included: a Focus scan stays on its approved functions")
    if run_render:
        notes.append(
            "Crawl: each page is also rendered in a browser (Chromium), so that links and "
            "requests a page only makes from its scripts are found. The browser sends "
            "nothing by itself: every request a page makes is asked of this scan first — "
            "same origin, GET only, the excluded paths, the rate and the request budget "
            f"apply — and a page may make {rendering.MAX_REQUESTS_PER_PAGE} at most, which "
            "the estimate allows for. Nothing is clicked. The target's scripts run in a "
            "browser inside the scanner"
        )
        if TestClass.INPUT_REFLECTION in checks:
            notes.append(
                "Reflected XSS is confirmed in that browser: for up to "
                f"{xss_confirm.MAX_FINDINGS} reflections the page is loaded with a script in "
                "the parameter (a few variations) to see whether it runs. The script sets one "
                "variable in the scanner's own browser; nothing is stored on the target"
            )
            notes.append(
                "Markup a page's own script writes (DOM-based XSS) is looked for there too: "
                f"up to {dom_xss.MAX_PAGES} pages are loaded with a script in a parameter the "
                f"crawl saw them take ({dom_xss.MAX_PARAMS} parameters a page, "
                f"{dom_xss.VARIATIONS} variations), to see whether the page's script writes "
                "it into the document. GET only, in the scanner's own browser"
            )
    elif render and run_crawl:
        notes.append("Crawl: pages are not rendered — no browser is installed on this host")
    elif render and not crawl:
        notes.append("Rendering not included: it is part of a crawl, and this plan has none")
    if login:
        notes.append(
            f"Login: the estimate allows for logging in (up to {login} request(s)) and "
            f"for logging in again up to {MAX_RELOGINS + MAX_NEEDLESS_RELOGINS} times when "
            "the target answers as logged out"
        )
    by_browser = [
        holder
        for holder in (target, *accounts)
        if getattr(holder, "auth_kind", None) == TargetAuthKind.BROWSER
    ]
    if by_browser:
        hosts = sorted(
            {
                str(h)
                for holder in by_browser
                for h in (getattr(holder, "auth_config", None) or {}).get("sign_in_hosts") or []
            }
        )
        notes.append(
            "Login: the scan signs in with a browser inside the scanner — it opens the login "
            "page and types the user name and the password as a person would, and the session "
            "it is given is what the scan then carries. Each request of the login is this "
            "scan's, asked first"
            + (
                "; while it signs in, and only then, the browser may also reach the sign-in "
                f"host(s) named in the login's settings: {', '.join(hosts)}"
                if hosts
                else ""
            )
            + (
                ""
                if input_tests.has_browser()
                else ". No browser is installed on this host: the scan will not be able to sign in"
            )
        )
    if flow_plan:
        notes.extend(_flow_notes(flow_plan))
        est += (
            rendering.MAX_FLOW_REQUESTS
            if flow_plan.get("mode") == flows.LEARN
            # …and the looks the scan's client takes itself, as in every
            # scan, at where a redirect leads (is it the sign-in?).
            else flows.request_bound(flow_plan.get("tests") or []) + MAX_LOGIN_PAGE_LOOKUPS
        )
    elif destructive_classes:
        # Only what this build can do is presented as something the scan does.
        runnable = [d for d in destructive_classes if destructive_checks.is_implemented(d)]
        stubs = [d for d in destructive_classes if d not in runnable]
        if runnable:
            # Each class is given every address the run looks at. They read
            # each page once between them; beyond that a class is bounded for
            # the whole run, however many pages there are.
            attacked = (
                1 + len(scoped) + (cfg.crawl_max_pages if run_crawl else 0) + len(given_pages)
            )
            signed_in = getattr(target, "auth_kind", None) not in (None, TargetAuthKind.NONE)
            attack = attacks.page_reads(attacked, signed_in) + sum(
                destructive_checks.request_bound(d, scoped=bool(scoped)) for d in runnable
            )
            notes.append(
                f"Destructive: {len(runnable)} authorized attack class(es) — "
                + ", ".join(d.value.replace("_", " ") for d in runnable)
                + f" — on {attacked} address(es), at most {attack:,} request(s)"
            )
            # What the reviewer approves beside the traffic: what the attacks
            # do to the target, class by class.
            done_to_it = [
                f"{d.value.replace('_', ' ')}: {said}"
                for d in runnable
                if (said := destructive_checks.effects(d))
            ]
            if done_to_it:
                notes.append(
                    "Destructive: the attacks show that a weakness is there (a condition, a "
                    "pause, an echo, a default password, a marker file, an answer given to the "
                    "wrong asker); they read nothing out of a database and remove nothing, and "
                    "a form, link or function named for what it does (delete, add, cancel) is "
                    "left alone. What they do to the target all the same — " + "; ".join(done_to_it)
                )
            if scoped:
                # A scan scoped to functions attacks them as an API's: the
                # placeholders of a path are filled in, which no page check does.
                functions = api_attacks.functions_of(scoped)
                reads = sum(1 for f in functions if f.method == "GET")
                writes = sum(1 for f in functions if f.body and not f.placeholders)
                notes.append(
                    f"Destructive: the {len(functions)} approved function(s) are attacked as an "
                    f"API's — the {reads} that are read (GET) in the placeholders of their path "
                    "and in their query parameters, a sign-in among the others with the default "
                    f"passwords. Of the functions that write, the {writes} whose specification "
                    "states their body and whose path names no object (POST, PUT, PATCH) are "
                    "sent a valid body, then one with each stated rule broken, and the "
                    "injection classes write into their text fields: each request does what "
                    "the function does. A function whose body is not stated is not sent at all; "
                    "one whose path names an object, a DELETE, and — on a scan that signs in — "
                    "one that takes a password are sent only as the next note says"
                )
                changing = [f for f in functions if f.method in ("PUT", "PATCH") and f.body]
                changing = [f for f in changing if f.placeholders]
                removing = [f for f in functions if f.method == "DELETE" and f.placeholders]
                if DestructiveClass.API_ACCESS_CONTROL in runnable and (changing or removing):
                    if writes_as_accounts:
                        named = ", ".join(f"'{a['label']}'" for a in listed)
                        shown = ", ".join(
                            f"{f.method} {f.path}" for f in [*changing, *removing][:8]
                        )
                        notes.append(
                            f"Destructive: as another account ({named}) — the {len(changing)} "
                            "approved function(s) that write to an object are sent, for an "
                            "object of one account, by another account and with no session, "
                            "with the other account's own values (up to "
                            f"{api_attacks.MAX_OBJECT_WRITES} functions): a function that checks "
                            "whose the object is refuses, and nothing changes; where the object "
                            "then reads differently for its owner it is sent back what it held. "
                            "One that sets a password is sent the other account's own password: "
                            "if the first account then no longer signs in, its password is set "
                            "back — if that fails an account is left with another's password, "
                            f"and the run says so. The {len(removing)} DELETE function(s) are "
                            "sent as another account only for an object this run made itself, "
                            "by a POST of the collection; nothing that was there before is "
                            f"removed. Functions: {shown}"
                            + (", …" if len(changing) + len(removing) > 8 else "")
                        )
                        if listed_properties:
                            lowest = min(further, key=lambda a: int(a.rank))
                            shown = "; ".join(
                                f"{e['function']}: {', '.join(e['properties'])}"
                                for e in listed_properties
                            )
                            notes.append(
                                "Destructive: properties the specification does not offer — "
                                "an earlier scan noted that the objects of these functions "
                                "show them, and their writes do not state them. Each is sent "
                                f"changed, one at a time, by the account '{lowest.label}' "
                                "(the lowest-ranked further account that has such an object) "
                                "for an object of its own: a boolean that is off turned on, a "
                                "number raised by one, a marker added to a text. The object is "
                                "read back, the property sent back what it held, and the "
                                "object read once more — for that moment the account holds "
                                "what it was given, and the run says in capitals if it could "
                                f"not be taken back. Nothing that is not listed is sent: {shown}"
                            )
                        elif api_properties.note_bound(1, functions):
                            notes.append(
                                "Destructive: no property the specification does not offer is "
                                "sent changed — no earlier scan of these functions noted one "
                                "(the access matrix check notes them, reading only: run it "
                                "on the approved functions first, and plan again)"
                            )
                    else:
                        notes.append(
                            f"Destructive: the {len(changing) + len(removing)} approved "
                            "function(s) that write to or remove an object are not sent as "
                            "another account — "
                            + (
                                "this target has no further account (add one under Login)"
                                if signs_in
                                else "the scan does not sign in"
                            )
                        )
            registering = (
                api_registration.planned(api_attacks.functions_of(scoped)) if scoped else None
            )
            if (
                registering is not None
                and DestructiveClass.API_ACCESS_CONTROL in runnable
                and destructive_checks.is_implemented(DestructiveClass.API_ACCESS_CONTROL)
            ):
                notes.append(
                    f"Destructive: POST {registering.path} registers an account. It is sent a "
                    "registration as its specification says and up to "
                    f"{api_registration.MAX_PROPERTIES} more with a property it does not "
                    "offer (admin, role), each for a made-up name, to see whether an account "
                    f"is given what it asks for: UP TO {api_registration.MAX_ACCOUNTS} "
                    "ACCOUNTS ARE MADE AND STAY ON THE TARGET — the run cannot remove them, "
                    "and names each. IF THE PROPERTY IS TAKEN, ONE OF THEM IS AN "
                    "ADMINISTRATOR until a person removes it. "
                    + (
                        "Each is signed in once and the page that says who is signed in is "
                        "read; nothing else is done with it"
                        if signs_in and getattr(target, "auth_kind", None) in _SENDS_ITS_OWN_LOGIN
                        else "The scan does not sign in with a login it sends itself, so the "
                        "new accounts are not signed in: only the registration's own answer "
                        "is read"
                    )
                )
            if any(destructive_checks.tests_sign_ins(d) for d in runnable):
                notes.append(_sign_in_tests_note(target, further, tsettings, signs_in))
            if any(destructive_checks.tests_sign_in_sql(d) for d in runnable):
                sql_note = _sign_in_sql_note(target, further, signs_in)
                if sql_note:
                    notes.append(sql_note)
            if given_pages:
                shown = ", ".join(str(p["path"]) for p in given_pages[:6])
                notes.append(
                    f"Destructive: {len(given_pages)} page(s) an earlier round of this pentest "
                    "was served are attacked beside the base address, each asked for as that "
                    f"round's crawl asked for it, query included ({shown}"
                    + (", …" if len(given_pages) > 6 else "")
                    + "). Nothing is crawled in this round"
                )
            est += attack
        if stubs:
            notes.append(
                f"Destructive: {len(stubs)} authorized attack class(es) are not implemented "
                "in this build — "
                + ", ".join(d.value.replace("_", " ") for d in stubs)
                + ". Nothing is sent for them and they are not in the estimate"
            )
    if cfg.max_requests_per_scan and est > cfg.max_requests_per_scan:
        notes.append(
            f"The estimate exceeds the request budget of {cfg.max_requests_per_scan} — "
            "the run will stop there and report partial results"
        )
    if run_nuclei:
        # Rate x time limit is the most Nuclei can send. A reviewer who sees it
        # here can tell before approving whether a full template run fits —
        # and that it is far more than the request budget, which binds the
        # built-in checks only.
        limit = cfg.nuclei_timeout_seconds
        budget = (
            f"this plan's request budget of {cfg.max_requests_per_scan:,}"
            if cfg.max_requests_per_scan
            else "a request budget"
        )
        notes.append(
            "Nuclei: template-driven CVE checks — request volume varies with templates. "
            f"It runs for at most {format_duration(limit)} at {nuclei_rate} requests/second "
            f"(about {nuclei_rate * limit:,} requests); a template set that needs more "
            f"ends as a partial result. Its requests are not counted against {budget}: "
            "the estimate includes all it may send"
        )
        if destructive:
            notes.append(
                "Nuclei: this scan is authorized for state-changing requests, so templates "
                "that send POST, PUT, PATCH or DELETE run too, and so do templates marked "
                "intrusive (they write, create or execute on the target); templates marked "
                "dos or fuzz are still left out"
            )
        else:
            # Said plainly: over HTTPS the scope proxy sees a host and a port,
            # not the method of the request inside.
            notes.append(
                "Nuclei: only templates whose requests are GET, HEAD or OPTIONS are run — "
                "one that sends anything else is held back and counted in the scan's "
                "coverage. This rests on reading each template before the run: over "
                "HTTPS nothing below Nuclei can see a request's method"
            )
        if tsettings.max_rate_per_second is not None and tsettings.max_rate_per_second < 1:
            notes.append(
                "Nuclei cannot send fewer than 1 request/second: it runs at 1, above this "
                f"target's ceiling of {tsettings.max_rate_per_second:g} — leave Nuclei out "
                "if that is too fast for this target"
            )
        if scoped:
            notes.append(
                "Nuclei also runs against the approved function paths this scan is scoped "
                "to, not only the base address"
            )
        if nuclei_rate < cfg.nuclei_rate_limit:
            notes.append(
                f"Nuclei rate capped at {nuclei_rate} requests/second by this target's "
                "scan settings"
            )
        if tsettings.excluded_paths:
            # Said plainly, so nobody approves this plan believing more: the
            # scope proxy tunnels Nuclei's HTTPS and sees host and port, not
            # paths, so what holds there is the screen (nuclei_screen.py),
            # which reads the path a template writes.
            notes.append(
                "Nuclei: a template written to one of this target's excluded paths is not "
                "run, and an approved function under one is not handed to it. A path a "
                "template only builds while it runs (from a variable or a payload) cannot be "
                "read beforehand and is not refused over HTTPS — leave Nuclei out if those "
                "paths must not be requested under any circumstances"
            )
        est += nuclei_rate * limit
    if run_zap_active:
        notes.extend(_zap_active_notes(cfg, rate))
        # …and the pauses ZAP reports, asked again by the scan's own client.
        est += _ZAP_NOMINAL_REQUESTS + zap.MAX_TIMING_CLAIMS * zap.TIMING_REQUESTS
    elif run_zap:
        notes.extend(_zap_notes(cfg, tsettings, scoped, rate))
        est += _ZAP_NOMINAL_REQUESTS
    needs_second = cfg.needs_second_approver(destructive=destructive)
    if needs_second:
        notes.append("Approval policy: someone other than the requester must approve this plan")
    return ScanPlan(
        test_classes=checks,
        severity_floor=floor,
        scope_hosts=[target.hostname.lower()],
        estimated_requests=est,
        rate_per_second=rate,
        scoped_endpoints=scoped,
        destructive_classes=destructive_classes,
        notes=notes,
        timeout_seconds=cfg.request_timeout_seconds,
        max_requests=cfg.max_requests_per_scan,
        user_agent=cfg.user_agent,
        nuclei_rate_limit=nuclei_rate,
        nuclei_timeout_seconds=cfg.nuclei_timeout_seconds,
        zap_timeout_seconds=(
            cfg.zap_active_timeout_seconds if run_zap_active else cfg.zap_timeout_seconds
        ),
        zap_active=run_zap_active,
        zap_active_stored_xss=run_zap_active and cfg.zap_active_stored_xss,
        zap_active_rules=(
            [r.id for r in zap_rules.enabled(cfg.zap_active_stored_xss)] if run_zap_active else []
        ),
        skipped_checks=skipped,
        second_approver_required=needs_second,
        crawl=run_crawl,
        crawl_max_pages=cfg.crawl_max_pages,
        crawl_max_depth=cfg.crawl_max_depth,
        crawl_render=run_render,
        ports=list(port_list) if port_scan else [],
        input_tests=input_plan if (run_inputs or input_left_out) else {},
        pages=given_pages,
        accounts=listed,
        unoffered_properties=listed_properties,
        flow=flow_plan,
        account_functions=[] if scoped else for_accounts,
        graphql_mutations=listed_mutations,
    )


def _flow_notes(flow: dict) -> list[str]:
    """What a reviewer is told of a plan that walks or tests a flow: for a
    test, every request of every test."""
    name = str(flow.get("name") or "")
    if flow.get("mode") == flows.LEARN:
        return [
            f"Flow: '{name}' is walked once by the scan's browser, signed in as the scan's "
            f"own account — {flow.get('steps')} recorded step(s), starting at "
            f"{flow.get('starts_at')}. Every request its pages make is asked of the scan "
            "first and sent for it, to this target's own origin only; one that changes "
            "something is sent, which is what walking the flow means: WHAT THE FLOW MAKES — "
            "an order, a transfer, a booking — IS MADE, ONCE, AND STAYS. At most "
            f"{rendering.MAX_FLOW_REQUESTS} requests. What is kept is the chain of its "
            "requests, for a person to review; nothing is tested by this scan"
        ]
    tests = [t for t in flow.get("tests") or [] if isinstance(t, dict)]
    notes = [
        f"Flow: '{name}' is run {flows.runs_to_end(tests)} time(s), each to its end, by the "
        "engine itself — once as it was recorded, and once for each test listed below, "
        f"with one thing wrong. {destructive_checks.FLOW_EFFECTS[0].upper()}"
        f"{destructive_checks.FLOW_EFFECTS[1:]}. At most {flows.writes_bound(tests)} "
        f"request(s) that change something, {flows.request_bound(tests)} in all; what "
        f"counts as the flow having gone through is that its end shows “{flow.get('success')}”. "
        "Beside what is listed, the scan's client may ask once where an answer leads that "
        "sends it elsewhere — as it does in every scan, to tell a session that was lost — "
        f"with GET, at most {MAX_LOGIN_PAGE_LOOKUPS} times"
    ]
    for test in tests:
        said = f"Flow test — {test.get('title')}: " + " → ".join(test.get("sends") or [])
        if test.get("kind") == flows.PAIR:
            said += (
                ". The two are sent in the same instant — the one place a scan sends faster "
                "than its rate; it waits two intervals first, and they count as two"
            )
        if test.get("finish_sends"):
            said += "; and, only if that did not go through, to bring the flow to its end: "
            said += " → ".join(test["finish_sends"])
        notes.append(said)
    notes.extend(f"Flow: not tested — {why}" for why in flow.get("left_out") or [])
    return notes


def _own_pages(target: Target, pages: list[dict] | None, cap: int) -> list[dict]:
    """``pages`` as a plan carries them: those of the target's own origin,
    each once, ``cap`` at most. Whatever else is in the list is left out —
    the scan's transport would refuse another origin anyway, and a plan
    should not show what will not be asked."""
    base = urlsplit(target.base_url)
    origin = (base.scheme.lower(), (base.hostname or "").lower(), base.port)
    kept: list[dict] = []
    seen: set[str] = set()
    for page in pages or []:
        if not isinstance(page, dict):
            continue
        url = str(page.get("url") or "")
        parts = urlsplit(url)
        if (parts.scheme.lower(), (parts.hostname or "").lower(), parts.port) != origin:
            continue
        if url in seen:
            continue
        seen.add(url)
        kept.append(
            {
                "url": url,
                "path": parts.path or "/",
                "params": [str(n) for n in page.get("params") or [] if isinstance(n, str)][:20],
            }
        )
        if len(kept) >= max(1, cap):
            break
    return kept


# What a port scan does to a port, said the same way wherever a plan has one.
_TCP_NOTE = (
    "Each connection is opened, listened to for a moment and closed: nothing is sent, "
    "and no login is tried."
)


def _sweep_seconds(attempts: int, rate: float) -> int:
    """About how long a sweep of ``attempts`` connection attempts takes: they
    are started one after another at the plan's rate and wait together."""
    return math.ceil(attempts / max(rate, 0.1) + netscan_wait())


def netscan_wait() -> float:
    from app.scanning.transport import TCP_BANNER_WAIT, TCP_CONNECT_TIMEOUT

    return TCP_CONNECT_TIMEOUT + TCP_BANNER_WAIT


def _range_plan(
    profile: ScanProfile,
    intensity: ScanIntensity,
    target: Target,
    cfg: ScanSettings,
    port_list: tuple[int, ...],
    rate_per_second: float | None,
) -> ScanPlan:
    """The plan for a target that is a network range: find the hosts in it,
    then list the services of each. Nothing of a web scan applies — there is
    no application, no page, no login — so nothing of one is in the plan."""
    network = netscan.parse_network(target.base_url)
    addresses = len(netscan.range_hosts(network))
    floor = _PROFILE_FLOOR[profile]
    tsettings = target_settings.load(target)
    asked_rate = rate_per_second if rate_per_second is not None else cfg.rate_for(intensity)
    rate = tsettings.cap_rate(asked_rate)
    discovery = addresses * len(netscan.DISCOVERY_PORTS)
    # Every address may turn out to be a host: the bound a reviewer approves.
    services = addresses * len(port_list)
    notes = [
        f"{profile.value.title()} profile — "
        + ("report High/Critical only" if floor == Severity.HIGH else "report all severities"),
        f"Network range {network} — {addresses} address(es), at {rate:g} connection "
        "attempt(s)/second for the whole range",
        f"Network scan: TCP connections only. {_TCP_NOTE} No web check, crawl, login or "
        "external engine runs against a range",
        "Host discovery: each address is asked on ports "
        + ", ".join(map(str, netscan.DISCOVERY_PORTS))
        + f" ({discovery:,} attempts, about "
        f"{format_duration(_sweep_seconds(discovery, rate))}). A host that drops all of "
        "them is not found; ICMP is not used",
        f"Network services: each host found is asked on {netscan.describe_ports(port_list)} "
        f"— at most {services:,} attempts (about "
        f"{format_duration(_sweep_seconds(services, rate))}) if every address answers, "
        "usually far fewer",
        "These attempts are the estimate; the request budget, which is about requests, "
        "does not apply to them",
    ]
    if floor == Severity.HIGH:
        notes.append(
            "Quick profile: the lists of hosts and of open ports are informational and are "
            "not filed — choose Full to keep the inventory"
        )
    if rate < asked_rate:
        notes.append(
            f"Rate capped at {rate:g} attempts/second by this target's scan settings "
            f"(the plan asked for {asked_rate:g})"
        )
    needs_second = cfg.needs_second_approver(destructive=False)
    if needs_second:
        notes.append("Approval policy: someone other than the requester must approve this plan")
    return ScanPlan(
        test_classes=[TestClass.HOST_DISCOVERY, TestClass.NETWORK_SERVICES],
        severity_floor=floor,
        scope_hosts=[str(network)],
        estimated_requests=discovery + services,
        rate_per_second=rate,
        notes=notes,
        timeout_seconds=cfg.request_timeout_seconds,
        max_requests=cfg.max_requests_per_scan,
        user_agent=cfg.user_agent,
        second_approver_required=needs_second,
        ports=list(port_list),
        network=str(network),
    )
