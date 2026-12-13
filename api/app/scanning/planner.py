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
from collections.abc import Iterator, Mapping, Sequence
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
    ai_probes,
    api_attacks,
    api_objects,
    api_properties,
    api_registration,
    api_versions,
    attacks,
    cache_deception,
    content_discovery,
    design_checks,
    discovery_forms,
    dom_xss,
    flows,
    focus,
    function_writes,
    graphql_check,
    input_tests,
    netcreds,
    netprobe,
    netscan,
    place_probes,
    places,
    profiles,
    proof,
    prototype_pollution,
    resource_limits,
    session_checks,
    signin_flow,
    storage_names,
    target_settings,
    websockets,
    write_tactics,
    xss_confirm,
    zap,
    zap_rules,
)
from app.scanning import crawl as crawling
from app.scanning import destructive as destructive_checks
from app.scanning import graphql_mutations as graphql_mutation_tests
from app.scanning import impact as impact_classes
from app.scanning import render as rendering
from app.scanning import settings as scan_settings
from app.scanning.auth import MAX_LOGIN_REDIRECTS
from app.scanning.checks import (
    CORS_LOOKALIKE_REQUESTS,
    FOCUS_LEAVES_OUT,
    GRAPHQL_PATHS,
    MAX_PAGE_ATTEMPTS,
    MAX_PAGE_PARAMS,
    MAX_PARAM_FINDINGS,
    MAX_REDIRECT_BYPASS_PARAMS,
    MAX_REDIRECT_HOPS,
    MAX_ROBOTS_DIRS,
    MAX_SCRIPT_FETCHES,
    MAX_SENSITIVE_CATCH_ALLS,
    MAX_SOURCE_MAP_PROBES,
    NEVER_ABOVE_MEDIUM,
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


# Which built-in checks an intensity runs, and what a profile keeps, are data:
# app/scanning/profiles.yaml, read by app/scanning/profiles.py. Passive reads
# what the site serves; Active adds probes that carry made-up parameters and
# paths; Thorough adds wider enumeration.
class _ChecksByIntensity(Mapping[ScanIntensity, list[TestClass]]):
    """``_INTENSITY_CHECKS[intensity]`` as the profiles file has it now."""

    def __getitem__(self, intensity: ScanIntensity) -> list[TestClass]:
        return profiles.checks_of(intensity)

    def __iter__(self) -> Iterator[ScanIntensity]:
        return iter(ScanIntensity)

    def __len__(self) -> int:
        return len(ScanIntensity)


_INTENSITY_CHECKS = _ChecksByIntensity()


def _keeps_note(profile: ScanProfile) -> str:
    """What a plan says of the findings its profile keeps."""
    kept = profiles.get(profile)
    if kept.keeps_everything:
        return "report all severities"
    return (
        f"keep findings with a CVSS base score of {kept.keeps_cvss_at_least:g} or more"
        + (" (High and Critical)" if kept.keeps_cvss_at_least == profiles.HIGH_FROM else "")
        + "; a finding with no vector is kept by its label, High or above"
    )


def _floor(profile: ScanProfile) -> Severity:
    """The profile's floor as a label: for the notes of a plan, and for what
    is held to a label (app/scanning/profiles.py)."""
    return profiles.get(profile).severity_floor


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
    # A token renewed at a refresh address: one request each time, a few in a
    # run (app/scanning/auth.py, ``refresh``).
    renewals = REFRESHES_ALLOWED_FOR if (config.get("refresh_url") or "").strip() else 0
    if kind == TargetAuthKind.DIGEST:
        # The address that is asked, the challenge it draws and the answer to
        # it (app/scanning/digest.py).
        return MAX_LOGIN_REDIRECTS + 2
    if kind != TargetAuthKind.FORM:
        # Nothing is sent to log in; only a session with a check is watched.
        checked = (config.get("logged_in_url") or "").strip()
        return (MAX_LOGIN_REDIRECTS + 1 if checked else 0) + renewals
    legs = 1  # the credentials
    if config.get("prefetch_login", True) and (config.get("login_format") or "form") != "json":
        legs += 1  # the login page, read first
    if (config.get("logged_in_url") or "").strip():
        legs += 1  # the logged-in check
    # A password on a page of its own, and a one-time code on one.
    legs += bool(config.get("two_page_login"))
    legs += bool(config.get("totp_field")) and (config.get("totp_step") or "next") == "next"
    return legs * (MAX_LOGIN_REDIRECTS + 1) + renewals


# How many renewals of a token a plan's estimate allows for.
REFRESHES_ALLOWED_FOR = 4


def _unwatched_credentials(target: Target) -> bool:
    """Whether the target's credentials are pasted ones (a header, a cookie,
    a key) with no logged-in check: a session nothing can verify or watch
    (app/scanning/auth.py, ``is_logged_out``)."""
    kind = getattr(target, "auth_kind", TargetAuthKind.NONE)
    if kind in (
        None,
        TargetAuthKind.NONE,
        TargetAuthKind.FORM,
        TargetAuthKind.BROWSER,
        # Digest credentials are asked for and answered: the login sees
        # whether they are taken, and says so where the target never asked.
        TargetAuthKind.DIGEST,
    ):
        return False
    config = getattr(target, "auth_config", None) or {}
    return not (config.get("logged_in_url") or "").strip()


def _carried_notes(target: Target, accounts: Sequence[Any], engines: list[str]) -> list[str]:
    """What a reviewer should know of what the target's login — and each
    further account's — carries beside its kind: a client certificate, a
    signing rule, Digest credentials, a refresh address, a code a person
    types. Each says where something that sends on the scan's behalf (an
    engine, the scan's browser) is not given it."""
    from app.config import get_settings

    notes: list[str] = []
    holders = [target, *accounts]

    def config_of(holder: Any) -> dict:
        return getattr(holder, "auth_config", None) or {}

    def kind_of(holder: Any) -> Any:
        return getattr(holder, "auth_kind", None)

    named = " and ".join(engines)
    if config_of(target).get("client_certificate"):
        subject = str(config_of(target)["client_certificate"].get("subject") or "")[:120]
        notes.append(
            "Client certificate: every connection of the scan to the target's own origin "
            f"presents the target's certificate ({subject or 'no subject'}) — its requests, "
            "its sign-in and its browser alike."
            + (
                f" {named.upper()} NOT RUN: an engine makes its own connections and cannot "
                "be given the certificate; without it it would test something else than "
                "this scan does. This scan's result will say so, and be partial for it."
                if engines
                else ""
            )
        )
    elif any(config_of(a).get("client_certificate") for a in accounts):
        notes.append(
            "Client certificate: a further account of this target presents one of its own "
            "on the requests sent as it."
        )
    signs = [h for h in holders if config_of(h).get("signing")]
    if signs:
        notes.append(
            "Signed requests: every request to the target's own origin carries a signature "
            "computed for that request (HMAC, by the rule in the login's settings). The "
            "scan's browser sends its reads signed; a write it sends whose body the rule "
            "signs goes unsigned, and is counted."
            + (
                f" {named} run without the signature: what they report is what an unsigned "
                "client reaches."
                if engines and config_of(target).get("signing")
                else ""
            )
        )
    if any(kind_of(h) == TargetAuthKind.DIGEST for h in holders):
        notes.append(
            "Digest: the scan answers the target's Digest challenge on each request; the "
            "password itself is never sent."
            + (
                f" {named} run without the Digest credentials: what they report is what a "
                "visitor reaches."
                if engines and kind_of(target) == TargetAuthKind.DIGEST
                else ""
            )
        )
    if any(config_of(h).get("refresh_url") for h in holders):
        notes.append(
            "Token renewal: a token that is about to end, or that the target stops taking, "
            "is renewed at the login's refresh address before a whole sign-in is tried."
        )
    by_person = [
        "the scan's own account" if h is target else f"'{getattr(h, 'label', 'an account')}'"
        for h in holders
        if config_of(h).get("code_source") == "person"
    ]
    if by_person:
        minutes = max(1, round(get_settings().sign_in_code_wait_seconds / 60))
        notes.append(
            "A PERSON IS NEEDED AT THE SIGN-IN: "
            + ", ".join(by_person)
            + " sign(s) in with a code that is sent to a person. The scan waits up to "
            f"{minutes} minute(s) each time for someone who may run scans to type it on the "
            "scan's page — when it starts, and again if the session is lost. With nobody "
            "there the sign-in fails, and the scan with it. A scheduled scan of this target "
            "needs someone at hand. The checks that open a second session of an account "
            "leave such an account out."
        )
    return notes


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
        # …and, for a parameter a database complained about, the quote once
        # and twice more: what tells the query's own error from any error.
        per_url += 2 * MAX_PARAM_FINDINGS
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
        # security.txt in its two places, robots.txt, the cross-domain policies
        host += WELL_KNOWN_REQUESTS
    if TestClass.API_EXPOSURE in present:
        # each documentation path, one catch-all probe, each GraphQL endpoint,
        # and a description longer than a page once more, to its end
        host += len(wordlists.api_docs) + 1 + len(GRAPHQL_PATHS) + 1
        host += websockets.REQUEST_BOUND  # handshakes of the sockets the scripts name
        host += api_versions.REQUEST_BOUND  # the versioned addresses, at older versions
    if TestClass.DIRECTORY_LISTING in present:
        # Its own list, robots.txt, and the folders that file keeps robots out of.
        host += len(wordlists.dirs) + 1 + MAX_ROBOTS_DIRS
    if TestClass.SENSITIVE_FILES in present:
        # Each path, and a made-up name of the same shape for those that
        # answered with what looks like the file (a bounded number).
        host += len(wordlists.sensitive_files) + min(
            len(wordlists.sensitive_files), MAX_SENSITIVE_CATCH_ALLS
        )
    # The places beyond the query (the path, a few request headers, cookies)
    # that the reflection check and the injection probes also ask about.
    # What a crawl asks beside its pages: the answers of an API, redirects,
    # errors (crawling.others_cap). The checks run on what answered.
    crawl_others = crawling.others_cap(crawl_pages) if crawl_pages > 0 else 0
    host += place_probes.request_bound(present, max(urls, 1) + crawl_pages + crawl_others)
    total = per_url * max(urls, 1) + host
    if crawl_pages > 0:
        # The crawl's own fetches.
        total += crawl_pages + crawl_others + crawling.SEED_REQUESTS
        if TestClass.CLIENT_SCRIPTS not in present:
            # The pages' script files, read for the addresses they name (the
            # client-scripts check reads the same files, once for both).
            total += crawling.MAX_SCRIPTS_MINED
        if render:
            total += crawl_pages * rendering.MAX_REQUESTS_PER_PAGE  # what each page asks for
            # …and what the views kept in the fragment ask for beyond that.
            total += rendering.MAX_ROUTE_REQUESTS
            if TestClass.INPUT_REFLECTION in present:
                # The browser is asked whether a reflection it finds runs, and
                # whether a page's own script writes a parameter as markup.
                total += xss_confirm.request_bound() + dom_xss.request_bound()
                if TestClass.SECURITY_HEADERS in present:
                    # …and whether it draws a page that forbids no framing in
                    # a frame of another origin (scanning/framing.py).
                    from app.scanning import framing

                    total += framing.request_bound()
                # …and whether a page's script lets its address set a
                # property of every object.
                total += prototype_pollution.request_bound()
        # The per-page checks on what it found, and its discovered parameters.
        total += per_url * (crawl_pages + crawl_others)
        probes = (TestClass.INPUT_REFLECTION in present) + (TestClass.OPEN_REDIRECT in present)
        total += probes * crawling.MAX_PARAMS_PER_PAGE * (crawl_pages + crawl_others)
        if TestClass.OPEN_REDIRECT in present:
            # An address that redirects, asked about its own parameters: the
            # address once, each parameter, and a steering one in two more forms.
            total += crawling.MAX_REDIRECTING_ASKED * (
                MAX_PAGE_ATTEMPTS + crawling.MAX_PARAMS_PER_PAGE + 2 * MAX_REDIRECT_BYPASS_PARAMS
            )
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
    # The lowest CVSS base score a finding is kept at (the profile's, from
    # app/scanning/profiles.yaml); 0.0 keeps everything. ``severity_floor``
    # is the same floor as a label, for what is held to a label.
    cvss_floor: float = 0.0
    # Destructive classes, only populated when a destructive scan is authorized.
    destructive_classes: list[DestructiveClass] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    # Engine settings frozen at plan time, so the run matches what was approved.
    timeout_seconds: float = scan_settings.DEFAULTS.request_timeout_seconds
    max_requests: int = scan_settings.DEFAULTS.max_requests_per_scan
    # How long the run may go on, in seconds (0 = no limit).
    max_duration_seconds: int = scan_settings.DEFAULTS.max_scan_minutes * 60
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
    # Forms sent by GET the crawl submits, one submission each
    # (app/scanning/discovery_forms.py): 0 for a crawl that types nothing.
    crawl_forms: int = 0
    # Content discovery at Thorough, each part with its bound
    # (app/scanning/content_discovery.py): empty for a plan that has none.
    content_discovery: dict = field(default_factory=dict)
    # A port scan: the TCP ports it asks, frozen here; and, for a target that
    # is a network range, the range whose hosts are found first.
    ports: list[int] = field(default_factory=list)
    network: str = ""
    # What a port scan does beyond the connection attempts, frozen here
    # (app/scanning/netscan.py): the UDP ports sent one query each; a
    # greeting to each open TCP port that did not name itself; for a range,
    # an ICMP echo to each address; and, in a plan that holds both keys of
    # the destructive authorization, the built-in default credentials at the
    # services found.
    udp_ports: list[int] = field(default_factory=list)
    service_probes: bool = False
    icmp_discovery: bool = False
    network_logins: bool = False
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
    # A model writes requests in this run (app/ai/composer.py): how many of
    # them the run may send, how many addresses it works on, and how many
    # tokens it may take — frozen here, so the run is what was approved.
    model_requests: bool = False
    model_request_max: int = 0
    model_cases: int = 0
    model_tokens: int = 0
    # A Focus scan that stays on its approved functions: the base address is
    # not checked, nothing is taken from its pages, no sign-in page is guessed.
    focus_only: bool = False
    # The one finding this plan retests (app/scanning/retest_plans.py), and
    # the place its class is aimed at: ``{"finding_id", "title", "class",
    # "endpoint", "param", "aim": {"path", "name"}}``. Empty for any other plan.
    retest_of: dict = field(default_factory=dict)
    # What the plan's impact classes are worked out from, beside what it
    # runs (app/scanning/impact.py): whether the scan asked for both keys of
    # the destructive authorization, and whether its target has a login.
    destructive: bool = False
    signs_in: bool = False
    # The target's settings declare it an AI application, and this plan sends
    # the probes for one (scanning/ai_probes.py): it holds both keys with an
    # attack class and a function marked as taking a prompt. A run asks them
    # only where its approved plan says so.
    ai_application: bool = False

    @property
    def impact(self) -> list[str]:
        """The impact classes this plan carries, least first: what the run's
        client holds every request to."""
        labels: list[str] = [t.value for t in self.test_classes]
        labels += [d.value for d in self.destructive_classes]
        if self.crawl:
            labels.append(impact_classes.CRAWL)
        if self.model_requests:
            labels.append(impact_classes.MODEL_REQUESTS)
        return impact_classes.carried(
            labels,
            keys=self.destructive,
            zap_active=self.zap_active,
            discovers=bool(self.content_discovery.get("param_pages")),
            signs_in=self.signs_in,
            network_logins=self.network_logins,
        )

    def as_dict(self) -> dict:
        return {
            "test_classes": [t.value for t in self.test_classes],
            "impact": self.impact,
            "severity_floor": self.severity_floor.value,
            "cvss_floor": self.cvss_floor,
            "scope_hosts": self.scope_hosts,
            "estimated_requests": self.estimated_requests,
            "rate_per_second": self.rate_per_second,
            "scoped_endpoints": self.scoped_endpoints,
            "destructive_classes": [d.value for d in self.destructive_classes],
            "notes": self.notes,
            "timeout_seconds": self.timeout_seconds,
            "max_requests": self.max_requests,
            "max_duration_seconds": self.max_duration_seconds,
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
            **({"crawl_forms": self.crawl_forms} if self.crawl_forms else {}),
            **({"content_discovery": self.content_discovery} if self.content_discovery else {}),
            # Only where there is one: a plan without a port scan reads as it
            # always has.
            **({"ports": self.ports} if self.ports else {}),
            **({"network": self.network} if self.network else {}),
            **({"udp_ports": self.udp_ports} if self.udp_ports else {}),
            **({"service_probes": True} if self.service_probes else {}),
            **({"icmp_discovery": True} if self.icmp_discovery else {}),
            **({"network_logins": True} if self.network_logins else {}),
            **({"input_tests": self.input_tests} if self.input_tests else {}),
            **({"pages": self.pages} if self.pages else {}),
            **({"accounts": self.accounts} if self.accounts else {}),
            **(
                {"unoffered_properties": self.unoffered_properties}
                if self.unoffered_properties
                else {}
            ),
            **({"flow": self.flow} if self.flow else {}),
            # Only where it is so: a plan without it reads as it always has.
            **({"focus_only": True} if self.focus_only else {}),
            **({"account_functions": self.account_functions} if self.account_functions else {}),
            **({"graphql_mutations": self.graphql_mutations} if self.graphql_mutations else {}),
            **({"retest_of": self.retest_of} if self.retest_of else {}),
            **({"ai_application": True} if self.ai_application else {}),
            # Only where it is so: a plan without it reads as it always has.
            **(
                {
                    "model_requests": True,
                    "model_request_max": self.model_request_max,
                    "model_cases": self.model_cases,
                    "model_tokens": self.model_tokens,
                }
                if self.model_requests
                else {}
            ),
        }


# What a run may send as requests a model wrote, the addresses it works on,
# and the tokens it may take, unless a plan states less.
MODEL_REQUEST_MAX = 2000
MODEL_CASES = 12
MODEL_TOKENS = 600_000


def _model_notes(destructive: bool) -> list[str]:
    """What a reviewer is told of a plan in which a model writes requests."""
    keys = (
        "With both keys it writes VALUES, and requests by POST, PUT and PATCH: each does "
        "what the request does, and what it makes stays. Never DELETE"
        if destructive
        else "Without both keys it writes no value: it may look (a GET of a path) and ask a "
        "place as another account"
    )
    return [
        "Requests a model writes: a model is shown the places of up to "
        f"{MODEL_CASES} addresses, one at a time, and writes requests for them — at most "
        f"{MODEL_REQUEST_MAX} in this run, each checked by the engine before it is sent and "
        "sent through the scan like any other request: this target's address only, the "
        f"excluded paths, the rate, this plan's request budget. {keys}. What an answer "
        "showed is decided by code, never by the model. Its values are screened by rule, "
        "not held to a fixed list as the attack classes' own are. An excerpt of the answers "
        "to its own requests is shown to the model, masked and cut: content of the target "
        "at the model's provider"
    ]


def _zap_active_notes(cfg: ScanSettings, rate: float) -> list[str]:
    """What a reviewer is told about a plan in which ZAP attacks."""
    zap_rate = max(1, math.floor(rate))
    rules = zap_rules.enabled(cfg.zap_active_stored_xss)
    never = len(zap_rules.NEVER)
    return [
        "ZAP: an ACTIVE scan — ZAP sends attack requests, only to what this plan hands it. "
        "Its spider does not run: each page, form and link of the run and each approved "
        f"function is requested once (up to {zap.MAX_SEEDS}), and ZAP attacks the "
        "parameters of those requests (address and body; not path, headers or cookies). "
        "Logins, file uploads, logouts and anything named delete, cancel or pay are not "
        "handed over. A POST form is sent many times, doing what it does each time: what it "
        f"creates stays. At most {zap_rate} request(s)/second for at most "
        f"{format_duration(cfg.zap_active_timeout_seconds)}; counted against this "
        "plan's request budget, and stopped where that is reached",
        f"ZAP: only {len(rules)} vetted rules run — ids "
        + ", ".join(str(r.id) for r in rules)
        + ". All other rules are off, including any a newer ZAP adds. "
        f"{never} rule(s) never run: those that exhaust or crash the target, read its "
        "memory, send DELETE or PUT, upload files or need an outside service. "
        + (
            "Persistent cross-site scripting IS among them (switched on in Scan "
            "configuration): it writes script text into what the target keeps, and that "
            "stays there"
            if cfg.zap_active_stored_xss
            else "Persistent cross-site scripting is off: it leaves script text on the "
            "target; an Admin can switch it on in Scan configuration"
        ),
        "ZAP: timing findings are checked again. Up to "
        f"{zap.MAX_TIMING_CLAIMS} pauses ZAP reports are re-sent by the scan's own client, "
        "twice as ZAP sent them and twice with a plain value; only a pause seen both times "
        "is filed, and the run names the others. Information-only results are listed with "
        "the run, not filed",
        "ZAP: a reflected script it reports is checked again. Up to "
        f"{zap.MAX_REFLECTION_CLAIMS} are asked once more by the scan's own client, with a "
        "marker in place of ZAP's script: only where the characters that end a context come "
        "back as they were sent — in the answer, or on the page it leads to — is the finding "
        "filed. A form sent by POST is sent once more for it",
        "ZAP: excluded paths and the attack list bind ZAP through its own configuration, "
        "not the proxy — inside HTTPS the proxy sees the host, not the path. Host, port, "
        "window and kill switch are held by the proxy as for everything else",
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
        f"{format_duration(cfg.zap_timeout_seconds)}, through the scope proxy; counted "
        "against this plan's request budget, and stopped where that is reached"
    )
    if scoped:
        notes = [
            "ZAP: a passive scan of the approved function paths — each is requested once "
            "(GET) and ZAP reads the responses; no spider, no attack requests. " + limits
        ]
    else:
        notes = [
            "ZAP: a passive scan — its spider follows links and GET forms (no POST forms, "
            "no logout links) and ZAP reads the responses; no attack requests. " + limits
        ]
    if rate < 1:
        notes.append(
            f"ZAP cannot go below 1 request/second: it runs at 1, above this plan's rate "
            f"of {rate:g} — leave ZAP out if that is too fast for this target"
        )
    if tsettings.excluded_paths:
        # Said plainly, as for Nuclei: the scope proxy tunnels HTTPS and sees
        # host and port, not paths, so this rests on ZAP doing as it is told.
        notes.append(
            "ZAP is told to skip this target's excluded paths, but only ZAP enforces it, "
            "not the built-in checks' transport — leave ZAP out if those paths must never "
            "be requested"
        )
    return notes


def normalize_intensity(intensity: ScanIntensity) -> ScanIntensity:
    return ScanIntensity.ACTIVE if intensity == ScanIntensity.SAFE else intensity


_SENDS_ITS_OWN_LOGIN = (TargetAuthKind.FORM,)


def _sends_its_own(holder: Any) -> bool:
    """Whether a class may sign this account in again by itself: a form or
    JSON login the scan sends — and not one whose code a person types."""
    config = getattr(holder, "auth_config", None) or {}
    return (
        getattr(holder, "auth_kind", None) in _SENDS_ITS_OWN_LOGIN
        and config.get("code_source") != "person"
    )


def _sign_in_sql_note(target: Target, further: Sequence[Any], signs_in: bool) -> str:
    """What the SQL injection class sends the target's own sign-in
    (``signin_tests.check_sql``)."""
    sends_its_own = _sends_its_own(target) or any(_sends_its_own(a) for a in further)
    if not signs_in or not sends_its_own:
        return ""  # nothing is sent there, and the class's own notes say what is
    return (
        "Destructive: the target's own sign-in is sent failed sign-ins for a user that "
        "does not exist, with SQL syntax (a quote, two quotes, a pause) in the user name "
        "and then the password, to see whether input reaches a database query. Nothing "
        "that could be true or sign anyone in is sent, and nothing is read from the "
        f"database. At most {attacks.SIGN_IN_SQL_REQUESTS} request(s), within the class's "
        "bound"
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
        f"does not exist and for the account '{tsettings.reset_account}', whose mailbox the "
        "tester owns: ONE RESET MAIL IS SENT, to that account, and nothing in it is used"
        if tsettings.has_reset_test
        else "No password-reset form is sent: the target's settings name none"
    )
    if not signs_in:
        return (
            "Destructive: the sign-in is not tested for telling user names apart — the "
            "scan does not sign in, so it knows no real account. " + reset
        )
    usable = sorted(
        ((int(a.rank), str(a.label), a) for a in further if _sends_its_own(a)),
        key=lambda t: t[:2],
    )
    if usable:
        who, holder = f"the account '{usable[0][1]}'", usable[0][2]
    elif _sends_its_own(target):
        who, holder = (
            "THE SCAN'S OWN ACCOUNT (no further account signs in with a form: add one under "
            "Login to spare this one)",
            target,
        )
    else:
        return (
            "Destructive: the sign-in is not tested for telling user names apart — no "
            "account signs in with a form or JSON login the scan sends itself. " + reset
        )
    config = getattr(holder, "auth_config", None) or {}
    coded = str(config.get("totp_step") or "") == "next"
    return (
        "Destructive: the target's own sign-in is sent "
        f"{attacks.SIGN_IN_WRONG_PASSWORDS} wrong passwords for a user name that does not "
        f"exist and {attacks.SIGN_IN_WRONG_PASSWORDS} for {who}, alternately, then that "
        "account signs in once properly. No password that could be right is guessed. "
        + (
            f"The account '{usable[0][1]}' is then sent {attacks.SIGN_IN_PASSWORD_TRIES} more "
            "wrong passwords in a row and signed in again, to see whether attempts are "
            "limited: IF IT LOCKS AN ACCOUNT, THAT ACCOUNT IS LOCKED AND THE RUN CANNOT "
            "UNLOCK IT. "
            if usable
            else "No wrong passwords in a row: the scan's own account is spared, and no "
            "further account signs in with a form. "
        )
        + (
            "Its login asks for a one-time code on a step of its own: a second session is "
            f"sent up to {attacks.SIGN_IN_WRONG_CODES} wrong codes, then the right one. "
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
    model_requests: bool = False,
    design_rules: Sequence[Mapping[str, Any]] = (),
    focus_only: bool = True,
    retest_of: Mapping[str, Any] | None = None,
) -> ScanPlan:
    """Resolve a scan request into the concrete plan a human reviews.

    ``design_rules``: the rules of the target's design a person approved, as
    a run is handed them (app/design/rules.py). The access matrix asks the
    ones about who may reach what; the plan says so and counts them.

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
    again.

    ``retest_of`` makes the plan the retest of one finding
    (app/scanning/retest_plans.py): its class is aimed at the finding's place
    — the ``pages`` given are the only pages it is given, not the base address
    beside them — and the tests of the target's own sign-in, which take the
    sign-in as a whole, are not part of it."""
    cfg = settings or scan_settings.DEFAULTS
    wl = wordlists or DEFAULT_WORDLISTS
    port_list = tuple(ports) if ports else netscan.COMMON_PORTS
    if getattr(target, "type", None) == TargetType.NETWORK_RANGE:
        return _range_plan(profile, intensity, target, cfg, port_list, rate_per_second, destructive)
    if only_checks is not None:
        wanted = set(only_checks)
        selected = [c for c in BASELINE_TEST_CLASSES if c in wanted]
    else:
        selected = profiles.checks_of(intensity)
    # A Quick scan keeps High and Critical findings only. A check none of
    # whose rules is rated above Medium can add nothing to it, so its requests
    # are not sent — unless a person asked for that check by name.
    below_floor = (
        [c for c in selected if c in NEVER_ABOVE_MEDIUM]
        if only_checks is None and _floor(profile) == Severity.HIGH
        else []
    )
    selected = [c for c in selected if c not in below_floor]
    # A Focus scan stays on the functions a person approved. The checks that
    # ask addresses of their own choosing — fixed paths under the origin, the
    # usual places of an API description — are not part of it, asked for by
    # name or not: the scan's client refuses a request to any other path
    # (transport.ScopedHttpClient.only_paths), so such a check could only be
    # refused. A plan told not to stay (``focus_only`` off) runs them.
    stays = bool(focus_only and profiles.get(profile).functions_only and scoped_endpoints)
    off_scope = [c for c in selected if c in FOCUS_LEAVES_OUT] if stays else []
    selected = [c for c in selected if c not in off_scope]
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
    # Neither runs in a Focus scan that stays on its functions. An engine
    # asks addresses of its own choosing (a template's paths, a spider's
    # links), and over TLS the scope proxy sees the host it connects to and
    # not the path it asks: it could not be held to the functions.
    engines_left_out = [
        name for name, runs in (("Nuclei", run_nuclei), ("ZAP", run_zap)) if runs and stays
    ]
    if stays:
        run_nuclei = run_zap = False
    # ZAP attacks only in a scan that may send what an attack sends: both
    # keys. Asked for without them, ZAP reads passively — the caller has
    # refused the request before it got here; this is the second lock.
    run_zap_active = run_zap and zap_active and destructive
    floor = _floor(profile)
    scoped = scoped_endpoints or []
    # A Focus scan stays on the functions a human approved; a crawl would widen it.
    run_crawl = crawl and profiles.get(profile).crawls != "never"
    # Rendering is a way of crawling: without a crawl there are no pages to render.
    run_render = render and run_crawl and render_available
    # How far the crawl reads is the intensity's (Scan configuration).
    crawl_pages = cfg.crawl_pages_for(intensity)
    crawl_depth = cfg.crawl_depth_for(intensity)
    # A crawl that reads only (Passive) types nothing into a form.
    crawl_forms = (
        discovery_forms.MAX_FORMS_SUBMITTED
        if run_crawl and normalize_intensity(intensity) != ScanIntensity.PASSIVE
        else 0
    )
    login = login_requests(target)
    est = estimate_requests(
        checks,
        wl,
        urls=1 + len(scoped),
        crawl_pages=crawl_pages if run_crawl else 0,
        login=login,
        render=run_render,
    )
    # Each scoped function is asked once before anything is tested there, to
    # see that it is there (runner._functions_not_there).
    est += len(scoped)

    # Content discovery beyond the lists, at Thorough: one level beneath
    # the directories that answered, copies beside the files the crawl read,
    # and the parameter names its pages are asked about. Not for a Focus
    # scan: it stays on its functions.
    discovery = content_discovery.planned(
        normalize_intensity(intensity), checks, run_crawl, focus=profile == ScanProfile.FOCUS
    )
    est += content_discovery.request_bound(discovery, len(wl.dirs), len(wl.param_names))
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
    tests_sign_ins = (
        signs_in
        and not retest_of
        and any(destructive_checks.uses_the_sign_in(d) for d in destructive_classes)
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
        # (It follows no links in a Focus scan that stays on its functions.)
        est += access_matrix.request_bound(1 + len(further), 0 if stays else crawl_pages)
        # …and the objects under the approved functions, asked for the same way.
        est += api_objects.request_bound(1 + len(further), functions)
        # …and read once each for what they show beside what their writes offer.
        est += api_properties.note_bound(1 + len(further), functions)
        # …and the rules of the target's design about who may reach what.
        est += design_checks.request_bound(design_rules, 1 + len(further))
        # …and a few pages of an account asked under a name a cache keeps.
        est += cache_deception.request_bound(1 + len(further))
    # Of what an earlier run noted of those objects, what this plan sends
    # changed: only with the class that writes as an account, and a further
    # account to write as.
    listed_properties = api_properties.planned(unoffered, functions) if writes_as_accounts else []
    # The idle-session test: only where the target's settings name a wait.
    idle_minutes = target_settings.load(target).idle_session_minutes
    if TestClass.SESSION_MANAGEMENT in checks:
        est += session_checks.request_bound(
            max([login, *(login_requests(a) for a in further)]), idle=bool(idle_minutes)
        )
    if port_scan:
        # Run with the built-in checks, before the engines: it goes through
        # the scan's own client, not the scope proxy.
        checks.append(TestClass.NETWORK_SERVICES)
        est += netscan_attempts(port_list, hosts=1, logins=destructive and attack_classes)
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
    # Nuclei keeps to the plan's own rate, under its setting as a ceiling.
    nuclei_ceiling = tsettings.cap_engine_rate(cfg.nuclei_rate_limit)
    nuclei_rate = scan_settings.nuclei_rate(rate, nuclei_ceiling)
    # Pages to go back to: for the classes, where no crawl finds them anew.
    given_pages = (
        _own_pages(target, pages, crawl_pages)
        # …and for ZAP, where it attacks: what it is handed is read off them.
        # …and for a model that writes requests: the places it is shown.
        if (destructive_classes or run_zap_active or model_requests) and not run_crawl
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
            "Non-destructive: the built-in checks send GET/HEAD/OPTIONS only and all traffic "
            "is scope-enforced; each external engine's note says what holds it to that"
        )
    else:
        method_note = "Non-destructive: GET/HEAD/OPTIONS only, all traffic scope-enforced"
    selection = "custom selection" if only_checks is not None else "intensity"
    notes = [
        f"{profile.value.title()} profile — " + _keeps_note(profile),
        f"{normalize_intensity(intensity).value.title()} {selection} — "
        f"{len(checks)} check types at {rate:g} requests/second",
        method_note,
    ]
    if skipped:
        notes.append(
            "Switched off in Scan configuration, not run: "
            + ", ".join(c.value.replace("_", " ") for c in skipped)
        )
    if _unwatched_credentials(target):
        notes.append(
            "NO LOGGED-IN CHECK: this target's credentials are sent as they were pasted, and "
            "nothing is set that shows they are accepted. The scan cannot tell whether it is "
            "signed in, nor notice the credentials expiring while it runs: what it reports "
            "may be what a visitor reaches. Set a logged-in check on the target (an address "
            "only a signed-in account is served) before relying on this scan."
        )
    if stays:
        notes.append(
            "Focus: only the approved functions are asked — each once first, to see that it "
            "is there — and the sign-in. The base address, its forms and links, and guessed "
            "sign-in pages are not."
            + " A request to any other path is refused by the scan's own client."
            + (
                " The account check asks the functions' objects and follows no links."
                if TestClass.ACCESS_MATRIX in checks
                else ""
            )
            + (
                " Not run, since they ask addresses of their own choosing: "
                + ", ".join([c.value.replace("_", " ") for c in off_scope] + engines_left_out)
                + '. A Focus scan started with "stay on the functions" switched off '
                "runs them."
                if off_scope or engines_left_out
                else ""
            )
        )
    if below_floor:
        notes.append(
            "Not run, since a Quick scan keeps High and Critical findings only and none of "
            "their findings is rated above Medium: "
            + ", ".join(c.value.replace("_", " ") for c in below_floor)
            + ". A Full scan runs them."
        )
    if profile == ScanProfile.QUICK and not run_crawl:
        notes.append(
            "This Quick scan checks the base address only: it does not crawl unless asked to. "
            "A Full scan crawls the application."
        )
    if rate < asked_rate:
        notes.append(
            f"Rate capped at {rate:g} requests/second by "
            f"{target_settings.rate_cap_source(target)} (the plan asked for {asked_rate:g})"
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
    if place_probes.CHECKS & set(checks):
        notes.append(
            "Beyond query parameters: the reflection check and the injection probes also "
            f"ask about up to {place_probes.MAX_PLACES_PER_RUN} other places a run — path "
            "segments that hold an id or a file name, the request headers "
            + ", ".join(places.PROBED_HEADERS)
            + ", and cookies the application set that are not the session. GET only; no line "
            "break is sent in a header. A database's complaint about a quote is asked about "
            "twice more (the quote once, and twice) to tell the query's own error from any"
        )
    if {TestClass.OPEN_REDIRECT, TestClass.INJECTION_PROBES} & set(checks):
        notes.append(
            f"At up to {place_probes.MAX_QUERY_PLACES_PER_RUN} query parameters that hold a "
            "value: "
            + " and ".join(
                said
                for check, said in (
                    (
                        TestClass.OPEN_REDIRECT,
                        "one that holds an address of another site is given an address of ours "
                        "that carries the allowed one inside it (a redirect behind an "
                        "allow-list)",
                    ),
                    (
                        TestClass.INJECTION_PROBES,
                        "each is sent once as an object holding a comparison, to see whether "
                        "it is taken as a query operator (document databases)",
                    ),
                )
                if check in checks
            )
            + ". GET only"
        )
    if TestClass.INJECTION_PROBES in checks:
        notes.append(
            f"Injection probes: up to {active_probes.MAX_INJECTION_PARAMS} parameters a page "
            "are sent a template expression and a line break; one that names a file is also "
            "asked for /etc/passwd and win.ini by path traversal (world-readable files; one "
            "line kept as evidence). GET only; nothing is changed"
        )
    if TestClass.OUT_OF_BAND in checks:
        notes.append(
            f"Out of band: up to {active_probes.MAX_OOB_PARAMS} address parameters a page, "
            "and two request headers once, are given a RiftScope callback address; a request "
            "arriving there shows the server fetches what it is handed. The listener answers "
            "with two bytes and serves nothing else"
        )
    if TestClass.ACCESS_MATRIX in checks:
        named = ", ".join(f"'{a['label']}'" for a in listed)
        most = access_matrix.request_bound(len(listed), crawl_pages)
        notes.append(
            f"Access matrix: the site is crawled again as each account ({named}) and with no "
            f"session, up to {crawl_pages} page(s) each, GET only; up to "
            f"{access_matrix.MAX_ASKED} pages one account sees are then requested as lower- "
            "and same-rank accounts and as nobody. Nothing is changed; at most "
            f"{most:,} request(s)"
            + (
                ""
                if further
                else ". This target has one account: its pages are asked for only as "
                "nobody — add accounts under Login to ask as another"
            )
        )
        notes.append(
            f"Access matrix: up to {cache_deception.MAX_PAGES} pages of an account are also "
            "asked for, as that account, under two names a cache would keep (a made-up .css "
            "under the page's path, and ;.css after it), and — where one is answered with the "
            "page and nothing forbids a cache to keep it — once more with no session. GET "
            f"only; at most {cache_deception.request_bound(len(listed)):,} request(s). Where a "
            "cache is in front of the target it then keeps the page of one of the scan's own "
            "accounts under a random name, until the cache lets go of it"
        )
        named_objects = [f for f in functions if f.method == "GET" and f.placeholders]
        if named_objects:
            notes.append(
                f"Access matrix: {len(named_objects)} approved GET function(s) that name an "
                "object in their path are asked for one account's object — as that account "
                "(twice), as same-rank and lower accounts, and as nobody (up to "
                f"{api_objects.MAX_READ_FUNCTIONS} functions; at most "
                f"{api_objects.request_bound(len(listed), functions):,} request(s)). GET only"
            )
        asked_rules = [r for r in design_rules if r.get("kind") in ("permission", "ownership")]
        if asked_rules:
            notes.append(
                f"Access matrix: {len(asked_rules)} rule(s) of the target's design about who "
                "may reach what are asked of it — as the account a rule names, as the "
                "accounts it leaves out and as nobody (up to "
                f"{design_checks.MAX_RULES} rules; at most "
                f"{design_checks.request_bound(design_rules, len(listed)):,} request(s)). "
                "GET only"
            )
        noting = api_properties.note_bound(len(listed), functions)
        if noting:
            notes.append(
                "Access matrix: for up to "
                f"{api_properties.MAX_FUNCTIONS} approved PUT/PATCH functions, one object of "
                "the lowest-ranked account is read, and properties it shows that the write's "
                "specification does not offer are recorded — names only, no values (at most "
                f"{noting:,} request(s)). GET only: nothing is sent changed. A later plan "
                "that holds both keys lists them, and sends only what it lists"
            )
    if TestClass.SESSION_MANAGEMENT in checks:
        notes.append(
            "Session handling: one account signs in a second time, and that session is "
            "signed out by the target's logout address (a further account if there is one, "
            "else the scan's own — never its running session). Where a one-time code has a "
            "page of its own, only the steps before it are repeated. Tokens are read "
            "without sending anything. The logged-in check of one account is asked three "
            "more times with the cookies or token of its session replaced by nothing, a "
            "made-up value and 8,192 characters: a signed-in page for any of them is a "
            "server that fails open"
        )
        notes.append(
            "Session handling: the account's first session is asked once beside the second "
            "(does it still stand, and does a page say so); the identifiers of the run's own "
            "sessions are read for how they are made, without a request; and where the login "
            'form has a "remember me" box, the account signs in once more with it ticked and '
            "the cookie that comes of it is read — that session stays signed in on the target. "
            "What the scan's browser asked while it signed in (an authorization request) is "
            "read for a missing state, the implicit flow and a missing code challenge"
            + (
                "; with both keys, an authorization endpoint on the target's own host is asked "
                f"again up to {signin_flow.REQUEST_BOUND} times with its return address at "
                "another host and at a path beside the client's — by GET, with no session and "
                "asking for no prompt, so that no code is issued"
                if destructive
                else ""
            )
        )
        if idle_minutes:
            notes.append(
                f"Session handling: the target's settings name {idle_minutes} minute(s) as the "
                "time after which an unused session should have ended. One account signs in "
                "once more when the run begins; nothing is sent with that session, and it is "
                "asked whether it is still signed in when the run has done everything else. "
                f"THE RUN DOES NOT WAIT: if it ends in under {idle_minutes} minute(s), the idle "
                "session is not asked, and the run says so"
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
            f"{graphql_check.MAX_FIELDS} query fields are sent a quote in a string argument, "
            "and the answers checked for a database error or a stack trace. "
            + (
                "Queries here; the only mutations sent are those listed by name below — "
                if listed_mutations
                else "Queries only — never a mutation — "
            )
            + (
                "by POST where the endpoint takes one (this scan is authorized for it), else by GET"
                if destructive
                else "and by GET only: an endpoint that needs POST, or errors on every GET, "
                "is reported as not tested"
            )
            + ". A found endpoint and "
            f"{len(graphql_check.CONSOLE_PATHS)} usual query-console addresses are each "
            "requested once, without the scan's session"
        )
        notes.extend(
            graphql_mutation_tests.plan_notes(
                listed_mutations.get("mutations") or [],
                len(listed_mutations.get("pages") or []),
                browser=render_available,
                held_back=mutations_held_back,
            )
        )
        notes.append(
            "GraphQL limits: where the schema is known, one query nested "
            f"{resource_limits.DEPTH} levels deep along fields that lead back to their own "
            "type — each list asked for one item, and never along a list that cannot be — "
            f"and one that asks __typename under {resource_limits.ALIASES} aliases, "
            "are each sent once and held against a shallow query — to see whether the "
            "endpoint sets a limit. Queries only; nothing is repeated"
        )
    if TestClass.CLIENT_SCRIPTS in checks:
        notes.append(
            "Storage and names: the pages and the target's own scripts are read for the "
            "addresses of cloud storage, which are listed — nothing is asked of a storage "
            f"service — and for host names of the target's own domain, up to "
            f"{storage_names.MAX_LOOKUPS} of which are looked up (a question to the "
            "resolver, not a request to the name) to report one that no longer resolves"
        )
    if TestClass.INJECTION_PROBES in checks:
        notes.append(
            "Page sizes: a list's page-size parameter (limit, per_page, size, page_size, "
            "count, top, first) is asked as it is, with ten times that size, and once with "
            f"{resource_limits.MOST:,}, and the items in each answer are counted — three "
            "GETs a parameter, one answer each, cut by the scanner at its usual limit for a "
            "body. Nothing is repeated to look for a rate limit"
        )
    if write_tactics.planned(checks, destructive_classes) and not flow_plan:
        # The state-changing tactics of the injection probes
        # (scanning/write_tactics.py): the bodies of requests that write.
        # Only in a plan that attacks with a class this deployment runs: one
        # that holds both keys for its input tests or its mutations alone
        # attacks nothing else. The classes read each page once between
        # them, and that is in their part of the estimate.
        write_functions = api_attacks.functions_of(scoped) if scoped else []
        write_bound = write_tactics.request_bound(
            functions=sum(
                1 for f in write_functions if f.method in ("POST", "PUT", "PATCH") and f.body
            ),
        )
        est += write_bound
        notes.extend(
            write_tactics.plan_notes(
                prompts=[f"{f.method} {f.path}" for f in write_functions if f.takes_prompt],
                listener=oob_available,
                bound=write_bound,
            )
        )
    # A target a person declared an AI application (its scan settings): the
    # probes for one (scanning/ai_probes.py) ride with the tactics above, at
    # the functions marked as taking a prompt. Declared, and none is sent —
    # no such function, or no keys — the plan says that too.
    ai_application = False
    if TestClass.INJECTION_PROBES in checks and target_settings.load(target).ai_application:
        ai_functions = api_attacks.functions_of(scoped) if scoped else []
        ai_prompts = [f"{f.method} {f.path}" for f in ai_functions if f.takes_prompt]
        ai_keys = write_tactics.planned(checks, destructive_classes) and not flow_plan
        ai_application = ai_keys and bool(ai_prompts)
        if ai_application:
            est += ai_probes.request_bound(features=len(ai_prompts))
        notes.extend(
            ai_probes.plan_notes(
                prompts=ai_prompts,
                stores_text=[
                    store.where for store in ai_probes.stores(ai_functions, ai_probes.LONGEST)
                ],
                accounts=(1 + len(further)) if signs_in else 0,
                keys=ai_keys,
            )
        )
    if run_inputs:
        posted = sum(1 for f in input_plan.get("forms") or [] if input_tests.is_post(f))
        own_values = sum(
            len(f.get("samples") or {}) + sum(1 for c in f.get("cases") or [] if "value" in c)
            for f in input_plan.get("forms") or []
        )
        notes.append(
            f"Input tests: {input_cases} test(s) on {input_forms} form(s), approved with this "
            "plan. Each form is sent as a browser would, once with valid values and once per "
            "test with one field breaking a rule its page states (required, length, pattern, "
            "type, range, choices) or holding an odd value of its kind (an amount of zero, a "
            "date that does not exist). Redirects on the target's own site are followed (up "
            f"to {input_tests.MAX_FOLLOW} steps). At most "
            f"{input_tests.request_bound(input_plan):,} request(s). Forms named delete, "
            "cancel or purchase, logins and file uploads are left alone; a form whose valid "
            "submission is refused gets no tests"
        )
        notes.append(
            "Input tests: the engine makes the values it sends from the page's own rules"
            + (
                f"; {own_values} value(s) are the plan's own — each at most "
                f"{input_tests.MAX_PROPOSED_CHARS} letters, digits and plain separators, checked "
                "against its rule and listed with the tests"
                if own_values
                else ""
            )
        )
        if oob_available:
            notes.append(
                "Input tests: a field that asks for a web address (by its type, its name or "
                f"the example its page shows; up to {input_tests.MAX_CALLBACK_FIELDS} a run) is "
                "given an address of the callback listener in the form's valid submission, "
                "where the listener is running — if the server goes and gets it, that is "
                "reported. No request is added for it"
            )
        if posted:
            notes.append(
                f"Input tests: {posted} of the forms are sent by POST — each submission does "
                "what the form does, once valid and once per test. A form that creates "
                "something (an account, a message) creates one each time, and it stays on the "
                "target. A form showing saved data (a profile, settings) is sent back as shown, "
                "without passwords or secrets, and once more after its tests to restore it — "
                "which a scan stopped midway cannot do"
            )
        if input_tests.asks_browser(input_plan):
            asked = sum(
                1
                for form in input_plan.get("forms") or []
                for case in input_tests.asked_cases(form)
                if input_tests.TESTS[str(case.get("test"))].asked
            )
            notes.append(
                f"Input tests: {asked} of the tests check rules only a page's script knows (an "
                "empty value, one character, a very long one). First a browser inside the "
                "scanner fills and submits the form with every request blocked; the engine "
                "then sends only the values the page refused, and lists the others as not "
                "sent. The target's scripts run in a browser inside the scanner"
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
                "script. A browser inside the scanner fills and submits each once to capture "
                "the request (it is stopped there; the browser sends nothing but GETs); the "
                "engine then sends it itself, once valid and once per test, each time doing "
                "what the form does. Up to "
                f"{input_tests.browser_loads(input_plan)} page load(s), each request asked of "
                "this scan first. The target's scripts run in a browser inside the scanner"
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
                f"Input tests: {len(kept_fields)} test(s) change a hidden, read-only or "
                f"disabled field ({named}"
                + (", …" if len(set(kept_fields)) > 8 else "")
                + ") to another value of its kind (a number one lower, a yes for a no). If the "
                "application takes it, what the page fixed — a price, a state — changes until "
                "the form's values are put back; a form that creates something keeps it"
            )
        forged = sum(1 for f in planned_forms if f.get("form_tests"))
        if forged:
            notes.append(
                f"Input tests: {forged} of the POST forms are also sent as another site would "
                "— without the anti-forgery token, with another site as the origin "
                f"({input_tests.FOREIGN_SITE}), and both: up to three more submissions a form, "
                "each doing what the form does. Nothing is sent to another site"
            )
        swept = len(input_tests.sweep_pages(input_plan))
        if swept:
            notes.append(
                f"Input tests: afterwards, {swept} page(s) are read again to see whether a "
                "marked value a form kept comes back unescaped. The value is a marker and four "
                "characters, not a script"
            )
        if getattr(target, "auth_kind", None) not in (None, TargetAuthKind.NONE):
            notes.append(
                "Input tests: this scan signs in, so forms act on its account — no password is "
                "sent with a form (one that sets a password is not tested), and a field holding "
                "the scan's user name is left as it is"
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
            f"Network services: TCP connections to {netscan.describe_ports(port_list)} of "
            f"{target.hostname}, beyond the application's port. {_tcp_note()} "
            f"About {format_duration(_sweep_seconds(len(port_list), rate))} at this plan's "
            "rate; in the estimate, not counted against the request budget"
        )
        notes.append(_UDP_NOTE)
        if destructive and attack_classes:
            notes.append(_LOGINS_NOTE)
    if run_crawl:
        notes.append(
            f"Crawl included: up to {crawl_pages} same-origin page(s), "
            f"{crawl_depth} link(s) deep, GET only — and up to "
            f"{crawling.others_cap(crawl_pages)} further address(es) that turn out "
            "to be no page (an API's answers, redirects); per-page checks run on each "
            "address that answered, within the estimate"
        )
        if crawl_forms:
            notes.append(
                f"Crawl: up to {crawl_forms} form(s) sent by GET (a search, a filter, a "
                "list's paging) are submitted once each, with a value of the kind each field "
                "asks for, and what they answer is read like a page, within the page cap. "
                "Not a login, not a form that sends a message, not one named for what it "
                "does; a form sent by POST is never submitted by the crawl"
            )
    elif crawl:
        notes.append("Crawl not included: a Focus scan stays on its approved functions")
    if discovery:
        notes.append(content_discovery.note(discovery))
    if run_render:
        notes.append(
            "Crawl: pages are also rendered in a browser (Chromium) to find links and "
            "requests made by scripts. Every request a page makes goes through this scan's "
            "rules (same origin, GET only, excluded paths, rate, budget), up to "
            f"{rendering.MAX_REQUESTS_PER_PAGE} a page — and, where an application keeps "
            f"its views after a # in the address, up to {rendering.MAX_HASH_ROUTES} of them "
            f"are opened, with up to {rendering.MAX_ROUTE_REQUESTS} further requests for all "
            "of them. Nothing is clicked. The target's scripts run in a browser inside the "
            "scanner"
        )
        if TestClass.INPUT_REFLECTION in checks:
            notes.append(
                "Reflected XSS is confirmed in that browser: up to "
                f"{xss_confirm.MAX_FINDINGS} reflections are loaded with a script in the "
                "parameter (a few variations) to see whether it runs. It only sets a variable "
                "in the scanner's browser; nothing is stored on the target"
            )
            notes.append(
                "DOM-based XSS is looked for there too: up to "
                f"{dom_xss.MAX_PAGES} pages are loaded with a script in a parameter the crawl "
                f"saw ({dom_xss.MAX_PARAMS} parameters a page, {dom_xss.VARIATIONS} "
                f"variations), and up to {dom_xss.MAX_VIEWS} views kept after a # with a "
                "parameter each was seen to pass on, to see whether the page's own script "
                "writes it into the document. GET only, in the scanner's browser"
            )
            if TestClass.SECURITY_HEADERS in checks:
                from app.scanning import framing

                notes.append(
                    f"Framing is tried in that browser: up to {framing.MAX_PAGES} pages that "
                    "send neither X-Frame-Options nor a frame-ancestors are each loaded inside "
                    "a frame of a page of another origin — one the browser is handed as text, "
                    "fetched from nowhere — to see whether they are drawn there. One GET a "
                    "page, for its document only"
                )
            notes.append(
                "Prototype pollution in the page is looked for there as well: up to "
                f"{prototype_pollution.MAX_PAGES} pages (each kind of page once) are loaded "
                f"{prototype_pollution.LOADS_PER_PAGE} times with __proto__[…]=1 — then "
                "constructor[prototype][…]=1 — in the query and after the #, and the browser "
                "is asked whether every object then has that property. GET only; the "
                "property is set in the scanner's browser and nowhere else"
            )
    elif render and run_crawl:
        notes.append("Crawl: pages are not rendered — no browser is installed on this host")
    elif render and not crawl:
        notes.append("Rendering not included: it is part of a crawl, and this plan has none")
    if login:
        notes.append(
            f"Login: the estimate allows up to {login} request(s) to log in, and up to "
            f"{MAX_RELOGINS + MAX_NEEDLESS_RELOGINS} re-logins when the target answers as "
            "logged out"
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
            "Login: the scan signs in with a browser inside the scanner, typing the user "
            "name and password as a person would, and carries the session it gets. Each "
            "login request is this scan's, asked first"
            + (
                "; while it signs in, and only then, the browser may also reach the sign-in "
                f"host(s) in the login's settings: {', '.join(hosts)}"
                if hosts
                else ""
            )
            + (
                ""
                if input_tests.has_browser()
                else ". No browser is installed on this host: the scan will not be able to sign in"
            )
        )
    notes.extend(
        _carried_notes(
            target,
            accounts,
            [name for name, runs in (("Nuclei", run_nuclei), ("ZAP", run_zap)) if runs],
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
                # (A retest is given its pages and not the base address.)
                (0 if retest_of and not scoped else 1)
                + len(scoped)
                + (crawl_pages + crawling.others_cap(crawl_pages) if run_crawl else 0)
                + len(given_pages)
            )
            signed_in = getattr(target, "auth_kind", None) not in (None, TargetAuthKind.NONE)
            attack = attacks.page_reads(attacked, signed_in) + sum(
                destructive_checks.request_bound(d, scoped=bool(scoped)) for d in runnable
            )
            proves = (
                bool(getattr(getattr(target, "project", None), "allow_proof", False))
                and DestructiveClass.ACTIVE_SQL_INJECTION in runnable
            )
            if proves:
                attack += proof.MAX_PROOFS_PER_RUN * proof.REQUESTS
            if run_render and DestructiveClass.FILE_UPLOAD_ABUSE in runnable:
                # An upload form its page's script sends is read in the scan's
                # browser: one load of its page a form, and what that asks for.
                attack += attacks.MAX_UPLOAD_FORMS * rendering.MAX_REQUESTS_PER_PAGE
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
            if proves:
                notes.append(
                    "Proof of impact is on for this project: where SQL injection is proven, "
                    "the database's own name for its version is read through the same "
                    f"condition, one character at a time — its first {proof.MAX_CHARS} "
                    f"characters, for at most {proof.MAX_PROOFS_PER_RUN} finding(s) a run, up "
                    f"to {proof.REQUESTS} request(s) each. That one value is all that is read "
                    "out of a database: no table is named and no row is read"
                )
            if done_to_it:
                notes.append(
                    "Destructive: the attacks prove a weakness is there (a condition, a pause, "
                    "an echo, a default password, a marker file, an answer to the wrong asker); "
                    "they read nothing out of a database, remove nothing, and leave alone "
                    "anything named delete, add or cancel. What they still do to the target — "
                    + "; ".join(done_to_it)
                )
            if scoped:
                # A scan scoped to functions attacks them as an API's: the
                # placeholders of a path are filled in, which no page check does.
                functions = api_attacks.functions_of(scoped)
                reads = sum(1 for f in functions if f.method == "GET")
                writes = sum(1 for f in functions if f.body and not f.placeholders)
                notes.append(
                    f"Destructive: the {len(functions)} approved function(s) are attacked as an "
                    f"API — the {reads} GET functions in their path placeholders and query "
                    "parameters, and a sign-in function with default passwords. The "
                    f"{writes} writing functions (POST, PUT, PATCH) with a stated body and no "
                    "object in their path are sent a valid body, then one per broken rule, and "
                    "injection values in their text fields: each request does what the function "
                    "does. A function with no stated body is not sent; one that names an object, "
                    "a DELETE, and — when the scan signs in — one that takes a password are sent "
                    "only as the next note says"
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
                            "approved function(s) that write to an object are sent, for one "
                            "account's object, by another account and with no session, with the "
                            "other account's values (up to "
                            f"{api_attacks.MAX_OBJECT_WRITES} functions). One that checks "
                            "ownership refuses and nothing changes; if the object then reads "
                            "differently for its owner, it is put back. One that sets a password "
                            "is sent the other account's password: if the first account then "
                            "cannot sign in, its password is set back — if that fails, an "
                            "account is left with another's password and the run says so. The "
                            f"{len(removing)} DELETE function(s) are sent as another account "
                            "only for an object this run made itself (by POST to the "
                            "collection); nothing that was there before is removed. "
                            f"Functions: {shown}"
                            + (", …" if len(changing) + len(removing) > 8 else "")
                        )
                        if listed_properties:
                            lowest = min(further, key=lambda a: int(a.rank))
                            shown = "; ".join(
                                f"{e['function']}: {', '.join(e['properties'])}"
                                for e in listed_properties
                            )
                            notes.append(
                                "Destructive: properties the specification does not offer, "
                                "noted by an earlier scan, are each sent changed, one at a "
                                f"time, by the account '{lowest.label}' (the lowest-ranked "
                                "further account with such an object) on its own object: a "
                                "boolean turned on, a number raised by one, a marker added to "
                                "a text. The object is read back, the property restored, and "
                                "read again — the account briefly holds what it was given, and "
                                "the run says in capitals if it could not be taken back. "
                                f"Nothing that is not listed is sent: {shown}"
                            )
                        elif api_properties.note_bound(1, functions):
                            notes.append(
                                "Destructive: no property the specification does not offer is "
                                "sent changed — no earlier scan noted one (the access matrix "
                                "check notes them, read-only: run it on the approved functions, "
                                "then plan again)"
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
                    "registration as its specification says, one with a made-up password of "
                    f"{api_registration.SHORT_PASSWORD} characters, and up to "
                    f"{api_registration.MAX_PROPERTIES} more with a property it does not "
                    "offer (admin, role), each for a made-up name: UP TO "
                    f"{api_registration.MAX_ACCOUNTS} "
                    "ACCOUNTS ARE MADE AND STAY ON THE TARGET — the run cannot remove them, "
                    "and names each. IF THE PROPERTY IS TAKEN, ONE OF THEM IS AN "
                    "ADMINISTRATOR until a person removes it. "
                    + (
                        "Each is signed in once to read who is signed in; nothing else is "
                        "done with it"
                        if signs_in and _sends_its_own(target)
                        else "The scan does not send a login of its own, so the new accounts "
                        "are not signed in: only the registration's answer is read"
                    )
                )
            role_units = (
                function_writes.planned(api_attacks.functions_of(scoped), design_rules)
                if scoped
                else []
            )
            if (
                role_units
                and DestructiveClass.API_ACCESS_CONTROL in runnable
                and destructive_checks.is_implemented(DestructiveClass.API_ACCESS_CONTROL)
            ):
                ranked = [
                    (access_matrix.PRIMARY_LABEL, target_auth.rank_of(target), True),
                    *((str(a.label), int(a.rank), False) for a in further),
                ]
                notes.append(
                    function_writes.plan_note(
                        role_units, ranked, "" if signs_in else "the scan does not sign in"
                    )
                )
            if retest_of:
                aim = retest_of.get("aim") or {}
                notes.append(
                    f'RETEST of one finding — "{str(retest_of.get("title", ""))[:160]}": the '
                    "class is aimed at the place it was found at, "
                    + str(aim.get("path") or retest_of.get("endpoint") or "")
                    + (f" ({aim.get('name')})" if aim.get("name") else "")
                    + ", and attacks nothing else it comes across. The base address, guessed "
                    "sign-in pages and the tests of the target's own sign-in are not part of "
                    "it. When the scan ends, the finding is closed where the class attacked "
                    "that place and no longer found it, and reopened where it did"
                )
            if not retest_of and any(destructive_checks.tests_sign_ins(d) for d in runnable):
                notes.append(_sign_in_tests_note(target, further, tsettings, signs_in))
            if not retest_of and any(destructive_checks.tests_sign_in_sql(d) for d in runnable):
                sql_note = _sign_in_sql_note(target, further, signs_in)
                if sql_note:
                    notes.append(sql_note)
            if given_pages and retest_of:
                notes.append(
                    "Destructive: read to find the place — "
                    + ", ".join(str(p["path"]) for p in given_pages[:6])
                    + ". Nothing is crawled"
                )
            elif given_pages:
                shown = ", ".join(str(p["path"]) for p in given_pages[:6])
                notes.append(
                    f"Destructive: {len(given_pages)} page(s) from an earlier round of this "
                    "pentest are attacked beside the base address, each requested as that "
                    f"round's crawl did, query included ({shown}"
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
        # and that the request budget binds it as it binds the built-in
        # checks: the scope proxy lets through what is left of it, no more.
        limit = cfg.nuclei_timeout_seconds
        budget = (
            f"this plan's request budget of {cfg.max_requests_per_scan:,}"
            if cfg.max_requests_per_scan
            else "a request budget"
        )
        notes.append(
            "Nuclei: template-driven CVE checks, for at most "
            f"{format_duration(limit)} at {nuclei_rate} requests/second (about "
            f"{nuclei_rate * limit:,} requests); a template set that needs more ends as a "
            f"partial result. Counted against {budget}: where that is reached Nuclei is "
            "stopped there. The estimate includes all it may send"
        )
        if destructive:
            notes.append(
                "Nuclei: authorized for state-changing requests, so templates that send POST, "
                "PUT, PATCH or DELETE run, and so do intrusive ones (they write, create or "
                "execute on the target); dos and fuzz templates are still left out"
            )
        else:
            # Said plainly: over HTTPS the scope proxy sees a host and a port,
            # not the method of the request inside.
            notes.append(
                "Nuclei: only templates whose requests are GET, HEAD or OPTIONS run; others "
                "are held back and counted in coverage. This rests on reading each template "
                "beforehand: over HTTPS nothing below Nuclei can see a request's method"
            )
        if tsettings.max_rate_per_second is not None and tsettings.max_rate_per_second < 1:
            notes.append(
                "Nuclei cannot go below 1 request/second: it runs at 1, above this target's "
                f"ceiling of {tsettings.max_rate_per_second:g} — leave Nuclei out if that is "
                "too fast for this target"
            )
        if scoped:
            notes.append(
                "Nuclei also runs against the approved function paths this scan is scoped "
                "to, not only the base address"
            )
        if cfg.max_scan_minutes and cfg.nuclei_timeout_seconds > cfg.max_scan_minutes * 60:
            notes.append(
                f"Nuclei's own time limit ({format_duration(cfg.nuclei_timeout_seconds)}) is "
                f"longer than a scan's ({format_duration(cfg.max_scan_minutes * 60)}): the "
                "scan's applies, and Nuclei gets what is left of it when it starts"
            )
        if nuclei_ceiling < cfg.nuclei_rate_limit and nuclei_rate == nuclei_ceiling:
            notes.append(
                f"Nuclei rate capped at {nuclei_rate} requests/second by "
                f"{target_settings.rate_cap_source(target)}"
            )
        if rate < 1 and not (
            tsettings.max_rate_per_second is not None and tsettings.max_rate_per_second < 1
        ):
            notes.append(
                "Nuclei cannot go below 1 request/second: it runs at 1, above this plan's "
                f"rate of {rate:g} — leave Nuclei out if that is too fast for this target"
            )
        if tsettings.excluded_paths:
            # Said plainly, so nobody approves this plan believing more: the
            # scope proxy tunnels Nuclei's HTTPS and sees host and port, not
            # paths, so what holds there is the screen (nuclei_screen.py),
            # which reads the path a template writes.
            notes.append(
                "Nuclei: templates written to an excluded path are not run, and approved "
                "functions under one are not handed to it. A path a template builds at run "
                "time cannot be checked beforehand and is not refused over HTTPS — leave "
                "Nuclei out if those paths must never be requested"
            )
        est += nuclei_rate * limit
    if run_zap_active:
        notes.extend(_zap_active_notes(cfg, rate))
        # …and the pauses ZAP reports, asked again by the scan's own client.
        est += _ZAP_NOMINAL_REQUESTS + zap.MAX_TIMING_CLAIMS * zap.TIMING_REQUESTS
        # …and the scripts it says were written back.
        est += zap.MAX_REFLECTION_CLAIMS * zap.REFLECTION_REQUESTS
    elif run_zap:
        notes.extend(_zap_notes(cfg, tsettings, scoped, rate))
        est += _ZAP_NOMINAL_REQUESTS
    if model_requests:
        notes.extend(_model_notes(destructive))
        est += MODEL_REQUEST_MAX
    needs_second = cfg.needs_second_approver(destructive=destructive)
    if needs_second:
        notes.append("Approval policy: someone other than the requester must approve this plan")
    return ScanPlan(
        focus_only=stays,
        model_requests=model_requests,
        model_request_max=MODEL_REQUEST_MAX if model_requests else 0,
        model_cases=MODEL_CASES if model_requests else 0,
        model_tokens=MODEL_TOKENS if model_requests else 0,
        test_classes=checks,
        severity_floor=floor,
        cvss_floor=profiles.get(profile).keeps_cvss_at_least,
        scope_hosts=[target.hostname.lower()],
        estimated_requests=est,
        rate_per_second=rate,
        scoped_endpoints=scoped,
        destructive_classes=destructive_classes,
        notes=notes,
        timeout_seconds=cfg.request_timeout_seconds,
        max_requests=cfg.max_requests_per_scan,
        max_duration_seconds=cfg.max_scan_minutes * 60,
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
        crawl_max_pages=crawl_pages,
        crawl_max_depth=crawl_depth,
        crawl_render=run_render,
        crawl_forms=crawl_forms,
        content_discovery=discovery,
        ports=list(port_list) if port_scan else [],
        udp_ports=list(netprobe.UDP_PORTS) if port_scan else [],
        service_probes=port_scan,
        network_logins=bool(port_scan and destructive and attack_classes),
        input_tests=input_plan if (run_inputs or input_left_out) else {},
        pages=given_pages,
        accounts=listed,
        unoffered_properties=listed_properties,
        flow=flow_plan,
        account_functions=[] if scoped else for_accounts,
        graphql_mutations=listed_mutations,
        retest_of=dict(retest_of) if retest_of else {},
        destructive=destructive,
        signs_in=login > 0 or bool(listed),
        ai_application=ai_application,
    )


def _flow_notes(flow: dict) -> list[str]:
    """What a reviewer is told of a plan that walks or tests a flow: for a
    test, every request of every test."""
    name = str(flow.get("name") or "")
    if flow.get("mode") == flows.LEARN:
        return [
            f"Flow: '{name}' is walked once by the scan's browser, as the scan's own account "
            f"— {flow.get('steps')} recorded step(s) from {flow.get('starts_at')}. Its "
            "requests go through the scan to this target's origin only, including ones that "
            "change something: WHAT THE FLOW MAKES — an order, a transfer, a booking — IS "
            f"MADE, ONCE, AND STAYS. At most {rendering.MAX_FLOW_REQUESTS} requests. Only the "
            "chain of requests is kept, for a person to review; nothing is tested"
        ]
    tests = [t for t in flow.get("tests") or [] if isinstance(t, dict)]
    notes = [
        f"Flow: '{name}' is run {flows.runs_to_end(tests)} time(s) to its end by the engine "
        "— once as recorded, and once for each test below, with one thing wrong. "
        f"{destructive_checks.FLOW_EFFECTS[0].upper()}"
        f"{destructive_checks.FLOW_EFFECTS[1:]}. At most {flows.writes_bound(tests)} "
        f"request(s) that change something, {flows.request_bound(tests)} in all; it has "
        f"gone through when its end shows “{flow.get('success')}”. The scan's client may "
        "also follow a redirect once with GET, as in every scan, to spot a lost session — "
        f"at most {MAX_LOGIN_PAGE_LOOKUPS} times"
    ]
    for test in tests:
        said = f"Flow test — {test.get('title')}: " + " → ".join(test.get("sends") or [])
        if test.get("kind") == flows.PAIR:
            said += (
                ". Both are sent at the same instant — the one place a scan exceeds its rate; "
                "it waits two intervals first, and they count as two"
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
    "Each connection is opened, listened to briefly and closed. A port that accepts and "
    "does not name itself is then asked what it is: a greeting in the protocol of the "
    f"service that port usually carries, at most {netprobe.MAX_PROBES_PER_PORT} a port and "
    f"for at most {netprobe.MAX_PROBED_PORTS_PER_HOST} open ports of a host. A greeting "
    "carries no credential and writes nothing."
)
_UDP_NOTE = (
    "UDP services: one query each to ports "
    + ", ".join(map(str, netprobe.UDP_PORTS))
    + " (DNS, RPC, NTP, NetBIOS, SNMP, IPMI, SSDP, mDNS, Memcached), in the protocol of "
    "the service on that port and without a credential. A port that does not answer is "
    "reported as no answer, not as closed"
)
_LOGINS_NOTE = (
    "DEFAULT CREDENTIALS AT NETWORK SERVICES (destructive authorization): each FTP, "
    "Telnet, Redis and PostgreSQL service found, and SNMP, is tried with a fixed list of "
    f"well-known default credentials — at most {netcreds.MAX_PER_SERVICE} sign-ins a "
    "service (and, after one is accepted, one more with a password made up on the spot, "
    "which tells a service that checks passwords from one that takes any), "
    f"{netcreds.MAX_PER_ACCOUNT} wrong passwords an account, "
    f"{netcreds.MAX_SERVICES_PER_HOST} services a host and {netcreds.MAX_SERVICES_PER_RUN} "
    "a run; it stops at the first one accepted and at any sign that the service counts "
    "attempts. An account that locks after two wrong passwords would be locked. A "
    "password that works is not written into the finding, the log or the report. SSH, "
    "MySQL, SMB and remote desktop are not tried, no password is guessed beyond the list, "
    "and nothing is done with a sign-in: that is for a person to test"
)


def netscan_attempts(port_list: tuple[int, ...], *, hosts: int, logins: bool) -> int:
    """The most a port scan of ``hosts`` hosts sends: a connection attempt to
    each listed TCP port, the greetings to the open ones, one query to each
    UDP port, and — where the plan tries default credentials — the sign-ins."""
    per_host = (
        len(port_list)
        + min(len(port_list), netprobe.MAX_PROBED_PORTS_PER_HOST) * netprobe.MAX_PROBES_PER_PORT
        + len(netprobe.UDP_PORTS)
    )
    return hosts * per_host + (netcreds.attempts_bound(hosts) if logins else 0)


def _tcp_note() -> str:
    """``_TCP_NOTE``, what an installation that sends the scanner's SSH
    identification line sends, and the one more connection an SSH service is
    given for the cryptographic inventory (app/scanning/ssh_algorithms.py)."""
    from app.config import get_settings
    from app.scanning.ssh_algorithms import MAX_SERVICES

    said = _TCP_NOTE
    if get_settings().scan_ssh_identification:
        said += (
            " A service that announces itself as SSH and waits is sent the scanner's "
            "identification line (RS_SCAN_SSH_IDENTIFICATION)."
        )
    return (
        f"{said} A service that announces itself as SSH is then connected to once more, to "
        "read the algorithms it offers for the report's cryptographic inventory: at most "
        f"{MAX_SERVICES} a scan, not in the estimate."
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
    destructive: bool = False,
) -> ScanPlan:
    """The plan for a target that is a network range: find the hosts in it,
    then list the services of each. Nothing of a web scan applies — there is
    no application, no page, no login — so nothing of one is in the plan.
    ``destructive`` adds the default credentials at the services found, and
    nothing else: there is no application to attack."""
    network = netscan.parse_network(target.base_url)
    addresses = len(netscan.range_hosts(network))
    floor = _floor(profile)
    tsettings = target_settings.load(target)
    asked_rate = rate_per_second if rate_per_second is not None else cfg.rate_for(intensity)
    rate = tsettings.cap_rate(asked_rate)
    discovery = addresses * (len(netscan.DISCOVERY_PORTS) + 1 + len(netprobe.UDP_DISCOVERY_PORTS))
    # Every address may turn out to be a host: the bound a reviewer approves.
    services = netscan_attempts(port_list, hosts=addresses, logins=destructive)
    notes = [
        f"{profile.value.title()} profile — " + _keeps_note(profile),
        f"Network range {network} — {addresses} address(es), at {rate:g} connection "
        "attempt(s)/second for the whole range",
        f"Network scan. {_tcp_note()} No web check, crawl, web login or external engine "
        "runs against a range",
        "Host discovery: each address is asked for a TCP connection on ports "
        + ", ".join(map(str, netscan.DISCOVERY_PORTS))
        + ", sent one ICMP echo, and sent one query on UDP ports "
        + ", ".join(map(str, netprobe.UDP_DISCOVERY_PORTS))
        + f" (at most {discovery:,} attempts, about "
        f"{format_duration(_sweep_seconds(discovery, rate))}). A host that drops all of "
        "them is not found. The echo is sent only where the scanner's process may open "
        "an ICMP socket, and the run says so where it may not; ARP is not used",
        f"Network services: each host found is asked on {netscan.describe_ports(port_list)} "
        f"— at most {services:,} attempts (about "
        f"{format_duration(_sweep_seconds(services, rate))}) if every address answers, "
        "usually far fewer",
        _UDP_NOTE,
        "These attempts are the estimate; the request budget, which is about requests, "
        "does not apply to them",
    ]
    if destructive:
        notes.append(_LOGINS_NOTE)
    if floor == Severity.HIGH:
        notes.append(
            "Quick profile: the lists of hosts and of open ports are informational and are "
            "not filed — choose Full to keep the inventory"
        )
    if rate < asked_rate:
        notes.append(
            f"Rate capped at {rate:g} attempts/second by "
            f"{target_settings.rate_cap_source(target)} (the plan asked for {asked_rate:g})"
        )
    needs_second = cfg.needs_second_approver(destructive=destructive)
    if needs_second:
        notes.append("Approval policy: someone other than the requester must approve this plan")
    return ScanPlan(
        udp_ports=list(netprobe.UDP_PORTS),
        service_probes=True,
        icmp_discovery=True,
        network_logins=destructive,
        destructive=destructive,
        test_classes=[TestClass.HOST_DISCOVERY, TestClass.NETWORK_SERVICES],
        severity_floor=floor,
        cvss_floor=profiles.get(profile).keeps_cvss_at_least,
        scope_hosts=[str(network)],
        estimated_requests=discovery + services,
        rate_per_second=rate,
        notes=notes,
        timeout_seconds=cfg.request_timeout_seconds,
        max_requests=cfg.max_requests_per_scan,
        max_duration_seconds=cfg.max_scan_minutes * 60,
        user_agent=cfg.user_agent,
        second_approver_required=needs_second,
        ports=list(port_list),
        network=str(network),
    )
