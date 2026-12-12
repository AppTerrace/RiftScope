"""Targeted retest: re-run only the check behind one finding.

Like a scan, a retest sends traffic, so it runs through the same egress policy
and kill switch, and only against a gate-cleared target. It reproduces the
finding's check where the finding was seen and compares by fingerprint: still
present -> REOPENED, gone -> CLOSED (verified fixed).

"Gone" is a claim, and a retest only makes it when it could look:

  - it asks for the URL the finding was observed at, the page's own query
    included — ``/item?id=5``, not ``/item``, which may be a 404 that proves
    nothing;
  - when the target did not let it look (the page answers 404, 401, 403, 429
    or 5xx; everything answers 429 or 5xx; an authenticated retest is refused
    everywhere), the retest is **inconclusive**: the finding goes back to the
    status it had, with the reason on it and in the audit entry;
  - a decision a person made while the retest ran stands. The retest's
    outcome is then recorded in the audit entry only.

And it is held to the limits a scan is held to: one request rate per target
shared with everything else this process sends there
(app/scanning/target_rate.py), a request budget, the finding's own parameter
or path rather than the whole probe list, no database connection kept while it
is out on the network, and not at the same time as a scan of the same target.

Three kinds of finding are retested here, each its own way:

  - one of a **read-only built-in check**, or of a **Nuclei template**: the
    check, or the template, run again where the finding was seen;
  - one of a check that **asks as an account** (the access matrix, the
    session check): the accounts the finding names are signed in and exactly
    what the finding was filed for is asked again
    (app/scanning/retest_accounts.py). An account that can no longer sign in
    makes the retest inconclusive, and it says which;
  - a **passive ZAP alert** whose rule one of RiftScope's own checks also
    covers (``runner._ZAP_REPEATS``: headers, cookies, CORS, banners): that
    built-in check, run at the finding's address, without ZAP.

A finding of a class that changes the target is not retested here: its retest
is a plan a person approves (app/scanning/retest_plans.py). One a person
wrote or imported is retested by a person (app/retests.py).
"""

from __future__ import annotations

import logging
import re
import threading
import uuid
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app import audit, entitlements, evidence_integrity, target_identities
from app.db import get_sessionmaker
from app.enums import (
    ACCOUNT_TEST_CLASSES,
    BASELINE_TEST_CLASSES,
    NETWORK_TEST_CLASSES,
    CatalogFunctionStatus,
    DestructiveClass,
    FindingStatus,
    ScanEngine,
    ScanStatus,
    TestClass,
)
from app.gate import TargetNotActionable, assert_actionable
from app.models import (
    CatalogFunction,
    Finding,
    FindingExchange,
    FindingRetest,
    Project,
    Scan,
    ScanRequest,
    Target,
)
from app.oast import session as oob_session
from app.scanning import (
    active_probes,
    api_attacks,
    checks,
    cve_feed,
    graphql_mutations,
    header_rules,
    killswitch,
    nuclei_retest,
    place_probes,
    places,
    planner,
    products,
    retest_accounts,
    runner,
    target_rate,
    target_settings,
    wordlists,
    zap,
)
from app.scanning import exchanges as exchange_proof
from app.scanning import settings as scan_settings
from app.scanning.auth import AuthError
from app.scanning.normalize import NormalizedFinding, RawFinding, normalize
from app.scanning.runner import _build_auth_session, build_context
from app.scanning.transport import (
    TLS_LEGACY_VERSIONS,
    EgressDenied,
    RequestBudgetExhausted,
    RequestFailed,
    RequestRecord,
    ScanHalted,
    ScopedHttpClient,
)
from app.specs import graphql_sdl

log = logging.getLogger("riftscope.retest")

# The checks a retest runs again for one finding as a scan runs them. Not the
# ones that ask as an account: run as a scan runs them they crawl the site as
# every account. Their findings are asked again one question at a time
# (app/scanning/retest_accounts.py).
_ACCOUNT_VALUES = {t.value for t in ACCOUNT_TEST_CLASSES}
_BASELINE_VALUES = {t.value for t in BASELINE_TEST_CLASSES} - _ACCOUNT_VALUES

# The most one retest sends, whatever its check would ask for: a retest is one
# finding looked at again, not a scan.
MAX_REQUESTS = 60
# …and a retest that signs in several accounts first: their logins, and the
# question (a page listed with forty others is the largest).
MAX_ACCOUNT_REQUESTS = 150
# ZAP's passive rules about a cookie's flags, by the flag each is about: the
# built-in check files one finding for every flag a cookie lacks.
_ZAP_COOKIE_FLAG = {"10010": "HttpOnly", "10011": "Secure", "10054": "SameSite"}
# On top of the check's own estimate: a login, and logging in again once.
_SESSION_ALLOWANCE = 8
# The checks that probe for one parameter at a time.
_PARAM_CHECKS = frozenset({TestClass.INPUT_REFLECTION, TestClass.OPEN_REDIRECT})
# …and those that ask about the parameters a page is known to take: a retest
# gives them the finding's own, and nothing else.
_FOUND_PARAM_CHECKS = frozenset(
    {TestClass.INJECTION_PROBES, TestClass.OUT_OF_BAND, TestClass.GRAPHQL}
)
# Host-wide checks whose finding is a path that answered: the probe list each
# reads, narrowed for a retest to the finding's own entry.
_PATH_LISTS: dict[TestClass, str] = {
    TestClass.SENSITIVE_FILES: "sensitive_files",
    TestClass.DIRECTORY_LISTING: "dirs",
    TestClass.API_EXPOSURE: "api_docs",
}
# Answers that say "not for you" or "not now" rather than anything about the
# finding.
_REFUSED = frozenset({401, 403})
_NOT_THERE = frozenset({404, 410})
# How far back in a scan's request log the finding's page is looked for.
_LOG_ROWS = 400
_REDACTED = "[REDACTED"
# What the parameter probes send (app/scanning/checks.py, active_probes.py),
# as it shows in a URL.
_PROBE_MARKERS = (
    "rsRefl",
    "rsrefl",
    checks._REDIRECT_MARKER,
    "{{",
    "X-Rs-Probe",
    "etc/passwd",
    "win.ini",
    "/c/",
)

# Targets a retest of this process is sending to right now, and how many.
_IN_FLIGHT: Counter[uuid.UUID] = Counter()
_IN_FLIGHT_LOCK = threading.Lock()

_NOTE_RE = re.compile(r"(?m)^\[retest [^\]\n]*\][^\n]*\n?")


def zap_rule(finding: Finding) -> tuple[TestClass, str, str] | None:
    """For a passive ZAP alert whose rule a built-in check also covers
    (``runner._ZAP_REPEATS``): that check, what of it the alert is about (a
    header's name, or ""), and the cookie flag where the rule is about one.
    None for every other finding."""
    param = finding.param or ""
    if finding.test_class != TestClass.ZAP.value or not param.startswith("zap-"):
        return None
    number = param.removeprefix("zap-").split("-")[0]
    repeats = runner._ZAP_REPEATS.get(number)
    if repeats is None:
        return None
    check, about = repeats
    return TestClass(check), about, _ZAP_COOKIE_FLAG.get(number, "")


def is_two_key(finding: Finding) -> bool:
    """Whether the finding was found by sending what changes the target: a
    destructive class, or a GraphQL mutation."""
    tc = finding.test_class or ""
    return tc in {d.value for d in DestructiveClass} or (
        tc == TestClass.GRAPHQL.value
        and (finding.param or "").startswith(graphql_mutations.PARAM_PREFIX)
    )


def why_not(finding: Finding) -> str:
    """Why the engine cannot retest this finding by itself ("" = it can)."""
    tc = finding.test_class or ""
    if finding.is_manual:
        return (
            "another tool reported this finding and a person imported it: a person retests it"
            if finding.source_tool
            else "a person wrote this finding: a person retests it"
        )
    if finding.engine == ScanEngine.APK:
        return "found by analysing an uploaded app: upload the new build to have it looked at"
    if is_two_key(finding):
        return "found by sending what changes the target: its retest is a plan a person approves"
    if tc in _ACCOUNT_VALUES:
        if retest_accounts.kind_of(finding):
            return ""
        return "this kind of access finding has no question the engine asks again by itself"
    if tc == TestClass.ZAP.value:
        if zap_rule(finding) is not None:
            return ""
        if zap.was_attack(finding.param or ""):
            return "found by ZAP's active scan, which a retest does not run"
        return (
            "ZAP's rule for this alert has no check of RiftScope's own to judge it by: a "
            "scan with ZAP asks again"
        )
    if tc == TestClass.INPUT_VALIDATION.value:
        return "found by an approved set of input tests: a scan that runs them again asks"
    if tc in {t.value for t in NETWORK_TEST_CLASSES}:
        return "found by a port scan: a scan that lists the port asks again"
    if tc in _BASELINE_VALUES or nuclei_retest.is_retestable(finding):
        return ""
    return "nothing on record says which check found this"


def is_retestable(finding: Finding) -> bool:
    """Whether the engine retests this finding by itself: one of a built-in
    check that only reads, of a check that asks as an account, of a Nuclei
    template (app/scanning/nuclei_retest.py), or a passive ZAP alert one of
    the built-in checks covers. Not one a person wrote, and not one found by
    sending what changes the target."""
    return not why_not(finding)


class RetestInconclusive(Exception):
    """The retest could not look, so it proves nothing either way."""


def targets_in_flight() -> set[uuid.UUID]:
    """Targets a retest of this process is sending to. The dispatcher holds a
    scan of one of them back until the retest is done (app/scanning/dispatch.py)."""
    with _IN_FLIGHT_LOCK:
        return {t for t, n in _IN_FLIGHT.items() if n > 0}


def busy_reason(db: Session, target_id: uuid.UUID) -> str:
    """Why a retest of this target cannot start now ("" = it can): a scan is
    running on it. One activity per target — a retest in the middle of a scan
    is traffic the plan's reviewer did not see."""
    running = db.scalar(
        select(Scan.id).where(Scan.target_id == target_id, Scan.status == ScanStatus.RUNNING)
    )
    if running is None:
        return ""
    return "A scan is running on this target; retest when it has finished"


def _halted() -> bool:
    return killswitch.is_halted() or runner.shutting_down()


def features_needed(finding: Finding, target: Target) -> list[entitlements.Feature]:
    """What the license has to include for this finding's retest: what any
    traffic to its target needs, and the Nuclei engine where that is what
    runs."""
    needed = entitlements.target_features(target)
    if finding.test_class == TestClass.NUCLEI.value and nuclei_retest.is_retestable(finding):
        needed.append(entitlements.Feature.SCAN_NUCLEI)
    return needed


def _refusal(db: Session, target: Target, finding: Finding | None = None) -> str:
    """Why this retest may not send anything right now ("" = it may). The
    request that started it asked the same; this is the moment traffic begins."""
    if killswitch.engaged(db):
        return "scanning is halted by the kill switch"
    try:
        assert_actionable(target)
    except TargetNotActionable as e:
        return "the gate refused the target: " + "; ".join(e.reasons)
    refused = entitlements.plan_refusal(
        entitlements.current(db),
        features_needed(finding, target)
        if finding is not None
        else entitlements.target_features(target),
    )
    if refused:
        return "; ".join(refused)
    busy = busy_reason(db, target.id)
    return busy[:1].lower() + busy[1:]


# ── Where the finding was seen ───────────────────────────────────────────────


def observed_url(db: Session, finding: Finding, target: Target) -> str:
    """The URL the finding was observed at, with the page's own query.

    A finding records the path. The query the page needs — ``id=5`` — is in
    the request log of the scan that saw it: the plain fetch of the page (the
    crawl's, or a check's that reads it), or failing that a parameter probe
    made there, less the probe. With no such request on record (the scan is
    gone, the finding was seen on a bare path) it is the path alone."""
    base = urlsplit(target.base_url)
    path = finding.endpoint
    plain = urlunsplit((base.scheme, base.netloc, path, "", ""))
    probing = [c.value for c in (*_PARAM_CHECKS, *_FOUND_PARAM_CHECKS)]
    seen: list[uuid.UUID] = []
    for scan_id in (finding.last_scan_id, finding.first_scan_id):
        if scan_id is None or scan_id in seen:
            continue
        seen.append(scan_id)
        rows = db.execute(
            select(ScanRequest.url, ScanRequest.check)
            .where(
                ScanRequest.scan_id == scan_id,
                ScanRequest.allowed.is_(True),
                ScanRequest.status.is_not(None),
                ScanRequest.method == "GET",
                ScanRequest.url.startswith(plain, autoescape=True),
            )
            .order_by(ScanRequest.seq)
            .limit(_LOG_ROWS)
        ).all()
        from_probe: list[tuple[str, str]] | None = None
        for url, check in rows:
            parts = urlsplit(url)
            if parts.path != path or parts.netloc.lower() != base.netloc.lower():
                continue
            # A credential sent in the query is masked in the log, and the
            # session puts its own back. A probe's value is not the page's.
            pairs = [
                (k, v)
                for k, v in parse_qsl(parts.query, keep_blank_values=True)
                if _REDACTED not in v and not any(m in v for m in _PROBE_MARKERS)
            ]
            if check not in probing:
                return urlunsplit((base.scheme, base.netloc, path, urlencode(pairs), ""))
            # A probe of a parameter the page has itself replaced it: the
            # probe that left most of the page's query standing says most.
            if from_probe is None or len(pairs) > len(from_probe):
                from_probe = pairs
        if from_probe is not None:
            return urlunsplit((base.scheme, base.netloc, path, urlencode(from_probe), ""))
    return plain


def _where_to_ask(db: Session, tc: TestClass, finding: Finding, target: Target) -> list[str]:
    """The URLs the check is run at. Host-wide checks probe fixed paths, so the
    base URL is the whole check. A finding on a page is asked for at that page
    — its path goes on the origin, not after the base URL ("/app/settings" on
    https://host/app is not "/app/app/settings") — and nowhere else, except
    that what a page's scripts gave away is filed under the script: there the
    base URL, which loads them, is asked as well."""
    ep = finding.endpoint
    if tc in checks.HOST_LEVEL_CHECKS or not ep.startswith("/"):
        return [target.base_url]
    base_path = urlsplit(target.base_url).path
    if ep.rstrip("/") == base_path.rstrip("/"):
        return [target.base_url]
    at_page = observed_url(db, finding, target)
    if tc == TestClass.CLIENT_SCRIPTS:
        return [target.base_url, at_page]
    return [at_page]


# ── What the check is given ──────────────────────────────────────────────────


def _narrowed(tc: TestClass, finding: Finding, wl: wordlists.Wordlists) -> wordlists.Wordlists:
    """The probe lists with only what this finding needs asked: its own
    parameter, or its own path. A retest of one reflected parameter is one
    request, not the whole list at two pages.

    Raises :class:`RetestInconclusive` when the finding's path is no longer in
    the list: nothing would ask for it, and "nothing found" would close a
    finding nobody looked at."""
    if tc in _PARAM_CHECKS and finding.param:
        try:
            name = wordlists.clean_value(wordlists.REFLECTION_PARAM, finding.param)
        except ValueError:
            return wl
        # The finding's parameter may be one a crawl discovered, which the
        # lists never had.
        return replace(wl, reflection_params=(name,), redirect_params=(name,))
    listed = _PATH_LISTS.get(tc)
    if listed is None:
        return wl
    if tc == TestClass.API_EXPOSURE and finding.param != "api-docs":
        # A GraphQL endpoint: those paths are fixed in the check, and the
        # documentation paths need not be asked for.
        return replace(wl, api_docs=())
    entries = getattr(wl, listed)
    own = tuple(e for e in entries if (e if isinstance(e, str) else e[0]) == finding.endpoint)
    if not own:
        raise RetestInconclusive(
            f"{finding.endpoint} is no longer in the probe lists, so the check would not "
            "ask for it; look at it by hand, or put the entry back and retest"
        )
    return replace(wl, **{listed: own})


def _budget(tc: TestClass, wl: wordlists.Wordlists, urls: int) -> int:
    estimate = planner.estimate_requests([tc], wl, urls=urls)
    # A scan's estimate counts every place of a run beyond the query; a
    # retest asks about the one place its finding is at.
    estimate -= place_probes.request_bound({tc}, urls)
    if tc in place_probes.CHECKS:
        from app.scanning import tactics

        estimate += tactics.request_bound(tc.value)
    return max(1, min(MAX_REQUESTS, estimate + _SESSION_ALLOWANCE))


# ── Could it look? ───────────────────────────────────────────────────────────


def _unavailable(status: int) -> bool:
    return status == 429 or status >= 500


def _could_not_look(
    tc: TestClass,
    finding: Finding,
    urls: list[str],
    records: list[RequestRecord],
    authenticated: bool,
) -> str:
    """Why the answers the retest got do not show the finding gone ("" = they
    do). Asked only when the finding did not reproduce."""
    statuses = [r.status for r in records if r.allowed and r.status is not None and r.status >= 100]
    if not statuses:
        return ""
    if all(_unavailable(s) for s in statuses):
        return (
            f"every request was answered HTTP {statuses[0]}: the target is refusing requests "
            "or is down, which says nothing about the finding"
        )
    if authenticated and all(s in _REFUSED or _unavailable(s) for s in statuses):
        return (
            f"every request was answered HTTP {statuses[0]} although the retest was signed "
            "in: the target's stored credentials may have expired"
        )
    if tc in checks.HOST_LEVEL_CHECKS and tc not in _PATH_LISTS:
        return ""
    # What has to have answered: the finding's own path where the path is the
    # finding, else the page the check was asked at. What a page's scripts
    # gave away is filed under the script, and a script or a source map that
    # is gone is what a fix looks like — there the page is the one that
    # loaded it.
    if tc in _PATH_LISTS:
        path = finding.endpoint
    else:
        path = urlsplit(urls[0] if tc == TestClass.CLIENT_SCRIPTS else urls[-1]).path or "/"
    own = [
        r.status
        for r in records
        if r.allowed
        and r.status is not None
        and r.status >= 100
        and (urlsplit(r.url).path or "/") == path
    ]
    if not own:
        return ""
    if tc in _PATH_LISTS:
        # The path is the finding: gone (404) or closed off (403) is what a fix
        # looks like. Only "not now", or a session turned away, is not.
        if all(_unavailable(s) for s in own) or (
            authenticated and all(s in _REFUSED or _unavailable(s) for s in own)
        ):
            return f"{path} answered HTTP {own[0]}, which does not say whether it is still there"
        return ""
    if all(s in _REFUSED or s in _NOT_THERE or _unavailable(s) for s in own):
        asked = urlsplit(urls[0] if tc == TestClass.CLIENT_SCRIPTS else urls[-1])
        shown = (asked.path or "/") + (f"?{asked.query}" if asked.query else "")
        return (
            f"{shown} answered HTTP {own[0]}: the page the finding was seen on could not be "
            "read, so the check had nothing to look at"
        )
    return ""


@dataclass
class Sent:
    """What a retest sent, for the audit entry (a retest's requests belong to
    no scan, so they are not in a request log)."""

    requests: int = 0
    refused: int = 0
    statuses: dict[str, int] = field(default_factory=dict)
    urls: list[str] = field(default_factory=list)
    budget: int = 0
    # What the retest saw, for the finding itself (``Finding.retest_evidence``):
    # the request and the answer, credentials masked. A Nuclei retest's; a
    # built-in check's finding is its own account of what it saw.
    proof: str = ""
    # …and the requests themselves with their answers, as rows of
    # ``finding_exchanges`` (masked, cut to size): what a built-in check's
    # retest sent at the finding's address, whichever way it came out.
    exchanges: list[dict[str, Any]] = field(default_factory=list)

    def note_engine(self, outcome: nuclei_retest.Outcome) -> None:
        """The same for a retest that an engine sent, as the engine and the
        scope proxy counted it."""
        self.requests = outcome.requests
        self.refused = outcome.refused
        self.statuses = dict(outcome.statuses)
        self.urls = outcome.asked[:4]
        self.proof = outcome.proof

    def note(self, records: list[RequestRecord], asked: list[str], budget: int) -> None:
        self.requests = len(records)
        self.refused = sum(1 for r in records if not r.allowed)
        counts = Counter(
            str(r.status) if r.status is not None else "no answer" for r in records if r.allowed
        )
        self.statuses = dict(sorted(counts.items()))
        self.urls = [u[:300] for u in asked[:4]]
        self.budget = budget

    def as_dict(self) -> dict[str, Any]:
        return {
            "requests": self.requests,
            "requests_refused": self.refused,
            "statuses": self.statuses,
            "asked": self.urls,
            "request_budget": self.budget,
        }


def retest_finding(
    db: Session, finding: Finding, *, release: bool = False, sent: Sent | None = None
) -> bool:
    """Re-run the finding's check and report whether it still reproduces.

    Raises :class:`RetestInconclusive` when the check did not reproduce the
    finding but could not look either: an unreachable target is not a fixed
    one, and neither is a page that answers 404 to a URL of our own making.

    ``release`` ends ``db``'s transaction once everything has been read from
    it and before anything is sent, so the retest holds no pooled connection
    while it waits on the target. The background job asks for it; a caller
    that owns the transaction does not. ``sent`` is filled with what went out."""
    target = db.get(Target, finding.target_id)
    project = db.get(Project, finding.project_id)
    if target is None or project is None:
        raise RuntimeError("finding references a missing target or project")
    if why := _refusal(db, target, finding):
        raise RetestInconclusive(f"not started: {why}")
    if finding.test_class == TestClass.GRAPHQL.value and (finding.param or "").startswith(
        graphql_mutations.PARAM_PREFIX
    ):
        # Asking again means sending the mutation again, and a mutation is
        # sent only for a plan a person approved that lists it by name.
        raise RetestInconclusive(
            "not started: this was found by sending a GraphQL mutation, which a retest "
            "does not send — a round of the pentest that lists the mutation asks again"
        )
    if is_two_key(finding):
        # What changes the target is sent only by a scan a person approved
        # with both keys (app/scanning/retest_plans.py), never from here.
        raise RetestInconclusive(
            "not started: this was found by sending what changes the target: its retest "
            "is a plan a person approves"
        )

    ctx = build_context(target, project)
    # A finding behind the login only reproduces with the session applied.
    auth_session = _build_auth_session(target)
    cfg = scan_settings.load(db)
    # The target's own scan settings bind a retest as they bind a scan: its
    # rate ceiling, excluded paths, extra headers and certificate acceptance.
    tsettings = target_settings.load(target)
    tc = TestClass(finding.test_class)
    if tc == TestClass.NUCLEI:
        return _retest_nuclei(
            db, finding, target, ctx, auth_session, cfg, tsettings, release=release, sent=sent
        )
    if tc in ACCOUNT_TEST_CLASSES:
        return _retest_as_accounts(
            db, finding, target, ctx, auth_session, cfg, tsettings, release=release, sent=sent
        )

    rules = header_rules.load(db)
    same: Callable[[NormalizedFinding], bool] = lambda n: _is_the_finding(tc, n, finding)  # noqa: E731
    if tc == TestClass.ZAP:
        # A passive ZAP alert: the built-in check that reads the same thing
        # of the same answer is run in ZAP's place, and judges.
        covered = zap_rule(finding)
        if covered is None:
            raise RetestInconclusive(f"not started: {why_not(finding)}")
        tc, about, flag = covered
        if tc == TestClass.SECURITY_HEADERS and not any(r.header.lower() == about for r in rules):
            raise RetestInconclusive(
                f"not started: the header rule for {about} is switched off in Scan "
                "configuration, so the built-in check would not ask about it"
            )
        same = lambda n: _is_zaps(n, tc, about, flag)  # noqa: E731

    # The same probe lists and header rules the scans use. With the built-in
    # defaults instead, a finding from an operator-added path or an edited rule
    # could never reproduce and would be closed as "fixed" while still present.
    feed = cve_feed.load_active(db)
    lists = _narrowed(tc, finding, wordlists.load(db))
    check_ctx = checks.CheckContext(
        wordlists=lists,
        header_rules=rules,
        cve_matcher=feed.match if feed is not None else None,
        authenticated=auth_session is not None,
        cve_feed=feed,
        products=products.load(db),
        # The finding's own parameter, not every name its page shows.
        page_params=False,
        found_params=(
            (finding.param,)
            if tc in _FOUND_PARAM_CHECKS and finding.param and ":" not in finding.param
            else ()
        ),
        # A callback has to be heard again for the finding to be seen again.
        oob=(
            oob_session.from_database(get_sessionmaker(), halted=_halted, target_id=target.id)
            if tc == TestClass.OUT_OF_BAND
            else None
        ),
        # The schema file kept with the target, as the scan that found it had.
        graphql_schema=graphql_sdl.stored_for(db, target.id) if tc == TestClass.GRAPHQL else None,
    )
    urls = _where_to_ask(db, tc, finding, target)
    budget = _budget(tc, lists, len(urls))
    target_id = target.id
    if release:
        # The last this reads from the database until the verdict is written.
        db.commit()

    client = ScopedHttpClient(
        ctx,
        # One clock per target: three retests at once, or a retest beside a
        # scan, share the target's rate instead of each having it.
        rate_limiter=target_rate.limiter(
            target_id,
            tsettings.cap_rate(cfg.rate_active),
            ceiling=tsettings.max_rate_per_second,
        ),
        halt_check=_halted,
        auth=auth_session,
        timeout=cfg.request_timeout_seconds,
        user_agent=cfg.user_agent,
        max_requests=budget,
        **tsettings.client_options(),
    )
    seen: list[NormalizedFinding] = []
    # What showed the finding again, where something did.
    shown: list[exchange_proof.Proof] = []

    def take(raw: RawFinding) -> None:
        n = normalize(raw, str(target_id))
        seen.append(n)
        if not shown and same(n):
            shown.extend(
                raw.proof
                or exchange_proof.observed(list(client.exchanges), raw.endpoint, raw.param)
            )

    spent = False
    with _IN_FLIGHT_LOCK:
        _IN_FLIGHT[target_id] += 1
    try:
        if auth_session is not None:
            client.prepare()
        place = _place_of(tc, finding, urls, client)
        if place is not None:
            # A finding at a place beyond a page's own check — a header, a
            # cookie, a segment of the path, a tactic's query parameter —
            # is asked about at that place, by the tactics that found it.
            for raw in place_probes.run(tc, client, place, check_ctx):
                take(raw)
        else:
            for url in urls:
                for raw in checks.iter_check(tc, client, url, check_ctx):
                    take(raw)
        if tc == TestClass.OUT_OF_BAND:
            for raw in active_probes.settle(check_ctx):
                take(raw)
    except RequestBudgetExhausted:
        spent = True
    finally:
        with _IN_FLIGHT_LOCK:
            _IN_FLIGHT[target_id] -= 1
            if _IN_FLIGHT[target_id] <= 0:
                del _IN_FLIGHT[target_id]
        if sent is not None:
            sent.note(client.records, urls, budget)
            # Seen again: what showed it. Not seen: the last thing asked at
            # its address — the answer that no longer shows it.
            kept = shown or exchange_proof.observed(
                list(client.exchanges), finding.endpoint, finding.param
            )
            sent.exchanges = [
                exchange_proof.stored(
                    exchange_proof.Proof(p.exchange, exchange_proof.RETEST, p.note, p.around),
                    client.masked,
                    position,
                )
                for position, p in enumerate(kept[:2])
            ]

    if any(same(n) for n in seen):
        return True
    if spent:
        raise RetestInconclusive(
            f"the retest's budget of {budget} requests was reached before the check had finished"
        )
    # Refused by policy or an excluded path, or no answer from the target: either
    # way the check could not look. (A TLS probe the server refused IS an answer;
    # so is silence where the check asks whether anything listens at all, and a
    # legacy TLS version this host cannot offer was never going to be one.)
    silence_ok = tc in checks.SILENCE_IS_AN_ANSWER
    unanswered = [
        r
        for r in client.records
        if not r.got_answer and not (r.allowed and (silence_ok or r.method in TLS_LEGACY_VERSIONS))
    ]
    if unanswered or not client.records:
        why = "; ".join(unanswered[0].reasons)[:200] if unanswered else "no request was sent"
        raise RetestInconclusive(
            f"{len(unanswered)} of {len(client.records)} retest request(s) got no response ({why})"
        )
    if check_ctx.gaps:
        # Answered, but with nothing the check could read (a handshake refused
        # before any certificate was shown).
        raise RetestInconclusive(check_ctx.gaps[0][:300])
    if why := _could_not_look(tc, finding, urls, client.records, auth_session is not None):
        raise RetestInconclusive(why)
    return False


def _retest_nuclei(
    db: Session,
    finding: Finding,
    target: Target,
    ctx: Any,
    auth_session: Any | None,
    cfg: Any,
    tsettings: Any,
    *,
    release: bool,
    sent: Sent | None,
) -> bool:
    """The same for a Nuclei finding: its one template, run again through the
    scope proxy (app/scanning/nuclei_retest.py). What it sent and saw goes to
    ``sent``, whatever the verdict."""
    spec = getattr(auth_session, "spec", None)
    if getattr(spec, "client_certificate", None) is not None:
        # Nuclei makes its own connections and cannot be given the target's
        # client certificate. Run without it, it would reach nothing — and
        # "not there any more" would be read off a door that stayed shut.
        raise RetestInconclusive(
            "this target's connections present a client certificate, and Nuclei cannot be "
            "given one: the finding was not looked at again"
        )
    target_id = target.id
    rate = tsettings.cap_rate(cfg.rate_active)

    def sign_in() -> None:
        # The session Nuclei is given is one this process signs in for, at the
        # target's own rate and under the same policy as everything else.
        client = ScopedHttpClient(
            ctx,
            rate_limiter=target_rate.limiter(
                target_id, rate, ceiling=tsettings.max_rate_per_second
            ),
            halt_check=_halted,
            auth=auth_session,
            timeout=cfg.request_timeout_seconds,
            user_agent=cfg.user_agent,
            max_requests=_SESSION_ALLOWANCE,
            **tsettings.client_options(),
        )
        try:
            client.prepare()
        except RequestBudgetExhausted as e:
            raise RetestInconclusive(
                f"signing in took more than the {_SESSION_ALLOWANCE} requests a retest allows it"
            ) from e
        finally:
            client.close()

    with _IN_FLIGHT_LOCK:
        _IN_FLIGHT[target_id] += 1
    try:
        outcome = nuclei_retest.run(
            db,
            finding,
            target,
            ctx,
            auth=auth_session,
            prepare=sign_in if auth_session is not None else None,
            extra_headers=dict(tsettings.extra_headers),
            excluded_paths=tuple(tsettings.excluded_paths),
            # Whole requests a second, and never more than a retest's own
            # clock would allow the target.
            rate_limit=max(1, min(tsettings.cap_engine_rate(cfg.nuclei_rate_limit), int(rate))),
            request_timeout=cfg.request_timeout_seconds,
            user_agent=cfg.user_agent,
            halt_check=_halted,
            release=db.commit if release else None,
        )
    except nuclei_retest.CouldNotLook as e:
        if sent is not None:
            sent.note_engine(e.outcome)
        raise RetestInconclusive(str(e)) from e
    finally:
        with _IN_FLIGHT_LOCK:
            _IN_FLIGHT[target_id] -= 1
            if _IN_FLIGHT[target_id] <= 0:
                del _IN_FLIGHT[target_id]
    if sent is not None:
        sent.note_engine(outcome)
    return outcome.reproduced


# How a finding at a place beyond the query names it (place_probes.param_of).
_PLACE_PARAM = re.compile(r"^(?P<name>.+) \((?P<label>request header|cookie)\)$")
_SEGMENT_PARAM = re.compile(r"^path segment (?P<n>\d{1,3})$")
# …and at a body's field, which a retest cannot rebuild: the body it was
# sent in is the function's, and is read from a plan.
_BODY_PARAM = re.compile(r" \((?:JSON field|form field|multipart field)\)$")
# …at a body as a whole or at the field a prompt goes in, which were found
# by a request that changes something (app/scanning/write_tactics.py): a
# retest sends none.
_WRITTEN_PARAM = re.compile(r"^(?:XML body|JSON body)$| \(prompt(?:: [a-z' ]+)?\)$")
# …and what the scan's browser was a witness of, which a retest has none to
# ask (app/scanning/prototype_pollution.py).
_BROWSER_PARAM = re.compile(r"^__proto__ \(address\)$")
# Findings of the tactics that are new to query parameters, by their titles:
# the page's own check asks another question and would not see them.
_QUERY_TACTIC_TITLES = (
    "Open redirect behind an allow-list",
    "takes query operators",
    "serves as many items as",
)


def _place_of(
    tc: TestClass, finding: Finding, urls: list[str], client: ScopedHttpClient
) -> places.Place | None:
    """The place a finding was found at, where that is not what its check
    asks about by itself — or None: the check's own way. Raises
    :class:`RetestInconclusive` for a place a retest cannot rebuild."""
    if tc not in place_probes.CHECKS or not urls:
        return None
    param = finding.param or ""
    if _BODY_PARAM.search(param) or _WRITTEN_PARAM.search(param):
        raise RetestInconclusive(
            "not started: this was found in the body of a request — of a function a person "
            "marked as only reading, or of one that changes something — which a retest does "
            "not rebuild and does not send — a scan scoped to that function, or one with "
            "both keys, asks again"
        )
    if _BROWSER_PARAM.search(param):
        raise RetestInconclusive(
            "not started: this was seen in the scan's browser, which a retest does not "
            "start — the next scan that renders its pages asks again"
        )
    url = urls[0]
    if segment := _SEGMENT_PARAM.match(param):
        index = int(segment.group("n")) - 1
        return next(
            (p for p in places.of_path(url) if p.name == f"#{index}"),
            places.Place("GET", url.split("#", 1)[0], places.PATH, f"#{index}", "1"),
        )
    if named := _PLACE_PARAM.match(param):
        name = named.group("name")
        if named.group("label") == "request header":
            return next(
                (p for p in places.of_headers(url, user_agent=client.user_agent) if p.name == name),
                places.Place("GET", url.split("#", 1)[0], places.HEADER, name),
            )
        # A cookie is sent back with the others as the page sets them now.
        try:
            page = client.get(url)
        except (RequestFailed, EgressDenied):
            page = None
        pairs = places.cookie_pairs(page.headers.get("set-cookie", "")) if page is not None else []
        held = dict(pairs).get(name, "")
        if name not in dict(pairs):
            pairs = [*pairs, (name, held)]
        return places.Place(
            "GET", url.split("#", 1)[0], places.COOKIE, name, held, tuple(pairs), source="answer"
        )
    if any(title in (finding.title or "") for title in _QUERY_TACTIC_TITLES):
        found = [p for p in places.of_address(url) if p.name == param]
        if not found:
            raise RetestInconclusive(
                "not started: the address this was found at, with the value it held, is no "
                "longer in a scan's request log — the next scan asks again"
            )
        return found[0]
    return None


def _is_the_finding(tc: TestClass, seen: NormalizedFinding, finding: Finding) -> bool:
    """Whether what the check reported now is the finding being retested."""
    if seen.fingerprint == finding.fingerprint:
        return True
    # A header rule's CWE is operator-editable and part of the fingerprint.
    # Edited since the finding was filed, the same missing header comes back
    # under another fingerprint — and would be closed as fixed while it is still
    # missing. One header on one page is the same finding (as a scan treats it,
    # see runner._find_existing).
    return (
        tc == TestClass.SECURITY_HEADERS
        and seen.endpoint == finding.endpoint
        and seen.param == finding.param
    )


def _is_zaps(seen: NormalizedFinding, tc: TestClass, about: str, flag: str) -> bool:
    """Whether what a built-in check reported now is what a ZAP alert said:
    the same check's finding about the same header (as a scan tells the two
    to be one, ``runner._without_zaps_repeats``) — and, for a cookie's flag,
    one that says a cookie lacks that flag."""
    if seen.test_class != tc.value or about not in seen.title.lower():
        return False
    return not flag or bool(re.search(rf"lacks [^;\n]*\b{flag}\b", seen.evidence))


# ── A finding of a check that asks as an account ─────────────────────────────


def _functions_of(db: Session, target: Target) -> list[api_attacks.ApiFunction]:
    """The target's approved functions, as a run is handed them."""
    from app.scanning.focus import focus_scope_endpoints

    ids = list(
        db.scalars(
            select(CatalogFunction.id).where(
                CatalogFunction.target_id == target.id,
                CatalogFunction.status == CatalogFunctionStatus.APPROVED,
            )
        )
    )
    return api_attacks.functions_of(focus_scope_endpoints(db, target, ids)) if ids else []


def _retest_as_accounts(
    db: Session,
    finding: Finding,
    target: Target,
    ctx: Any,
    auth_session: Any | None,
    cfg: Any,
    tsettings: Any,
    *,
    release: bool,
    sent: Sent | None,
) -> bool:
    """The same for a finding of the access matrix or the session check: the
    accounts it names are signed in — the target's own, and its further
    accounts — and what it was filed for is asked again
    (app/scanning/retest_accounts.py), through the one client, under the
    target's rate and a budget. An account the finding names that can no
    longer sign in leaves nothing to compare: inconclusive, and it says
    which."""
    if auth_session is None:
        raise RetestInconclusive(
            "not started: this was found by asking as the target's accounts, and the target "
            "has no login now"
        )
    identities = target_identities.all_for(db, target.id)
    held, _unusable = target_identities.sessions(db, target)
    usable = {identity.label for identity, _session in held}
    named = retest_accounts.named_in(finding, [i.label for i in identities])
    gone = [label for label in named if label not in usable]
    if gone:
        raise RetestInconclusive(
            f"not started: account '{gone[0]}', which this finding names, has no login "
            "that can be used now"
        )
    everyone = retest_accounts.signs_in_all(finding)
    wanted = [(i, s) for i, s in held if everyone or i.label in named]
    # Whose sign-in the answer rests on: the ones the finding names, or —
    # where it names none — every account the question is put to.
    needed = set(named) or {i.label for i, _s in wanted}
    kind = retest_accounts.kind_of(finding)
    rules: list[dict[str, Any]] = []
    functions: list[api_attacks.ApiFunction] = []
    if kind == retest_accounts.RULE:
        from app.design import rules as design_rules

        rules = design_rules.for_run(db, target.id)
    if kind in (retest_accounts.RULE, retest_accounts.OBJECT):
        functions = _functions_of(db, target)
    observed = observed_url(db, finding, target) if finding.endpoint.startswith("/") else ""
    # (An account's login is kept in the shape of a target's.)
    their: list[Any] = [i for i, _s in wanted]
    logins = [planner.login_requests(target), *(planner.login_requests(i) for i in their)]
    budget = min(
        MAX_ACCOUNT_REQUESTS,
        sum(logins)
        + _SESSION_ALLOWANCE
        + retest_accounts.request_bound(finding, 1 + len(wanted), max(logins)),
    )
    own = target_identities.own_account(target, auth_session)
    others = [(i.label, target_identities.account_of(i, s), s) for i, s in wanted]
    target_id, base_url = target.id, target.base_url
    if release:
        db.commit()

    client = ScopedHttpClient(
        ctx,
        rate_limiter=target_rate.limiter(
            target_id,
            tsettings.cap_rate(cfg.rate_active),
            ceiling=tsettings.max_rate_per_second,
        ),
        halt_check=_halted,
        auth=auth_session,
        timeout=cfg.request_timeout_seconds,
        user_agent=cfg.user_agent,
        max_requests=budget,
        **tsettings.client_options(),
    )
    again: RawFinding | None = None
    with _IN_FLIGHT_LOCK:
        _IN_FLIGHT[target_id] += 1
    try:
        try:
            client.prepare()
        except AuthError as e:
            raise RetestInconclusive(
                "the target's own account could not sign in "
                f"({client.masked(str(e))[:160]}): nothing was asked"
            ) from e
        accounts = [own] if own is not None else []
        for label, account, session in others:
            try:
                client.sign_in(session, label)
            except AuthError as e:
                if label in needed:
                    raise RetestInconclusive(
                        f"account '{label}' could not sign in "
                        f"({client.masked(str(e))[:160]}): nothing was asked as it"
                    ) from e
                continue
            accounts.append(account)
        try:
            found = retest_accounts.ask(
                client,
                base_url,
                finding,
                accounts,
                observed=observed,
                rules=rules,
                functions=functions,
            )
        except retest_accounts.CouldNotLook as e:
            raise RetestInconclusive(client.masked(str(e))[:400]) from e
        again = next(
            (raw for raw in found if _same_account_finding(raw, finding, str(target_id))), None
        )
    except RequestBudgetExhausted as e:
        raise RetestInconclusive(
            f"the retest's budget of {budget} requests was reached before the question "
            "had been asked"
        ) from e
    finally:
        with _IN_FLIGHT_LOCK:
            _IN_FLIGHT[target_id] -= 1
            if _IN_FLIGHT[target_id] <= 0:
                del _IN_FLIGHT[target_id]
        if sent is not None:
            sent.note(client.records, [observed or base_url], budget)
            kept = (again.proof if again is not None else []) or exchange_proof.observed(
                list(client.exchanges), finding.endpoint
            )
            sent.exchanges = [
                exchange_proof.stored(
                    exchange_proof.Proof(p.exchange, exchange_proof.RETEST, p.note, p.around),
                    client.masked,
                    position,
                )
                for position, p in enumerate(kept[:2])
            ]
        client.close()

    if again is not None:
        return True
    unanswered = [r for r in client.records if not r.got_answer]
    if unanswered or not client.records:
        why = "; ".join(unanswered[0].reasons)[:200] if unanswered else "no request was sent"
        raise RetestInconclusive(
            f"{len(unanswered)} of {len(client.records)} retest request(s) got no response ({why})"
        )
    statuses = [r.status for r in client.records if r.allowed and r.status is not None]
    if statuses and all(_unavailable(s) for s in statuses):
        raise RetestInconclusive(
            f"every request was answered HTTP {statuses[0]}: the target is refusing requests "
            "or is down, which says nothing about the finding"
        )
    return False


def _same_account_finding(raw: RawFinding, finding: Finding, target_id: str) -> bool:
    """Whether what the question found now is the finding: by fingerprint,
    or — the question having been about this one finding — the same title at
    the same place (who was answered may be another account than before,
    which changes the weakness it is filed under and nothing else)."""
    n = normalize(raw, target_id)
    return n.fingerprint == finding.fingerprint or (
        n.endpoint == finding.endpoint and n.title == finding.title
    )


# ── The background job ───────────────────────────────────────────────────────


def _with_note(existing: str, now: datetime, reason: str) -> str:
    """``existing`` (a person's triage note, or nothing) with the line that
    says why the last retest gave no verdict. One such line at most: a newer
    one replaces it, and what a person wrote stays."""
    kept = _NOTE_RE.sub("", existing or "").rstrip()
    line = f"[retest {now:%Y-%m-%d %H:%M} UTC] inconclusive: {reason}"[:600]
    return f"{kept}\n{line}" if kept else line


def _without_note(existing: str) -> str:
    return _NOTE_RE.sub("", existing or "").rstrip()


RESULT_ACTION = "finding.retest_result"


def _finish(
    sessionmaker: Callable[[], Session],
    finding_id: uuid.UUID,
    prior_status: FindingStatus,
    reproduced: bool | None,
    reason: str,
    sent: Sent,
    *,
    verify: bool = False,
    started_by: uuid.UUID | None = None,
    round_id: uuid.UUID | None = None,
) -> dict[str, Any]:
    """Write the retest's verdict to the finding — unless somebody has decided
    about it meanwhile — and its own account of itself to the audit log, in
    one transaction. A retest (not a look that decides nothing) also leaves a
    record of its own (``finding_retests``): who started it, what it found,
    and where it left the finding.

    ``verify`` is a look at a finding nobody has asked to have closed: the
    verdict, when it was looked at and what was seen are written, and the
    finding goes back to the status it had. Whether it is confirmed, or a
    false positive, stays a person's decision.

    Under the finding's row lock, so that "meanwhile" has an order: a decision
    that got there first stands, and one that comes after judges the status
    the retest left. The audit entry says what the retest found either way,
    why it gave no verdict when it gave none, and what it sent (its requests
    belong to no scan, so no request log holds them). Returns that account."""
    verdict = "inconclusive" if reproduced is None else ("reproduced" if reproduced else "fixed")
    out: dict[str, Any] = {"verdict": verdict, "applied": False}
    if verify:
        out["verify"] = True
    if reason:
        out["reason"] = reason[:600]
    with sessionmaker() as db:
        db.execute(select(Finding.id).where(Finding.id == finding_id).with_for_update())
        finding = db.get(Finding, finding_id)
        if finding is None:
            return {**out, **sent.as_dict()}
        if finding.status != FindingStatus.RETEST:
            # A person moved it on while the retest was out. Theirs is the
            # later judgement, made knowing a retest was running.
            out["decided_meanwhile"] = finding.status.value
        else:
            now = datetime.now(UTC)
            finding.last_retest_at = now
            finding.retest_reproduced = reproduced
            # This retest's, or none current: what an earlier one saw is kept,
            # and is not this one's.
            finding.retest_evidence = sent.proof
            db.execute(
                update(FindingExchange)
                .where(
                    FindingExchange.finding_id == finding.id,
                    FindingExchange.role == exchange_proof.RETEST,
                    FindingExchange.superseded_at.is_(None),
                )
                .values(superseded_at=now)
            )
            db.add_all(
                FindingExchange(finding_id=finding.id, **evidence_integrity.sealed(row, finding.id))
                for row in sent.exchanges
            )
            if reproduced is None:
                # No verdict: back to where it was, and say why where it is read.
                finding.status = prior_status
                finding.triage_note = _with_note(finding.triage_note, now, reason)
            else:
                if verify:
                    finding.status = prior_status
                else:
                    finding.status = FindingStatus.REOPENED if reproduced else FindingStatus.CLOSED
                finding.triage_note = _without_note(finding.triage_note)
                if reproduced:
                    finding.times_seen += 1
                    finding.last_seen_at = now
                    finding.feed_matched_at = None  # seen: not from the feed alone
            out["applied"] = True
        out["status"] = finding.status.value
        out.update(sent.as_dict())
        if not verify:
            record = FindingRetest(
                finding_id=finding.id,
                kind="engine",
                outcome={"reproduced": "still_there"}.get(verdict, verdict),
                note=reason[:600],
                performed_by=started_by,
                round_id=round_id,
                status_before=prior_status.value,
                status_after=finding.status.value,
                finished_at=datetime.now(UTC),
            )
            db.add(record)
            db.flush()
            out["retest_id"] = str(record.id)
        db.flush()
        # Row first, the audit log's lock last, as everywhere.
        audit.record(
            db,
            action=RESULT_ACTION,
            entity_type="finding",
            entity_id=finding.id,
            project_id=finding.project_id,
            target_id=finding.target_id,
            details=out,
        )
        db.commit()
    return out


def run(
    finding_id: uuid.UUID,
    prior_status: FindingStatus,
    sessionmaker: Callable[[], Session],
    *,
    verify: bool = False,
    started_by: uuid.UUID | None = None,
    round_id: uuid.UUID | None = None,
) -> dict[str, Any]:
    """Retest one finding that has been moved to "retest", here and now, and
    write what came of it (:func:`_finish`). Returns that account — with
    ``applied`` False where nothing was written to the finding (a person
    decided about it meanwhile, or it is gone) — and never raises."""
    reproduced: bool | None = None
    reason = ""
    sent = Sent()
    try:
        with sessionmaker() as db:
            finding = db.get(Finding, finding_id)
            if finding is None or finding.status != FindingStatus.RETEST:
                return {"verdict": "inconclusive", "applied": False, "skipped": True}
            reproduced = retest_finding(db, finding, release=True, sent=sent)
    except RetestInconclusive as e:
        reason = str(e)
    except ScanHalted:
        reason = (
            "the retest was halted before it finished (the kill switch, or the service "
            "shutting down)"
        )
    except Exception as e:  # never crash the thread; never lose why
        log.exception("retest of finding %s failed", finding_id)
        reason = f"the retest stopped on an internal error ({type(e).__name__}: {str(e)[:200]})"
    try:
        return _finish(
            sessionmaker,
            finding_id,
            prior_status,
            reproduced,
            reason,
            sent,
            verify=verify,
            started_by=started_by,
            round_id=round_id,
        )
    except Exception:
        log.exception("could not record the retest of finding %s", finding_id)
        return {"verdict": "inconclusive", "applied": False, "reason": reason}


def launch_retest(
    finding_id,
    prior_status: FindingStatus,
    sessionmaker,
    on_done=None,
    *,
    verify: bool = False,
    started_by: uuid.UUID | None = None,
):
    """Run a retest in the background. Sets REOPENED/CLOSED, or — with no
    verdict, or when asked only to ``verify`` — puts the finding back where it
    was, with the reason or the verdict.

    ``on_done(finding_id, reproduced)`` is called when it is over, with the
    verdict that was written to the finding: None when there was none, and
    None too when a person decided about the finding while the retest ran
    (their decision stands, and nothing was reopened). What the retest itself
    found is in its own audit entry (:data:`RESULT_ACTION`)."""

    def _job() -> None:
        done = run(finding_id, prior_status, sessionmaker, verify=verify, started_by=started_by)
        if done.get("skipped"):
            return  # not in "retest" any more: nothing was asked
        applied = bool(done.get("applied"))
        reproduced = {"reproduced": True, "fixed": False}.get(str(done.get("verdict")))
        if on_done is not None:
            try:
                on_done(finding_id, reproduced if applied else None)
            except Exception:
                log.exception("retest of finding %s: the completion callback failed", finding_id)
        try:
            # A scan of this target that was approved meanwhile waited for the
            # retest to end: let it start now rather than at the next poll.
            from app.scanning import dispatch

            dispatch.kick(sessionmaker)
        except Exception:
            log.exception("dispatch after the retest of finding %s failed", finding_id)

    thread = threading.Thread(target=_job, daemon=True, name=f"retest-{finding_id}")
    thread.start()
    return thread
