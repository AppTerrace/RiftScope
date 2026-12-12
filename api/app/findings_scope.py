"""Which findings each target's latest scan reported.

A scan stamps ``last_scan_id`` on every finding it produces or re-observes, so a
finding whose ``last_scan_id`` is older than its target's newest completed scan
was not reported by that run. The Results panel and the reports use this to
follow the latest scan instead of accumulating every run's findings.

"Not reported" only means "gone" when the latest scan actually *looked*: a Quick
scan drops everything below High, a Passive scan runs four of the nine checks,
a Focus scan visits only its scoped endpoints, and a capped run stops early. A
finding the latest scan could not have re-observed is *not checked*
(:class:`LatestRun`): the Results panel's "Latest scan" leaves it out — that
run did not report it — but it is not taken as fixed, and reports keep it
among the current findings, or a narrower scan would silently empty them.

A pentest is one run told in rounds (app/pentests.py): each round looks at
something else, so the newest round alone is not "the latest run". Where a
target's newest completed scan is a round of a pentest, the latest run is the
pentest — what any of its rounds reported counts as reported, unless a later
round of it looked again and no longer saw it (:class:`LatestScans`).
"""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.orm import Session, defer

from app.apk.scope import ApkScope
from app.enums import DestructiveClass, LatestRun, ScanEngine, ScanStatus, Severity, TestClass
from app.models import Finding, Scan
from app.scanning import graphql_mutations, input_tests, netscan, write_tactics, zap
from app.urls import endpoint_identity

_SEVERITY_RANK = {
    s: i
    for i, s in enumerate(
        [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    )
}
# Probe fixed paths under the origin, whatever endpoints the scan was scoped to.
_HOST_LEVEL = frozenset(
    {
        TestClass.VERBOSE_ERRORS.value,
        TestClass.DIRECTORY_LISTING.value,
        TestClass.SENSITIVE_FILES.value,
        TestClass.TRANSPORT_SECURITY.value,
        TestClass.TLS_CERTIFICATE.value,
        TestClass.WELL_KNOWN_FILES.value,
        TestClass.API_EXPOSURE.value,
        TestClass.HOST_HEADER.value,
        TestClass.GRAPHQL.value,
        TestClass.HOST_DISCOVERY.value,
        TestClass.NETWORK_SERVICES.value,
        # Asked of the target's accounts and sessions as a whole, once a run.
        # (What the access matrix asked, page by page, is read before this.)
        TestClass.ACCESS_MATRIX.value,
        TestClass.SESSION_MANAGEMENT.value,
        # Its tests name their own fields; which were asked is in its coverage.
        TestClass.INPUT_VALIDATION.value,
    }
)
_NETWORK_CLASSES = frozenset({TestClass.HOST_DISCOVERY.value, TestClass.NETWORK_SERVICES.value})
_ENGINES = frozenset({TestClass.NUCLEI.value, TestClass.ZAP.value})
# The destructive classes: planned beside the checks, not among them
# (``plan["destructive_classes"]``), and run only with both keys.
_ATTACKS = frozenset(d.value for d in DestructiveClass)
# …of which these try each parameter of a place by itself; the others take a
# form or a function as a whole (a login, an upload, who is answered).
_ATTACKS_BY_PARAMETER = frozenset(
    {DestructiveClass.ACTIVE_SQL_INJECTION.value, DestructiveClass.COMMAND_INJECTION.value}
)


class LatestScans(dict[uuid.UUID, Scan]):
    """Each target's most recent completed scan (the row itself), and — where
    that scan is a round of a pentest — every round of the pentest, oldest
    first (``rounds``). A plain ``dict`` of scans reads as a run of one scan."""

    def __init__(self, *args: object, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)
        self.rounds: dict[uuid.UUID, list[Scan]] = {}
        # A target's completed scans before its latest run, newest first
        # (MAX_EARLIER of them): what looked before the latest scan did.
        self.earlier: dict[uuid.UUID, list[Scan]] = {}


# How many of a target's completed scans before its latest run are read to
# say whether one of them looked for a finding and no longer saw it.
MAX_EARLIER = 25


def latest_scans(db: Session, target_ids: set[uuid.UUID]) -> LatestScans:
    """Each target's most recent completed scan, and the rounds of its pentest."""
    latest = LatestScans()
    if not target_ids:
        return latest
    stmt = (
        select(Scan)
        .where(Scan.target_id.in_(target_ids), Scan.status == ScanStatus.COMPLETED)
        .ext(distinct_on(Scan.target_id))
        .order_by(Scan.target_id, Scan.finished_at.desc().nulls_last(), Scan.created_at.desc())
    )
    latest.update({scan.target_id: scan for scan in db.scalars(stmt)})
    pentest_ids = {s.pentest_id for s in latest.values() if s.pentest_id is not None}
    if pentest_ids:
        rounds = db.scalars(
            select(Scan)
            .where(Scan.pentest_id.in_(pentest_ids))
            .order_by(Scan.round.asc().nulls_last(), Scan.created_at.asc())
        )
        for r in rounds:
            latest.rounds.setdefault(r.target_id, []).append(r)
    # The scans before the latest run. A narrow scan — a Quick scan, a round
    # of input tests, a Focus scan of three functions — says nothing of most
    # findings; the wider scan before it may have looked and no longer seen
    # them, and that is not undone by a later scan that did not look.
    in_the_run = {r.id for rs in latest.rounds.values() for r in rs} | {
        s.id for s in latest.values()
    }
    older = db.scalars(
        select(Scan)
        .where(
            Scan.target_id.in_(target_ids),
            Scan.status == ScanStatus.COMPLETED,
            Scan.id.notin_(in_the_run),
        )
        .options(defer(Scan.finding_ids), defer(Scan.summary), defer(Scan.timeline))
        .order_by(Scan.target_id, Scan.finished_at.desc().nulls_last(), Scan.created_at.desc())
    )
    for scan in older:
        kept = latest.earlier.setdefault(scan.target_id, [])
        if len(kept) < MAX_EARLIER:
            kept.append(scan)
    return latest


def _the_run(latest: dict[uuid.UUID, Scan], scan: Scan) -> list[Scan]:
    """The scans that make up the latest run of ``scan``'s target, oldest
    first: the rounds of its pentest, or the scan alone."""
    rounds = getattr(latest, "rounds", {}).get(scan.target_id) or []
    if scan.pentest_id is not None and any(r.id == scan.id for r in rounds):
        return rounds
    return [scan]


def _looked_again(scan: Scan, f: Finding) -> bool:
    """Did ``scan`` — a run after the one that last reported ``f`` — look for
    it and not see it? Not when the finding was seen since (a retest)."""
    if scan.status != ScanStatus.COMPLETED:
        return False
    if scan.finished_at is not None and f.last_seen_at > scan.finished_at:
        return False
    return could_reobserve(scan, f)


def _path(url_or_path: str) -> str:
    """The page an address or a finding's endpoint names, written one way
    (:func:`app.urls.endpoint_identity`, the same rule a finding is matched by)."""
    return endpoint_identity(url_or_path, keep_query=False)


# Checks whose findings are each about one entry of an editable probe list: the
# path probed is the finding's endpoint.
_PROBED_PATHS = frozenset({TestClass.DIRECTORY_LISTING.value, TestClass.SENSITIVE_FILES.value})
# …and those that try each name of an editable list of parameters on a page.
_PROBED_PARAMS = frozenset({TestClass.INPUT_REFLECTION.value, TestClass.OPEN_REDIRECT.value})
_WEAK_VALUE = " (weak value)"


def _asked_about(scan: Scan, entry: dict, f: Finding) -> bool:
    """Was the rule or probe that reports ``f`` part of the run? A check's
    coverage entry names what it ran with (the header rules in force, the
    paths or parameter names of its probe list). A header rule switched off,
    or a path taken out of a list, reported nothing whatever the site does:
    its earlier findings were not asked about, which is not "gone". An entry
    from before this was recorded says nothing, and is read as before."""
    tc = f.test_class
    rules = entry.get("rules")
    if tc == TestClass.SECURITY_HEADERS.value and rules is not None:
        return (f.param or "").removesuffix(_WEAK_VALUE) in rules
    paths = entry.get("paths")
    if paths is not None and (
        tc in _PROBED_PATHS or (tc == TestClass.API_EXPOSURE.value and f.param == "api-docs")
    ):
        return _path(f.endpoint or "/") in {_path(str(p)) for p in paths}
    params = entry.get("params")
    if params is not None and tc in _PROBED_PARAMS:
        if f.param in params:
            return True
        # A name the crawl read off that page was tried there as well.
        seen = ((scan.engines or {}).get("crawl") or {}).get("params") or {}
        here = _path(f.endpoint or "/")
        return any(f.param in names for page, names in seen.items() if _path(str(page)) == here)
    return True


def _addresses(scan: Scan, entry: dict) -> list[str]:
    """The addresses an engine was given beside the base URL: the approved
    functions of a scoped scan. The run records them; for a scan from before
    it did, they are read off the plan (a path is taken up to its first
    placeholder, as the engines are given it)."""
    given = entry.get("addresses")
    if given is None:
        given = []
        for ep in (scan.plan or {}).get("scoped_endpoints", []) or []:
            path = str(ep.get("path", "") if isinstance(ep, dict) else ep)
            if "{" in path:
                path = path[: path.index("{")].rsplit("/", 1)[0]
            if path.strip("/"):
                given.append("/" + path.lstrip("/"))
    return [_path(str(a)) for a in given]


def _engine_looked_there(scan: Scan, entry: dict, f: Finding) -> bool:
    """Did an external engine look where ``f`` was found? Given only the base
    URL it takes the site from there (ZAP's spider, a template's own paths),
    as it always did. A scan scoped to approved functions gives it those
    addresses and nothing is followed from them, so a finding anywhere else
    was not looked for. A template appends its own path to the address it is
    given, so for Nuclei "there" includes what lies under a function's
    address; what lies under the base URL alone is not counted, because it may
    as well have come from a function an earlier scan was scoped to."""
    given = _addresses(scan, entry)
    if not given:
        return True
    where = _path(f.endpoint or "/")
    base = _path(scan.target.base_url) if scan.target is not None else "/"
    if where == base or where in given:
        return True
    return f.test_class == TestClass.NUCLEI.value and any(
        where.startswith(a.rstrip("/") + "/") for a in given
    )


def _zap_looked(scan: Scan, entry: dict, f: Finding) -> bool:
    """ZAP reads, or it attacks, and the two do not look for the same things
    in the same places. What an attack found, a run in which ZAP only read
    did not look for again. And a run in which ZAP attacked walked nothing:
    it saw the requests it was handed, and a finding anywhere else — found
    by reading or by attacking — it did not look at."""
    attacked = bool((scan.plan or {}).get("zap_active"))
    if zap.was_attack(f.param or "") and not attacked:
        return False
    if attacked:
        handed = entry.get("attacked")
        where = _path(f.endpoint or "/")
        return isinstance(handed, list) and where in {_path(str(p)) for p in handed}
    return True


def ran_class(scan: Scan, test_class: str) -> bool:
    """Whether ``test_class`` — a check, an engine or a destructive class —
    was part of ``scan``. A destructive class is planned beside the checks
    and runs only in a scan that carries the destructive authorization."""
    if test_class == DestructiveClass.BUSINESS_FLOW.value and (
        ((scan.plan or {}).get("flow") or {}).get("mode") != "test"
    ):
        # A scan that walked a flow to learn it tested nothing of it.
        return False
    if test_class in _ATTACKS:
        return bool(scan.destructive) and test_class in (
            (scan.plan or {}).get("destructive_classes") or ()
        )
    return test_class in (scan.test_classes or [])


def _attacked_there(entry: dict, f: Finding) -> bool:
    """Did a destructive class attack the place ``f`` was found at? Its
    coverage entry names the paths it attacked and, for the classes that try
    parameters one by one, which. A class stops at its allowance for a run,
    and attacks only what it finds: a place this run did not get to, or no
    longer came across, was not asked about. A run from before this was
    recorded says nothing of where it went, and neither does a deployment's
    own function: neither is read as having looked."""
    asked = entry.get("asked")
    if not isinstance(asked, dict):
        return False
    where = _path(f.endpoint or "/")
    for path, names in asked.items():
        if _path(str(path)) != where:
            continue
        if f.test_class not in _ATTACKS_BY_PARAMETER:
            return True
        if isinstance(names, list) and (f.param or "") in names:
            return True
    return False


def _marked_as_reading(scan: Scan, where: str) -> bool:
    """Whether ``scan`` was scoped to a function at ``where`` that a person
    marked as only reading: the one body a scan's read-only probes write."""
    for ep in (scan.plan or {}).get("scoped_endpoints", []) or []:
        if (
            isinstance(ep, dict)
            and ep.get("reads_only")
            and ep.get("path")
            and _path("/" + str(ep["path"]).lstrip("/")) == where
        ):
            return True
    return False


def could_reobserve(scan: Scan, f: Finding) -> bool:
    """Would ``scan`` have reported ``f`` again if the issue were still there?"""
    tc = f.test_class
    if not tc:
        return True  # legacy rows without a check: keep the old, stricter reading
    if not ran_class(scan, tc):
        return False  # the check was not part of this run
    entry = (scan.engines or {}).get(tc) or {}
    if entry.get("available") is False or entry.get("complete") is False:
        return False  # the check (or engine) did not run to the end
    if tc in _ATTACKS and not entry:
        # A run from before the classes kept an entry: how it ended is in its
        # timeline alone, and where it attacked is nowhere.
        return False
    # A template the run held back (it speaks more than HTTP), or one that is
    # no longer in the library (removed or renamed by an update), was not run,
    # so what it reported before was not looked for this time.
    if tc == TestClass.NUCLEI.value and f.param:
        template = f.param.split(":", 1)[0]
        not_run = (
            *(entry.get("held_back_templates") or ()),
            *(entry.get("absent_templates") or ()),
        )
        if template in not_run:
            return False
    # A port scan asks the ports its plan lists. A port that was not on this
    # run's list was not looked at, whatever the list before it held; and in a
    # network range, neither was a host this run's discovery did not find
    # (down, or now dropping everything: not the same as its port closed).
    if tc in _NETWORK_CLASSES:
        port = netscan.port_of(f.param or "")
        if port is not None and port not in set((scan.plan or {}).get("ports") or ()):
            return False
        udp = netscan.udp_port_of(f.param or "")
        if udp is not None and udp not in set((scan.plan or {}).get("udp_ports") or ()):
            return False
        # What only a greeting or a sign-in shows was not looked for by a run
        # whose plan had none. A service that let a sign-in through without a
        # valid password (``tcp/21:no-login:anonymous``) was found by the
        # sign-in, not by the greeting (netcreds._open_door).
        plan = scan.plan or {}
        parts = (f.param or "").split(":", 2)
        what = parts[1] if len(parts) > 1 else ""
        signed_in = what.startswith("default-c") or (what == "no-login" and len(parts) > 2)
        if signed_in and not plan.get("network_logins"):
            return False
        greeted = what == "no-login" and (f.param or "").startswith("tcp/")
        if greeted and not signed_in and not plan.get("service_probes"):
            return False
        if f.param == "udp/services" and not plan.get("udp_ports"):
            return False
        if (scan.plan or {}).get("network") and tc == TestClass.NETWORK_SERVICES.value:
            host = netscan.host_of(f.endpoint or "")
            if host not in set(entry.get("hosts") or ()):
                return False
    # The profile's severity floor is applied to what the engine says, before
    # anything is stored. A person may since have rated the finding higher:
    # the engine's Low was still dropped by a High-and-up scan.
    floor = _SEVERITY_RANK.get(scan.severity_floor, 0)
    if _SEVERITY_RANK.get(getattr(f, "engine_severity", None) or f.severity, 0) < floor:
        return False  # the profile's severity floor would have dropped it
    # Seen only with a session so far: a run that had none, or lost it, was
    # shown another site.
    if getattr(f, "seen_authenticated", None) and (
        entry.get("authenticated") is False or entry.get("session_state") == "lost"
    ):
        return False
    if tc in _ATTACKS:
        return _attacked_there(entry, f)
    if not _asked_about(scan, entry, f):
        return False
    if tc == TestClass.INPUT_VALIDATION.value:
        # Its tests name their own fields, and a finding rests on the tests
        # whose answers it was filed for (its evidence names them). Only a
        # run that sent and judged all of those asked about it again: one
        # with other tests of the same field, or with fewer, did not.
        asked = entry.get("asked")
        if not isinstance(asked, dict):
            return False
        judged = asked.get(f"{_path(f.endpoint or '/')} {f.param}")
        behind = input_tests.tests_behind(f.evidence or "", f.cwe or "", with_page=True)
        return bool(behind) and isinstance(judged, list) and behind <= set(judged)
    if tc == TestClass.ACCESS_MATRIX.value:
        # Its findings are pages one account was shown, asked for as another:
        # only a run that asked for the same page again looked again. (Which
        # pages there are to ask for depends on the accounts and on what each
        # is shown, and both change.)
        asked = entry.get("asked")
        where = _path(f.endpoint or "/")
        return isinstance(asked, dict) and any(
            _path(str(page).split("?", 1)[0]) == where for page in asked
        )
    if tc == TestClass.GRAPHQL.value and (f.param or "").startswith(graphql_mutations.PARAM_PREFIX):
        # Found by sending a mutation, which a run does only for a plan that
        # lists it: only a run that wrote into the same argument for the same
        # test asked again.
        test = graphql_mutations.TEST_OF_CWE.get(f.cwe or "", "")
        written = (f.param or "")[len(graphql_mutations.PARAM_PREFIX) :]
        sent = entry.get(graphql_mutations.SENT_UNDER)
        return isinstance(sent, list) and f"{test} {written}" in sent
    if tc == write_tactics.FAMILY.value and write_tactics.WRITTEN_PARAM.search(f.param or ""):
        # Found in a body: by a request that changes something, which a run
        # sends only with both keys (app/scanning/write_tactics.py) — or in
        # the body of a function a person marked as only reading. Only a run
        # that wrote to the same place asked again; one that read the page
        # did not.
        where = _path(f.endpoint or "/")
        wrote = entry.get("written")
        if isinstance(wrote, list) and any(
            isinstance(at, list)
            and len(at) == 2
            and _path(str(at[0])) == where
            and at[1] == f.param
            for at in wrote
        ):
            return True
        if not _marked_as_reading(scan, where):
            return False
    if tc in _HOST_LEVEL:
        return True
    if tc == TestClass.ZAP.value and not _zap_looked(scan, entry, f):
        return False
    if tc in _ENGINES:
        return _engine_looked_there(scan, entry, f)
    # Per-page checks only see the URLs the run visited: the base URL, any
    # Focus-scoped endpoints, and any pages a crawl discovered.
    visited = {_path(scan.target.base_url)} if scan.target is not None else {"/"}
    for ep in (scan.plan or {}).get("scoped_endpoints", []) or []:
        # A path with a placeholder is not an address: the checks leave it out.
        if isinstance(ep, dict) and ep.get("path") and "{" not in str(ep["path"]):
            visited.add(_path("/" + str(ep["path"]).lstrip("/")))
    # …and the pages an opted-in crawl found and handed to the per-page checks.
    crawled = ((scan.engines or {}).get("crawl") or {}).get("pages") or []
    visited.update(_path(str(p)) for p in crawled)
    return _path(f.endpoint or "/") in visited


def latest_run(f: Finding, latest: dict[uuid.UUID, Scan], apk: ApkScope | None = None) -> LatestRun:
    """How ``f`` stands with its target's latest completed scan — or, where
    that scan is a round of a pentest, with the pentest: reported by
    it, not checked by it (not something it could have re-observed), or no
    longer observed. A manual finding, and one of a target with no completed
    scan, has no run to go by and counts as reported; so does one seen since
    the run finished (a retest, or a halted run's partial results), which is
    newer news than the run.

    A finding from the APK analysis is not something a scan looks for; it
    follows the latest analysis of its app instead (``apk``, see
    app/apk/scope.py)."""
    if f.engine == ScanEngine.APK:
        return apk.latest_run(f) if apk is not None else LatestRun.REPORTED
    scan = latest.get(f.target_id)
    if f.is_manual or scan is None:
        return LatestRun.REPORTED
    # A pentest's rounds are one run: what any of them reported counts, unless
    # a later round looked for it again and no longer saw it.
    run = _the_run(latest, scan)
    ids = [s.id for s in run]
    if f.last_scan_id in ids:
        later = run[ids.index(f.last_scan_id) + 1 :]
        if any(_looked_again(s, f) for s in later):
            return LatestRun.NO_LONGER_OBSERVED
        return LatestRun.REPORTED
    if scan.finished_at is not None and f.last_seen_at > scan.finished_at:
        return LatestRun.REPORTED  # seen since then
    looked = any(s.status == ScanStatus.COMPLETED and could_reobserve(s, f) for s in run)
    if looked:
        return LatestRun.NO_LONGER_OBSERVED
    # The latest run did not look. An earlier one, since the finding was last
    # seen, may have — a full scan that no longer saw it, followed by a narrow
    # one. What decides is the newest run that could have seen it, not the
    # newest run: a fixed finding does not come back because somebody then
    # scanned something else.
    for earlier in getattr(latest, "earlier", {}).get(f.target_id) or ():
        if earlier.id == f.last_scan_id:
            break  # the scan that last reported it: nothing before it is news
        if earlier.finished_at is not None and f.last_seen_at > earlier.finished_at:
            break  # seen since this scan ended, and so since every older one
        if _looked_again(earlier, f):
            return LatestRun.NO_LONGER_OBSERVED
    return LatestRun.NOT_CHECKED


def in_latest_scan(f: Finding, latest: dict[uuid.UUID, Scan], apk: ApkScope | None = None) -> bool:
    """Still current as of its target's latest completed scan (or build): every
    finding but one that run looked for and no longer observed. What reports
    count as current; see :func:`latest_run`."""
    return latest_run(f, latest, apk) != LatestRun.NO_LONGER_OBSERVED
