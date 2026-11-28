"""The coverage matrix: which test cases of a penetration test a target's
scans have run, what they found, and what is left for a person.

A report of findings says what was wrong. It does not say what was looked at
and found sound, nor what nobody looked at — and an assessment is judged by
all three. This module holds the test cases as data and reads a target's
state against them:

- ``CATALOG``: the cases of the OWASP Web Security Testing Guide v4.2
  (``WSTG-INPV-05``) and, for a target that is an API, of the OWASP API
  Security Top 10 2023 (``API1:2023``). Each names its *sources* — the
  built-in checks, destructive classes, input tests and engines that test it,
  each in full or partly — and the weaknesses (CWEs) a finding of which is
  this case's. A case with no source is a person's to test.
- :func:`status_for`: per case, where a target stands. It is derived every
  time it is asked, from the coverage each scan recorded of itself
  (``Scan.engines``) and from the target's findings; nothing of it is stored.
  What a person records by hand is (``MethodologyMark``): *tested by hand*, or
  *not applicable* here.

Where a status comes from. Each source is read from the newest scan that ran
it to the end — not from the target's latest scan alone, which may have been
a narrow one (a Quick scan, a round of input tests) and says nothing of the
checks it left out. "To the end" is what the run said of itself: the check
finished, lost no session it needed, and no finding of it was dropped by the
scan's severity floor. One that only ran cut short makes the case
*incomplete*, never *tested*.

    finding         an open finding of the case's
    tested          a source that covers it in full ran to the end, clean
    by_hand         a person recorded testing it
    partly          only sources that cover part of it ran to the end
    incomplete      its sources ran, none to the end
    not_tested      it has sources, and none has run
    person          no scan tests it: it is a person's
    not_applicable  a person recorded that it does not apply to this target

Identifiers are OWASP's; the words beside them are ours
(app/reporting/methodology_text.py). How far the catalog was checked
(November 2026): the 97 cases of WSTG v4.2, their order and their subjects
against the guide's own table of contents (wstg.owasp.org/v4.2), and the
identifier scheme — category code and position — against the pages of six of
them; the ten entries of the API Security Top 10 against the 2023 edition.
What each source covers is our own reading of our own checks: "in full" means
the check asks what the case asks, of the places a scan reaches — not that a
person could find nothing more.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, defer

from app import triage
from app.apk.scope import ApkScope
from app.enums import DestructiveClass, ScanEngine, ScanIntensity, TargetType, TestClass
from app.findings_scope import in_latest_scan, latest_scans, ran_class
from app.models import CatalogFunction, Finding, MethodologyMark, Scan, Target
from app.reporting import methodology_text as words
from app.scanning import input_tests

# ── What a case is made of ───────────────────────────────────────────────────

CHECK, ATTACK, INPUT, ENGINE, CRAWL = "check", "attack", "input", "engine", "crawl"
FULL, PARTLY = "full", "partly"

WSTG, API_TOP10 = "wstg", "api_top10"
FRAMEWORKS: dict[str, str] = {
    WSTG: "OWASP Web Security Testing Guide v4.2",
    API_TOP10: "OWASP API Security Top 10 2023",
}

# Statuses, in the order a reader should worry about them.
FINDING, INCOMPLETE, NOT_TESTED, PERSON = "finding", "incomplete", "not_tested", "person"
PARTLY_TESTED, TESTED, BY_HAND, NOT_APPLICABLE = "partly", "tested", "by_hand", "not_applicable"
STATUSES = (
    FINDING,
    INCOMPLETE,
    NOT_TESTED,
    PERSON,
    PARTLY_TESTED,
    BY_HAND,
    TESTED,
    NOT_APPLICABLE,
)

# What a person may record.
MARK_TESTED, MARK_NOT_APPLICABLE = "tested", "not_applicable"
MARKS = (MARK_TESTED, MARK_NOT_APPLICABLE)

# How many of a target's scans are read for it: its newest. A source no scan
# among them ran reads as not run.
MAX_SCANS = 200
# How many of a case's findings a row names.
MAX_FINDINGS_NAMED = 10


@dataclass(frozen=True)
class Source:
    """Something a scan does that tests a case: a built-in check (``key`` a
    ``TestClass`` value), a destructive class (a ``DestructiveClass`` value),
    one test of the input-test catalog (its kind), an external engine, or the
    crawl. ``cwes`` narrows a check that files several weaknesses to those
    that are this case's: its other findings belong to other cases."""

    kind: str
    key: str
    depth: str = FULL
    cwes: tuple[str, ...] = ()


@dataclass(frozen=True)
class Item:
    id: str
    framework: str
    area: str
    sources: tuple[Source, ...] = ()
    # A finding with one of these weaknesses is this case's, whoever filed it
    # (an engine, a person): narrow ones only — never CWE-20 or CWE-200,
    # which half the catalog could claim.
    cwes: tuple[str, ...] = ()
    # Only a scan that carried a session tested it.
    needs_session: bool = False


def _c(key: TestClass, depth: str = FULL, *cwes: str) -> Source:
    return Source(CHECK, key.value, depth, tuple(cwes))


def _a(key: DestructiveClass, depth: str = FULL, *cwes: str) -> Source:
    return Source(ATTACK, key.value, depth, tuple(cwes))


def _i(kind: str, depth: str = PARTLY) -> Source:
    return Source(INPUT, kind, depth)


def _e(key: TestClass, depth: str = PARTLY) -> Source:
    return Source(ENGINE, key.value, depth)


_CRAWL = Source(CRAWL, "crawl", PARTLY)
T, D = TestClass, DestructiveClass


def _w(
    code: str, *sources: Source, cwes: tuple[str, ...] = (), needs_session: bool = False
) -> Item:
    return Item(f"WSTG-{code}", WSTG, code.split("-")[0], tuple(sources), cwes, needs_session)


def _api(n: int, *sources: Source, cwes: tuple[str, ...] = ()) -> Item:
    return Item(f"API{n}:2023", API_TOP10, "API", tuple(sources), cwes)


# The rules a page states for a field, which the input tests ask the server
# to keep (app/scanning/input_tests.py) — and what a field should not hold
# though its page states no rule against it.
_STATED_RULES = (
    "required_empty",
    "too_long",
    "too_short",
    "pattern_mismatch",
    "wrong_type",
    "below_min",
    "above_max",
    "negative_number",
    "not_an_option",
)
_BY_PURPOSE = (
    "zero_amount",
    "huge_number",
    "decimal_places",
    "exponent_number",
    "impossible_date",
)

CATALOG: tuple[Item, ...] = (
    # ── Information gathering ────────────────────────────────────────────────
    _w("INFO-01"),
    _w("INFO-02", _c(T.BANNER_DISCLOSURE)),
    _w("INFO-03", _c(T.WELL_KNOWN_FILES)),
    _w("INFO-04", _c(T.NETWORK_SERVICES, PARTLY), _c(T.HOST_DISCOVERY, PARTLY)),
    _w(
        "INFO-05",
        _c(T.CLIENT_SCRIPTS, PARTLY, "CWE-798", "CWE-540"),
        _e(T.ZAP),
        cwes=("CWE-540", "CWE-615"),
    ),
    _w("INFO-06", _CRAWL),
    _w("INFO-07", _CRAWL),
    _w("INFO-08", _c(T.BANNER_DISCLOSURE, PARTLY), _c(T.CLIENT_SCRIPTS, PARTLY, "CWE-1395")),
    _w("INFO-09", _e(T.NUCLEI)),
    _w("INFO-10"),
    # ── Configuration and deployment ─────────────────────────────────────────
    _w("CONF-01", _c(T.NETWORK_SERVICES, PARTLY), cwes=("CWE-668",)),
    _w(
        "CONF-02",
        _c(T.SECURITY_HEADERS, PARTLY),
        _c(T.VERBOSE_ERRORS, PARTLY),
        _e(T.NUCLEI),
        _e(T.ZAP),
        cwes=("CWE-16", "CWE-1395"),
    ),
    _w("CONF-03", _c(T.SENSITIVE_FILES, PARTLY)),
    _w(
        "CONF-04",
        _c(T.SENSITIVE_FILES, PARTLY),
        _c(T.DIRECTORY_LISTING, PARTLY),
        cwes=("CWE-538", "CWE-548", "CWE-530"),
    ),
    _w("CONF-05", _e(T.NUCLEI)),
    _w("CONF-06", _c(T.HTTP_METHODS), cwes=("CWE-650",)),
    _w("CONF-07", _c(T.TRANSPORT_SECURITY), _c(T.SECURITY_HEADERS)),
    _w("CONF-08"),
    _w("CONF-09"),
    _w("CONF-10"),
    _w("CONF-11"),
    # ── Identity management ──────────────────────────────────────────────────
    _w("IDNT-01"),
    _w("IDNT-02"),
    _w("IDNT-03"),
    # The target's own sign-in, sent wrong passwords for a name that exists
    # and one that does not, and the reset form its settings name
    # (scanning/signin_tests.py).
    _w(
        "IDNT-04",
        _a(D.BRUTE_FORCE, PARTLY, "CWE-204", "CWE-208"),
        cwes=("CWE-203", "CWE-204", "CWE-208"),
    ),
    _w("IDNT-05"),
    # ── Authentication ───────────────────────────────────────────────────────
    _w(
        "ATHN-01",
        _c(T.TRANSPORT_SECURITY, PARTLY),
        _c(T.PAGE_CONTENT, PARTLY, "CWE-319"),
        cwes=("CWE-523",),
    ),
    _w("ATHN-02", _a(D.BRUTE_FORCE, PARTLY, "CWE-1392"), cwes=("CWE-1392", "CWE-798")),
    _w("ATHN-03", _a(D.BRUTE_FORCE, PARTLY, "CWE-307"), cwes=("CWE-307",)),
    _w(
        "ATHN-04",
        _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-306"),
        # Pages behind the login asked for with no session, and the
        # signed-in page asked for before the one-time code.
        _c(T.ACCESS_MATRIX, PARTLY, "CWE-306"),
        _c(T.SESSION_MANAGEMENT, PARTLY, "CWE-304"),
        # …and a one-time code that was made up, sent to the code step.
        _a(D.BRUTE_FORCE, PARTLY, "CWE-304"),
        cwes=("CWE-287", "CWE-304", "CWE-306"),
    ),
    _w("ATHN-05"),
    _w("ATHN-06", _c(T.PAGE_CONTENT, FULL, "CWE-525"), cwes=("CWE-525",), needs_session=True),
    _w("ATHN-07", cwes=("CWE-521",)),
    _w("ATHN-08"),
    _w("ATHN-09", cwes=("CWE-640",)),
    _w("ATHN-10"),
    # ── Authorization ────────────────────────────────────────────────────────
    _w("ATHZ-01", _c(T.INJECTION_PROBES, PARTLY, "CWE-22"), cwes=("CWE-22",)),
    _w(
        "ATHZ-02",
        _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-306"),
        # What a higher account is shown, asked for as a lower one.
        _c(T.ACCESS_MATRIX, PARTLY, "CWE-862"),
        cwes=("CWE-285", "CWE-862", "CWE-863"),
    ),
    _w("ATHZ-03", cwes=("CWE-269",)),
    _w(
        "ATHZ-04",
        _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-639"),
        # What one account is shown, asked for as another of the same rank.
        _c(T.ACCESS_MATRIX, PARTLY, "CWE-639"),
        cwes=("CWE-639",),
    ),
    # ── Session management ───────────────────────────────────────────────────
    _w(
        "SESS-01",
        _c(T.INSECURE_COOKIES, PARTLY),
        _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-347"),
        # A token read offline: no signature, or a well-known secret.
        _c(T.SESSION_MANAGEMENT, PARTLY, "CWE-347", "CWE-321"),
        cwes=("CWE-321", "CWE-347"),
    ),
    _w("SESS-02", _c(T.INSECURE_COOKIES), cwes=("CWE-614", "CWE-1004", "CWE-1275")),
    _w("SESS-03", _c(T.SESSION_MANAGEMENT, FULL, "CWE-384"), cwes=("CWE-384",)),
    _w("SESS-04", _c(T.PAGE_CONTENT, PARTLY, "CWE-525"), needs_session=True),
    _w(
        "SESS-05",
        _c(T.PAGE_CONTENT, PARTLY, "CWE-352"),
        *(_i(kind) for kind in input_tests.FORM_TESTS),
        cwes=("CWE-352",),
    ),
    _w("SESS-06", _c(T.SESSION_MANAGEMENT, PARTLY, "CWE-613"), cwes=("CWE-613",)),
    _w("SESS-07"),
    _w("SESS-08"),
    _w("SESS-09", _c(T.INSECURE_COOKIES, PARTLY), _c(T.TRANSPORT_SECURITY, PARTLY)),
    # ── Input validation ─────────────────────────────────────────────────────
    _w(
        "INPV-01",
        _c(T.INPUT_REFLECTION, PARTLY, "CWE-79"),
        _i("special_characters"),
        cwes=("CWE-79",),
    ),
    _w("INPV-02", _i("special_characters")),
    _w("INPV-03"),
    _w("INPV-04", _i("duplicate_parameter"), cwes=("CWE-235",)),
    _w(
        "INPV-05",
        _a(D.ACTIVE_SQL_INJECTION, PARTLY),
        _c(T.INPUT_REFLECTION, PARTLY, "CWE-89"),
        _c(T.GRAPHQL, PARTLY, "CWE-89"),
        _i("special_characters"),
        cwes=("CWE-89",),
    ),
    _w("INPV-06", cwes=("CWE-90",)),
    _w("INPV-07", cwes=("CWE-611", "CWE-91")),
    _w("INPV-08", cwes=("CWE-97",)),
    _w("INPV-09", cwes=("CWE-643",)),
    _w("INPV-10"),
    _w("INPV-11", _c(T.INJECTION_PROBES, PARTLY, "CWE-22"), cwes=("CWE-94", "CWE-98")),
    _w("INPV-12", _a(D.COMMAND_INJECTION, PARTLY), cwes=("CWE-78",)),
    _w("INPV-13", cwes=("CWE-134",)),
    _w("INPV-14", _a(D.FILE_UPLOAD_ABUSE, PARTLY)),
    _w("INPV-15", _c(T.INJECTION_PROBES, PARTLY, "CWE-113"), cwes=("CWE-113", "CWE-444")),
    _w("INPV-16"),
    _w("INPV-17", _c(T.HOST_HEADER), cwes=("CWE-644",)),
    _w("INPV-18", _c(T.INJECTION_PROBES, FULL, "CWE-1336"), cwes=("CWE-1336",)),
    _w("INPV-19", _c(T.OUT_OF_BAND, PARTLY), cwes=("CWE-918",)),
    # ── Error handling ───────────────────────────────────────────────────────
    _w(
        "ERRH-01",
        _c(T.VERBOSE_ERRORS),
        _c(T.INPUT_REFLECTION, PARTLY, "CWE-209", "CWE-20"),
        _i("oversized"),
        _i("unicode_text"),
        _i("nul_byte"),
        _i("array_parameter"),
        cwes=("CWE-209",),
    ),
    _w("ERRH-02", _c(T.VERBOSE_ERRORS), _c(T.GRAPHQL, PARTLY, "CWE-209"), cwes=("CWE-209",)),
    # ── Cryptography ─────────────────────────────────────────────────────────
    _w(
        "CRYP-01",
        _c(T.TLS_CERTIFICATE, PARTLY),
        cwes=("CWE-295", "CWE-297", "CWE-324", "CWE-326", "CWE-327", "CWE-328"),
    ),
    _w("CRYP-02"),
    _w(
        "CRYP-03",
        _c(T.TRANSPORT_SECURITY, PARTLY),
        _c(T.PAGE_CONTENT, PARTLY, "CWE-319"),
        cwes=("CWE-319",),
    ),
    _w("CRYP-04"),
    # ── Business logic ───────────────────────────────────────────────────────
    _w(
        "BUSL-01",
        # …with the rules only a page's script knows, where a scan could ask.
        *(_i(kind) for kind in (*_STATED_RULES, *_BY_PURPOSE, *input_tests.ASKED_TESTS)),
        # …and what an API's specification states of a body, asked of the function.
        _a(D.API_INPUT_VALIDATION, PARTLY, "CWE-1284", "CWE-1287"),
        cwes=("CWE-602", "CWE-1284", "CWE-1287"),
    ),
    # A recorded flow, run again with one thing wrong each time
    # (app/scanning/flows.py): a settled value changed, a step sent twice —
    # one after the other and at the same instant — and a step left out.
    _w(
        "BUSL-02",
        *(_i(kind) for kind in input_tests.KEPT_TESTS),
        _a(D.BUSINESS_FLOW, PARTLY, "CWE-472"),
        cwes=("CWE-472",),
    ),
    _w("BUSL-03"),
    _w("BUSL-04"),
    _w("BUSL-05", _a(D.BUSINESS_FLOW, PARTLY, "CWE-837", "CWE-362"), cwes=("CWE-837",)),
    _w("BUSL-06", _a(D.BUSINESS_FLOW, PARTLY, "CWE-841"), cwes=("CWE-841",)),
    _w("BUSL-07", _a(D.BRUTE_FORCE, PARTLY, "CWE-307")),
    _w("BUSL-08", _a(D.FILE_UPLOAD_ABUSE), cwes=("CWE-434",)),
    _w("BUSL-09", _a(D.FILE_UPLOAD_ABUSE, PARTLY)),
    # ── Client side ──────────────────────────────────────────────────────────
    _w("CLNT-01"),
    _w("CLNT-02"),
    _w("CLNT-03", _c(T.INPUT_REFLECTION, PARTLY, "CWE-79")),
    _w("CLNT-04", _c(T.OPEN_REDIRECT), cwes=("CWE-601",)),
    _w("CLNT-05"),
    _w("CLNT-06"),
    _w("CLNT-07", _c(T.CORS_MISCONFIG), cwes=("CWE-942", "CWE-346")),
    _w("CLNT-08"),
    _w("CLNT-09", _c(T.SECURITY_HEADERS, PARTLY, "CWE-1021"), cwes=("CWE-1021",)),
    _w("CLNT-10"),
    _w("CLNT-11"),
    _w("CLNT-12"),
    _w("CLNT-13"),
    # ── API testing ──────────────────────────────────────────────────────────
    _w("APIT-01", _c(T.GRAPHQL, PARTLY), _c(T.API_EXPOSURE, PARTLY)),
    # ── OWASP API Security Top 10 (2023) ─────────────────────────────────────
    _api(
        1,
        _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-639"),
        # An object of one account under an approved function, asked for as
        # another account and as nobody (scanning/api_objects.py).
        _c(T.ACCESS_MATRIX, PARTLY, "CWE-639"),
        cwes=("CWE-639",),
    ),
    _api(
        2,
        _a(D.BRUTE_FORCE, PARTLY),
        _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-347"),
        cwes=("CWE-287", "CWE-347", "CWE-1392", "CWE-307"),
    ),
    # A property an object shows and its write does not offer, noted by one
    # run and sent back changed by a later one (scanning/api_properties.py).
    _api(3, _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-915"), cwes=("CWE-915",)),
    _api(4, _c(T.GRAPHQL, PARTLY, "CWE-799"), cwes=("CWE-770", "CWE-799")),
    _api(
        5,
        _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-306"),
        _c(T.ACCESS_MATRIX, PARTLY, "CWE-862"),
        cwes=("CWE-285", "CWE-306", "CWE-862"),
    ),
    _api(6, _a(D.BUSINESS_FLOW, PARTLY, "CWE-841", "CWE-837", "CWE-362")),
    _api(7, _c(T.OUT_OF_BAND, PARTLY), cwes=("CWE-918",)),
    _api(
        8,
        _c(T.SECURITY_HEADERS, PARTLY),
        _c(T.CORS_MISCONFIG, PARTLY),
        _c(T.VERBOSE_ERRORS, PARTLY),
        _c(T.TLS_CERTIFICATE, PARTLY),
    ),
    _api(9, _c(T.API_EXPOSURE, PARTLY)),
    _api(10),
)

BY_ID: dict[str, Item] = {item.id: item for item in CATALOG}

# The kinds of target the matrix is kept for: something a scan asks over
# HTTP. A mobile app is read from its file and a network range has no
# application; neither is tested by this method.
_APPLIES_TO = frozenset({TargetType.WEB_APP, TargetType.API, TargetType.HOST})


def applies(target: Target) -> bool:
    return target.type in _APPLIES_TO


def items_for(target: Target, has_functions: bool = False) -> list[Item]:
    """The cases kept for ``target``: the testing guide's for anything a
    scan asks over HTTP, and the API Top 10's beside them for a target that
    is an API or has a function catalog (``has_functions``)."""
    if not applies(target):
        return []
    with_api = target.type == TargetType.API or has_functions
    return [i for i in CATALOG if i.framework == WSTG or with_api]


# ── What it takes to run a source ────────────────────────────────────────────

_INTENSITY_NAME = {
    ScanIntensity.PASSIVE: "a scan at Passive intensity or above",
    ScanIntensity.ACTIVE: "a scan at Active intensity or above",
    ScanIntensity.THOROUGH: "a scan at Thorough intensity",
}
_NEEDS_BY_KEY = {
    TestClass.OUT_OF_BAND.value: (
        "a scan at Active intensity or above, with the callback listener set up"
    ),
    TestClass.NETWORK_SERVICES.value: "a scan that includes network services",
    TestClass.ACCESS_MATRIX.value: (
        "a scan at Active intensity or above of a target with a login (and further "
        "accounts, to ask as another)"
    ),
    TestClass.SESSION_MANAGEMENT.value: (
        "a scan at Active intensity or above of a target with a form login"
    ),
    TestClass.HOST_DISCOVERY.value: "a scan of a network range",
    DestructiveClass.BUSINESS_FLOW.value: (
        "a scan that tests a flow of the target — recorded, walked, reviewed and approved "
        "first — with the destructive authorization"
    ),
    TestClass.NUCLEI.value: "a scan that includes Nuclei",
    TestClass.ZAP.value: "a scan that includes ZAP",
    DestructiveClass.API_ACCESS_CONTROL.value: (
        "a Focus scan of approved functions with the destructive authorization"
    ),
    DestructiveClass.API_INPUT_VALIDATION.value: (
        "a Focus scan, with the destructive authorization, of approved functions that write "
        "and whose specification states their body"
    ),
}


def needs(source: Source) -> str:
    """What a scan has to be for ``source`` to run in it, in a few words."""
    if source.key in _NEEDS_BY_KEY:
        return _NEEDS_BY_KEY[source.key]
    if source.kind == ATTACK:
        return "a scan with the destructive authorization"
    if source.kind == INPUT:
        return "an approved plan of input tests"
    if source.kind == CRAWL:
        return "a scan that crawls"
    # Read where the planner keeps it, so that a check moved to another
    # intensity is not described by the old one here.
    from app.scanning import planner

    for intensity in (ScanIntensity.PASSIVE, ScanIntensity.ACTIVE, ScanIntensity.THOROUGH):
        if any(t.value == source.key for t in planner._INTENSITY_CHECKS[intensity]):
            return _INTENSITY_NAME[intensity]
    return "a scan that includes it"


_LABELS = {
    ATTACK: "destructive class",
    INPUT: "input test",
    ENGINE: "engine",
    CRAWL: "crawl",
    CHECK: "check",
}


# ── Reading a scan ───────────────────────────────────────────────────────────

RAN, CUT_SHORT, NOT_RUN = "ran", "cut_short", "not_run"


@dataclass
class Reading:
    """What a target's scans say of one source: the newest run of it that
    went to the end, else the newest that ran at all, else nothing."""

    state: str = NOT_RUN
    scan_id: uuid.UUID | None = None
    at: datetime | None = None
    detail: str = ""


def _complete(entry: dict) -> bool:
    if entry.get("available") is False:
        return False
    # An entry from before ``complete`` was recorded says so by its detail.
    return bool(entry.get("complete", not entry.get("detail")))


def _session_gone(entry: dict) -> bool:
    return entry.get("authenticated") is False or entry.get("session_state") == "lost"


def _stage(scan: Scan, key: str) -> dict | None:
    for s in scan.timeline or []:
        if isinstance(s, dict) and s.get("key") == key:
            return s
    return None


def _read_one(scan: Scan, source: Source, needs_session: bool) -> tuple[str, str]:
    """(state, why) of ``source`` in one scan. ``why`` says what kept a run
    from counting as one that went to the end."""
    engines = scan.engines or {}
    if source.kind == INPUT:
        entry = engines.get(TestClass.INPUT_VALIDATION.value)
        if not isinstance(entry, dict):
            return NOT_RUN, ""
        asked = entry.get("asked")
        judged = {
            str(kind)
            for kinds in (asked.values() if isinstance(asked, dict) else ())
            if isinstance(kinds, list)
            for kind in kinds
        }
        forms = [
            form
            for form in ((scan.plan or {}).get("input_tests") or {}).get("forms") or []
            if isinstance(form, dict)
        ]
        planned = {
            str(case.get("test"))
            for form in forms
            for case in form.get("cases") or []
            if isinstance(case, dict)
        }
        if any(form.get("form_tests") for form in forms):
            # The tests of a form as a whole: planned for the form, not a field.
            planned |= set(input_tests.FORM_TESTS)
        if source.key in judged:
            return RAN, ""
        if source.key in planned:
            return CUT_SHORT, str(entry.get("detail") or "the test was planned and not judged")
        return NOT_RUN, ""
    if source.kind == CRAWL:
        entry = engines.get("crawl")
        if not isinstance(entry, dict):
            return NOT_RUN, ""
        if not _complete(entry):
            return CUT_SHORT, str(entry.get("detail") or "the crawl did not finish")
        if entry.get("truncated"):
            return CUT_SHORT, "the crawl stopped at its page limit with links unvisited"
        return RAN, ""
    entry = engines.get(source.key)
    if not isinstance(entry, dict):
        if source.kind == ATTACK and ran_class(scan, source.key):
            # A run from before the classes kept a coverage entry: how its
            # stage ended is what there is.
            stage = _stage(scan, source.key)
            if stage is not None and stage.get("state") == "done":
                return RAN, ""
            if stage is not None and stage.get("state") not in (None, "pending", "skipped"):
                return CUT_SHORT, str(stage.get("detail") or "the class did not finish")
        return NOT_RUN, ""
    if not _complete(entry):
        return CUT_SHORT, str(entry.get("detail") or "it did not run to the end")
    if needs_session and _session_gone(entry):
        return CUT_SHORT, "the scan had no session, or lost it"
    if int(entry.get("below_floor") or 0) > 0:
        return (
            CUT_SHORT,
            "the scan kept only findings at or above its severity floor, and dropped some of "
            "this check's",
        )
    return RAN, ""


def read(scans: list[Scan], source: Source, needs_session: bool = False) -> Reading:
    """``scans`` newest first."""
    cut: Reading | None = None
    for scan in scans:
        state, why = _read_one(scan, source, needs_session)
        if state == NOT_RUN:
            continue
        reading = Reading(state, scan.id, scan.finished_at or scan.created_at, why)
        if state == RAN:
            return reading
        if cut is None:
            cut = reading
    return cut or Reading()


# ── A target's matrix ────────────────────────────────────────────────────────


def _finding_is_of(f: Finding, item: Item) -> bool:
    """Whether ``f`` is a finding of ``item``: one of its weaknesses, or
    filed by one of its sources (as far as that source's own weaknesses
    go)."""
    if f.cwe and f.cwe in item.cwes:
        return True
    # The case a person said it belongs to (app/routers/finding_work.py).
    if f.test_case_id and f.test_case_id == item.id:
        return True
    for s in item.sources:
        if s.kind == INPUT:
            # An input-test finding names the tests behind it in its evidence.
            if f.test_class == TestClass.INPUT_VALIDATION.value and s.key in (
                input_tests.tests_behind(f.evidence or "", f.cwe or "")
            ):
                return True
            continue
        if f.test_class == s.key and (not s.cwes or (f.cwe or "") in s.cwes):
            return True
    return False


def _status(item: Item, readings: list[tuple[Source, Reading]], mark: str, found: bool) -> str:
    if found:
        return FINDING
    if mark == MARK_NOT_APPLICABLE:
        return NOT_APPLICABLE
    full = any(r.state == RAN and s.depth == FULL for s, r in readings)
    if full:
        return TESTED
    if mark == MARK_TESTED:
        return BY_HAND
    if not item.sources:
        return PERSON
    if any(r.state == RAN for _, r in readings):
        return PARTLY_TESTED
    if any(r.state == CUT_SHORT for _, r in readings):
        return INCOMPLETE
    return NOT_TESTED


def _scans(db: Session, target: Target, pentest_id: uuid.UUID | None = None) -> list[Scan]:
    """The target's scans that recorded something of themselves, newest
    first — also a run that was stopped or killed and kept what it had. With
    ``pentest_id``, the rounds of that pentest only."""
    of = [Scan.target_id == target.id]
    if pentest_id is not None:
        of.append(Scan.pentest_id == pentest_id)
    rows = db.scalars(
        select(Scan)
        .where(*of)
        .options(defer(Scan.finding_ids), defer(Scan.summary))
        .order_by(Scan.finished_at.desc().nulls_last(), Scan.created_at.desc())
        .limit(MAX_SCANS)
    ).all()
    return [s for s in rows if s.engines]


def status_for(
    db: Session, target: Target, lang: str = "en", *, pentest_id: uuid.UUID | None = None
) -> list[dict[str, Any]]:
    """One row per case kept for ``target``, in catalog order. ``pentest_id``
    reads what tested a case from the rounds of that pentest alone — where
    the pentest stands, whatever the target's other scans did. Findings and
    marks are the target's either way."""
    has_functions = (
        db.scalar(select(CatalogFunction.id).where(CatalogFunction.target_id == target.id).limit(1))
        is not None
    )
    items = items_for(target, has_functions)
    if not items:
        return []
    scans = _scans(db, target, pentest_id)
    findings = db.scalars(select(Finding).where(Finding.target_id == target.id)).all()
    latest = latest_scans(db, {target.id})
    apk = ApkScope(db, {f.target_id for f in findings if f.engine == ScanEngine.APK})
    current = [f for f in findings if triage.is_active(f.status) and in_latest_scan(f, latest, apk)]
    marks = {
        m.item_id: m
        for m in db.scalars(select(MethodologyMark).where(MethodologyMark.target_id == target.id))
    }
    cache: dict[tuple[Source, bool], Reading] = {}
    rows: list[dict[str, Any]] = []
    for item in items:
        readings: list[tuple[Source, Reading]] = []
        for s in item.sources:
            key = (s, item.needs_session)
            if key not in cache:
                cache[key] = read(scans, s, item.needs_session)
            readings.append((s, cache[key]))
        mine = [f for f in current if _finding_is_of(f, item)]
        mark = marks.get(item.id)
        status = _status(item, readings, mark.status if mark else "", bool(mine))
        not_run = list(dict.fromkeys(needs(s) for s, r in readings if r.state != RAN))
        rows.append(
            {
                "id": item.id,
                "framework": item.framework,
                "area": item.area,
                "area_title": words.text(words.AREAS, item.area, lang),
                "title": words.text(words.TITLES, item.id, lang),
                "status": status,
                "status_label": words.text(words.STATUS, status, lang),
                # What a scan leaves for a person, even when its sources ran.
                "left": words.text(words.LEFT, item.id, lang),
                # What a scan would have to be for the sources that have not
                # run to the end.
                "needs": not_run if status not in (FINDING, NOT_APPLICABLE) else [],
                "sources": [
                    {
                        "kind": s.kind,
                        "label": _LABELS[s.kind],
                        "key": s.key,
                        "depth": s.depth,
                        "state": r.state,
                        "scan_id": str(r.scan_id) if r.scan_id else None,
                        "at": r.at.isoformat() if r.at else None,
                        "detail": r.detail[:300],
                    }
                    for s, r in readings
                ],
                "finding_count": len(mine),
                "findings": [
                    {
                        "id": str(f.id),
                        "title": f.title,
                        "severity": f.severity.value,
                        "status": f.status.value,
                    }
                    for f in mine[:MAX_FINDINGS_NAMED]
                ],
                "mark": (
                    {
                        "status": mark.status,
                        "note": mark.note,
                        "finding_id": str(mark.finding_id) if mark.finding_id else None,
                        "marked_by": str(mark.marked_by) if mark.marked_by else None,
                        "marked_by_name": (
                            (mark.marker.name or mark.marker.email) if mark.marker else ""
                        ),
                        "marked_at": mark.updated_at.isoformat() if mark.updated_at else None,
                    }
                    if mark
                    else None
                ),
            }
        )
    return rows


def summary(rows: list[dict[str, Any]]) -> dict[str, int]:
    """How many cases stand at each status, and how many there are."""
    out = dict.fromkeys(STATUSES, 0)
    for row in rows:
        out[row["status"]] = out.get(row["status"], 0) + 1
    out["total"] = len(rows)
    return out
