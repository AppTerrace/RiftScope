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

The sources were held against the engine again on 27 and 28 November 2026,
case by case (tests/test_methodology_catalog.py pins the outcome). Four cases
are covered in full: the metafiles, the transport-security header, the
browser cache and cross-origin sharing. Every other source covers part.

A source can be narrower than the class it names, in three ways:

- ``subtest``: the part of the class that asks this case's question — the
  one-time-code step of the sign-in tests, the forged token of the API
  access tests, one rule of ZAP's attack. A class that ran while that part
  did not has not tested the case (:data:`SUBTESTS` names them, and says
  where each is read).
- ``cwes``: the weaknesses of the class that are this case's.
- ``marks``: words a finding of the class holds when it is this case's,
  where one weakness number stands for two things (a session with no expiry
  and a session that outlives its logout are both CWE-613).

Three kinds of source are read from what a run records beside its coverage
entries: ZAP's attack (the plan's ``zap_active`` and the entry's
``attacked``), the requests a model wrote (the tally of the claims an oracle
judged) and the rules of a design document (``Scan.rules``). A follow-up
(app/scanning/followups.py) has no kind of its own: it aims a class the plan
already holds at a place, and what it finds is filed by that class.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, defer

from app import top10, triage
from app.apk.scope import ApkScope
from app.enums import DestructiveClass, ScanEngine, ScanIntensity, TargetType, TestClass
from app.findings_scope import in_latest_scan, latest_scans, ran_class
from app.models import CatalogFunction, Finding, MethodologyMark, Scan, Target
from app.reporting import methodology_text as words
from app.scanning import (
    composed,
    design_checks,
    families,
    input_tests,
    oracles,
    zap,
    zap_rules,
)

# ── What a case is made of ───────────────────────────────────────────────────

CHECK, ATTACK, INPUT, ENGINE, CRAWL = "check", "attack", "input", "engine", "crawl"
# Requests a model wrote and an oracle judged (app/scanning/composed.py), and
# the rules of a design document asked of the target
# (app/scanning/design_checks.py).
MODEL, DESIGN = "model", "design"
FULL, PARTLY = "full", "partly"

# ZAP's attack, as a source: one engine does one of two things in a run, and
# a run in which it only read attacked nothing (app/scanning/families.py).
ZAP_ATTACK = families.ZAP_ACTIVE
# The two kinds of design rule a scan can ask without changing anything.
PERMISSION, OWNERSHIP = "permission", "ownership"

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
    one test of the input-test catalog (its kind), an external engine
    (``zap_active`` for ZAP's attack), the crawl, a claim an oracle judged
    for a model (its key), or a kind of design rule. ``cwes`` narrows a check
    that files several weaknesses to those that are this case's: its other
    findings belong to other cases. ``subtest`` names the part of a class
    that asks this case's question (:data:`SUBTESTS`; for ZAP's attack, the
    rule's number). ``marks`` are words a finding of the class holds —
    in its title, its parameter or its evidence — when it is this case's:
    any one of them."""

    kind: str
    key: str
    depth: str = FULL
    cwes: tuple[str, ...] = ()
    subtest: str = ""
    marks: tuple[str, ...] = ()

    @property
    def name(self) -> str:
        """As a row names it: the class, and the part of it where one is
        named."""
        if not self.subtest:
            return self.key
        if self.key == ZAP_ATTACK:
            rule = _ZAP_RULES.get(self.subtest)
            return f"{self.key} ({rule.name if rule else self.subtest})"
        return f"{self.key} ({self.subtest})"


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


def _c(key: TestClass, depth: str = FULL, *cwes: str, sub: str = "", marks: str = "") -> Source:
    return Source(CHECK, key.value, depth, tuple(cwes), sub, _marks(marks))


def _a(
    key: DestructiveClass, depth: str = FULL, *cwes: str, sub: str = "", marks: str = ""
) -> Source:
    return Source(ATTACK, key.value, depth, tuple(cwes), sub, _marks(marks))


def _marks(written: str) -> tuple[str, ...]:
    """Alternatives are written with a bar between them."""
    return tuple(part.strip() for part in written.split("|") if part.strip())


def _i(kind: str, depth: str = PARTLY) -> Source:
    return Source(INPUT, kind, depth)


def _e(key: TestClass, depth: str = PARTLY) -> Source:
    return Source(ENGINE, key.value, depth)


_ZAP_RULES = {str(rule.id): rule for rule in zap_rules.VETTED}


def _za(rule: int, *cwes: str) -> Source:
    """One rule of ZAP's attack, with the weakness ZAP files its alerts
    under (https://www.zaproxy.org/docs/alerts/, read on 28 November 2026)."""
    return Source(ENGINE, ZAP_ATTACK, PARTLY, tuple(cwes), str(rule))


_CLAIMS = {claim.key: claim for oracle in oracles.ORACLES for claim in oracle.claims}


def _m(claim: str) -> Source:
    """A claim a model's request can make and an oracle judges
    (app/scanning/oracles.py): its findings are filed under its weakness."""
    return Source(MODEL, claim, PARTLY, (_CLAIMS[claim].cwe,))


def _d(kind: str, *cwes: str) -> Source:
    """The rules of one kind that a design document states, asked exactly."""
    return Source(DESIGN, kind, PARTLY, tuple(cwes))


_CRAWL = Source(CRAWL, "crawl", PARTLY)
T, D = TestClass, DestructiveClass


# ── The parts of a class ─────────────────────────────────────────────────────


@dataclass(frozen=True)
class Subtest:
    """One part of a class that can run, or not, by itself. ``what`` is what
    it asks; ``needs`` what a scan or a target has to have for it to run.
    ``strict``: an entry that does not say it ran reads as one in which it
    did not — for a part no run recorded before, and without which the case
    was never tested (a browser). Otherwise an entry with no ``subtests`` is
    read as it always was: the class ran, and so did its parts."""

    what: str
    needs: str = ""
    strict: bool = False


# What a coverage entry says of them: ``subtests: {name: "ran"}`` or
# ``{name: "not_run: <why>"}``, written by the class with every name of its
# row here. Two rows are read from what an entry already holds instead
# (:func:`_derived`): the GraphQL check's and the header check's.
_FOCUS = "a Focus scan of approved functions with the destructive authorization"
SUBTESTS: dict[str, dict[str, Subtest]] = {
    # scanning/attacks.py, api_attacks.py and signin_tests.py.
    D.BRUTE_FORCE.value: {
        "default_passwords": Subtest(
            "the dozen default sign-ins, sent to a sign-in form or function the run found",
            "a scan with the destructive authorization that finds a sign-in form or an "
            "approved function that signs in",
        ),
        "wrong_passwords": Subtest(
            "a wrong password for a user name that exists and for one that does not",
            "a scan with the destructive authorization of a target with a form login",
        ),
        "lockout": Subtest(
            "wrong passwords for one account, until the sign-in limits them or does not",
            "a scan with the destructive authorization of a target with a further account "
            "that signs in through a form",
        ),
        "code_step": Subtest(
            "a made-up one-time code, and codes without limit, at the code's own step",
            "a scan with the destructive authorization of a target whose login asks for a "
            "one-time code on a step of its own",
        ),
        "reset_form": Subtest(
            "the reset form, for an account that exists and one that does not",
            "a scan with the destructive authorization of a target whose settings name its "
            "password-reset form",
        ),
    },
    # scanning/api_attacks.py, api_objects.py, api_properties.py,
    # api_registration.py and function_writes.py.
    D.API_ACCESS_CONTROL.value: {
        "unauthenticated": Subtest(
            "a function asked for with the scan's session and without it",
            f"{_FOCUS}, of a target the scan signs in to",
        ),
        "object_numbers": Subtest(
            "the object numbers next to the scan's own",
            f"{_FOCUS}, among them one whose path names an object",
        ),
        "forged_token": Subtest(
            "the scan's own token, with its signature replaced and with none",
            f"{_FOCUS}, of a target the scan signs in to with a bearer token",
        ),
        "object_writes": Subtest(
            "a function that writes to an object, sent as another account",
            f"{_FOCUS}, of a target with a second account",
        ),
        "properties": Subtest(
            "a property an object shows and its write does not offer, sent changed",
            f"{_FOCUS}, after a scan whose access check noted such properties",
        ),
        "registration": Subtest(
            "a function that registers an account, sent a property it does not offer",
            f"{_FOCUS}, among them one that registers an account",
        ),
        "function_writes": Subtest(
            "a function that makes, changes or removes accounts, sent as a lower account "
            "asking for a higher role",
            f"{_FOCUS}, of a target with accounts of different rank, among them a function "
            "that makes accounts, one that removes them and one that reads them",
        ),
    },
    T.INPUT_REFLECTION.value: {
        "browser": Subtest(
            "the scan's browser, asked whether a page's own script writes a parameter into "
            "the page and whether a reflected script runs",
            "a scan at Active intensity or above whose crawl renders pages in a browser",
            strict=True,
        ),
    },
    # scanning/session_checks.py: what the page's storage holds is read only
    # where the scan's browser signed an account in.
    T.SESSION_MANAGEMENT.value: {
        "storage": Subtest(
            "the page's local and session storage, read after the scan's browser signed in",
            "a scan of a target whose login the scan's browser goes through",
            strict=True,
        ),
        "remember_me": Subtest(
            "the remember-me cookie a login sets when its box is ticked",
            "a scan of a target whose form login offers to remember the visitor",
            strict=True,
        ),
        "sign_in_flow": Subtest(
            "the requests of a sign-in through an identity provider, traced in the browser",
            "a scan of a target whose login the scan's browser goes through an identity provider",
            strict=True,
        ),
    },
    T.GRAPHQL.value: {
        "endpoint": Subtest(
            "the fields and limits of a GraphQL endpoint",
            "a scan at Active intensity or above of a target with a GraphQL endpoint",
        ),
        "mutations": Subtest(
            "the mutations a plan lists, written into",
            "a scan with the destructive authorization whose plan lists GraphQL mutations",
        ),
    },
    T.SECURITY_HEADERS.value: {
        "hsts": Subtest("the Strict-Transport-Security header", ""),
        "frame_options": Subtest("who may frame the page", ""),
    },
}

_HEADER_OF = {"hsts": "strict-transport-security", "frame_options": "x-frame-options"}


def _derived(source: Source, entry: dict) -> tuple[bool, str] | None:
    """(ran, why not) of a part that is read from what its entry already
    holds; None for one the class has to say itself."""
    if source.key == T.GRAPHQL.value and source.subtest == "endpoint":
        # The check ends complete where it finds no endpoint: it asked nothing.
        return bool(str(entry.get("endpoint") or "")), "no GraphQL endpoint was found"
    if source.key == T.GRAPHQL.value and source.subtest == "mutations":
        sent = isinstance(entry.get("mutations_sent"), list)
        return sent, "the plan listed no mutation to write into"
    if source.key == T.SECURITY_HEADERS.value and source.subtest in _HEADER_OF:
        rules = entry.get("rules")
        header = _HEADER_OF[source.subtest]
        # A rule an Admin switched off reports nothing, whatever the site sends.
        return not isinstance(rules, list) or header in rules, f"the rule for {header} is off"
    return None


def subtest_ran(source: Source, entry: dict) -> tuple[bool, str]:
    """Whether the part of its class that ``source`` names ran, by the
    class's coverage entry, and why not where it did not."""
    said = entry.get("subtests")
    if isinstance(said, dict) and source.subtest in said:
        value = str(said[source.subtest])
        if value == "ran":
            return True, ""
        return False, value.split(":", 1)[1].strip() if ":" in value else value
    derived = _derived(source, entry)
    if derived is not None:
        return derived
    if isinstance(said, dict):
        # The class says which of its parts ran, and does not name this one.
        return False, "the run does not say that it ran"
    spec = SUBTESTS.get(source.key, {}).get(source.subtest)
    return (spec is None or not spec.strict), "the run does not say that it ran"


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
    # Four headers of one page: a server that names itself nowhere reads clean.
    _w("INFO-02", _c(T.BANNER_DISCLOSURE, PARTLY)),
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
    # The paths a page's scripts name (the crawl reads them, an administration
    # first), and the pages of a higher account asked for as a lower one.
    _w("CONF-05", _e(T.NUCLEI), _CRAWL, _c(T.ACCESS_MATRIX, PARTLY, "CWE-862")),
    # One OPTIONS request and the Allow header: no other method is sent.
    _w("CONF-06", _c(T.HTTP_METHODS, PARTLY), cwes=("CWE-650",)),
    # The header is read by the header check; the transport check asks only
    # whether the site answers in cleartext.
    _w(
        "CONF-07",
        _c(T.TRANSPORT_SECURITY, PARTLY),
        _c(T.SECURITY_HEADERS, FULL, sub="hsts", marks="strict-transport-security"),
    ),
    # Both policy files read, and one that lets any domain read reported; ZAP's
    # attack asks for them as well.
    _w(
        "CONF-08",
        _c(T.WELL_KNOWN_FILES, PARTLY, "CWE-942"),
        _za(20016, "CWE-264"),
        cwes=("CWE-942",),
    ),
    _w("CONF-09"),
    # Names under the target's own domain that the pages and scripts lead to,
    # looked up (scanning/storage_names.py).
    _w("CONF-10", _c(T.CLIENT_SCRIPTS, PARTLY, "CWE-610"), cwes=("CWE-610",)),
    # The cloud storage addresses they name: listed, nothing asked of them.
    _w("CONF-11", _c(T.CLIENT_SCRIPTS, PARTLY, "CWE-200", marks="cloud storage")),
    # ── Identity management ──────────────────────────────────────────────────
    # What a design document says each role may reach, asked as each account
    # (scanning/design_checks.py), and what a higher account is shown, asked
    # for as a lower one.
    _w(
        "IDNT-01",
        _d(PERMISSION, "CWE-285", "CWE-306"),
        _c(T.ACCESS_MATRIX, PARTLY, "CWE-862"),
    ),
    _w("IDNT-02"),
    # Who may make an account: a function that makes accounts, sent as a
    # lower account asking for a higher role (scanning/function_writes.py).
    _w("IDNT-03", _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-269", sub="function_writes")),
    # The target's own sign-in, sent wrong passwords for a name that exists
    # and one that does not, and the reset form its settings name
    # (scanning/signin_tests.py).
    _w(
        "IDNT-04",
        _a(D.BRUTE_FORCE, PARTLY, "CWE-204", "CWE-208", sub="wrong_passwords"),
        _a(D.BRUTE_FORCE, PARTLY, "CWE-204", sub="reset_form"),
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
    _w(
        "ATHN-02",
        _a(D.BRUTE_FORCE, PARTLY, "CWE-1392", sub="default_passwords"),
        # …and the login the scan itself was given, read offline.
        _c(T.SESSION_MANAGEMENT, PARTLY, "CWE-1392"),
        cwes=("CWE-1392", "CWE-798"),
    ),
    _w(
        "ATHN-03",
        _a(D.BRUTE_FORCE, PARTLY, "CWE-307", sub="lockout"),
        _a(D.BRUTE_FORCE, PARTLY, "CWE-307", sub="code_step"),
        _a(D.BRUTE_FORCE, PARTLY, "CWE-307", sub="default_passwords"),
        cwes=("CWE-307",),
    ),
    _w(
        "ATHN-04",
        _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-306", sub="unauthenticated"),
        # Pages behind the login asked for with no session, and the
        # signed-in page asked for before the one-time code.
        _c(T.ACCESS_MATRIX, PARTLY, "CWE-306"),
        _c(T.SESSION_MANAGEMENT, PARTLY, "CWE-304"),
        # …and a one-time code that was made up, sent to the code step.
        _a(D.BRUTE_FORCE, PARTLY, "CWE-304", sub="code_step"),
        cwes=("CWE-287", "CWE-304", "CWE-306"),
    ),
    # What a remember-me cookie holds, and the flags it lacks beside the
    # session cookie's (scanning/session_lifetime.py), where the login offers one.
    _w(
        "ATHN-05",
        _c(T.SESSION_MANAGEMENT, PARTLY, "CWE-539", sub="remember_me"),
        _c(
            T.SESSION_MANAGEMENT,
            PARTLY,
            "CWE-1004",
            "CWE-614",
            sub="remember_me",
            marks="remember-me",
        ),
        cwes=("CWE-539",),
    ),
    _w(
        "ATHN-06",
        _c(T.PAGE_CONTENT, FULL, "CWE-525"),
        # Cache deception, at the end of the access matrix.
        _c(T.ACCESS_MATRIX, PARTLY, "CWE-524"),
        cwes=("CWE-525", "CWE-524"),
        needs_session=True,
    ),
    _w("ATHN-07", cwes=("CWE-521",)),
    _w("ATHN-08"),
    # A function that sets a password, sent for one account by another
    # (scanning/api_objects.py). Of the class's findings only that one is
    # this case's.
    _w(
        "ATHN-09",
        _a(
            D.API_ACCESS_CONTROL,
            PARTLY,
            "CWE-639",
            sub="object_writes",
            marks="another account's password",
        ),
        _a(
            D.API_ACCESS_CONTROL,
            PARTLY,
            "CWE-613",
            sub="object_writes",
            marks="password is changed",
        ),
        cwes=("CWE-640", "CWE-620"),
    ),
    _w("ATHN-10"),
    # ── Authorization ────────────────────────────────────────────────────────
    _w(
        "ATHZ-01",
        _c(T.INJECTION_PROBES, PARTLY, "CWE-22"),
        _m("traversal"),
        cwes=("CWE-22",),
    ),
    _w(
        "ATHZ-02",
        _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-306", sub="unauthenticated"),
        # A function that writes to a higher account's object, sent as a lower one.
        _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-862", sub="object_writes"),
        # A higher account's function that makes or removes one, sent as a lower one.
        _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-862", "CWE-306", sub="function_writes"),
        # What a higher account is shown, asked for as a lower one.
        _c(T.ACCESS_MATRIX, PARTLY, "CWE-862"),
        _d(PERMISSION, "CWE-285", "CWE-306"),
        cwes=("CWE-285", "CWE-862", "CWE-863"),
    ),
    # A property an account should not set: at registration, and one an
    # object shows and its write does not offer.
    _w(
        "ATHZ-03",
        _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-915", sub="registration"),
        # A lower account that makes an account with a higher role.
        _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-269", sub="function_writes"),
        _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-915", sub="properties"),
        _c(T.ACCESS_MATRIX, PARTLY, "CWE-862"),
        _m("property_not_offered"),
        cwes=("CWE-269", "CWE-915"),
    ),
    _w(
        "ATHZ-04",
        _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-639", sub="object_numbers"),
        _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-639", sub="object_writes"),
        # What one account is shown, asked for as another of the same rank.
        _c(T.ACCESS_MATRIX, PARTLY, "CWE-639"),
        _d(OWNERSHIP, "CWE-639", "CWE-862"),
        _m("object_of_another"),
        _m("write_of_another"),
        cwes=("CWE-639",),
    ),
    # ── Session management ───────────────────────────────────────────────────
    _w(
        "SESS-01",
        _c(T.INSECURE_COOKIES, PARTLY),
        _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-347", sub="forged_token"),
        # A token read offline: no signature, or a well-known secret.
        _c(T.SESSION_MANAGEMENT, PARTLY, "CWE-347", "CWE-321"),
        # How the identifiers of two sign-ins are made, and a session that an
        # account's later sign-in leaves standing (scanning/session_lifetime.py).
        _c(T.SESSION_MANAGEMENT, PARTLY, "CWE-330"),
        _c(T.SESSION_MANAGEMENT, PARTLY, "CWE-613", marks="after another sign-in"),
        cwes=("CWE-321", "CWE-347", "CWE-330"),
    ),
    # Four attributes, of the cookies the first pages and the sign-in set.
    _w("SESS-02", _c(T.INSECURE_COOKIES, PARTLY), cwes=("CWE-614", "CWE-1004", "CWE-1275")),
    # Whether signing in issues anything new: no identifier is planted.
    _w("SESS-03", _c(T.SESSION_MANAGEMENT, PARTLY, "CWE-384"), cwes=("CWE-384",)),
    _w("SESS-04", _c(T.PAGE_CONTENT, PARTLY, "CWE-525"), needs_session=True),
    _w(
        "SESS-05",
        _c(T.PAGE_CONTENT, PARTLY, "CWE-352"),
        *(_i(kind) for kind in input_tests.FORM_TESTS),
        # An authorization request of the sign-in with neither state nor a code
        # challenge, where the scan's browser traced the sign-in.
        _c(T.SESSION_MANAGEMENT, PARTLY, "CWE-352", sub="sign_in_flow"),
        cwes=("CWE-352",),
    ),
    _w(
        "SESS-06",
        _c(T.SESSION_MANAGEMENT, PARTLY, "CWE-613", marks="after logout"),
        cwes=("CWE-613",),
    ),
    # A token that carries no expiry, or one good for longer than a day, read
    # offline: no session is left idle.
    _w(
        "SESS-07",
        _c(
            T.SESSION_MANAGEMENT,
            PARTLY,
            "CWE-613",
            marks="no expiry|valid for a long time|without a request",
        ),
        # A token whose expiry is past, taken (scanning/token_attacks.py).
        _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-613", sub="forged_token", marks="has expired"),
    ),
    _w("SESS-08"),
    _w("SESS-09", _c(T.INSECURE_COOKIES, PARTLY), _c(T.TRANSPORT_SECURITY, PARTLY)),
    # ── Input validation ─────────────────────────────────────────────────────
    _w(
        "INPV-01",
        _c(T.INPUT_REFLECTION, PARTLY, "CWE-79"),
        _i("special_characters"),
        _m("script"),
        _m("reflection"),
        cwes=("CWE-79",),
    ),
    _w(
        "INPV-02",
        _i("special_characters"),
        # Markup written through a mutation and read back where it is shown.
        _c(T.GRAPHQL, PARTLY, "CWE-79", sub="mutations"),
    ),
    # A page refused to one account asked again by HEAD (the access matrix,
    # with two accounts), and ZAP's attack.
    _w(
        "INPV-03",
        _c(T.ACCESS_MATRIX, PARTLY, "CWE-650"),
        _za(10058, "CWE-16"),
        _za(40038, "CWE-348"),
    ),
    _w("INPV-04", _i("duplicate_parameter"), cwes=("CWE-235",)),
    _w(
        "INPV-05",
        _a(D.ACTIVE_SQL_INJECTION, PARTLY),
        _c(T.INPUT_REFLECTION, PARTLY, "CWE-89"),
        _c(T.GRAPHQL, PARTLY, "CWE-89", sub="endpoint"),
        # An operator of a document database, sent in a query parameter.
        _c(T.INJECTION_PROBES, PARTLY, "CWE-943"),
        _i("special_characters"),
        _m("sql"),
        _m("query_operator"),
        cwes=("CWE-89", "CWE-943"),
    ),
    _w("INPV-06", _za(40015, "CWE-90"), cwes=("CWE-90",)),
    _w("INPV-07", _za(90023, "CWE-611"), _za(90017, "CWE-91"), cwes=("CWE-611", "CWE-91")),
    _w("INPV-08", _za(40009, "CWE-97"), cwes=("CWE-97",)),
    _w("INPV-09", _za(90021, "CWE-643"), cwes=("CWE-643",)),
    _w("INPV-10"),
    _w(
        "INPV-11",
        _c(T.INJECTION_PROBES, PARTLY, "CWE-22"),
        _m("traversal"),
        cwes=("CWE-94", "CWE-98"),
    ),
    _w(
        "INPV-12",
        _a(D.COMMAND_INJECTION, PARTLY),
        _c(T.GRAPHQL, PARTLY, "CWE-78", sub="mutations"),
        _m("command"),
        cwes=("CWE-78",),
    ),
    _w("INPV-13", cwes=("CWE-134",)),
    _w("INPV-14", _a(D.FILE_UPLOAD_ABUSE, PARTLY)),
    # CWE-444 (smuggling) is here for a finding a person or an engine files:
    # no check of ours files it.
    _w("INPV-15", _c(T.INJECTION_PROBES, PARTLY, "CWE-113"), cwes=("CWE-113", "CWE-444")),
    _w("INPV-16"),
    # Forwarding headers on one GET: the Host header itself is never changed.
    _w("INPV-17", _c(T.HOST_HEADER, PARTLY), cwes=("CWE-644",)),
    # By GET: query parameters, the path, a few headers, cookies. A body's
    # fields only for a function a person marked as one that reads.
    _w(
        "INPV-18",
        _c(T.INJECTION_PROBES, PARTLY, "CWE-1336"),
        _m("template"),
        cwes=("CWE-1336",),
    ),
    _w(
        "INPV-19",
        _c(T.OUT_OF_BAND, PARTLY),
        # An address handed to a mutation, and fetched.
        _c(T.GRAPHQL, PARTLY, "CWE-918", sub="mutations"),
        _m("fetch"),
        cwes=("CWE-918",),
    ),
    # ── Error handling ───────────────────────────────────────────────────────
    # One request for a path that is not there, and what other tests provoke.
    _w(
        "ERRH-01",
        _c(T.VERBOSE_ERRORS, PARTLY),
        _c(T.INPUT_REFLECTION, PARTLY, "CWE-209", "CWE-20"),
        _i("oversized"),
        _i("unicode_text"),
        _i("nul_byte"),
        _i("array_parameter"),
        cwes=("CWE-209",),
    ),
    _w(
        "ERRH-02",
        _c(T.VERBOSE_ERRORS, PARTLY),
        _c(T.GRAPHQL, PARTLY, "CWE-209", sub="endpoint"),
        cwes=("CWE-209",),
    ),
    # ── Cryptography ─────────────────────────────────────────────────────────
    _w(
        "CRYP-01",
        _c(T.TLS_CERTIFICATE, PARTLY),
        cwes=("CWE-295", "CWE-297", "CWE-324", "CWE-326", "CWE-327", "CWE-328"),
    ),
    # ZAP files its padding-oracle alert as an error message that says too much.
    _w("CRYP-02", _za(90024, "CWE-209")),
    _w(
        "CRYP-03",
        _c(T.TRANSPORT_SECURITY, PARTLY),
        _c(T.PAGE_CONTENT, PARTLY, "CWE-319"),
        cwes=("CWE-319",),
    ),
    # A token with no signature, or signed with a secret from a public list.
    _w("CRYP-04", _c(T.SESSION_MANAGEMENT, PARTLY, "CWE-347", "CWE-321")),
    # ── Business logic ───────────────────────────────────────────────────────
    _w(
        "BUSL-01",
        # …with the rules only a page's script knows, where a scan could ask.
        *(_i(kind) for kind in (*_STATED_RULES, *_BY_PURPOSE, *input_tests.ASKED_TESTS)),
        # …and what an API's specification states of a body, asked of the function.
        _a(D.API_INPUT_VALIDATION, PARTLY, "CWE-1284", "CWE-1287"),
        _m("value_out_of_range"),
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
    # What the application relies on and a visitor is not meant to change: a
    # hidden, read-only or disabled field, a value an earlier step settled,
    # a property a write does not offer.
    _w(
        "BUSL-03",
        *(_i(kind) for kind in input_tests.KEPT_TESTS),
        _a(D.BUSINESS_FLOW, PARTLY, "CWE-472"),
        _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-915", sub="properties"),
    ),
    # A sign-in that answers later for a name that exists, and a step sent
    # twice at the same instant.
    _w(
        "BUSL-04",
        _a(D.BRUTE_FORCE, PARTLY, "CWE-208", sub="wrong_passwords"),
        _a(D.BUSINESS_FLOW, PARTLY, "CWE-362"),
    ),
    _w("BUSL-05", _a(D.BUSINESS_FLOW, PARTLY, "CWE-837", "CWE-362"), cwes=("CWE-837",)),
    _w("BUSL-06", _a(D.BUSINESS_FLOW, PARTLY, "CWE-841"), cwes=("CWE-841",)),
    _w(
        "BUSL-07",
        _a(D.BRUTE_FORCE, PARTLY, "CWE-307", sub="lockout"),
        _a(D.BRUTE_FORCE, PARTLY, "CWE-307", sub="default_passwords"),
    ),
    # Two upload forms, five files, and a finding only for a file served again.
    _w("BUSL-08", _a(D.FILE_UPLOAD_ABUSE, PARTLY), cwes=("CWE-434",)),
    _w("BUSL-09", _a(D.FILE_UPLOAD_ABUSE, PARTLY)),
    # ── Client side ──────────────────────────────────────────────────────────
    # The scan's browser, asked whether a page's own script writes a
    # parameter into the page (scanning/dom_xss.py): only where one ran.
    _w(
        "CLNT-01",
        _c(T.INPUT_REFLECTION, PARTLY, "CWE-79", sub="browser", marks="own script writes"),
    ),
    # …and whether a script placed in a reflecting parameter runs there. A
    # reflection no browser confirmed is the reflection case's, not this one's.
    _w(
        "CLNT-02",
        _c(
            T.INPUT_REFLECTION,
            PARTLY,
            "CWE-79",
            sub="browser",
            marks="(confirmed in a browser)|own script writes",
        ),
    ),
    _w("CLNT-03", _c(T.INPUT_REFLECTION, PARTLY, "CWE-79")),
    # What the server writes: a page's script that reads the address and
    # navigates is not loaded.
    _w("CLNT-04", _c(T.OPEN_REDIRECT, PARTLY), _m("redirect"), cwes=("CWE-601",)),
    _w("CLNT-05"),
    # A value at the start of the address a script, a frame or a link loads.
    _w(
        "CLNT-06",
        _c(T.INPUT_REFLECTION, PARTLY, "CWE-79", marks="follows as an address"),
    ),
    _w("CLNT-07", _c(T.CORS_MISCONFIG), cwes=("CWE-942", "CWE-346")),
    _w("CLNT-08"),
    # Of the headers filed under CWE-1021, the one that says who may frame
    # the page: a missing content policy or opener policy is another case's.
    _w(
        "CLNT-09",
        _c(
            T.SECURITY_HEADERS,
            PARTLY,
            "CWE-1021",
            sub="frame_options",
            marks="x-frame-options",
        ),
        cwes=("CWE-1021",),
    ),
    _w("CLNT-10"),
    _w("CLNT-11"),
    # Whether the session's token is kept in the page's storage, read where
    # the scan's browser signed in.
    _w(
        "CLNT-12",
        _c(T.SESSION_MANAGEMENT, PARTLY, "CWE-922", sub="storage"),
        cwes=("CWE-922",),
    ),
    _w("CLNT-13"),
    # ── API testing ──────────────────────────────────────────────────────────
    _w("APIT-01", _c(T.GRAPHQL, PARTLY), _c(T.API_EXPOSURE, PARTLY)),
    # ── OWASP API Security Top 10 (2023) ─────────────────────────────────────
    _api(
        1,
        _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-639", sub="object_numbers"),
        _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-639", "CWE-862", "CWE-306", sub="object_writes"),
        # An object of one account under an approved function, asked for as
        # another account and as nobody (scanning/api_objects.py).
        _c(T.ACCESS_MATRIX, PARTLY, "CWE-639"),
        _d(OWNERSHIP, "CWE-639", "CWE-862"),
        _m("object_of_another"),
        _m("write_of_another"),
        cwes=("CWE-639",),
    ),
    _api(
        2,
        _a(D.BRUTE_FORCE, PARTLY),
        _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-347", sub="forged_token"),
        # The token the scan holds, read offline: its signature, its secret,
        # its expiry.
        _c(T.SESSION_MANAGEMENT, PARTLY, "CWE-347", "CWE-321", "CWE-613"),
        cwes=("CWE-287", "CWE-347", "CWE-1392", "CWE-307", "CWE-321", "CWE-613"),
    ),
    # A property an object shows and its write does not offer, noted by one
    # run and sent back changed by a later one (scanning/api_properties.py).
    _api(
        3,
        _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-915", sub="properties"),
        _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-915", sub="registration"),
        _m("property_not_offered"),
        cwes=("CWE-915",),
    ),
    # Batched queries at a GraphQL endpoint: an API that has none is not asked.
    _api(
        4,
        _c(T.GRAPHQL, PARTLY, "CWE-799", "CWE-770", sub="endpoint"),
        # A list's page-size parameter asked for far more (scanning/resource_limits.py).
        _c(T.INJECTION_PROBES, PARTLY, "CWE-770"),
        cwes=("CWE-770", "CWE-799"),
    ),
    _api(
        5,
        _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-306", sub="unauthenticated"),
        # A higher account's function that makes or removes accounts, sent as
        # a lower account (scanning/function_writes.py).
        _a(D.API_ACCESS_CONTROL, PARTLY, "CWE-269", "CWE-862", "CWE-306", sub="function_writes"),
        _c(T.ACCESS_MATRIX, PARTLY, "CWE-862"),
        _d(PERMISSION, "CWE-285", "CWE-306"),
        cwes=("CWE-285", "CWE-306", "CWE-862", "CWE-269"),
    ),
    _api(6, _a(D.BUSINESS_FLOW, PARTLY, "CWE-841", "CWE-837", "CWE-362")),
    _api(
        7,
        _c(T.OUT_OF_BAND, PARTLY),
        _c(T.GRAPHQL, PARTLY, "CWE-918", sub="mutations"),
        _m("fetch"),
        cwes=("CWE-918",),
    ),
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


def weaknesses(item: Item) -> tuple[str, ...]:
    """The weaknesses a finding of which is this case's: its own, and those
    a source of it is narrowed to."""
    named = [*item.cwes, *(cwe for source in item.sources for cwe in source.cwes)]
    return tuple(dict.fromkeys(named))


def cases_of_top10(edition: str) -> dict[str, tuple[str, ...]]:
    """Which cases of the catalog bear on which category of one edition of
    the OWASP Top 10: a case is of each category the list itself puts one of
    the case's weaknesses in (app/top10.py, ``from_cwe``). Nothing here is a
    table of ours: the case names its weaknesses, the list names its own.
    A case that names no weakness (reconnaissance, mostly) is of none."""
    out: dict[str, list[str]] = {code: [] for code in top10.categories(edition)}
    for item in CATALOG:
        for code in dict.fromkeys(top10.from_cwe(cwe, edition) for cwe in weaknesses(item)):
            if code in out:
                out[code].append(item.id)
    return {code: tuple(ids) for code, ids in out.items()}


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
    ZAP_ATTACK: "a scan with the destructive authorization in which ZAP attacks",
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
    part = SUBTESTS.get(source.key, {}).get(source.subtest)
    if part is not None and part.needs:
        return part.needs
    if source.kind == MODEL:
        return (
            "a scan in which a model writes requests (the project's switch, approved for "
            "the engagement) and asks this of the target"
        )
    if source.kind == DESIGN:
        return (
            "a scan at Active intensity or above of a target with approved design rules of "
            "this kind, and accounts for the roles they name"
        )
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
    MODEL: "requests a model wrote",
    DESIGN: "design rules",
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
    if source.kind == DESIGN:
        return _read_rules(scan, source)
    if source.kind == MODEL:
        wrote = engines.get(composed.FAMILY)
        tally = wrote.get("model") if isinstance(wrote, dict) else None
        claimed = tally.get("judged") if isinstance(tally, dict) else None
        # What a model asked is its own choice: a run tested a weakness this
        # way only where an oracle judged a request that claimed it.
        if not isinstance(wrote, dict) or not isinstance(claimed, dict):
            return NOT_RUN, ""
        if int(claimed.get(source.key) or 0) <= 0:
            return NOT_RUN, ""
        if not _complete(wrote):
            return CUT_SHORT, str(wrote.get("detail") or "it did not run to the end")
        return RAN, ""
    if source.key == ZAP_ATTACK:
        # ZAP reads, or it attacks: the plan says which, and the entry where
        # it was sent (scanning/runner.py, ``_after_zap_attack``).
        plan = scan.plan or {}
        entry = engines.get(TestClass.ZAP.value)
        if not isinstance(entry, dict) or not plan.get("zap_active"):
            return NOT_RUN, ""
        if not isinstance(entry.get("attacked"), list):
            return NOT_RUN, ""
        listed = plan.get("zap_active_rules")
        if isinstance(listed, list) and source.subtest not in {str(r) for r in listed}:
            return NOT_RUN, ""  # the plan's policy did not hold this rule
        if not entry["attacked"]:
            return CUT_SHORT, "ZAP was handed no request to attack"
    else:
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
    if source.subtest and source.key != ZAP_ATTACK and not subtest_ran(source, entry)[0]:
        # The class ran; the part of it that asks this case's question did not.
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


_ASKED = ("held", "broken", "partly")


def _read_rules(scan: Scan, source: Source) -> tuple[str, str]:
    """The design rules of one kind, by what the run said of each
    (``Scan.rules``): asked where one was held or broken, cut short where
    there were some and none could be asked."""
    said = [
        v
        for v in (scan.rules or {}).values()
        if isinstance(v, dict) and v.get("kind") == source.key
    ]
    if not said:
        return NOT_RUN, ""
    if any(v.get("verdict") in _ASKED for v in said):
        return RAN, ""
    return CUT_SHORT, str(said[0].get("why") or "no rule of this kind could be asked")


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
    """Whether ``f`` is a finding of ``item``: filed by one of its sources
    (as far as that source's own weaknesses and marks go), or one of its
    weaknesses whoever filed it — unless a source of the case filed it under
    that number as something its marks say is another case's."""
    # The case a person said it belongs to (app/routers/finding_work.py).
    if f.test_case_id and f.test_case_id == item.id:
        return True
    other = False
    for s in item.sources:
        if s.kind == INPUT:
            # An input-test finding names the tests behind it in its evidence.
            if f.test_class == TestClass.INPUT_VALIDATION.value and s.key in (
                input_tests.tests_behind(f.evidence or "", f.cwe or "")
            ):
                return True
            continue
        if not _filed_by(f, s) or (s.cwes and (f.cwe or "") not in s.cwes):
            continue
        if not s.marks:
            return True
        held = "\n".join((f.title or "", f.param or "", f.evidence or "")).lower()
        if any(mark.lower() in held for mark in s.marks):
            return True
        # One of the case's own sources filed it, under the case's weakness
        # number, as something else: another case's, whatever the number.
        other = True
    return bool(f.cwe) and f.cwe in item.cwes and not other and not _claimed_elsewhere(f, item)


def _claimed_elsewhere(f: Finding, item: Item) -> bool:
    """Whether a source of another case files ``f`` as that case's by its
    marks: then the weakness number alone does not make it ``item``'s (an
    expired token taken is the timeout case's, not the logout case's, though
    both are CWE-613)."""
    held = "\n".join((f.title or "", f.param or "", f.evidence or "")).lower()
    for other in CATALOG:
        if other.id == item.id:
            continue
        for s in other.sources:
            if not s.marks or s.kind == INPUT or not _filed_by(f, s):
                continue
            if s.cwes and (f.cwe or "") not in s.cwes:
                continue
            if any(mark.lower() in held for mark in s.marks):
                return True
    return False


def _filed_by(f: Finding, s: Source) -> bool:
    """Whether ``s`` is what filed ``f``, as far as a finding says."""
    if s.kind == MODEL:
        return f.test_class == composed.FAMILY
    if s.kind == DESIGN:
        # The design check files under the access matrix, and quotes its rule.
        return f.test_class == TestClass.ACCESS_MATRIX.value and (f.evidence or "").startswith(
            design_checks.QUOTES
        )
    if s.key == ZAP_ATTACK:
        return f.test_class == TestClass.ZAP.value and zap.was_attack(f.param or "")
    return f.test_class == s.key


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
                        # The part of the class that is this case's, and the
                        # two as one name.
                        "subtest": s.subtest,
                        "name": s.name,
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
