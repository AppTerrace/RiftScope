"""The coverage matrix: which test cases of a penetration test a target's
scans have run, what they found, and what is left for a person.

A report of findings says what was wrong. It does not say what was looked at
and found sound, nor what nobody looked at — and an assessment is judged by
all three. This module reads the test cases from data and a target's state
against them:

- :func:`catalog`: the cases of the OWASP Web Security Testing Guide
  (``WSTG-INPV-05``) and, for a target that is an API, of the OWASP API
  Security Top 10 (``API1:2023``), each in the edition installed
  (app/standards/owasp_wstg_4.2.json, owasp_api_top10_2023.json). Each names
  its *sources* — the built-in checks, destructive classes, input tests and
  engines that test it, each in full or partly — and the weaknesses (CWEs) a
  finding of which is this case's; those are ours, and are read from
  app/standards/riftscope_test_sources.json. A case with no source is a
  person's to test.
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
(app/reporting/methodology_text.py). How far the catalog was checked: the 97
cases of WSTG v4.2 and their order are the guide's own checklist, held against
its table of contents case by case (12 December 2026; the file says what it
was read from); their subjects were held against that table of contents in
November 2026; the ten entries of the API Security Top 10 against the 2023
edition.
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

import hashlib
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, defer

from app import redaction, top10, triage
from app import standards_registry as registry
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


_ZAP_RULES = {str(rule.id): rule for rule in zap_rules.VETTED}
_CLAIMS = {claim.key: claim for oracle in oracles.ORACLES for claim in oracle.claims}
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
            "a function that registers an account, sent a password of seven characters and "
            "a property it does not offer",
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


# ── The cases, read from data ────────────────────────────────────────────────
#
# Which cases there are is the publishers' (app/standards/owasp_wstg_*.json,
# owasp_api_top10_*.json). Which of our checks test which of them is ours:
# app/standards/riftscope_test_sources*.json, the newest version read. A new
# edition of a list, or a check placed differently, is a new file there and
# no change here (docs/adr/0021-standards-registry.md, part 11).

SOURCES = "riftscope_test_sources"
_KINDS = (CHECK, ATTACK, INPUT, ENGINE, CRAWL, MODEL, DESIGN)
_ENGINES = (TestClass.NUCLEI, TestClass.ZAP)
_CWE = re.compile(r"^CWE-[1-9]\d*$")
_CASE_FIELDS = frozenset({"sources", "cwes", "needs_session", "note"})
_SOURCE_FIELDS = frozenset({"kind", "key", "group", "depth", "cwes", "subtest", "marks", "note"})


class CatalogError(ValueError):
    """The data the cases are read from cannot be read as a catalog."""


def _input_groups() -> dict[str, tuple[str, ...]]:
    """The input tests the engine keeps as a group
    (app/scanning/input_tests.py): a source that names a group stands for
    every test in it, as the engine has them today."""
    return {
        "form": tuple(input_tests.FORM_TESTS),
        "kept": tuple(input_tests.KEPT_TESTS),
        "asked": tuple(input_tests.ASKED_TESTS),
    }


def _keys() -> dict[str, frozenset[str]]:
    """What a source of each kind may name: what the engine has."""
    return {
        CHECK: frozenset(tc.value for tc in TestClass if tc not in _ENGINES),
        ATTACK: frozenset(dc.value for dc in DestructiveClass),
        INPUT: frozenset({*input_tests.TESTS, *input_tests.FORM_TESTS}),
        ENGINE: frozenset({*(tc.value for tc in _ENGINES), ZAP_ATTACK}),
        CRAWL: frozenset({"crawl"}),
        MODEL: frozenset(_CLAIMS),
        DESIGN: frozenset({PERMISSION, OWNERSHIP}),
    }


def crosswalk() -> registry.Standard:
    """The table of ours that says which sources test which case: its newest
    version."""
    versions = registry.versions(SOURCES)
    if not versions:
        raise CatalogError("no table of test sources is installed")
    return registry.get(SOURCES, versions[-1])


def _cases_of(table: registry.Standard, seen: tuple[str, ...] = ()) -> dict[str, Any]:
    """What a table says of each case. One that is ``based_on`` an earlier
    version holds only the cases it says something new of (``null`` for one
    it no longer holds); the rest are the earlier version's."""
    cases = table.document.get("cases")
    if not isinstance(cases, dict):
        raise CatalogError(f"{table.file}: has no cases")
    base = table.document.get("based_on")
    if base is None:
        return dict(cases)
    below = registry.find(SOURCES, str(base))
    if below is None or str(base) == table.version or str(base) in seen:
        raise CatalogError(f"{table.file}: based on version {base}, which cannot be read")
    return {**_cases_of(below, (*seen, table.version)), **cases}


def _listed(table: registry.Standard, framework: dict[str, Any]) -> tuple[registry.Standard, list]:
    """The list one framework of the table is written for, and its cases in
    the list's own order, each with its area."""
    written_for = table.document.get("written_for")
    name = str(framework.get("standard") or "")
    version = written_for.get(name) if isinstance(written_for, dict) else None
    standard = registry.find(name, str(version)) if version else None
    if standard is None:
        raise CatalogError(
            f"{table.file}: written for {name or 'a list it does not name'} "
            f"{version or ''}, which is not installed"
        )
    document = standard.document
    cases: list[tuple[str, str]] = []
    try:
        if standard.kind == registry.TESTING_GUIDE:
            for area in document["areas"]:
                cases += [(str(case["id"]), str(area["code"])) for case in area["cases"]]
        elif standard.kind == registry.WEAKNESS_LIST:
            area = str(framework["area"])
            cases = [(str(code), area) for code in document["categories"]]
        else:
            raise CatalogError(f"{table.file}: {standard.file} is not a list of cases")
    except (KeyError, TypeError) as exc:
        raise CatalogError(f"{standard.file}: its cases cannot be read ({exc!r})") from exc
    return standard, cases


def _cwes(where: str, value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(c, str) and _CWE.match(c) for c in value):
        raise CatalogError(f"{where}: its weaknesses are not a list of CWE identifiers")
    return tuple(value)


def _sources(where: str, row: Any) -> list[Source]:
    """The sources one row of a case stands for."""
    if not isinstance(row, dict) or set(row) - _SOURCE_FIELDS:
        raise CatalogError(f"{where}: a source holds something that is not read")
    kind, depth = row.get("kind"), row.get("depth")
    if kind not in _KINDS:
        raise CatalogError(f"{where}: {kind!r} is not a kind of source")
    if depth not in (FULL, PARTLY):
        raise CatalogError(f"{where}: a source covers a case {FULL} or {PARTLY}, not {depth!r}")
    cwes = _cwes(where, row.get("cwes"))
    subtest, marks = row.get("subtest", ""), row.get("marks", [])
    if not isinstance(subtest, str) or not isinstance(marks, list):
        raise CatalogError(f"{where}: a part or the marks of a source cannot be read")
    if not all(isinstance(mark, str) and mark.strip() for mark in marks):
        raise CatalogError(f"{where}: a mark of a source is empty")
    if "group" in row:
        group = _input_groups().get(str(row["group"])) if kind == INPUT else None
        if group is None or "key" in row or cwes or subtest or marks:
            raise CatalogError(f"{where}: {row['group']!r} is not a group of input tests")
        return [Source(INPUT, test, depth) for test in group]
    key = row.get("key")
    if not isinstance(key, str) or key not in _keys()[kind]:
        raise CatalogError(f"{where}: the engine has no {kind} called {key!r}")
    if kind == MODEL:
        if cwes:
            raise CatalogError(f"{where}: the weakness of the claim {key!r} is the claim's own")
        # Its findings are filed under the claim's weakness (scanning/oracles.py).
        cwes = (_CLAIMS[key].cwe,)
    if key == ZAP_ATTACK:
        # One rule of ZAP's attack, with the weakness ZAP files its alerts under.
        if subtest not in _ZAP_RULES:
            raise CatalogError(f"{where}: {subtest!r} is not a rule of ZAP's attack that is run")
    elif subtest and subtest not in SUBTESTS.get(key, {}):
        raise CatalogError(f"{where}: {key} has no part called {subtest!r}")
    return [Source(kind, key, depth, cwes, subtest, tuple(marks))]


def _item(where: str, case: str, framework: str, area: str, entry: Any) -> Item:
    if not isinstance(entry, dict) or set(entry) - _CASE_FIELDS:
        raise CatalogError(f"{where}: holds something that is not read")
    rows = entry.get("sources", [])
    needs_session = entry.get("needs_session", False)
    if not isinstance(rows, list) or not isinstance(needs_session, bool):
        raise CatalogError(f"{where}: its sources or its need of a session cannot be read")
    sources = tuple(source for row in rows for source in _sources(where, row))
    return Item(case, framework, area, sources, _cwes(where, entry.get("cwes")), needs_session)


def _build(table: registry.Standard) -> tuple[tuple[Item, ...], dict[str, registry.Standard]]:
    """The cases one version of the table makes, and the list each of its
    frameworks is written for."""
    frameworks = table.document.get("frameworks")
    if not isinstance(frameworks, list) or not frameworks:
        raise CatalogError(f"{table.file}: names no list of cases")
    cases = _cases_of(table)
    items: dict[str, Item] = {}
    lists: dict[str, registry.Standard] = {}
    for framework in frameworks:
        key = str(framework.get("key") or "") if isinstance(framework, dict) else ""
        if key not in (WSTG, API_TOP10) or key in lists:
            # When a list's cases are a target's (items_for) is the engine's
            # to know: a new edition of a list is data, a new kind is not.
            raise CatalogError(f"{table.file}: {key!r} is not a list whose cases are kept")
        lists[key], listed = _listed(table, framework)
        for case, area in listed:
            if cases.get(case) is None:
                raise CatalogError(
                    f"{table.file}: says nothing of {case}, a case of {lists[key].title}"
                )
            if case in items:
                raise CatalogError(f"{table.file}: {case} is a case of two lists")
            items[case] = _item(f"{table.file}: {case}", case, key, area, cases[case])
    for case, entry in cases.items():
        if entry is not None and case not in items:
            raise CatalogError(f"{table.file}: {case} is no case of a list it is written for")
    return tuple(items.values()), lists


@registry.cached
def _read() -> tuple[tuple[Item, ...], dict[str, registry.Standard]]:
    return _build(crosswalk())


def catalog() -> tuple[Item, ...]:
    """Every case, in its list's own order: the testing guide's, then the
    API list's."""
    return _read()[0]


@registry.cached
def by_id() -> dict[str, Item]:
    return {item.id: item for item in catalog()}


def frameworks() -> dict[str, str]:
    """The lists the cases are of, each as its publisher titles it."""
    return {key: standard.title for key, standard in _read()[1].items()}


def manifest_entries(used: set[str]) -> list[dict[str, Any]]:
    """The lists a report's coverage section holds cases of (``used``: their
    keys) and the table, as the report's list of standards names them."""
    table = crosswalk()
    out: list[dict[str, Any]] = [
        {
            "standard": read.id,
            "version": read.version,
            "title": read.title,
            "source": read.published_at,
            "retrieved": read.retrieved,
            "file": read.file,
            "sha256": read.sha256,
        }
        for key, read in _read()[1].items()
        if key in used
    ]
    ours: dict[str, Any] = {
        "standard": table.id,
        "version": table.version,
        "title": table.title,
        "source": table.source,
        "file": table.file,
        "sha256": table.sha256,
    }
    if table.document.get("based_on") is not None:
        ours["based_on"] = str(table.document["based_on"])
    return [*out, ours]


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
    for item in catalog():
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
    return [i for i in catalog() if i.framework == WSTG or with_api]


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
    for other in catalog():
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


def mark_revision(mark: MethodologyMark | None) -> str:
    """A conditional write token, including identity in case of removal and recreation."""
    if mark is None:
        return "absent"
    stamp = mark.updated_at.astimezone(UTC).isoformat()
    content = f"{mark.id}:{stamp}:{mark.marked_by}:{mark.status}:{mark.finding_id}:{mark.note}"
    return hashlib.sha256(content.encode()).hexdigest()


def status_for(
    db: Session,
    target: Target,
    lang: str = "en",
    *,
    pentest_id: uuid.UUID | None = None,
    include_revisions: bool = False,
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
                        # Editing metadata belongs only to the interactive matrix.
                        **({"revision": mark_revision(mark)} if include_revisions else {}),
                        "status": mark.status,
                        # Protect older notes on read without rewriting a signed record.
                        "note": redaction.redact(mark.note, skip=redaction.EVIDENCE_SKIP).text,
                        "finding_id": str(mark.finding_id) if mark.finding_id else None,
                        "marked_by": str(mark.marked_by) if mark.marked_by else None,
                        "marked_by_name": ((mark.marker.name or "") if mark.marker else ""),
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
