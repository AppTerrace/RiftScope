"""Tactics: one bounded way to test one place for one weakness.

A person approves a *family* — "input reflection", "SQL injection". What a
family does at a place used to be one function, all or nothing: its values,
its order and its bound were the function's. A tester does it in steps, and
chooses the next step by what the last one showed.

A :class:`Tactic` is one such step, declared:

  - the **family** it belongs to (what a person approved, or did not);
  - the **weakness** it shows;
  - the **kinds of place** it fits (app/scanning/places.py);
  - its **tier**, which says what it takes to send it —

      ``read_only``       a marker value, by GET (or by POST to a function a
                          person marked as only reading). Any approved scan.
      ``state_changing``  any other method, or an attack value. Both keys:
                          the project's destructive authorization and the
                          scan's own opt-in.
      ``proof``           one harmless fact that shows the impact
                          (app/scanning/proof.py). Both keys, and the
                          project's switch for proof.

  - its **request bound** for one place: what the plan's estimate counts;
  - and what it **does**: given a place, it sends, reads, and returns an
    :class:`Outcome` — findings, each naming the request that showed it and
    the one it was compared with (app/scanning/exchanges.py), and the
    :class:`Fact` s it learned on the way: the database an error named, that a
    filter answered, where a value was written back.

Nothing here widens what a scan may send. A tactic is run only where its
family is in the plan, its tier is one the run has the keys for, and its
place is one the scan's client admits — the same client, the same scope, the
same budget, the same rate, the same request log.

Facts are what makes a scan adapt (app/scanning/facts.py reads them): a
tactic that learns the target runs MySQL does not make the next one guess.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from app.enums import Confidence, DestructiveClass, Severity, TestClass
from app.scanning import attack_values, exchanges, places, ranking, reflection
from app.scanning.normalize import RawFinding

if TYPE_CHECKING:
    from app.scanning.checks import CheckContext
    from app.scanning.places import Place
    from app.scanning.transport import ScopedHttpClient

READ_ONLY = "read_only"
STATE_CHANGING = "state_changing"
PROOF = "proof"
TIERS = (READ_ONLY, STATE_CHANGING, PROOF)
TIER_LABEL = {
    READ_ONLY: "read-only",
    STATE_CHANGING: "state-changing (both keys)",
    PROOF: "proof of impact (both keys and the project's switch)",
}

# What a fact is about.
DATABASE = "database"  # the database an error named
FILTER = "filter"  # a filter answered in the application's place
REFLECTS = "reflects"  # a value is written back, and where
EVALUATES = "evaluates"  # a value is run (a template, a query operator)
REDIRECTS = "redirects"  # a value decides where the visitor is sent


@dataclass(frozen=True)
class Fact:
    """Something a tactic learned about the target: what kind of thing, what
    it is, and the place it was learned at."""

    kind: str
    value: str
    at: tuple[str, str, str, str] = ("", "", "", "")  # a place's key
    by: str = ""  # the tactic that learned it


@dataclass
class Outcome:
    findings: list[RawFinding] = field(default_factory=list)
    facts: list[Fact] = field(default_factory=list)


@dataclass
class Run:
    """What a tactic is handed beside its place: the run's client and
    context, the keys the run holds, and what it has learned so far."""

    client: ScopedHttpClient
    ctx: CheckContext
    # Both keys: the project's destructive authorization and the scan's opt-in.
    both_keys: bool = False
    # The project's switch for proof of impact (off unless a person set it).
    proof_allowed: bool = False
    # The project's Rules of Engagement put filters in scope (item 2.3).
    filters_in_scope: bool = False
    values: attack_values.AttackValues = field(default_factory=lambda: attack_values.DEFAULT)
    facts: list[Fact] = field(default_factory=list)
    # What one tactic leaves for the next at the same place: the answer a
    # request got, so that a second reading of it costs no second request.
    answers: dict[tuple[str, tuple[str, str, str, str]], Any] = field(default_factory=dict)
    # The places a marker changed nothing at: the page answered as it does
    # with nothing under test (app/scanning/ranking.py). Tried last by what
    # comes after — never left out.
    inert: set[tuple[str, str, str, str]] = field(default_factory=set)

    def known(self, kind: str) -> str:
        """The last fact of this kind the run learned ("" = none)."""
        return next((f.value for f in reversed(self.facts) if f.kind == kind), "")


@dataclass(frozen=True)
class Tactic:
    key: str  # "sql.error"
    family: str  # a TestClass's or a DestructiveClass's value
    weakness: str  # a CWE
    says: str  # one line, for a plan
    kinds: frozenset[str]
    tier: str
    requests_per_place: int
    run: Callable[[Run, Place], Outcome]
    # Which places of its kinds it is for, where it is not for all of them:
    # a parameter that sets a page's size, a body that is an XML document.
    wants: Callable[[Place], bool] | None = None

    def fits(self, place: Place) -> bool:
        return place.kind in self.kinds and (self.wants is None or self.wants(place))

    def allowed(self, run: Run, place: Place) -> str:
        """Why this tactic is not run at ``place`` in this run ("" = it is)."""
        if not self.fits(place):
            return f"not a place of its kind ({places.LABEL.get(place.kind, place.kind)})"
        if self.tier == READ_ONLY:
            reads = place.method == "GET" or (
                place.method == "POST" and run.client.marked_reads_only(place.url)
            )
            if place.changes_state or not reads:
                return "sending to this place changes something: not a read-only tactic's"
            return ""
        if not run.both_keys:
            return "needs both keys (the project's destructive authorization and the scan's)"
        if self.tier == PROOF and not run.proof_allowed:
            return "needs the project's switch for proof of impact"
        return ""


REGISTRY: dict[str, Tactic] = {}


def tactic(
    key: str,
    family: TestClass | DestructiveClass,
    weakness: str,
    says: str,
    *,
    kinds: frozenset[str] | set[str],
    tier: str = READ_ONLY,
    requests: int,
    wants: Callable[[Place], bool] | None = None,
) -> Callable[[Callable[[Run, Place], Outcome]], Callable[[Run, Place], Outcome]]:
    """Declare a tactic."""

    def register(fn: Callable[[Run, Place], Outcome]) -> Callable[[Run, Place], Outcome]:
        if key in REGISTRY:
            raise ValueError(f"tactic {key} is declared twice")
        REGISTRY[key] = Tactic(
            key, family.value, weakness, says, frozenset(kinds), tier, requests, fn, wants
        )
        return fn

    return register


def of_family(family: str, tier: str | None = None) -> list[Tactic]:
    return [t for t in REGISTRY.values() if t.family == family and (tier is None or t.tier == tier)]


def request_bound(family: str, tier: str = READ_ONLY) -> int:
    """The most one place costs a family at ``tier``: the planner's figure."""
    return sum(t.requests_per_place for t in of_family(family, tier))


def run_family(
    run: Run, family: str, place: Place, *, tier: str | None = None
) -> Iterator[RawFinding]:
    """Every tactic of ``family`` that may be run at ``place`` in this run,
    in the order they were declared. What each learned is the run's from
    then on; what each found is stamped with its family and its tactic."""
    for t in of_family(family, tier):
        if t.allowed(run, place):
            continue
        outcome = t.run(run, place)
        for fact in outcome.facts:
            where = fact.at if any(fact.at) else place.key
            run.facts.append(Fact(fact.kind, fact.value, where, fact.by or t.key))
        for finding in outcome.findings:
            finding.test_class = family
            yield finding


def catalog() -> list[dict[str, Any]]:
    """Every tactic, as a plan or a screen lists them."""
    return [
        {
            "key": t.key,
            "family": t.family,
            "weakness": t.weakness,
            "says": t.says,
            "kinds": sorted(t.kinds),
            "tier": t.tier,
            "requests_per_place": t.requests_per_place,
        }
        for t in REGISTRY.values()
    ]


# ── helpers ──────────────────────────────────────────────────────────────────

# What the checks of a page do for its query parameters (checks.py,
# active_probes.py) is not done a second time here: these fit every kind of
# place but that one — and but a body as a whole, which is a document and
# not a value in one.
_NOT_THE_QUERY = frozenset(places.KINDS) - {places.QUERY, places.BODY}


def _unattacked(run: Run, place: Place) -> Any:
    from app.scanning import place_probes

    return place_probes._unattacked(run.client, place, run.ctx)


def _said(place: Place) -> str:
    from app.scanning import place_probes

    return place_probes.said_of(place)


def _param(place: Place) -> str:
    from app.scanning import place_probes

    return place_probes.param_of(place) if place.kind != places.QUERY else place.name


def _proved(shown: Any, note: str, compared: Any = None, was: str = "", around: str = "") -> list:
    """The request that showed a finding, and the one it was compared with."""
    out = exchanges.proof(shown, note, around=around) if shown is not None else []
    if compared is not None:
        out += exchanges.compared(compared, was)
    return out


# ── the read-only tactics ────────────────────────────────────────────────────


def _leaves_it(run: Run, place: Place) -> bool:
    """Whether a closing tag sent at ``place`` comes back as it was sent: the
    one thing that leaves an element whose content is plain text. Asked with
    the first probe's own characters in front, since the page that wrote the
    value back may be one only they bring up (an error page)."""
    again = f"rsrefl{secrets.token_hex(3)}"
    value = reflection.probe(again) + "".join(f"</{name}>" for name in _TEXT_ELEMENTS)
    resp = place.send(run.client, value)
    if resp is None:
        return False
    body = (resp.text or "").lower()
    return f"{reflection.closing(again)}</".lower() in body


_TEXT_ELEMENTS = ("title", "textarea", "style", "xmp", "noscript")


@tactic(
    "reflection.marker",
    TestClass.INPUT_REFLECTION,
    "CWE-79",
    "one benign marker with the characters that end a context; where it is written back "
    "and what of it survived is read. Inside an element whose content is plain text (a "
    "title, a textarea) it is asked once more with the closing tags, and reported only "
    "where they came back as sent",
    kinds=_NOT_THE_QUERY,
    requests=2,
)
def reflection_marker(run: Run, place: Place) -> Outcome:
    from app.scanning import checks, place_probes

    marker = f"rsrefl{secrets.token_hex(3)}"
    probe = reflection.probe(marker)
    resp = place.send(run.client, probe)
    out = Outcome()
    if resp is None:
        return out
    body = resp.text or ""
    # What the same request showed of a database is the next tactic's to
    # read: the probe carries a quote, and is not sent twice.
    run.answers[("marker", place.key)] = (probe, resp)
    # The page as every check read it, where the run has it: no request is
    # sent to learn that a place does nothing.
    if ranking.is_inert(run.ctx.pages.get(place.url), resp, probe, place.sample):
        run.inert.add(place.key)
    if marker in body.lower() and checks._is_markup(resp):
        hit = reflection.worst(reflection.find(body, marker))
        if hit is not None and hit.context == "text-element" and not _leaves_it(run, place):
            # Written back inside a title or a textarea, where "<x>" is text:
            # leaving it takes the element's closing tag, and this place does
            # not carry one to the page (a path segment cannot hold its
            # slash; an application may encode it). Nothing to report.
            hit = None
        if hit is not None:
            finding = place_probes._reworded(
                checks._reflection_finding(place.url, place_probes._FIELD, probe, hit), place
            )
            finding.proof = _proved(resp, "the marker, written back", around=marker)
            out.findings.append(finding)
            out.facts.append(Fact(REFLECTS, hit.context))
    return out


@tactic(
    "sql.error",
    TestClass.INPUT_REFLECTION,
    "CWE-89",
    "the same request is read for a database's complaint about the quote; one that "
    "complains is asked again with the quote written once and twice, and is established "
    "when only the single quote breaks the query",
    kinds=_NOT_THE_QUERY,
    requests=3,
)
def sql_error(run: Run, place: Place) -> Outcome:
    out = Outcome()
    probe, resp = run.answers.pop(("marker", place.key), ("", None))
    if resp is None:
        return out
    error = reflection.database_error(resp.text or "")
    if error is None:
        return out
    plain = _unattacked(run, place)
    if plain is None or reflection.database_error(plain.text or "") is not None:
        return out  # the page shows it to everyone: not this value's doing
    dbms, line = error
    out.facts.append(Fact(DATABASE, attack_values.database_named(dbms) or dbms))
    # A lead confirms itself: a quote breaks a query that takes the value as
    # text; the same quote written twice is one quote in that text, and
    # breaks nothing. An error that follows the number of quotes is the
    # query's — an error that comes whatever is sent is not.
    once = place.send(run.client, place.sample + "'")
    twice = place.send(run.client, place.sample + "''")
    established = (
        once is not None
        and twice is not None
        and reflection.database_error(once.text or "") is not None
        and reflection.database_error(twice.text or "") is None
    )
    said = _said(place)
    name = said[0].upper() + said[1:]
    out.findings.append(
        RawFinding(
            title=(
                f"SQL injection: a quote in {said} breaks the query"
                if established
                else f"{name} causes a database error (possible SQL injection)"
            ),
            description=(
                f"A quote character in {said} made the page show a syntax error from {dbms}, "
                "which it does not show otherwise. "
                + (
                    "Asked again, the error came with one quote and not with two: the value "
                    "is placed into the text of a query, where a doubled quote is one "
                    "character of a string and a single one ends it. Whoever can end the "
                    "string can write the rest of the query. Nothing was sent beyond the "
                    "quotes, and nothing was read from the database."
                    if established
                    else "The value is then being placed into the text of a query rather than "
                    "passed as a parameter — the condition SQL injection needs. Asked again "
                    "with the quote written twice the answer did not settle it: a human must "
                    "confirm what can be done with it."
                )
            ),
            severity=Severity.HIGH,
            confidence=Confidence.HIGH if established else Confidence.MEDIUM,
            cwe="CWE-89",
            owasp_category="A03:2021",
            # AC:H where it was seen and not made to answer a question.
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
            endpoint=place.path,
            param=_param(place),
            evidence=(
                f"Sent {said} = {probe!r} ({place.where()}) -> HTTP {resp.status}; the "
                f"response carries a syntax error from {dbms} that the page does not show "
                f"otherwise:\n{line}"
                + (
                    f"\nWith one quote after the value -> HTTP {once.status}, the error again; "
                    f"with two -> HTTP {twice.status}, no error."
                    if established and once is not None and twice is not None
                    else ""
                )
            ),
            proof=_proved(
                once if established else resp,
                "one quote: the database complains",
                twice if established else plain,
                "two quotes: it does not" if established else "the page as it is",
                around=line[:60],
            ),
            check="input_reflection.sql_error",
        )
    )
    return out


@tactic(
    "template.arithmetic",
    TestClass.INJECTION_PROBES,
    "CWE-1336",
    "one multiplication in the common template syntaxes; a product in the answer means "
    "the value was run",
    kinds=_NOT_THE_QUERY,
    requests=1,
)
def template_arithmetic(run: Run, place: Place) -> Outcome:
    from app.scanning import active_probes, place_probes

    out = Outcome()
    value, products = active_probes._template_probe()
    resp = place.send(run.client, value)
    if resp is None:
        return out
    body = resp.text or ""
    for product, said in products.items():
        if str(product) in body:
            finding = place_probes._reworded(
                active_probes._template_finding(
                    place.path, place_probes._FIELD, value, said, resp.status
                ),
                place,
            )
            if place.kind == places.QUERY:
                finding.param = place.name
            finding.proof = _proved(resp, "the product, in the answer", around=str(product))
            out.findings.append(finding)
            out.facts.append(Fact(EVALUATES, said.split(", the syntax ")[-1]))
            break
    return out


@tactic(
    "traversal.file",
    TestClass.INJECTION_PROBES,
    "CWE-22",
    "at a place that names a file: a path that climbs to /etc/passwd, then to win.ini — "
    "two files every user of their system may read; one line is kept",
    kinds={places.PATH, places.COOKIE},
    requests=2,
)
def traversal_file(run: Run, place: Place) -> Outcome:
    from app.scanning import active_probes, place_probes

    out = Outcome()
    if not place_probes._names_a_file(place):
        return out
    plain = _unattacked(run, place)
    for value in run.values.of(attack_values.TRAVERSAL_FILE)[:2]:
        name = "/etc/passwd" if "passwd" in value.text else "win.ini"
        resp = place.send(run.client, value.text)
        if resp is None:
            continue
        pattern = active_probes._PASSWD_LINE if name == "/etc/passwd" else active_probes._WIN_INI
        found = pattern.search(resp.text or "")
        if found is not None and not (plain is not None and pattern.search(plain.text or "")):
            finding = place_probes._reworded(
                active_probes._traversal_finding(
                    place.path, place_probes._FIELD, value.text, name, found.group(0), resp.status
                ),
                place,
            )
            finding.proof = _proved(
                resp, f"a line of {name}", plain, "the place as it is", around=found.group(0)[:40]
            )
            out.findings.append(finding)
            break
    return out


@tactic(
    "redirect.allow_list",
    TestClass.OPEN_REDIRECT,
    "CWE-601",
    "a parameter that already holds an address of another site is given an address of "
    "ours that carries the allowed one inside it: a check that looks for the allowed "
    "address anywhere in the value lets it through",
    kinds={places.QUERY},
    requests=2,
)
def redirect_allow_list(run: Run, place: Place) -> Outcome:
    from app.scanning import checks

    out = Outcome()
    allowed = place.sample
    try:
        parts = urlsplit(allowed)
        mine = urlsplit(place.url).hostname or ""
    except ValueError:
        return out
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.hostname == mine:
        return out  # not an address of another site: nothing shows an allow-list here
    marker = checks._REDIRECT_MARKER
    for value, how in (
        (f"https://{marker}/?{allowed}", "in its query"),
        (f"https://{marker}/{allowed}", "in its path"),
    ):
        resp = place.send(run.client, value)
        if resp is None:
            continue
        location = resp.headers.get("location", "")
        if 300 <= resp.status < 400 and checks._leaves_for_marker(location):
            out.facts.append(Fact(REDIRECTS, "behind an allow-list"))
            out.findings.append(
                RawFinding(
                    title=f"Open redirect behind an allow-list via parameter '{place.name}'",
                    description=(
                        f"'{place.name}' sends the visitor to the address it holds, and only "
                        "to addresses the application allows — but the check looks for an "
                        "allowed address anywhere in the value. An address of another site "
                        f"that carries the allowed one {how} is let through. Attackers abuse "
                        "open redirects for phishing and to pass allow-list-based SSO and "
                        "OAuth return checks."
                    ),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    cwe="CWE-601",
                    owasp_category="A01:2021",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                    endpoint=place.path,
                    param=place.name,
                    evidence=(
                        f"GET ?{place.name}={value} -> HTTP {resp.status}; "
                        f"Location: {location[:200]}"
                    ),
                    proof=_proved(resp, "sent to our address", around="ocation"),
                    check="open_redirect.behind_allow_list",
                )
            )
            break
    return out


# A query operator a document database takes when a parameter arrives as an
# object: "not equal to" a value that cannot be there matches everything.
_NOSQL_NEVER = "rs-no-such-value-"


@tactic(
    "nosql.operator",
    TestClass.INJECTION_PROBES,
    "CWE-943",
    "a query parameter is sent as an object holding a comparison a document database "
    "takes (not-equal, then equal, to a value that cannot be there); a page that follows "
    "the comparison takes operators from its visitors",
    kinds={places.QUERY},
    requests=5,
)
def nosql_operator(run: Run, place: Place) -> Outcome:
    out = Outcome()
    if not place.sample:
        return out  # nothing to compare a comparison with
    never = _NOSQL_NEVER + secrets.token_hex(4)

    def ask(operator: str) -> Any:
        """The place's request with ``name[$op]=never`` in place of ``name``."""
        fields = tuple(
            (f"{n}[${operator}]", never) if n == place.name else (n, v) for n, v in place.fields
        )
        renamed = places.Place(
            place.method,
            place.url,
            place.kind,
            f"{place.name}[${operator}]",
            never,
            fields,
            source=place.source,
            page=place.page,
            cookie=place.cookie,
        )
        return renamed.send(run.client, never)

    usual = _unattacked_query(run, place)
    absent = place.send(run.client, never)  # the value itself: matches nothing
    if usual is None or absent is None or _same(usual, absent):
        return out  # the page does not follow the value at all
    unequal = ask("ne")  # not equal to it: matches everything
    equal = ask("eq")  # equal to it: matches nothing
    if unequal is None or equal is None:
        return out
    # Followed: "not equal" is answered as a value that matches, "equal" as
    # the one that does not — and, asked once more, "not equal" is answered
    # as it was (a page that changes by itself follows nothing).
    followed = _same(equal, absent) and not _same(unequal, absent) and unequal.status < 400
    if followed:
        again = ask("ne")
        followed = again is not None and _same(again, unequal)
    if followed:
        out.facts.append(Fact(EVALUATES, "query operators"))
        out.facts.append(Fact(DATABASE, "a document database"))
        out.findings.append(
            RawFinding(
                title=f"Parameter '{place.name}' takes query operators (NoSQL injection)",
                description=(
                    f"Sent as an object, '{place.name}' is handed to the database as a "
                    'comparison instead of a value: "not equal to" a value that cannot be '
                    'there was answered as a match, and "equal to" it as none. Whoever can '
                    "write the comparison can match what they were not meant to — every "
                    "record, or an account whose password they do not know. Only the two "
                    "comparisons were sent; nothing was changed."
                ),
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                cwe="CWE-943",
                owasp_category="A03:2021",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                endpoint=place.path,
                param=place.name,
                evidence=(
                    f"GET ?{place.name}[$ne]={never} -> HTTP {unequal.status}, "
                    f"{len(unequal.text or '')} bytes; ?{place.name}[$eq]={never} -> HTTP "
                    f"{equal.status}, {len(equal.text or '')} bytes, as the value alone is "
                    f"answered ({len(absent.text or '')} bytes)"
                ),
                proof=_proved(unequal, "not equal: a match", equal, "equal: none"),
                check="injection_probes.nosql_operator",
            )
        )
    return out


def _unattacked_query(run: Run, place: Place) -> Any:
    return place.send(run.client, place.sample)


def _same(a: Any, b: Any) -> bool:
    """Whether two answers are the same page: the same status and the same
    body — or, for a long one, a body of the same length give or take the
    little a page changes by itself (a token, a time)."""
    if a.status != b.status:
        return False
    ta, tb = a.text or "", b.text or ""
    if ta == tb:
        return True
    la, lb = len(ta), len(tb)
    return abs(la - lb) <= int(0.02 * max(la, lb))


# The tactics declared in modules of their own are registered when those
# modules are read: with this one, whichever is read first.
from app.scanning import (  # noqa: E402, F401
    prompt_canary,
    prototype_pollution,
    resource_limits,
    write_tactics,
    xml_entities,
)
