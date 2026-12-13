"""The rules a design document states, asked of the target. GET only.

The access matrix guesses whose a page is from who was shown it, and the
check of an API's objects guesses whose an object is from a list. A design
document does not guess: it *says* "only desk staff open the daily report",
"a customer sees only their own parcels". With a rule a person approved and
an account a person named for its role (app/design/rules.py), the question
can be asked exactly:

**A permission** ("only R may F"; "X may not F"). F is asked as the account
that may — it has to be served, or there is nothing to compare — and then as
each account the rule leaves out and as nobody. Served the same answer, the
rule is broken; refused, or answered with something else, it is held.

**An ownership** ("R sees only their own F"). For a function whose path
names an object, an object of R's account is found and read as the others,
by the routines the API's object check uses (app/scanning/api_objects.py).

What is said of each rule is kept for the rule ledger (``verdicts``): held,
broken, or not tested and why — an account that carries no session in this
run, an owner that was not served, an address a scan leaves alone. A rule of
another kind is not judged here: what tests it needs both keys, and the
ledger says so.

Nothing is changed on the target: every request is a GET through the scan's
one client (its scope, rate, budget and log), with the session of the
account it is asked as. A finding names the function, the accounts by their
labels and the rule with its sentence; it holds no value of an answer.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from typing import Any

from app.enums import Confidence, DestructiveClass, Severity, TestClass
from app.scanning import api_attacks, api_objects, exchanges
from app.scanning.access_matrix import NOBODY, Account
from app.scanning.api_attacks import ApiFunction
from app.scanning.normalize import RawFinding
from app.scanning.transport import ScopedHttpClient, ScopedResponse

# Rules one run asks about, functions of one rule, and who asks for each.
MAX_RULES = 60
MAX_FUNCTIONS_A_RULE = 3
MAX_ASKERS = 4

BROKEN, HELD, PARTLY, NOT_TESTED = "broken", "held", "partly", "not_tested"
# What a person says of a role no account was given for (design/linking.py).
NO_ACCOUNT = "none"

_ACCESS = DestructiveClass.API_ACCESS_CONTROL
_PERMISSION, _OWNERSHIP = "permission", "ownership"
_REFUSED = frozenset({401, 403, 404, 405})


def request_bound(rules: Sequence[Mapping[str, Any]], accounts: int) -> int:
    """The most the check sends for these rules and so many accounts."""
    judged = [r for r in rules[:MAX_RULES] if r.get("kind") in (_PERMISSION, _OWNERSHIP)]
    per_function = 2 + min(accounts + 1, MAX_ASKERS) * 2
    return sum(min(len(r.get("functions") or []), MAX_FUNCTIONS_A_RULE) for r in judged) * (
        per_function + 6
    )


def _say(verdicts: dict[str, dict[str, str]], rule: Mapping[str, Any], verdict: str, **more: str):
    verdicts[str(rule.get("id"))] = {
        "verdict": verdict,
        "number": str(rule.get("number", "")),
        # Which kind of rule it is: the coverage matrix reads it
        # (app/methodology.py).
        "kind": str(rule.get("kind") or ""),
        **{k: v[:300] for k, v in more.items() if v},
    }


def _function(
    entry: Mapping[str, Any], known: Mapping[tuple[str, str], ApiFunction]
) -> ApiFunction:
    method, path = str(entry.get("method") or "GET").upper(), str(entry.get("path") or "")
    return known.get((method, path)) or ApiFunction(
        method=method, path=path, function_id=str(entry.get("function_id") or "")
    )


def _by_label(accounts: Sequence[Account]) -> dict[str, Account]:
    out = {a.label: a for a in api_objects._parties(accounts)}
    own = next((a for a in accounts if a.own), None)
    if own is not None:
        out.setdefault("primary", own)
    out[NOBODY.label] = NOBODY
    return out


# How the evidence of a finding of this check begins: what tells it from the
# access matrix's own, which it is filed with.
QUOTES = "Design rule "


def _quoted(rule: Mapping[str, Any]) -> str:
    where = str(rule.get("section") or "")
    page = rule.get("page") or 0
    said = str(rule.get("quote") or rule.get("statement") or "")[:300]
    place = f" ({where}" + (f", page {page}" if page else "") + ")" if where else ""
    return f'{QUOTES}{rule.get("number")}: "{said}"{place}'


def _refused(resp: ScopedResponse | None) -> bool:
    """Whether an answer is a refusal: an error for the asker, or a redirect
    away (to a sign-in)."""
    return resp is not None and (resp.status in _REFUSED or 300 <= resp.status < 400)


def _same(a: ScopedResponse, b: ScopedResponse) -> bool:
    """Whether two answers hand over the same thing. JSON is compared by
    what it holds; a page by its text, which a site writes a little
    differently for each visitor — so nine words in ten."""
    if api_attacks._same_answer(a, b):
        return True
    if api_attacks._json(a) is not None or api_attacks._json(b) is not None:
        return False
    if a.status != b.status:
        return False
    mine, theirs = set((a.text or "").split()), set((b.text or "").split())
    if len(mine) < 20:
        return False
    return len(mine & theirs) / len(mine) >= 0.9


def _permission(
    client: ScopedHttpClient,
    base_url: str,
    rule: Mapping[str, Any],
    fn: ApiFunction,
    parties: dict[str, Account],
) -> tuple[str, str, RawFinding | None]:
    """(verdict, why, the finding where the rule is broken) for one function
    of a permission rule."""
    kind = str(rule.get("rule") or "only")
    account = parties.get(str(rule.get("account") or ""))
    url = fn.url(base_url)
    signed = [a for a in parties.values() if a.session is not None or a.own]
    if kind == "deny":
        # The role that may not: asked as it, against an account that is served.
        if account is None:
            return (
                NOT_TESTED,
                f"the account of {rule.get('role')} carries no session in this run",
                None,
            )
        askers = [account]
        allowed = next((a for a in sorted(signed, key=lambda a: -a.rank) if a is not account), None)
    else:
        # "only" (and "allow", which says who may and is tested as "only"
        # where a person approved it as a rule): everybody else is asked.
        if str(rule.get("account") or "") == NO_ACCOUNT:
            return _only_for_a_role_not_here(client, base_url, rule, fn, signed)
        if account is None or account.session is None and not account.own:
            return (
                NOT_TESTED,
                f"the account of {rule.get('role')} carries no session in this run",
                None,
            )
        allowed = account
        below = sorted(
            (a for a in signed if a is not account and a.rank <= account.rank),
            key=lambda a: a.rank,
        )
        askers = [NOBODY, *below][:MAX_ASKERS]
    if allowed is None:
        return NOT_TESTED, "no account that may was there to compare with", None
    mine = api_objects._ask(client, "GET", url, allowed)
    if not api_attacks._holds_something(mine):
        status = f"HTTP {mine.status}" if mine is not None else "no answer"
        return NOT_TESTED, f"'{allowed.label}', who may, was not served ({status})", None
    assert mine is not None  # noqa: S101
    asked = 0
    for asker in askers:
        got = api_objects._ask(client, "GET", url, asker)
        if got is None:
            continue
        asked += 1
        if _refused(got) or not _same(got, mine):
            continue
        nobody = asker.session is None and not asker.own
        finding = RawFinding(
            title="A function the design keeps for one role is served to another",
            description=(
                f"{fn.path} answers '{asker.label}' with what it answers '{allowed.label}'. "
                f"The application's design says otherwise — {rule.get('statement')} "
                "The function checks that somebody is asking, or nothing at all, and not who."
            ),
            severity=Severity.HIGH,
            confidence=Confidence.HIGH
            if api_attacks._json(mine) is not None
            else Confidence.MEDIUM,
            cwe="CWE-306" if nobody else "CWE-285",
            owasp_category="A01:2021",
            cvss_vector=(
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
                if nobody
                else "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
            ),
            endpoint=fn.path,
            param="",
            evidence=(
                f"{_quoted(rule)}\n"
                f"GET {fn.path} as '{allowed.label}' -> HTTP {mine.status}\n"
                f"The same address as '{asker.label}' -> HTTP {got.status}, the same answer"
            ),
            test_class=TestClass.ACCESS_MATRIX.value,
            proof=exchanges.proof(got, f"asked as '{asker.label}'")
            + exchanges.compared(mine, f"the same function as '{allowed.label}', who may"),
            check="access_matrix.design_rule_broken",
        )
        return BROKEN, f"served to '{asker.label}'", finding
    if not asked:
        return NOT_TESTED, "no request as another account was answered", None
    return HELD, f"refused to {asked} other asker(s)", None


def _only_for_a_role_not_here(
    client: ScopedHttpClient,
    base_url: str,
    rule: Mapping[str, Any],
    fn: ApiFunction,
    signed: Sequence[Account],
) -> tuple[str, str, RawFinding | None]:
    """A function the design keeps for a role no account was given for: a
    person said so, and so every account of this run is one that may not.
    It has to refuse each of them and a visitor without a session. With
    nobody who may to compare with, an answer that hands something over is
    what breaks the rule — which a person confirms."""
    url = fn.url(base_url)
    asked = 0
    for asker in [NOBODY, *sorted(signed, key=lambda a: a.rank)][:MAX_ASKERS]:
        got = api_objects._ask(client, "GET", url, asker)
        if got is None:
            continue
        asked += 1
        if _refused(got) or not api_attacks._holds_something(got):
            continue
        nobody = asker.session is None and not asker.own
        fields = api_attacks._fields(api_attacks._json(got) or {})
        finding = RawFinding(
            title="A function the design keeps for one role is served to another",
            description=(
                f"{fn.path} answers '{asker.label}'. The application's design keeps it for "
                f"{rule.get('role') or 'another role'} — {rule.get('statement')} No account of "
                "that role was given to this test, so the answer could not be compared with "
                "what that role is shown: that it is the same a person confirms."
            ),
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            cwe="CWE-306" if nobody else "CWE-285",
            owasp_category="A01:2021",
            cvss_vector=(
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
                if nobody
                else "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
            ),
            endpoint=fn.path,
            param="",
            evidence=(
                f"{_quoted(rule)}\n"
                f"GET {fn.path} as '{asker.label}' -> HTTP {got.status}, an answer that holds "
                "something"
                + (f"\nFields of the answer: {api_attacks._names(fields)}" if fields else "")
            ),
            test_class=TestClass.ACCESS_MATRIX.value,
            proof=exchanges.proof(got, f"asked as '{asker.label}'"),
            check="access_matrix.design_rule_broken",
        )
        return BROKEN, f"served to '{asker.label}'", finding
    if not asked:
        return NOT_TESTED, "no request was answered", None
    return HELD, f"refused to {asked} asker(s), none of them of its role", None


def _ownership(
    client: ScopedHttpClient,
    base_url: str,
    rule: Mapping[str, Any],
    fn: ApiFunction,
    parties: dict[str, Account],
    places: Mapping[tuple[str, str], ApiFunction],
) -> tuple[str, str, RawFinding | None]:
    split = api_objects._split(fn.path)
    if split is None or not fn.placeholders:
        return NOT_TESTED, "its function names no object in its path", None
    _collection, placeholder, _rest = split
    signed = [a for a in parties.values() if a.session is not None or a.own]
    owner = parties.get(str(rule.get("account") or ""))
    owners = (
        [owner]
        if owner is not None and (owner.session is not None or owner.own)
        else sorted(signed, key=lambda a: -a.rank)[: api_objects.MAX_OWNERS]
    )
    if not owners:
        return NOT_TESTED, "no account carries a session in this run", None
    found_object = False
    for one in owners:
        others = [a for a in signed if a is not one]
        theirs = api_objects._objects_of(client, base_url, places, fn.path, one, others)
        for ident, _said in theirs[:1]:
            found_object = True
            finding = api_objects._read_as_others(
                client, base_url, places, fn, placeholder, one, ident, True, signed
            )
            if finding is not None:
                finding.evidence = f"{_quoted(rule)}\n{finding.evidence}"
                finding.confidence = Confidence.HIGH
                return BROKEN, f"an object of '{one.label}' was served to another", finding
    if not found_object:
        return NOT_TESTED, "no object of an account was found under its function", None
    return HELD, "an object of one account was refused to the others", None


def check(
    client: ScopedHttpClient,
    base_url: str,
    rules: Sequence[Mapping[str, Any]],
    accounts: Sequence[Account],
    functions: Sequence[ApiFunction] = (),
    *,
    verdicts: dict[str, dict[str, str]] | None = None,
    limits: list[str] | None = None,
) -> Iterator[RawFinding]:
    """Ask each permission and ownership rule of ``rules`` (the rules a run
    was handed: app/design/rules.py) of the target. What is said of a rule
    goes to ``verdicts``, by its id."""
    said = verdicts if verdicts is not None else {}
    judged = [r for r in rules if r.get("kind") in (_PERMISSION, _OWNERSHIP)]
    if not judged:
        return
    parties = _by_label(accounts)
    known = {(f.method, f.path): f for f in functions}
    places = api_objects._by_place(list(functions))
    for rule in judged[:MAX_RULES]:
        entries = [e for e in (rule.get("functions") or []) if isinstance(e, Mapping)]
        reads = [e for e in entries if str(e.get("method") or "GET").upper() == "GET"]
        if not entries:
            continue  # the ledger says why: no function it is about is known
        if not reads:
            # Unless the test of functions that write has said what became of
            # it (scanning/function_writes.py, with both keys).
            if str(rule.get("id")) not in said:
                _say(said, rule, NOT_TESTED, why="its function writes: testing it needs both keys")
            continue
        outcomes: list[tuple[str, str]] = []
        for entry in reads[:MAX_FUNCTIONS_A_RULE]:
            fn = _function(entry, known)
            if api_attacks._left_alone(client, base_url, fn, _ACCESS):
                outcomes.append((NOT_TESTED, "an address a scan leaves alone"))
                continue
            if rule.get("kind") == _PERMISSION:
                verdict, why, finding = _permission(client, base_url, rule, fn, parties)
            else:
                verdict, why, finding = _ownership(client, base_url, rule, fn, parties, places)
            outcomes.append((verdict, why))
            if finding is not None:
                yield finding
                break
        states = {v for v, _ in outcomes}
        where = ", ".join(f"GET {e.get('path')}" for e in reads[:MAX_FUNCTIONS_A_RULE])
        if BROKEN in states:
            why = next(w for v, w in outcomes if v == BROKEN)
            _say(said, rule, BROKEN, why=why, where=where)
        elif states == {HELD}:
            _say(said, rule, HELD, why=outcomes[0][1], where=where)
        elif HELD in states:
            _say(said, rule, PARTLY, why=next(w for v, w in outcomes if v != HELD), where=where)
        else:
            _say(said, rule, NOT_TESTED, why=outcomes[0][1], where=where)
    if len(judged) > MAX_RULES and limits is not None:
        limits.append(
            f"{len(judged) - MAX_RULES} design rule(s) were not asked: one run asks {MAX_RULES}"
        )
