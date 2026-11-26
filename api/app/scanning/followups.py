"""Follow-ups: one result starts the next test.

A scan ran its checks in a fixed order, each knowing nothing of the others.
A tester works the other way round: a database error at a cookie is a reason
to try SQL injection *there*; a login form is a reason to try a default
password; calls a browser saw are a reason to ask for each as someone else.

That is a table of rules here (:data:`RULES`): *when* a fact is known,
*then* a test, at the *tier* that test needs. A rule is code, in this file —
not something a target's content, a definition package or a model can add.

When a rule's fact is known in a run:

  - where the run holds the keys the rule's tier needs **and** the family
    of its test is one the plan was approved with, the test runs in the
    same run, at that place (:func:`in_this_run`) — against the same
    request budget, the same rate, the same log;
  - otherwise it is a **next step** (:func:`next_steps`): the scan's result
    lists it under "what this scan was not allowed to take", with what it
    would need, and the next round of a pentest is offered it.

A follow-up never widens a plan. It is how a plan's own tests are aimed.

Bounds: a follow-up's result may start another, three steps deep at most
(:data:`MAX_DEPTH`); every one counts against the run's own request budget.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.enums import DestructiveClass, TestClass
from app.scanning import facts

MAX_DEPTH = 3
# Next steps one scan lists.
MAX_NEXT_STEPS = 40

READ_ONLY = "read_only"
BOTH_KEYS = "both_keys"
NEEDS = {
    READ_ONLY: "",
    BOTH_KEYS: "the project's destructive authorization and a scan that asks for it",
}


@dataclass(frozen=True)
class Rule:
    key: str
    when: str  # the kind of fact (app/scanning/facts.py), or a word for what a run holds
    then: str  # what is done, in a sentence
    family: str  # the family the test belongs to: what a plan must have been approved with
    tier: str
    # Whether this build runs it in the same run (False: it is always a next step).
    runs: bool = False


RULES: tuple[Rule, ...] = (
    Rule(
        "sql_at_the_error",
        facts.DATABASE,
        "the SQL-injection class at the place where the database complained",
        DestructiveClass.ACTIVE_SQL_INJECTION.value,
        BOTH_KEYS,
        runs=True,
    ),
    Rule(
        "default_password_at_a_login",
        "login_form",
        "the default-password test on the sign-in form",
        DestructiveClass.BRUTE_FORCE.value,
        BOTH_KEYS,
    ),
    Rule(
        "upload_at_an_upload_form",
        "upload_form",
        "the upload test on the form that takes a file",
        DestructiveClass.FILE_UPLOAD_ABUSE.value,
        BOTH_KEYS,
    ),
    Rule(
        "seen_calls_as_other_accounts",
        "seen_api",
        "each GET call the browser saw, asked for as each account and as nobody",
        TestClass.ACCESS_MATRIX.value,
        READ_ONLY,
        runs=True,  # where the plan has the check and the target has accounts
    ),
    Rule(
        "sign_in_with_a_found_credential",
        facts.CREDENTIAL,
        "one sign-in with the credential found; if it works, the access checks as that account",
        DestructiveClass.BRUTE_FORCE.value,
        BOTH_KEYS,
    ),
    Rule(
        "command_where_a_value_is_run",
        facts.EVALUATES,
        "the command-injection class at the place where a value was run",
        DestructiveClass.COMMAND_INJECTION.value,
        BOTH_KEYS,
        runs=True,
    ),
    Rule(
        "fetch_through_a_redirect",
        facts.REDIRECTS,
        "a parameter that fetches an address, given one of the target's own that redirects",
        TestClass.OUT_OF_BAND.value,
        BOTH_KEYS,
    ),
    Rule(
        "other_spellings_past_a_filter",
        facts.FILTER,
        "the refused value in other spellings",
        DestructiveClass.ACTIVE_SQL_INJECTION.value,
        BOTH_KEYS,
    ),
)
BY_KEY = {rule.key: rule for rule in RULES}


@dataclass(frozen=True)
class Step:
    """One follow-up that is due: a rule, and what it is aimed at."""

    rule: Rule
    place: str = ""  # where: a fact's place, an address, a form
    because: str = ""  # the fact that makes it due, in words

    def as_dict(self, why_not: str = "") -> dict[str, str]:
        return {
            "rule": self.rule.key,
            "then": self.rule.then,
            "place": self.place,
            "because": self.because,
            "tier": self.rule.tier,
            "family": self.rule.family,
            **({"needs": why_not} if why_not else {}),
        }


@dataclass
class Held:
    """What a run holds that a rule may ask about beside its facts."""

    both_keys: bool = False
    families: frozenset[str] = frozenset()  # the plan's checks and classes
    login_forms: tuple[str, ...] = ()
    upload_forms: tuple[str, ...] = ()
    seen_calls: int = 0
    accounts: int = 0
    filters_in_scope: bool = False


def due(notes: facts.Notes, held: Held) -> list[Step]:
    """Every follow-up the run's facts make due, in the order of the rules."""
    out: list[Step] = []
    for rule in RULES:
        if rule.when == "login_form":
            out += [Step(rule, form, "a sign-in form was found") for form in held.login_forms]
        elif rule.when == "upload_form":
            out += [Step(rule, form, "a form takes a file") for form in held.upload_forms]
        elif rule.when == "seen_api":
            if held.seen_calls:
                out.append(
                    Step(rule, "", f"the scan's browser saw {held.seen_calls} call(s) of the API")
                )
        else:
            for fact in notes.of(rule.when):
                if rule.when == facts.DATABASE and not fact.place:
                    continue  # a database known of the target, not at a place
                if rule.when == facts.EVALUATES and "operator" in fact.value:
                    continue  # a query operator is not a command
                if rule.when == facts.REDIRECTS and "allow-list" not in fact.value:
                    continue
                out.append(Step(rule, fact.place, f"{fact.kind}: {fact.value}"))
    return out


def why_not(step: Step, held: Held) -> str:
    """Why this step is not taken in this run ("" = it is)."""
    rule = step.rule
    if not rule.runs:
        return "a later round: this build does not take this step by itself"
    if rule.tier == BOTH_KEYS and not held.both_keys:
        return NEEDS[BOTH_KEYS]
    if rule.family not in held.families:
        return f"a plan that includes {rule.family.replace('_', ' ')}"
    if rule.key == "seen_calls_as_other_accounts" and held.accounts < 2:
        return "a second account of the target to ask as"
    if rule.key == "other_spellings_past_a_filter" and not held.filters_in_scope:
        return "the project's Rules of Engagement putting filters in scope"
    return ""


def in_this_run(notes: facts.Notes, held: Held) -> list[Step]:
    return [step for step in due(notes, held) if not why_not(step, held)]


def next_steps(notes: facts.Notes, held: Held, taken: set[tuple[str, str]]) -> list[dict[str, Any]]:
    """What the run's facts make due and the run did not take: each with
    what it would need. ``taken``: the (rule, place) pairs it did take."""
    out: list[dict[str, Any]] = []
    for step in due(notes, held):
        if (step.rule.key, step.place) in taken:
            continue
        needs = why_not(step, held) or "the request budget, or the time, that was left"
        out.append(step.as_dict(needs))
        if len(out) >= MAX_NEXT_STEPS:
            break
    return out


# What a finding reached by a follow-up says first, in its evidence: the
# first line of an attack path. Written and read here, so that a report can
# say what led to a finding without guessing at a sentence.
_LED = "Reached by a follow-up: this scan had learned — "
_LED_END = " — at this place."


def reached(evidence: str, led: str) -> str:
    """``evidence`` of a finding a follow-up reached, saying what led there."""
    return f"{_LED}{led}{_LED_END}\n{evidence}"[:4000]


def led_by(evidence: str | None) -> str:
    """What led to a finding, where a follow-up reached it; "" otherwise."""
    first = (evidence or "").split("\n", 1)[0]
    if first.startswith(_LED) and first.endswith(_LED_END):
        return first[len(_LED) : -len(_LED_END)].strip()
    return ""
