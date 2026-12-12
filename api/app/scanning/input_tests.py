"""Input tests: what the server does with a value the page itself would refuse.

A page tells its visitor what it wants — a field is *required*, at most 64
characters long, an e-mail address, a number from 1 to 500, one of three
plans — and the browser holds the visitor to it. Nothing holds anyone else to
it: a request can carry any value. An application that leaves the checking to
the page takes an empty name, a negative amount or a plan it does not sell.

An input-test plan names, for inputs of the scan's inventory
(app/scanning/inputs.py), tests from the fixed catalog below (:data:`TESTS`).
Who chooses them — the AI input-test designer (app/ai/agents/input_tests.py)
or its heuristic — chooses tests, not traffic. The value each test sends is
made here, from the rule the page states. A plan may carry three kinds of
value of its author's own: a valid sample for a field whose pattern a made-up
value would break, a value that breaks a pattern, and a choice the page does
not offer. Each is at most :data:`MAX_PROPOSED_CHARS` characters of letters,
digits and a few separators (no quote, bracket or semicolon: nothing that is
markup, script or a query), is used only when the engine's own check finds it
does what it is for (:func:`keeps_rules`, :func:`case_value`), and is shown to
whoever approves the plan.

How a form is tested, with the scan's own client (scope, window, rate,
request budget, kill switch — every request):

  1. its page is read, and the form found on it as the page has it now: a
     fresh token, the values the page fills in, the boxes it ticks, the
     options it shows as chosen, the text in its text areas;
  2. it is sent once with every field valid, as a browser would send it —
     the page's cookies, ``Origin`` and ``Referer``, the page's encoding, no
     field the page keeps from its visitor filled in — and where that
     redirects is followed;
  3. for each test the form is sent again with that one field broken (after
     reading its page again, where the form carries a token), every other
     field as it was when the page was first read.

What a form keeps is left as it was. A form whose page shows values of its
own — a profile, settings, a record being edited (:func:`_holds_values`) —
is sent back as its page shows it: what the page leaves empty stays empty,
but for what it requires, so that the valid submission changes nothing.
(Where the form refuses even that, it is tried once with every field filled
in, as a form that makes something new is.) When its tests are done its
page is read again: if it shows something other than it first did, what it
first had is sent once more, and the page read again to see it there
(:func:`_put_back`); a run stopped in between says what it could not put
back. The same is done for a form that showed no values and turns out to
keep what it is sent. No password is sent with a form that shows what is
kept, nor by a scan that signs in to its target (:func:`_no_password`) — nor
a value in a field named for another secret: it would replace one that is
in use, with one nobody knows. A scan that signs in does not test the field
that holds the name it signs in with. And a form whose page was not read
whole — cut off, or in an encoding that was not read as written — is not
sent at all: what is not known in full is not written over.

How an answer is judged (:func:`judge`), against the valid submission's:
refused — a 4xx, another place it leads to, the form shown again where the
valid one moved on, a field marked invalid, words of refusal (in several
languages) that the valid answer does not have, a JSON answer that says so —
or accepted, when none of that sets it apart. A valid submission that was
itself refused proves nothing: its tests are not sent at all. Whatever the
test, a failure counts for what it is: a database's syntax error, a stack
trace, a 5xx the valid submission did not get, the value written back where
it would be read as markup or script (app/scanning/reflection.py reads where).

What is sent, and under which authorization. A GET form is read like any
page with a query, as the other probes do. A POST form is a state-changing
request: it is sent only by a scan that carries the destructive
authorization (both keys), and each submission does what the form does — an
account registered, a message sent — once for the valid submission and once
per test. The plan says so to whoever approves it. A form named for what it
does (delete, cancel, purchase: ``actions.ACTION_WORDS``), a login (brute
force's), a form that sends a file (file upload's) and a form of nothing but
passwords (it sets one that is in use) are left alone.

What the target's pages say is read with care. A length, a bound or a pattern
is the target's text: a test is made only within fixed sizes, from the rule
as the page states it *now* (:func:`applicable` is asked again when the form
is read), and a pattern is matched only once it is known to be quick to
match (app/scanning/pattern_safety.py).

Everything is bounded: :data:`MAX_FORMS` forms and :data:`MAX_CASES` tests a
run, :data:`REQUESTS_PER_FORM` requests a form and :data:`REQUESTS_PER_CASE`
a test at most (:func:`request_bound`), which is what the plan's estimate
counts.
"""

from __future__ import annotations

import html
import json
import logging
import re
import secrets
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import date, timedelta
from decimal import Decimal, InvalidOperation
from typing import Any
from urllib.parse import quote, quote_plus, urlencode, urljoin, urlsplit, urlunsplit

from app.enums import Confidence, Severity
from app.scanning import forms, markup, pattern_safety, reflection, script_forms
from app.scanning import inputs as inventory
from app.scanning.actions import NOWHERE, action_word
from app.scanning.crawl import path_template
from app.scanning.inputs import SUBMIT_HTTP, SUBMIT_SCRIPT, InputEntry
from app.scanning.normalize import RawFinding
from app.scanning.transport import (
    EgressDenied,
    NonDestructiveViolation,
    RequestBudgetExhausted,
    RequestFailed,
    ScanHalted,
    ScopedHttpClient,
    ScopedResponse,
    url_port,
)
from app.urls import endpoint_identity

log = logging.getLogger("riftscope.input_tests")

# ── Bounds ───────────────────────────────────────────────────────────────────

MAX_FORMS = 20
MAX_CASES = 160
# The most tests of one field a plan carries: a field with every rule a page
# can state and a purpose besides has more that apply.
MAX_TESTS_PER_FIELD = 8
# Redirects followed after a submission, on the form's own site: where a
# submission leads is half of what its answer says.
MAX_FOLLOW = 2
# A form: its page read, the valid submission, and where that leads — and,
# for a form whose page holds values of its own, one of two things more, each
# after the page is read again: that submission once more with every field
# filled in, when the form refuses what its own page shows; or the page's
# values sent back, when the tests are done. A test: the page read again (a
# fresh token), the submission, and where it leads.
REQUESTS_PER_FORM = 2 * (2 + MAX_FOLLOW)
REQUESTS_PER_CASE = 2 + MAX_FOLLOW
# A test of a field the page keeps from its visitor reads the form's page
# once more afterwards, to see whether the value it sent is kept there.
REQUESTS_PER_KEPT_CASE = REQUESTS_PER_CASE + 1
# The pages read again once the tests are done, for a value a form was sent
# that is written back somewhere else (:func:`_sweep`).
MAX_SWEEP_PAGES = 30
RUN_BOUND = MAX_FORMS * REQUESTS_PER_FORM + MAX_CASES * REQUESTS_PER_KEPT_CASE + MAX_SWEEP_PAGES
# The longest value a test sends: "too long" past a page's maxlength, and the
# oversized value where a page gives none.
MAX_VALUE_CHARS = 5000
OVERSIZED_CHARS = 5000
# A value a plan proposes (a sample, a pattern breaker, an option not offered):
# as long as the longest value a page's pattern is ever matched against.
MAX_PROPOSED_CHARS = pattern_safety.MAX_VALUE_CHARS
# How much of an answer is read to judge it, and of a page to find its form
# (as the page checks read one: far enough to reach a form at its end).
_TEXT_CHARS = 200_000
_PAGE_BYTES = 1024 * 1024


# ── The catalog ──────────────────────────────────────────────────────────────

_TEXTUAL = frozenset({"text", "search", "email", "url", "tel", "password", "textarea", ""})
_FREE_TEXT = frozenset({"text", "search", "textarea", ""})
_NUMERIC = frozenset({"number", "range"})
_DATES = frozenset({"date"})
# What a field of each type refuses that a request can carry all the same.
_WRONG_TYPE = {
    "email": "not-an-email",
    "number": "abc",
    "range": "abc",
    "url": "not a url",
    "date": "2021-13-45",
    "time": "25:61",
    "datetime-local": "not-a-date",
    "month": "2021-13",
    "week": "2021-W60",
    "color": "notacolor",
}

# An input as the inventory has it, or a control as a page shows it now: the
# rules read from either are the same attributes.
Field = InputEntry | markup.Control

# What the tests by a field's purpose send.
HUGE = "9" * 20
DECIMALS = "1.005"
EXPONENT = "1e3"
NO_SUCH_DAY = "2023-02-31"
UNICODE = "Zoë 测试 😀 ñ"
WITH_NUL = "rs\x00end"
SECOND = "rs-second"
# Long enough to be past what a page's script allows a name, a title or a
# comment; short enough to be a value and not a load.
SCRIPT_LONG_CHARS = 300
AS_LIST = "rs-list"


def _plain_text(entry: Field) -> bool:
    """Free text with no pattern of the page's: a value that a pattern
    refuses is refused for that, whatever else it is."""
    return entry.kind in _FREE_TEXT and not entry.pattern


def _room(entry: Field, length: int) -> bool:
    """Whether the page's own length for the field leaves room for a value
    of ``length`` characters: one too long is refused for that, and says
    nothing else."""
    return entry.maxlength is None or entry.maxlength >= length


# The shortest value the "special characters" test sends: a marker of six
# characters and the characters that end a context (:func:`marked`).
_MARKED_MIN = 6 + len(reflection.SPECIALS)


@dataclass(frozen=True)
class TestSpec:
    """One test of the catalog: the rule it breaks, and to whom it applies."""

    kind: str
    title: str  # what is sent, in a few words ("an empty value for a required field")
    rule: str  # the rule as the page states it, for the finding ("the page marks it required")
    applies: Callable[[Field], bool]
    # Whether a server that takes the value has a business rule broken (an
    # amount below zero, a choice that is not offered), not only a format.
    business: bool = False
    # Whether the test asks the server to keep to a rule. "Oversized" and
    # "special characters" break none: only a failure or an echo counts.
    validation: bool = True
    # Whether the rule is one the page states. A test by what the field holds
    # (zero for an amount) breaks none the page wrote down: a server that
    # takes the value has done nothing its page forbids, and what that means
    # is a person's to say.
    stated: bool = True
    # Whether it changes a field the page keeps from its visitor — a hidden
    # one, a read-only one, one the page disables. A visitor's browser sends
    # what the page wrote; nothing holds a request to that.
    kept: bool = False
    # Whether the rule is one only the page's script knows: the markup
    # states none, so the scan's browser is asked whether the page refuses
    # the value (:func:`_ask_page`), and it is sent only where it does.
    asked: bool = False


def _number(value: Any) -> Decimal | None:
    """``value`` as a number of a size worth writing out, or None. A page can
    write ``1e999999999``: a number, and a billion digits when it is."""
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        n = Decimal(value.strip())
    except (InvalidOperation, ValueError):
        return None
    if not n.is_finite() or (n != 0 and not -30 <= n.adjusted() <= 30):
        return None
    return n


def _day(value: Any) -> date | None:
    try:
        return date.fromisoformat(value.strip())
    except (ValueError, AttributeError, TypeError):
        return None


def _bound(entry: Field, which: str) -> bool:
    raw = getattr(entry, which)
    if not raw:
        return False
    if entry.kind in _NUMERIC:
        return _number(raw) is not None
    if entry.kind in _DATES:
        return _day(raw) is not None
    return False


def _pattern(entry: Field) -> re.Pattern[str] | None:
    """The page's pattern, ready to match a whole value against — or None
    when the page gives none, or one that cannot be matched safely here
    (app/scanning/pattern_safety.py)."""
    return pattern_safety.compiled(entry.pattern) if entry.pattern else None


def _numberish(entry: Field) -> bool:
    return entry.kind in _NUMERIC or (
        entry.kind in ("text", "") and entry.inputmode in ("numeric", "decimal")
    )


# ── What a field holds ───────────────────────────────────────────────────────

# Where a page states no rule for a field, what the field holds says what a
# server ought to refuse all the same: an amount of minus one, a date that is
# not in the calendar. Read off the field's type and the words of its name and
# label, in English and Indonesian. The classes are few and fixed: a test is
# made for a class, never for a description — the words a model finds for a
# field (app/ai/agents/input_tests.py) are shown to people and decide nothing.
QUANTITY, A_DATE = "quantity", "date"
MONEY_WORDS = (
    "price|prices|amount|total|subtotal|sum|balance|credit|payment|pay|fee|fees|cost|"
    "harga|jumlah bayar|bayar|pembayaran|biaya|saldo|nominal|tagihan"
)
COUNT_WORDS = "qty|quantity|count|units|items|seats|stock|jumlah|kuantitas|stok|banyak"
AGE_WORDS = "age|years|umur|usia"
DATE_WORDS = "birth|birthday|dob|date|day|tanggal|tgl|lahir|waktu|jadwal"
_QUANTITY = re.compile(rf"\b(?:{MONEY_WORDS}|{COUNT_WORDS}|{AGE_WORDS})\b")
_A_DATE = re.compile(rf"\b(?:{DATE_WORDS})\b")
_CAMEL = re.compile(r"([a-z0-9])([A-Z])")
_NOT_WORD = re.compile(r"[^a-z0-9]+")


def words_of(*texts: str) -> str:
    """What a field's name and label say, as words: ``orderTotal``,
    ``order_total`` and "Order total" all read ``order total``."""
    joined = " ".join(_CAMEL.sub(r"\1 \2", t) for t in texts if t)
    return _NOT_WORD.sub(" ", joined.lower()).strip()


def holds(entry: Field) -> str:
    """What ``entry`` holds, as far as a test goes by it: a quantity (an
    amount of money, a count, an age), a date typed as text — or "" for
    anything else, and for a field whose type already says what it takes (a
    date picker, an e-mail address: the "wrong type" test is theirs)."""
    if entry.tag != "input" or entry.kind not in ("text", "", "number", "range", "search"):
        return ""
    if _numberish(entry):
        return QUANTITY
    if entry.kind == "search":
        return ""
    words = words_of(entry.name, entry.label, getattr(entry, "placeholder", ""))
    if _QUANTITY.search(words):
        return QUANTITY
    return A_DATE if _A_DATE.search(words) else ""


# ── Fields the page keeps from its visitor ───────────────────────────────────

# A field that carries a token of the form's own, or what the page signed:
# changed, the form is refused for that, and nothing is learnt.
_TOKEN_NAME = re.compile(
    r"csrf|xsrf|token|nonce|authenticity|viewstate|eventvalidation|captcha|signature|"
    r"\bsig\b|hmac|checksum|\bhash\b",
    re.I,
)
# One that says whose, or which, something is. Changing it asks another
# question — may this account act on that object — which takes a second
# account to answer, and is not asked here.
_WHOSE = re.compile(
    r"(?:^|[_.\[-])(?:id|uuid|guid|pk)\]?$|(?<![a-z])(?:user|account|owner|member|customer)"
    r"(?![a-z])",
    re.I,
)
# What stands for the changed value until the form is read (the value a kept
# field has is known only then).
CHANGED = "{changed}"


def _keeps_from_visitor(entry: Field) -> bool:
    """A named field of a form sent by POST whose value is the page's to
    write, and that is neither a token nor says whose something is."""
    if getattr(entry, "form_method", "POST") != "POST" or not entry.name:
        return False
    if entry.name == "_method" or _TOKEN_NAME.search(entry.name) or _WHOSE.search(entry.name):
        return False
    # Nothing to change in a field its page leaves empty, and nothing learnt
    # from changing what a generator made: a token by another name.
    if _shape(entry) in (inventory.EMPTY, inventory.GENERATED):
        return False
    return entry.kind not in ("file", "checkbox", "radio", "password", "submit", "button", "image")


def _shape(entry: Field) -> str:
    """What kind of value a kept field holds: as the inventory recorded it,
    or read off the control as its page has it now."""
    if isinstance(entry, markup.Control):
        return inventory.value_shape(entry.value)
    return entry.value_shape


def changed(value: str) -> str | None:
    """Another value of the same kind as ``value`` — what a kept field is
    changed to: a number one lower (one higher, from one or less), a yes for
    a no, a word with a suffix. None for a value that is not one to change: an
    empty one, a long one, one that looks made by a random generator (a token
    under another name)."""
    v = value.strip()
    shape = inventory.value_shape(v)
    if shape in (inventory.EMPTY, inventory.GENERATED):
        return None
    if shape == inventory.NUMBER:
        n = Decimal(v)
        return format(n - 1 if n > 1 else n + 1, "f")
    return _FLIPS.get(v.lower(), f"{v}-rs")


_FLIPS = {
    "true": "false", "false": "true", "yes": "no", "no": "yes", "on": "off", "off": "on",
    "y": "n", "n": "y",
}  # fmt: skip


TESTS: dict[str, TestSpec] = {
    t.kind: t
    for t in (
        TestSpec(
            "required_empty",
            "an empty value for a required field",
            "the page marks it required",
            lambda e: e.required and e.tag != "select",
        ),
        TestSpec(
            "too_long",
            "a value one character longer than the page allows",
            "the page allows at most {maxlength} characters",
            lambda e: (
                e.maxlength is not None and 0 < e.maxlength < MAX_VALUE_CHARS and e.kind in _TEXTUAL
            ),
        ),
        TestSpec(
            "too_short",
            "a value one character shorter than the page asks for",
            "the page asks for at least {minlength} characters",
            lambda e: (
                e.minlength is not None
                and 2 <= e.minlength <= MAX_VALUE_CHARS
                and e.kind in _FREE_TEXT | {"password", "tel", "search"}
            ),
        ),
        TestSpec(
            "pattern_mismatch",
            "a value the page's pattern refuses",
            "the page accepts only values matching {pattern}",
            lambda e: _pattern(e) is not None and e.kind in _TEXTUAL,
        ),
        TestSpec(
            "wrong_type",
            "a value that is not of the field's type",
            "the page takes only a value of type {kind}",
            lambda e: e.kind in _WRONG_TYPE,
        ),
        TestSpec(
            "below_min",
            "a value below the page's minimum",
            "the page's minimum is {min}",
            lambda e: (e.kind in _NUMERIC or e.kind in _DATES) and _bound(e, "min"),
            business=True,
        ),
        TestSpec(
            "above_max",
            "a value above the page's maximum",
            "the page's maximum is {max}",
            lambda e: (e.kind in _NUMERIC or e.kind in _DATES) and _bound(e, "max"),
            business=True,
        ),
        TestSpec(
            "negative_number",
            "a negative number",
            "the field holds an amount, and the page asks for no minimum",
            lambda e: holds(e) == QUANTITY and not e.min,
            business=True,
        ),
        TestSpec(
            "not_an_option",
            "a choice the page does not offer",
            "the page offers only {options}",
            lambda e: e.tag == "select" and any(e.options),
            business=True,
        ),
        TestSpec(
            "special_characters",
            "quotes and angle brackets",
            "",
            # Where the page's own length leaves room for them and a marker: a
            # value cut to fit says nothing, and one too long is refused for
            # its length before anything reads what is in it.
            lambda e: e.kind in _FREE_TEXT and (e.maxlength is None or e.maxlength >= _MARKED_MIN),
            validation=False,
        ),
        TestSpec(
            "oversized",
            f"a value of {OVERSIZED_CHARS:,} characters",
            "",
            lambda e: e.maxlength is None and e.kind in _FREE_TEXT,
            validation=False,
        ),
        # By what the field holds, where the page states no rule for it.
        TestSpec(
            "zero_amount",
            "zero, where the field holds an amount",
            "",
            lambda e: holds(e) == QUANTITY and not e.min,
            business=True,
            stated=False,
        ),
        TestSpec(
            "huge_number",
            "a number of twenty digits",
            "",
            lambda e: holds(e) == QUANTITY and not e.max and _room(e, len(HUGE)),
            business=True,
            stated=False,
        ),
        TestSpec(
            "decimal_places",
            "more decimal places than an amount has",
            "",
            lambda e: holds(e) == QUANTITY and not e.step and _room(e, len(DECIMALS)),
            business=True,
            stated=False,
        ),
        TestSpec(
            "exponent_number",
            "a number written with an exponent",
            "",
            # A number field's own syntax has the exponent: only where the
            # amount is typed as text is it something a visitor's page forbids.
            lambda e: holds(e) == QUANTITY and e.kind not in _NUMERIC and _room(e, len(EXPONENT)),
            business=True,
            stated=False,
        ),
        TestSpec(
            "impossible_date",
            "a date that is not in the calendar",
            "",
            lambda e: holds(e) == A_DATE and _room(e, len(NO_SUCH_DAY)),
            business=True,
            stated=False,
        ),
        # What breaks no rule and is no number either: how the application
        # reads what is sent. Only a failure or an echo counts.
        TestSpec(
            "unicode_text",
            "letters, ideographs and an emoji",
            "",
            lambda e: _plain_text(e) and _room(e, len(UNICODE)),
            validation=False,
            stated=False,
        ),
        TestSpec(
            "nul_byte",
            "a value with a NUL byte in it",
            "",
            lambda e: _plain_text(e) and _room(e, len(WITH_NUL)),
            validation=False,
            stated=False,
        ),
        TestSpec(
            "duplicate_parameter",
            "the field sent twice",
            "",
            lambda e: _plain_text(e) and _room(e, len(SECOND)),
            validation=False,
            stated=False,
        ),
        TestSpec(
            "array_parameter",
            "the field sent as a list (name[])",
            "",
            lambda e: _plain_text(e) and bool(e.name) and not e.name.endswith("]"),
            validation=False,
            stated=False,
        ),
        # Rules only the page's script knows. The markup states none, so the
        # page is asked: each is sent only where the page refused the value.
        TestSpec(
            "script_required",
            "an empty value",
            "",
            lambda e: (
                not e.required
                and e.tag != "select"
                and e.kind in (_TEXTUAL | _NUMERIC | _DATES) - {"password"}
            ),
            asked=True,
        ),
        TestSpec(
            "script_too_short",
            "a single character",
            "",
            lambda e: e.minlength is None and e.kind in _FREE_TEXT | {"tel"},
            asked=True,
        ),
        TestSpec(
            "script_too_long",
            f"a value of {SCRIPT_LONG_CHARS} characters",
            "",
            lambda e: e.maxlength is None and e.kind in _TEXTUAL - {"password"},
            asked=True,
        ),
        # A field the page keeps from its visitor, sent with another value.
        TestSpec(
            "hidden_changed",
            "another value in a hidden field",
            "",
            lambda e: e.kind == "hidden" and _keeps_from_visitor(e),
            business=True,
            stated=False,
            kept=True,
        ),
        TestSpec(
            "readonly_changed",
            "another value in a read-only field",
            "",
            lambda e: (
                e.readonly and not e.disabled and e.kind != "hidden" and _keeps_from_visitor(e)
            ),
            business=True,
            stated=False,
            kept=True,
        ),
        TestSpec(
            "disabled_sent",
            "a value for a field the page disables",
            "",
            lambda e: e.disabled and e.kind != "hidden" and _keeps_from_visitor(e),
            business=True,
            stated=False,
            kept=True,
        ),
    )
}
KEPT_TESTS = tuple(kind for kind, spec in TESTS.items() if spec.kept)
ASKED_TESTS = tuple(kind for kind, spec in TESTS.items() if spec.asked)


def asks_page(spec: TestSpec) -> bool:
    """Whether the page's own script has a say in what a test of this kind
    means: a rule only the script knows, or a value the markup states no
    rule against — which the script may refuse all the same. Where it does,
    a server that takes the value has let a rule of its page be broken."""
    return spec.asked or (spec.validation and not spec.stated and not spec.kept)


def asking() -> bool:
    """Whether this scanner can ask a page what its script says of a value:
    it has a browser. (Asking sends nothing: render_page.cjs, ``probe``.)"""
    return has_browser()


# Tests of a form as a whole, not of one of its fields: whether it is taken
# from somewhere other than its own page (:func:`_forgery_tests`). They are
# not among a field's tests; a plan names them per form (``form_tests``).
FORGERY = "csrf"
FORM_TESTS: dict[str, str] = {
    "csrf_no_token": "the form without its anti-forgery token",
    "csrf_cross_site": "the form as another site would send it",
    "csrf_forged": "the form without its token, as another site would send it",
}
# What the findings of the form tests are filed under, as the page-content
# check files a form that carries no token: found by either, one finding.
FORGERY_PARAM = "anti-csrf-token"


SCRIPT = "script"


def sent_by_script(entry: InputEntry) -> bool:
    """Whether ``entry`` is a field of a form its page's script sends: named,
    in a form, and not something a browser would send anywhere by itself.
    Such a form is tested only where the scan has a browser to capture what
    the script sends, and the authorization to send it (:func:`applicable`,
    ``scripted``)."""
    return entry.submit == SUBMIT_SCRIPT and bool(entry.name and entry.form_method)


def scripted(target: Any) -> bool:
    """Whether the forms of ``target`` that a page's script sends can be
    tested: its project carries the destructive authorization — what such a
    form's script sends is never a GET — and the scanner has a browser to
    see what that is. (The scan's own key, and the license, are asked when a
    plan is made, as for any form sent by POST.)"""
    project = getattr(target, "project", None)
    return bool(getattr(project, "allow_destructive", False)) and has_browser()


def has_browser() -> bool:
    """Whether this scanner has a browser for the input tests to ask."""
    from app.scanning import render

    return render.available()


def applicable(
    entry: InputEntry, signed_in: bool = False, scripted: bool = False, asking: bool = False
) -> list[str]:
    """The tests of the catalog that apply to ``entry``, in catalog order —
    none for an input the engine does not send as a visitor would: one its
    page's script sends, one of another site, one whose form is named for
    what it does, one the page hides without making it a hidden input (it
    is, as often as not, there to catch whoever fills it in). A hidden field
    and one the page disables have only the tests of a field kept from the
    visitor (:data:`KEPT_TESTS`). And none for a password, or a field named
    for another secret, when the scan signs in to its target (``signed_in``):
    what a form then takes is set for the account the scan itself uses.

    ``asking``: the scan has a browser to ask a page what its script says of
    a value. Without one, the tests of rules only a script knows
    (:data:`ASKED_TESTS`) are not among them."""
    sendable = entry.submit == SUBMIT_HTTP or (scripted and sent_by_script(entry))
    if not sendable or entry.kind in ("file", "checkbox", "radio"):
        return []
    if signed_in and _a_secret(entry):
        return []
    if _action_word(entry.form_action) is not None:
        return []
    # A field the page keeps from its visitor has the tests made for that —
    # its value changed — and, hidden or disabled, no other: there is no rule
    # of a visitor's to break in a field no visitor fills in.
    kept = [kind for kind in KEPT_TESTS if TESTS[kind].applies(entry)]
    if entry.kind == "hidden" or entry.disabled:
        return kept
    if entry.visible is False:
        return []
    return [
        kind
        for kind, spec in TESTS.items()
        if not spec.kept and (asking or not spec.asked) and spec.applies(entry)
    ] + kept


# A form of nothing but passwords changes one that is in use: whose, the
# engine cannot know, and with a made-up one nobody could sign in again.
# noqa below: words about a password, not one.
SETS_A_PASSWORD = "sets a password: left alone, it would replace one in use"  # noqa: S105


def forms_left_alone(
    entries: Iterable[InputEntry], scripted: bool = False
) -> dict[tuple[str, str], str]:
    """The forms of an inventory that are another class's to test, by
    (method, address), each with why: a login is brute force's, a form that
    sends a file is the file-upload class's. Read off the inventory as
    :func:`_is_login` reads it off the page when the plan runs — so that what
    the engine would leave alone is not proposed in the first place."""
    by_form: dict[tuple[str, str], list[InputEntry]] = {}
    for e in entries:
        if (e.submit == SUBMIT_HTTP or (scripted and sent_by_script(e))) and e.form_action:
            by_form.setdefault((e.form_method, e.form_action), []).append(e)
    out: dict[tuple[str, str], str] = {}
    for form, members in by_form.items():
        shown = [m for m in members if m.kind not in ("hidden", "submit", "checkbox", "radio")]
        if any(m.kind == "file" for m in members):
            out[form] = "a file upload: the file-upload class's to test"
        elif sum(1 for m in shown if m.kind == "password") == 1 and len(shown) <= 3:
            out[form] = "a login: brute force's to test"
        elif shown and all(m.kind == "password" for m in shown):
            out[form] = SETS_A_PASSWORD
    return out


def testable(
    entries: list[InputEntry],
    signed_in: bool = False,
    scripted: bool = False,
    asking: bool = False,
) -> dict[str, list[str]]:
    """Per input key, the tests that apply to it — for the inputs that have
    any, in forms that are the input tests' to send. ``signed_in``: the scan
    signs in to its target (:func:`applicable`). ``scripted``: forms a
    page's script sends are among them — the scan has a browser to capture
    what the script sends, and is authorized to send it."""
    left = forms_left_alone(entries, scripted)
    out: dict[str, list[str]] = {}
    for e in entries:
        if (e.form_method, e.form_action) in left:
            continue
        if tests := applicable(e, signed_in, scripted, asking):
            out[e.key] = tests
    return out


def why_untested(
    entry: InputEntry, left: dict[tuple[str, str], str], signed_in: bool = False
) -> str:
    """Why an input its form sends has no test ("" for one that has tests, or
    that no form of the target sends): a few words, then — after a colon —
    what more there is to say."""
    if entry.submit != SUBMIT_HTTP:
        return ""
    if (entry.form_method, entry.form_action) in left:
        return left[(entry.form_method, entry.form_action)]
    if entry.kind in ("file", "checkbox", "radio"):
        return "not typed into"
    if signed_in and _a_secret(entry):
        return "a password or a secret: the scan signs in, and would set its own account's"
    word = _action_word(entry.form_action)
    if word is not None:
        return f'form named "{word}": left alone, each test would do it again'
    if applicable(entry):
        return ""
    if entry.kind == "hidden" or entry.disabled:
        what = "a hidden field" if entry.kind == "hidden" else "disabled"
        if entry.form_method != "POST":
            return f"{what}: changed only in a form sent by POST"
        if _TOKEN_NAME.search(entry.name):
            return f"{what}: a token of the form's own, left as the page has it"
        if _WHOSE.search(entry.name):
            return f"{what}: it says whose or which — a question for a second account"
        if _shape(entry) == inventory.EMPTY:
            return f"{what}: its page leaves it empty"
        if _shape(entry) == inventory.GENERATED:
            return f"{what}: its value was made by a generator, left as the page has it"
        return f"{what}: the page's own, not the visitor's"
    if entry.visible is False:
        return "kept from visitors"
    return "no rule to test: the page states none for it"


def rule_text(kind: str, entry: Field) -> str:
    spec = TESTS[kind]
    options = ", ".join(o for o in entry.options[:5] if o) + (
        " …" if len(entry.options) > 5 else ""
    )
    return spec.rule.format(
        maxlength=entry.maxlength,
        minlength=entry.minlength,
        pattern=entry.pattern,
        kind=entry.kind,
        min=entry.min,
        max=entry.max,
        options=options,
    )


# ── Values ───────────────────────────────────────────────────────────────────

# What a value of a plan's own may be written with: letters, digits, a space
# and the separators of a code, an address or a date. No quote, no bracket,
# no semicolon, no backslash: nothing that is markup, script or a query.
_SAFE_PROPOSED = re.compile(r"[A-Za-z0-9 _.,:@+/#-]*")
# What stands for the marked value of the "special characters" test until it
# is sent (each submission has a marker of its own).
MARKED = "{marker}"


def marked(maxlength: int | None) -> tuple[str, str]:
    """(marker, value) of one "special characters" submission: a marker of
    its own, the characters that end a context, and the marker's closing half
    (reflection.probe) — as much of that as the page's length for the field
    leaves room for. With little room the marker is short, and with less the
    closing half is left off: where the value comes back is read all the
    same, from what follows the marker."""
    room = maxlength if maxlength is not None else MAX_VALUE_CHARS
    long_one = f"rsinp{secrets.token_hex(4)}"
    if len(reflection.probe(long_one)) <= room:
        return long_one, reflection.probe(long_one)
    short = f"rs{secrets.token_hex(2)}"
    if len(reflection.probe(short)) <= room:
        return short, reflection.probe(short)
    return short, short + reflection.SPECIALS


def proposable(value: Any) -> bool:
    """Whether ``value`` is one a plan may carry at all: short, and written
    with nothing but :data:`_SAFE_PROPOSED`'s characters."""
    return (
        isinstance(value, str)
        and len(value) <= MAX_PROPOSED_CHARS
        and _SAFE_PROPOSED.fullmatch(value) is not None
    )


def takes_sample(entry: Field, value: Any) -> bool:
    """Whether ``value`` is a sample a plan may give for ``entry``: the field
    has a pattern — the one thing a value made here may fail to fit — and the
    value keeps every rule the page states."""
    return isinstance(value, str) and _pattern(entry) is not None and keeps_rules(entry, value)


def _token() -> str:
    return secrets.token_hex(3)


# ── A field that asks for an address ─────────────────────────────────────────

# Fields one run hands its callback address to, and of one form.
MAX_CALLBACK_FIELDS = 6
MAX_CALLBACK_FIELDS_PER_FORM = 2
_ADDRESS_NAME = re.compile(r"(?:url|uri|link|href|webhook|callback|feed|rss)$", re.I)
_ADDRESS_SHOWN = re.compile(r"https?://", re.I)


@dataclass
class Callback:
    """The run's callback listener, as the input tests are handed it
    (app/oast/session.py): ``give`` makes an address for one field of one
    form; ``ips`` collects where the target answered from, so that a call
    that comes back can be told to be the target's own."""

    give: Callable[[str, str], str]
    ips: set[str] = field(default_factory=set)
    handed: int = 0


def asks_for_an_address(control: Any) -> bool:
    """Whether a field asks its visitor for a web address: by its type, by
    its name (``imageUrl``, ``website_link``, ``webhook``), or by the example
    its page shows in it."""
    if getattr(control, "kind", "") == "url":
        return True
    name = re.sub(r"[^a-z]", "", str(getattr(control, "name", "")).lower())
    if name and _ADDRESS_NAME.search(name):
        return True
    return bool(_ADDRESS_SHOWN.search(str(getattr(control, "placeholder", "") or "")))


def _hand_address(
    live: Any, fields: list[tuple[str, str]], callback: Callback | None
) -> list[tuple[str, str]]:
    """``fields`` — a form's valid submission — with the run's callback
    address in each field that asks for an address and that the page left
    empty: a valid value like any other the engine makes, and one whose
    being fetched the listener hears. A field the page filled in itself
    stays as it is."""
    if callback is None or callback.handed >= MAX_CALLBACK_FIELDS:
        return fields
    filled_by_page = {
        item.control.name for item in live.items if any(v for v in item.values) and item.on
    }
    endpoint = urlsplit(live.action).path or "/"
    out: list[tuple[str, str]] = []
    given = 0
    for name, value in fields:
        control = live.controls.get(name)
        if (
            control is not None
            and name not in filled_by_page
            and given < MAX_CALLBACK_FIELDS_PER_FORM
            and callback.handed < MAX_CALLBACK_FIELDS
            and getattr(control, "kind", "") not in ("hidden", "password", "file")
            and asks_for_an_address(control)
        ):
            address = callback.give(endpoint, name)
            if address and satisfies(control, address):
                value = address
                given += 1
                callback.handed += 1
        out.append((name, value))
    return out


_EMAIL_WORDS = re.compile(r"\b(?:e ?mail|surel)\b")


def _says_email(entry: Field) -> bool:
    """Whether a field typed as plain text is an e-mail address by what it is
    called: its name, its id, its label, its placeholder, what it asks the
    browser to fill in. A page whose script checks the address refuses any
    other text there, and its form is then never sent at all."""
    if entry.tag != "input" or entry.kind not in ("text", ""):
        return False
    if entry.autocomplete.strip().lower() == "email":
        return True
    said = words_of(entry.name, entry.id, entry.label, getattr(entry, "placeholder", ""))
    return _EMAIL_WORDS.search(said) is not None


def valid_value(entry: Field, proposed: str | None = None) -> str:
    """A value the page would take for ``entry``: one made for the field's
    type and rules. ``proposed`` — a plan's sample — is used in its place
    only for a field with a pattern, and only when it keeps every rule the
    page states. Text carries a fresh token each time, so that a field the
    application wants unique (an e-mail, a user name) is not refused as
    taken."""
    if proposed is not None and takes_sample(entry, proposed):
        return proposed
    pattern = _pattern(entry)
    kind = entry.kind
    name = entry.name.lower()
    if entry.tag == "select" or kind == "select":
        # The first real choice: a list often opens on an empty "Choose…".
        return next((o for o in entry.options if o), "")
    if kind == "email":
        value = f"rs.{_token()}@{NOWHERE}"
    elif kind == "url":
        value = f"https://{NOWHERE}/"
    elif kind == "tel":
        value = "5550100"
    elif kind in _NUMERIC:
        value = _in_range(entry)
    elif kind in _DATES:
        day = _day(entry.min) or _day(entry.max)
        value = day.isoformat() if day else "2021-01-01"
    elif kind == "time":
        value = "12:00"
    elif kind == "datetime-local":
        value = "2021-01-01T12:00"
    elif kind == "month":
        value = "2021-01"
    elif kind == "week":
        value = "2021-W01"
    elif kind == "color":
        value = "#336699"
    elif kind == "password":
        value = f"Rs-{secrets.token_urlsafe(9)}9!"
    elif _says_email(entry):
        value = f"rs.{_token()}@{NOWHERE}"
    elif re.search(r"user|login|handle|nick", name):
        value = f"rs_{_token()}"
    elif _numberish(entry):
        value = _in_range(entry)
    else:
        value = f"RiftScope test {_token()}"
    return _to_pattern(_fit(value, entry), entry, pattern)


def _to_pattern(value: str, entry: Field, pattern: re.Pattern[str] | None) -> str:
    """``value`` if the field's pattern takes it; else a value that it does —
    one of a few a person would type, or one made from the pattern itself —
    of the length the page asks for; else ``value`` all the same."""
    if pattern is None or not value or pattern_safety.matches(pattern, value):
        return value
    least = entry.minlength or 0
    most = entry.maxlength if entry.maxlength is not None else pattern_safety.MAX_VALUE_CHARS
    made = pattern_safety.example(entry.pattern, least) if least <= most else None
    for candidate in (*_PATTERN_GUESSES, made):
        if (
            candidate
            and least <= len(candidate) <= most
            and pattern_safety.matches(pattern, candidate)
        ):
            return candidate
    return value


# Values tried, in order, for a field whose pattern the made-up value breaks.
_PATTERN_GUESSES = (
    "12345", "1234", "123456", "A1", "ab", "abc", "ABC", "abc123", "AB12 3CD", "a@b.co",
    "2021-01-01", "1", "Abcdef12", "Abcdef1!", "0812345678", "+62812345678", "12345678",
    "1234567890", "A", "a", "AB", "Ab", "abcdef",
)  # fmt: skip


# …and, in order, for the value that breaks a field's pattern.
_PATTERN_BREAKERS = ["rs!?", "0", "a", "ZZZZ", "-1", "RiftScope test", "1234567890123", "a b"]


def _fit(value: str, entry: Field) -> str:
    """``value`` cut or padded to the lengths the page asks for — as far as
    MAX_VALUE_CHARS: a page that asks for more is not obliged."""
    if entry.maxlength is not None and len(value) > entry.maxlength:
        value = value[: entry.maxlength]
    if entry.minlength is not None and len(value) < entry.minlength <= MAX_VALUE_CHARS:
        value = value + "x" * (entry.minlength - len(value))
    return value


def satisfies(entry: Field, value: str) -> bool:
    """Whether a value the engine made keeps what the page asks of the field
    in length and pattern (a page whose pattern cannot be read here, or that
    none of the engine's values fits, may refuse the valid submission)."""
    if entry.tag == "select" or entry.kind in ("select", "hidden", "checkbox", "radio"):
        return True
    if entry.minlength is not None and len(value) < entry.minlength:
        return False
    if not entry.pattern or not value:
        return True
    pattern = _pattern(entry)
    return pattern is not None and pattern_safety.matches(pattern, value)


def _in_range(entry: Field) -> str:
    low, high = _number(entry.min), _number(entry.max)
    if low is not None:
        return _plain(low)
    if high is not None and high < 1:
        return _plain(high)
    return "1"


def _plain(n: Decimal) -> str:
    text = format(n.normalize(), "f")
    return text[:-2] if text.endswith(".0") else text


def keeps_rules(entry: Field, value: str) -> bool:
    """Whether ``value`` — one a plan proposes — keeps to every rule the page
    states for ``entry``, as far as that can be told here: a pattern that
    cannot be matched safely is a rule nothing is known to keep."""
    if not proposable(value):
        return False
    if entry.maxlength is not None and len(value) > entry.maxlength:
        return False
    if entry.minlength is not None and len(value) < entry.minlength:
        return False
    if (entry.tag == "select" or entry.kind == "select") and entry.options:
        return value in entry.options
    if entry.pattern and value:
        pattern = _pattern(entry)
        if pattern is None or not pattern_safety.matches(pattern, value):
            return False
    if entry.kind in _NUMERIC:
        n = _number(value)
        low, high = _number(entry.min), _number(entry.max)
        return n is not None and (low is None or n >= low) and (high is None or n <= high)
    if entry.kind == "email":
        return re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value) is not None
    return True


def case_value(kind: str, entry: InputEntry, proposed: str | None = None) -> str | None:
    """The value test ``kind`` sends for ``entry``, made here from the rule
    the page states — or None when the test does not apply to the field as it
    is (which bounds every size below), or no value can be made for it. A
    value a plan proposes is taken only for a pattern breaker or a choice not
    offered, and only when it breaks exactly that rule."""
    spec = TESTS.get(kind)
    if spec is None or not spec.applies(entry):
        return None
    if kind == "required_empty":
        return ""
    if kind == "too_long" and entry.maxlength is not None:
        return _longer(entry, entry.maxlength + 1)
    if kind == "too_short" and entry.minlength is not None:
        return "a" * (entry.minlength - 1)
    if kind == "pattern_mismatch":
        pattern = _pattern(entry)
        if pattern is None:
            return None
        guesses = [proposed] if proposed and proposable(proposed) else []
        guesses += _PATTERN_BREAKERS
        least = entry.minlength or 0
        if 0 < least <= pattern_safety.MAX_VALUE_CHARS:
            # First the values long enough for the page as well — the engine's
            # own made so where they are not: the pattern is then the one rule
            # broken, and a server that checks lengths alone does not pass
            # for one that checks the pattern.
            guesses = [
                *(g for g in guesses if len(g) >= least),
                *(g + "!" * (least - len(g)) for g in _PATTERN_BREAKERS if len(g) < least),
                *guesses,
            ]
        for guess in guesses:
            if not pattern_safety.matches(pattern, guess) and (
                entry.maxlength is None or len(guess) <= entry.maxlength
            ):
                return guess
        return None
    if kind == "wrong_type":
        return _WRONG_TYPE.get(entry.kind)
    if kind == "below_min":
        return _past(entry, entry.min, -1)
    if kind == "above_max":
        return _past(entry, entry.max, +1)
    if kind == "negative_number":
        return "-1"
    if kind == "not_an_option":
        if proposed and proposable(proposed) and proposed not in entry.options:
            return proposed
        return "riftscope-not-an-option"
    if kind == "special_characters":
        return MARKED
    if kind == "oversized":
        return "A" * OVERSIZED_CHARS
    if spec.kept:
        return CHANGED
    if kind == "script_required":
        return ""
    if kind == "script_too_short":
        return "5" if entry.kind == "tel" else "a"
    if kind == "script_too_long":
        return _longer(entry, SCRIPT_LONG_CHARS)
    if kind == "decimal_places":
        # A value the field would take, but for its decimals.
        return _in_range(entry) + DECIMALS[1:]
    return _BY_PURPOSE.get(kind)


# What each test by a field's purpose sends, whatever the field.
_BY_PURPOSE = {
    "zero_amount": "0",
    "huge_number": HUGE,
    "exponent_number": EXPONENT,
    "impossible_date": NO_SUCH_DAY,
    "unicode_text": UNICODE,
    "nul_byte": WITH_NUL,
    "duplicate_parameter": SECOND,
    "array_parameter": AS_LIST,
}


def _longer(entry: InputEntry, length: int) -> str:
    """A value of the field's own kind, ``length`` characters long."""
    if entry.kind == "email":
        domain = f"@{NOWHERE}"
        return "r" * max(1, length - len(domain)) + domain
    if entry.kind == "url":
        start = f"https://{NOWHERE}/"
        return start + "a" * max(0, length - len(start))
    if entry.kind == "tel":
        return "5" * length
    return "a" * length


def _past(entry: InputEntry, bound: str, step: int) -> str | None:
    if entry.kind in _DATES:
        day = _day(bound)
        if day is None:
            return None
        try:
            return (day + timedelta(days=step)).isoformat()
        except OverflowError:  # the calendar ends where the page's bound is
            return None
    n = _number(bound)
    if n is None:
        return None
    unit = _number(entry.step) if entry.step and entry.step != "any" else None
    unit = unit if unit is not None and unit > 0 else Decimal(1)
    return _plain(n + unit * step)


# ── The plan ─────────────────────────────────────────────────────────────────

# Why a POST form's tests are not in a plan that may not send them.
POST_NEEDS_BOTH_KEYS = (
    "the form is sent by POST: only a scan with the destructive authorization sends it"
)


def _forms(plan: dict[str, Any] | None, key: str = "forms") -> list[dict[str, Any]]:
    return [f for f in (plan or {}).get(key) or [] if isinstance(f, dict)]


def _cases(form: dict[str, Any]) -> list[dict[str, Any]]:
    return [c for c in form.get("cases") or [] if isinstance(c, dict)]


def _form_tests(form: dict[str, Any]) -> list[str]:
    """The tests of the form as a whole a plan asks for (``form_tests``)."""
    asked = form.get("form_tests")
    return [t for t in asked if t == FORGERY] if isinstance(asked, list) else []


def sweep_pages(plan: dict[str, Any] | None) -> list[str]:
    """The pages a plan reads again for a value one of its forms was sent
    (``sweep``), without repeats: none when no form of it is sent by POST
    with the test that plants one."""
    plants = any(
        is_post(form) and any(case.get("test") == "special_characters" for case in _cases(form))
        for form in _forms(plan)[:MAX_FORMS]
    )
    if not plants:
        return []
    listed = (plan or {}).get("sweep")
    pages = [p for p in listed if isinstance(p, str)] if isinstance(listed, list) else []
    return list(dict.fromkeys(pages))[:MAX_SWEEP_PAGES]


# Page loads the scan's browser makes for a form its script sends, beside
# one a test: to read it, to have it submitted once, and to put it back.
SCRIPT_LOADS_PER_FORM = 4


def script_forms_of(plan: dict[str, Any] | None) -> list[dict[str, Any]]:
    """The forms of a plan that a page's script sends."""
    return [f for f in _forms(plan)[:MAX_FORMS] if f.get("sent_by") == SCRIPT]


# …and to ask a form's page what its script says of the values a plan's
# tests would send (:func:`_ask_page`): this many loads a form at most, each
# asked about render.MAX_PROBE_CASES values.
ASK_LOADS_PER_FORM = 2


def asked_cases(form: dict[str, Any]) -> list[dict[str, Any]]:
    """The cases of a form whose meaning the page's script has a say in."""
    return [
        c for c in _cases(form) if (spec := TESTS.get(str(c.get("test", "")))) and asks_page(spec)
    ]


def _ask_loads(form: dict[str, Any]) -> int:
    from app.scanning import render

    cases = len(asked_cases(form))
    return min(ASK_LOADS_PER_FORM, -(-cases // render.MAX_PROBE_CASES))


def asks_browser(plan: dict[str, Any] | None) -> bool:
    """Whether a plan has something to ask a page's script: a test of a rule
    only the script knows. (Only then is a browser started for forms a
    browser sends by itself; the other tests it could say more about are
    sent, and judged, without it.)"""
    return bool((plan or {}).get("asks_page")) and any(
        TESTS[str(c.get("test"))].asked for f in _forms(plan)[:MAX_FORMS] for c in asked_cases(f)
    )


def browser_loads(plan: dict[str, Any] | None) -> int:
    """The most page loads the scan's browser makes for a plan's forms."""
    loads = sum(SCRIPT_LOADS_PER_FORM + len(_cases(f)) for f in script_forms_of(plan))
    if asks_browser(plan) or script_forms_of(plan):
        loads += sum(_ask_loads(f) for f in _forms(plan)[:MAX_FORMS])
    return loads


def request_bound(plan: dict[str, Any] | None) -> int:
    """The most an input-test plan sends: REQUESTS_PER_FORM requests a form,
    REQUESTS_PER_CASE a test (one more for a test of a field the page keeps
    from its visitor), three submissions more for a form that is also sent
    as another site would send it, and the pages read again at the end."""
    forms = _forms(plan)[:MAX_FORMS]
    total = REQUESTS_PER_FORM * len(forms) + len(sweep_pages(plan))
    left = MAX_CASES
    for form in forms:
        cases = _cases(form)[:left]
        left -= len(cases)
        for case in cases:
            spec = TESTS.get(str(case.get("test", "")))
            total += REQUESTS_PER_KEPT_CASE if spec and spec.kept else REQUESTS_PER_CASE
        if _form_tests(form):
            total += len(FORM_TESTS) * REQUESTS_PER_CASE
    return total


def counts(plan: dict[str, Any] | None) -> tuple[int, int]:
    """(forms, tests) of an input-test plan."""
    forms = _forms(plan)
    return len(forms), sum(len(_cases(f)) for f in forms)


def is_post(form: dict[str, Any]) -> bool:
    return str(form.get("method", "GET")).upper() != "GET"


def for_destructive(plan: dict[str, Any], destructive: bool) -> dict[str, Any]:
    """``plan`` as a scan may run it. Without the destructive authorization
    its POST forms are not run: they are kept aside (``held``) and their
    tests listed as left out, with why. With it they are run — those of the
    plan, and those an earlier plan without it had kept aside."""
    forms, held = _forms(plan), _forms(plan, "held")
    left = [
        x
        for x in plan.get("left_out") or []
        if isinstance(x, dict) and x.get("reason") != POST_NEEDS_BOTH_KEYS
    ]
    if destructive:
        return {**plan, "forms": [*forms, *held], "held": [], "left_out": left}
    aside = [*held, *(f for f in forms if is_post(f))]
    for form in aside:
        left.extend(
            {
                "key": case.get("key", ""),
                "name": case.get("name", ""),
                "test": case.get("test", ""),
                "reason": POST_NEEDS_BOTH_KEYS,
            }
            for case in _cases(form)
        )
    return {
        **plan,
        "forms": [f for f in forms if not is_post(f)],
        "held": aside,
        "left_out": left,
    }


# ── Sending a form ───────────────────────────────────────────────────────────

# What a page carries when a form on it asks its visitor to prove they are one.
_CAPTCHA = re.compile(
    r"g-recaptcha|grecaptcha|h-captcha|hcaptcha|cf-turnstile|data-sitekey|"
    r"name\s*=\s*[\"']?captcha",
    re.I,
)

ACCEPTED = "accepted"
REFUSED = "refused"
SERVER_ERROR = "server_error"
REFLECTED = "reflected"
# A test that breaks no rule of the page (quotes and brackets, an oversized
# value) and that the application took in its stride: no failure, nothing
# written back as sent. Not "accepted": there was no rule for it to keep.
HANDLED = "handled"
INCONCLUSIVE = "inconclusive"
NOT_SENT = "not_sent"


@dataclass
class _ScriptForm:
    """A form its page's script sends (app/scanning/script_forms.py): the
    scan's browser reads it and, once, has it submitted to learn the request
    its script makes — which the browser stops. Everything sent to the
    target for it is sent by the engine, through the scan's client."""

    browser: Any  # app.scanning.render.Renderer
    names: tuple[str, ...]  # the fields the plan knows the form by
    origin: str  # the target's own: the only place its request is sent
    captured: script_forms.Captured | None = None
    # The fields whose value was nowhere in what the script sent.
    unplaced: list[str] = field(default_factory=list)
    why: str = ""  # why its request could not be captured ("" = it was, or not tried)
    # Page loads the browser made for it, and the most it may make.
    loads: int = 0
    max_loads: int = 0

    def read(self, page: str, values: dict[str, str] | None = None, *, submit: bool = False):
        if self.max_loads and self.loads >= self.max_loads:
            return None
        self.loads += 1
        return self.browser.capture(page, list(self.names), values, submit=submit)


@dataclass
class _LiveForm:
    """A form as its page has it now."""

    page: str  # the page it was read from
    method: str
    action: str
    # Its controls a browser sends — named, not disabled — in page order.
    items: list[forms.Item]
    controls: dict[str, markup.Control]
    # The button it is sent with, when that one has a name.
    button: tuple[str, str] | None = None
    password: bool = False
    has_file: bool = False
    # What the page set, sent back with the form (a token in a form is often
    # bound to the cookie its page came with).
    cookies: dict[str, str] = field(default_factory=dict)
    body: str = ""  # the page itself: what an answer is held up against
    captcha: bool = False
    # Whether the form carries something of the page's own that a new reading
    # of the page would renew: a hidden field with a value, a cookie.
    renews: bool = False
    # The encoding of the page: a browser sends the form in it.
    charset: str = "utf-8"
    # Why the form cannot be sent back as its page has it ("" when it can):
    # what is not known in full is not written over.
    unsure: str = ""
    # For a form its page's script sends: how it is read and sent
    # (:class:`_ScriptForm`). None for a form a browser sends by itself.
    script: _ScriptForm | None = None
    # Pictures of the page refusing a value, by (field, value), where the
    # scan's browser took one (a project that keeps screenshots).
    shots: dict[tuple[str, str], tuple[bytes, str]] = field(default_factory=dict)

    @property
    def names(self) -> set[str]:
        return {item.control.name for item in self.items}

    def holds(self, name: str, value: str) -> bool:
        """Whether the page has ``value`` (whatever its letter case) in the
        field called ``name``."""
        return any(
            v.strip().lower() == value
            for item in self.items
            if item.control.name == name
            for v in item.values
        )


@dataclass
class _Answer:
    """What a submission was answered with, and where that led."""

    first: ScopedResponse  # the answer to the submission itself
    final: ScopedResponse  # …and to the last redirect followed (the same, when none)
    # Where its redirects led, with what is one visit's own (a number, an id)
    # folded away: "" when it was not redirected.
    led_to: str = ""

    @property
    def bodies(self) -> list[str]:
        both = [self.first.text or ""]
        if self.final is not self.first:
            both.append(self.final.text or "")
        return both


def _send(
    client: ScopedHttpClient,
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None = None,
) -> ScopedResponse | None:
    """One request, or None when it was refused or went unanswered. A halt
    and a spent request budget are not caught: they end the check."""
    try:
        return client.request(method, url, headers or None, body=body, max_body=_PAGE_BYTES)
    except (EgressDenied, RequestFailed, NonDestructiveViolation):
        return None


def _action_word(url: str) -> str | None:
    try:
        return action_word(url)
    except ValueError:
        return None


def _origin(url: str) -> tuple[str, str, int] | None:
    try:
        parts = urlsplit(url)
        return parts.scheme.lower(), (parts.hostname or "").lower(), url_port(url)
    except ValueError:
        return None


def _same_place(a: str, b: str) -> bool:
    try:
        pa, pb = urlsplit(a), urlsplit(b)
    except ValueError:
        return False
    return _origin(a) == _origin(b) and (pa.path or "/") == (pb.path or "/")


def _method_of(form: markup.Form) -> str | None:
    """How a browser sends ``form``: by POST when it says so, by GET when it
    says that, nothing or something that is no method — and not at all when
    it is a dialog's (None)."""
    if form.method == "DIALOG":
        return None
    return "POST" if form.method == "POST" else "GET"


def _target(base: str, action: str, page: str) -> str | None:
    """Where a form that names ``action`` sends to (its own page, when it
    names nothing), or None for an address that cannot be read."""
    try:
        return urljoin(base, action.strip()) if action.strip() else page
    except ValueError:
        return None


def _script_live(script: _ScriptForm, page: str) -> _LiveForm | None:
    """A form its page's script sends, as the scan's browser shows it now:
    the form written out with the values it holds, read as any form is."""
    shown = script.read(page)
    if shown is None:
        return None
    doc = markup.parse(str(shown.get("html") or ""))
    if not doc.forms:
        return None
    form = doc.forms[0]
    items = forms.items(form)
    captured = script.captured
    unsure = "its page was not read to its end" if form.cut else ""
    return _LiveForm(
        page=page,
        # Until its script has been seen to send it, where and how is not known.
        method=captured.method if captured is not None else "POST",
        action=captured.url if captured is not None else page,
        items=items,
        controls={c.name: c for c in form.controls if c.name},
        password=form.password,
        has_file=any(kind == "file" for _n, kind, _v in form.inputs),
        body=str(shown.get("html") or "")[:_TEXT_CHARS],
        renews=any(i.control.kind == "hidden" and any(i.values) for i in items),
        unsure=unsure,
        script=script,
    )


def _live_form(
    client: ScopedHttpClient,
    page: str,
    method: str,
    action: str,
    script: _ScriptForm | None = None,
) -> _LiveForm | None:
    """The form that sends to ``action`` by ``method``, as ``page`` has it
    now, or None when the page does not show it (any more). ``script``: the
    form is one its page's script sends, and is read in the scan's browser."""
    if script is not None:
        return _script_live(script, page)
    resp = _send(client, "GET", page, {})
    if resp is None or resp.status != 200 or not resp.text:
        return None
    if not markup.looks_like_html(resp.headers.get("content-type", ""), resp.text):
        return None
    doc = markup.parse(resp.text)
    base = (_target(page, doc.base_href, page) if doc.base_href else page) or page
    for form in doc.forms:
        target = _target(base, form.action, page)
        if target is None or _method_of(form) != method or not _same_place(target, action):
            continue
        items = forms.items(form)
        unsure = ""
        if form.cut or not (form.closed or doc.ended):
            # Not this form's every field was seen: sent back, it would go
            # without the rest. (Another form of a long page is not held to
            # what was cut off after it.)
            unsure = "its page was not read to its end"
        elif any("\ufffd" in v for item in items for v in item.values):
            unsure = "its page holds text that could not be read as it was written"
        cookies = forms.cookie_pairs(resp)
        return _LiveForm(
            page=page,
            method=method,
            action=target.split("#", 1)[0],
            items=items,
            controls={c.name: c for c in form.controls if c.name},
            button=form.submitter,
            password=form.password,
            has_file=any(kind == "file" for _n, kind, _v in form.inputs),
            cookies=cookies,
            body=resp.text[:_TEXT_CHARS],
            captcha=method == "POST" and _CAPTCHA.search(resp.text) is not None,
            renews=bool(cookies)
            or any(i.control.kind == "hidden" and any(i.values) for i in items),
            charset=forms.page_charset(resp),
            unsure=unsure,
        )
    return None


def _holds_values(live: _LiveForm) -> bool:
    """Whether the form shows something that is kept — a profile, settings, a
    record being edited: its page wrote a value into a field a visitor types
    into, or the form says it replaces something (the ``_method`` field a
    framework sends a PUT or a PATCH by). Sent back with what its page shows,
    such a form changes nothing; sent with made-up values in the fields its
    page leaves empty, it would."""
    for item in live.items:
        c = item.control
        if c.kind == "hidden":
            if c.name == "_method" and "".join(item.values).lower() in ("put", "patch"):
                return True
        elif (
            c.kind not in forms.CHOICES
            and c.kind != "password"
            and c.tag != "select"
            and not c.concealed
            and not c.readonly
            and any(item.values)
        ):
            return True
    return False


# What a field is called that holds a secret its page does not show again: an
# API key, a token, a passphrase. Where no password is the engine's to send,
# neither is one of these — typed over, what was there is gone for good.
_SECRET = re.compile(
    r"passw|passphrase|secret|token|api[_-]?key|private[_-]?key|credential|"
    r"(?<![a-z])(?:pin|otp)(?![a-z])",
    re.I,
)


def _a_secret(control: Field) -> bool:
    return control.kind == "password" or _SECRET.search(f"{control.name} {control.id}") is not None


def _same_values(
    first: _LiveForm,
    now: _LiveForm,
    conceal: frozenset[str],
    also: frozenset[str] = frozenset(),
) -> bool | None:
    """Whether the form's page shows, in the fields that are its visitor's,
    what it showed when it was first read — None when the two readings cannot
    be matched (the form has other controls now). ``also`` names the fields
    the page keeps from its visitor that a test changed all the same: those
    are compared as well, a disabled one by what its control holds."""
    began = _as_first_read(first, now)
    if began is None:
        return None
    if not all(
        (was.on, was.values) == (item.on, item.values)
        for was, item in zip(began, now.items, strict=True)
        if not forms.pages_own(item.control, conceal) or item.control.name in also
    ):
        return False
    for name in also - first.names:
        was, held = first.controls.get(name), now.controls.get(name)
        if was is not None and (held is None or held.value != was.value):
            return False
    return True


def _as_first_read(first: _LiveForm | None, live: _LiveForm) -> list[forms.Item] | None:
    """The controls of a form as its page had them when it was first read —
    where a later reading still shows the same controls, one for one."""
    if first is None:
        return None

    def shape(form: _LiveForm) -> list[tuple[str, str]]:
        return [(i.control.name, i.control.kind) for i in form.items]

    return first.items if first is live or shape(first) == shape(live) else None


def _filled(
    live: _LiveForm,
    samples: dict[str, str],
    conceal: frozenset[str] = frozenset(),
    *,
    no_password: bool = False,
    spare: bool = False,
    first: _LiveForm | None = None,
    restore: frozenset[str] = frozenset(),
) -> tuple[list[tuple[str, str]], list[str], list[str]]:
    """(the fields to send, as a browser would send the form with every field
    valid; the fields no valid value could be made for; the fields left empty
    that a value could have been made for).

    What the page has in a field stays: the value it wrote, the box it
    ticked, the option it chose. A field with nothing in it gets the plan's
    sample (for a field with a pattern, when it keeps the rules) or a value
    made for it — unless ``spare`` says to leave alone what the page does not
    require: the form then goes back as its page shows it. All password
    fields get the same value (a confirmation must match) — and none at all
    under ``no_password``: where the scan signs in to its target, or the form
    shows something kept, a password sent would replace one that is in use
    (:func:`_no_password`) — as would a value in a field named for a secret
    its page does not show again. A box is ticked only where the page requires it,
    or — when every field is being filled in — where it is the consent to
    the page's terms. A field that is not the visitor's to
    fill in — one the page keeps from them, a hidden or a read-only one — is
    left as the page has it *now* (a token is renewed with every reading);
    the visitor's own are taken from ``first``, the form as it was first
    read, so that what an earlier test left on the page is not sent again as
    if the page had always shown it. So are the fields named in ``restore``:
    ones the page keeps from its visitor that a test changed — sent as the
    page has them now, the changed value would be sent again."""
    password = f"Rs-{secrets.token_urlsafe(9)}9!"
    began = _as_first_read(first, live)
    states: list[tuple[forms.Item, list[str], bool, bool]] = []
    for at, item in enumerate(live.items):
        own = forms.pages_own(item.control, conceal)
        as_now = own and item.control.name not in restore
        was = item if as_now or began is None else began[at]
        states.append((item, list(was.values), was.on, own))
    # Of a group of radio buttons with none chosen, the first — where the page
    # requires a choice, or every field is being filled in.
    groups: dict[str, list[int]] = {}
    for at, (item, _values, _on, own) in enumerate(states):
        if item.control.kind == "radio" and not own:
            groups.setdefault(item.control.name, []).append(at)
    chosen = {
        members[0]
        for members in groups.values()
        if not any(states[at][2] for at in members)
        and (not spare or any(states[at][0].control.required for at in members))
    }
    out: list[tuple[str, str]] = []
    unsure: list[str] = []
    spared: list[str] = []
    for at, (item, values, on, own) in enumerate(states):
        c = item.control
        if own:
            pass
        elif c.kind == "checkbox":
            on = on or c.required or (not spare and forms.consent(c))
        elif c.kind == "radio":
            on = on or at in chosen
        elif c.kind == "password":
            if not no_password:
                values, on = [_fit(password, c)], True
        elif no_password and _a_secret(c):
            pass  # as the page has it: see _SECRET
        elif not on or not any(values):
            if spare and not c.required:
                spared.append(c.name)
            else:
                value = valid_value(c, samples.get(c.name))
                if not satisfies(c, value):
                    unsure.append(c.name)
                values, on = [value], on or bool(value)
        if on:
            out.extend((c.name, v) for v in values)
    if live.button is not None:
        out.append(live.button)
    return out, unsure, spared


def filled_as_a_visitor(form: markup.Form, page: str, action: str) -> list[tuple[str, str]]:
    """The fields a browser sends for ``form`` when a visitor fills it in and
    changes nothing else: what its page wrote stays, and a field the page
    leaves empty holds a value of the kind it asks for (:func:`valid_value`)
    — the filling of a form's valid submission, for whoever sends a form once
    to see where it leads (app/scanning/discovery_forms.py). No password is
    made up: a form that asks for one is not this function's to fill."""
    live = _LiveForm(
        page=page,
        method=_method_of(form) or "GET",
        action=action,
        items=forms.items(form),
        controls={c.name: c for c in form.controls if c.name},
        button=form.submitter,
        password=form.password,
    )
    fields, _unsure, _spared = _filled(live, {}, no_password=True)
    return fields


def _broken(
    fields: list[tuple[str, str]],
    name: str,
    value: str,
    alike: frozenset[str] = frozenset(),
) -> list[tuple[str, str]]:
    """``fields`` with ``value`` in the field under test — and in the fields
    called ``alike`` (every password field, when one is under test: a
    confirmation must match) — added, where the form would go without it."""
    out = [(n, value if n == name or n in alike else v) for n, v in fields]
    if not any(n == name for n, _v in out):
        out.append((name, value))
    return out


def _shaped(
    test: str,
    fields: list[tuple[str, str]],
    name: str,
    value: str,
    alike: frozenset[str] = frozenset(),
) -> list[tuple[str, str]]:
    """``fields`` as test ``test`` sends them. Most put ``value`` in the
    field under test (:func:`_broken`); two change how the field itself is
    written: sent twice — as the page has it, then with ``value`` — and sent
    as a list, under ``name[]``."""
    if test == "duplicate_parameter":
        out: list[tuple[str, str]] = []
        doubled = False
        for n, v in fields:
            out.append((n, v))
            if n == name and not doubled:
                out.append((n, value))
                doubled = True
        return out if doubled else [*out, (name, value), (name, value)]
    if test == "array_parameter":
        listed = [(f"{n}[]" if n == name else n, v or value if n == name else v) for n, v in fields]
        return listed if any(n == name for n, _v in fields) else [*listed, (f"{name}[]", value)]
    return _broken(fields, name, value, alike)


# The site a forged request is made to come from: a name nobody can register.
FOREIGN_SITE = "https://another-site.invalid"


def _encoded(live: _LiveForm, fields: list[tuple[str, str]]) -> str:
    """The fields as a browser writes them: in the encoding of the form's
    page, a character that encoding lacks as a numeric reference."""
    return forms.encoded(fields, live.charset)


def _submit(
    client: ScopedHttpClient,
    live: _LiveForm,
    fields: list[tuple[str, str]],
    *,
    foreign: bool = False,
) -> _Answer | None:
    """Send the form as a browser would, and follow where it redirects — on
    its own site, MAX_FOLLOW steps at most, with the cookies set on the way
    (a message for the next page is often carried in one). ``foreign``: as a
    browser would send it from a page of another site — the same cookies,
    and that site as where the request comes from."""
    jar = dict(live.cookies)
    if live.script is not None:
        first = _script_send(client, live, fields, foreign)
    elif live.method == "GET":
        parts = urlsplit(live.action)
        query = _encoded(live, fields)
        url = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", query, ""))
        first = _send(client, "GET", url, forms.browser_headers(live.page, jar, post=False))
    else:
        headers = forms.browser_headers(live.page, jar, post=True)
        if foreign:
            headers.update({"Origin": FOREIGN_SITE, "Referer": FOREIGN_SITE + "/"})
        first = _send(client, "POST", live.action, headers, _encoded(live, fields).encode())
    if first is None:
        return None
    resp, led_to = first, ""
    for _hop in range(MAX_FOLLOW):
        location = resp.headers.get("location", "").strip()
        if not 300 <= resp.status < 400 or not location:
            break
        try:
            target = urljoin(resp.url, location).split("#", 1)[0]
            where = urlsplit(target)
        except ValueError:
            break
        if where.scheme.lower() not in ("http", "https") or _origin(target) != _origin(live.action):
            # Named, and not gone to: another site is not this scan's.
            led_to = f"{where.scheme}://{where.netloc}{path_template(where.path or '/')}"
            break
        led_to = path_template(where.path or "/")
        jar.update(forms.cookie_pairs(resp))
        nxt = _send(client, "GET", target, forms.browser_headers(live.page, jar, post=False))
        if nxt is None:
            break
        resp = nxt
    return _Answer(first=first, final=resp, led_to=led_to)


# What a capture says of a form no script sends after all: submitted, the
# browser itself set off for the form's address, by GET.
SENT_BY_BROWSER = "the browser sends it itself, by GET"


def _script_send(
    client: ScopedHttpClient,
    live: _LiveForm,
    fields: list[tuple[str, str]],
    foreign: bool = False,
) -> ScopedResponse | None:
    """Send a form its page's script sends: the request that script makes,
    with ``fields`` in it. The first time, the scan's browser is asked what
    that request is — it types the values in, submits the form, and stops
    the request there — and where each field went is found by its value."""
    script = live.script
    if script is None:
        return None
    if script.captured is None:
        if script.why:
            return None  # asked once: a second try would say the same
        typed = {name: value for name, value in fields if name in live.controls}
        got = script.read(live.page, typed, submit=True)
        if got is None:
            script.why = "its page, or the form on it, did not come up in the scan's browser"
            return None
        if got.get("request") is None and isinstance(got.get("navigated"), str):
            script.why = SENT_BY_BROWSER
            return None
        captured, why = script_forms.read(got.get("request"), script.origin)
        if captured is None:
            script.why = why
            return None
        held = got.get("typed")
        script.unplaced = script_forms.place(
            captured, {str(k): str(v) for k, v in held.items()} if isinstance(held, dict) else {}
        )
        script.captured = captured
        live.method, live.action = captured.method, captured.url
    captured = script.captured
    headers = forms.browser_headers(live.page, {}, post=True)
    headers.update({k.title(): v for k, v in captured.headers.items()})
    headers["Content-Type"] = captured.content_type
    if foreign:
        headers.update({"Origin": FOREIGN_SITE, "Referer": FOREIGN_SITE + "/"})
    return _send(
        client, captured.method, captured.url, headers, script_forms.body(captured, fields)
    )


# ── Reading an answer ────────────────────────────────────────────────────────

# Words an application uses to refuse a value: English, Indonesian, and the
# commonest of Spanish, Portuguese, French and German. Looked for only in
# what an answer says that the answer to the valid submission does not.
_REFUSAL = re.compile(
    r"\b(?:"
    r"invalid|required|must|not valid|too long|too short|at least|at most|exceeds?|"
    r"incorrect|please (?:enter|provide|select|choose|use|fill|check)|not allowed|"
    r"not a valid|out of range|maximum|minimum|wrong|errors?|failed|cannot be|can't be|"
    r"can not be|is not|isn't|should be|has to be|only|unable to|rejected|denied|"
    # Indonesian
    r"wajib|harus|tidak valid|tidak sah|tidak boleh|tidak sesuai|tidak diizinkan|"
    r"tidak dapat|tidak bisa|gagal|salah|kesalahan|minimal|maksimal|terlalu (?:panjang|pendek)|"
    r"(?:harap|mohon|silakan|silahkan) (?:isi|masukkan|pilih|periksa)|belum diisi|kosong|"
    r"ditolak|hanya|melebihi|kurang dari|lebih dari|"
    # Spanish, Portuguese
    r"obligatori[oa]|requerid[oa]|inv[aá]lid[oa]|no v[aá]lid[oa]|debe|incorrect[oa]|"
    r"obrigat[oó]ri[oa]|deve|erro|n[aã]o (?:é|e) v[aá]lid[oa]|"
    # French
    r"obligatoire|invalide|doit|erreur|non valide|requis(?:e)?|"
    # German
    r"erforderlich|ung[uü]ltig|muss|fehler|pflichtfeld|nicht (?:g[uü]ltig|erlaubt)"
    r")\b",
    re.I,
)
_SCRIPT_OR_STYLE = re.compile(r"<(script|style)\b.*?</\1\s*>", re.I | re.S)
_TAG_OR_BREAK = re.compile(r"<[^>]*>|\n")
_JSON_BREAK = re.compile(r"[,{}\[\]\n]")
# How a page marks a field it refused, whatever language it speaks: the
# attributes made for it, and the class names the common frameworks give.
_MARK = re.compile(
    r"aria-invalid\s*=\s*[\"']?true|role\s*=\s*[\"']?alert|"
    r"class\s*=\s*[\"'][^\"']{0,300}?\b(?:is-invalid|has-error|has-danger|field-error|"
    r"form-error|error-message|errorlist|field_with_errors|alert-danger|alert-error|"
    r"text-danger|validation-error|input-validation-error|field-validation-error|"
    r"parsley-error|is-danger|errors?)\b",
    re.I,
)
# What stands where a value that was sent came back: two answers that differ
# only in what each was sent say the same.
_SENT = "⁣"


def _pieces(body: str, sent: Iterable[str] = ()) -> Counter[str]:
    """What a body says, piece by piece (the text between its tags; the
    members of a JSON answer), with the values that were sent taken out."""
    text = _SCRIPT_OR_STYLE.sub(" ", body[:_TEXT_CHARS])
    for value in sorted({v for v in sent if len(v) >= 3}, key=len, reverse=True)[:60]:
        for written in {value, html.escape(value), quote_plus(value), quote(value)}:
            text = text.replace(written, _SENT)
    stripped = text.lstrip()
    split = _JSON_BREAK if stripped.startswith(("{", "[")) else _TAG_OR_BREAK
    parts = (" ".join(html.unescape(p).split()) for p in split.split(text))
    return Counter(p for p in parts if p)


def _refusal_words(pieces: Counter[str]) -> list[str]:
    """The words of refusal in ``pieces``, as written, without repeats."""
    words: dict[str, None] = {}
    for piece in pieces:
        for m in _REFUSAL.finditer(piece):
            words.setdefault(m.group(0).lower())
    return list(words)[:4]


def _marks(body: str) -> int:
    return len(_MARK.findall(body[:_TEXT_CHARS]))


# The members of a JSON answer that say whether what was sent was taken.
_JSON_VERDICTS = frozenset({"success", "ok", "valid", "accepted"})
_JSON_ERRORS = frozenset(
    {"error", "errors", "validation_errors", "validationerrors", "field_errors", "fielderrors"}
)
_JSON_BAD_STATUS = frozenset({"error", "fail", "failed", "failure", "invalid", "rejected"})


def _json_refusal(body: str) -> str:
    """What in a JSON answer says the request was refused ("" when nothing
    does, or the answer is not JSON)."""
    text = body.lstrip()
    if not text.startswith("{") or len(text) > _TEXT_CHARS:
        return ""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return ""
    if not isinstance(data, dict):
        return ""
    for key, value in data.items():
        name = str(key).lower()
        if name in _JSON_VERDICTS and value is False:
            return f'"{key}": false'
        if name in _JSON_ERRORS and value:
            return f'"{key}" is set'
        if name == "status" and isinstance(value, str) and value.lower() in _JSON_BAD_STATUS:
            return f'"{key}": "{value[:20]}"'
    return ""


def _is_markup(resp: ScopedResponse) -> bool:
    """Whether a browser would render this answer as a document: a value
    echoed inside JSON or plain text is not markup or script there."""
    ctype = resp.headers.get("content-type", "").lower()
    return not ctype or any(t in ctype for t in ("html", "xml", "svg"))


def _shows_form(resp: ScopedResponse, live: _LiveForm) -> bool:
    """Whether the answer shows the form again: the way an application says
    "not like this" in any language."""
    body = resp.text or ""
    if not _is_markup(resp) or "<form" not in body.lower():
        return False
    doc = markup.parse(body)
    base = (_target(resp.url, doc.base_href, resp.url) if doc.base_href else resp.url) or resp.url
    for form in doc.forms:
        target = _target(base, form.action, resp.url)
        if (
            target is not None
            and _method_of(form) == live.method
            and _same_place(target, live.action)
        ):
            return True
    return False


@dataclass
class _Reading:
    """What an answer shows, read once."""

    status: int  # of the answer to the submission itself
    final_status: int  # …and of where it led
    led_to: str
    json_refusal: str
    shows_form: bool
    pieces: Counter[str]
    marks: int
    bodies: list[str]

    @property
    def failed(self) -> bool:
        return self.status >= 500 or self.final_status >= 500


def _read(answer: _Answer, live: _LiveForm, sent: Iterable[str]) -> _Reading:
    final = answer.final
    return _Reading(
        status=answer.first.status,
        final_status=final.status,
        led_to=answer.led_to,
        json_refusal=_json_refusal(final.text or ""),
        shows_form=_shows_form(final, live),
        pieces=_pieces(final.text or "", sent),
        marks=_marks(final.text or ""),
        bodies=answer.bodies,
    )


def baseline_refused(valid: _Reading, live: _LiveForm) -> str:
    """Why the valid submission does not stand as "what a taken value looks
    like" ("" when it does): the tests of a form that refuses a visitor's own
    values would prove nothing."""
    if valid.status >= 400:
        return f"it was answered {valid.status}"
    if valid.final_status >= 400:
        return f"it led to a page answered {valid.final_status}"
    if valid.json_refusal:
        return f"its answer says {valid.json_refusal}"
    if valid.shows_form:
        words = _refusal_words(valid.pieces - _pieces(live.body))
        if words:
            return "the form came back with words of refusal (" + ", ".join(words) + ")"
        if valid.marks > _marks(live.body):
            return "the form came back with a field marked invalid"
    return ""


UNREAD = (
    "the form is sent to its own page, and the answer to the valid submission is that page "
    "as it was before anything was sent: nothing shows the server reads this form — it is, "
    "as often as not, one its page's script handles (a crawl that renders tells) — so the "
    "answer to a broken value would prove nothing"
)


def unread(valid: _Reading, live: _LiveForm) -> str:
    """Why the valid submission's answer says nothing about what the server
    takes ("" when it does): a form sent by GET to its own page, answered
    with that page exactly as it stood before anything was sent.

    A form that names no address is sent, by a browser, to the page it is
    on. Where a script handles it instead, the server never reads those
    fields: every such request is answered with the page, a broken value
    like a valid one, and "answered alike" would be read as "accepted". A
    search or a filter that the server does read answers with something of
    its own — what was found, what was looked for."""
    if live.method != "GET" or live.script is not None or valid.led_to:
        return ""
    if not valid.shows_form or not _same_place(live.action, live.page):
        return ""
    return UNREAD if valid.pieces == _pieces(live.body) else ""


def judge(valid: _Reading, probe: _Reading) -> tuple[str, str]:
    """(refused or accepted, why): how the answer to a broken value stands
    against the answer to the valid submission — which is taken to have been
    accepted (:func:`baseline_refused` is asked first). Every sign of refusal
    is looked for before "accepted" is said."""
    if probe.status >= 400:
        return REFUSED, f"answered {probe.status}"
    if probe.final_status >= 400:
        return REFUSED, f"led to a page answered {probe.final_status}"
    if probe.status // 100 != valid.status // 100:
        return REFUSED, f"answered {probe.status} where the valid submission had {valid.status}"
    if probe.led_to != valid.led_to:
        return REFUSED, (
            f"led to {probe.led_to or 'no other page'} where the valid submission led to "
            f"{valid.led_to or 'no other page'}"
        )
    if probe.json_refusal:
        return REFUSED, f"the answer says {probe.json_refusal}"
    if probe.shows_form and not valid.shows_form:
        return REFUSED, "the form is shown again, which the valid submission's answer does not"
    words = _refusal_words(probe.pieces - valid.pieces)
    if words:
        return REFUSED, "the answer has words of refusal the valid one did not: " + ", ".join(words)
    if probe.marks > valid.marks:
        return REFUSED, "the answer marks a field invalid, which the valid one did not"
    where = f" and led to {probe.led_to}" if probe.led_to else ""
    return ACCEPTED, f"answered {probe.status}{where}, as the valid submission was, unrefused"


def moved_on(valid: _Reading, live: _LiveForm) -> bool:
    """Whether the valid submission's answer shows the form was processed —
    it led somewhere, or (a POST) answered with something other than the form
    again. Without that, "answered alike" is weaker: a page that answers
    every request alike says nothing about what it took."""
    return bool(valid.led_to) or (live.method == "POST" and not valid.shows_form)


# ── Running a plan ───────────────────────────────────────────────────────────

# Failures, worst first: what the answer to a test shows beyond a refusal.
DATABASE = "database"
TRACE = "trace"
STATUS = "status"
_FAILURE_ORDER = {DATABASE: 0, TRACE: 1, STATUS: 2}


@dataclass
class _Outcome:
    case: dict[str, Any]
    outcome: str
    why: str
    value_shown: str = ""
    status: int | None = None
    # A failure's kind (DATABASE, TRACE, STATUS) and what shows it.
    failure: str = ""
    detail: str = ""
    # Where the marked value came back, when it did.
    hit: reflection.Reflection | None = None
    led: bool = False  # …on the page the submission led to, not in its own answer
    # Accepted with the valid submission seen to have been processed — or,
    # for a field the page keeps from its visitor, with the changed value
    # seen on the form's page afterwards.
    strong: bool = False
    # What the page said in refusing the value, where the scan's browser saw
    # its script refuse it ("" when it refused and said nothing). None: it
    # was not seen to — not asked, not refused, or no browser to ask.
    said: str | None = None


@dataclass
class _Planted:
    """A marked value a form sent by POST took without writing it back in
    its own answer: it may be written somewhere else (:func:`_sweep`)."""

    marker: str
    live: _LiveForm
    form: dict[str, Any]
    name: str
    outcome: _Outcome
    found: bool = False


def _shown(value: str) -> str:
    """A value as the evidence shows it: a long one by its length, a NUL
    byte spelled out (no database keeps one)."""
    value = value.replace("\x00", "\\0")
    if len(value) > 60:
        return f"{value[:20]}… ({len(value):,} characters)"
    return value if value else "(empty)"


def check_input_validation(
    client: ScopedHttpClient,
    base_url: str,
    plan: dict[str, Any] | None,
    error_signatures: tuple[str, ...] = (),
    results: list[dict[str, Any]] | None = None,
    asked: dict[str, list[str]] | None = None,
    gaps: list[str] | None = None,
    put_back: list[str] | None = None,
    browser: Any = None,
    callback: Callback | None = None,
    led: list[dict[str, str]] | None = None,
) -> Iterator[RawFinding]:
    """Run an approved input-test plan. ``browser`` is the scan's browser
    (app/scanning/render.py), for the forms of the plan a page's script
    sends; without one those are not tested, and say so. ``callback`` is the
    run's callback listener, where one is listening: a field that asks for
    an address is given one of its, in the form's valid submission, and
    whoever called this reports what the listener heard. ``results`` receives each test's
    outcome (the scan's coverage shows them); ``asked``, per field ("path
    name"), the tests that were sent and judged — what a later scan's "no
    longer observed" rests on; ``gaps``, what could not be looked at, or put
    back, for a reason of the engine's own; ``put_back``, the forms whose
    page's own values were sent again once their tests were done; ``led``,
    the pages the forms' valid submissions led to (:data:`MAX_LED_PAGES`):
    what a crawl could not reach, because it never sends a form by POST."""
    results = results if results is not None else []
    asked = asked if asked is not None else {}
    gaps = gaps if gaps is not None else []
    put_back = put_back if put_back is not None else []
    cases_left = MAX_CASES
    planted: list[_Planted] = []
    try:
        for form in _forms(plan)[:MAX_FORMS]:
            cases = _cases(form)[:cases_left]
            cases_left -= len(cases)
            if not cases and not _form_tests(form):
                continue
            recorded = len(results)
            try:
                yield from _test_form(
                    client,
                    base_url,
                    form,
                    cases,
                    error_signatures,
                    results,
                    asked,
                    gaps,
                    put_back,
                    planted,
                    browser,
                    callback,
                    led,
                )
            except (ScanHalted, RequestBudgetExhausted):
                raise
            except Exception as e:  # one form the engine trips over must not cost the rest
                log.exception("input tests of %s failed", str(form.get("action", ""))[:200])
                gaps.append(f"a form could not be tested ({type(e).__name__})")
                for case in cases[len(results) - recorded :]:
                    _record(results, form, _Outcome(case, NOT_SENT, "the engine could not test it"))
            if cases_left <= 0:
                break
        yield from _sweep(client, base_url, plan, planted, results)
    except (ScanHalted, RequestBudgetExhausted):
        if any(not p.found for p in planted):
            gaps.append(
                "input tests: the run was cut short before the pages were read again for the "
                "values its forms were sent — whether one is written back elsewhere was not seen"
            )
        raise


# Pages one run keeps of those its forms' valid submissions led to.
MAX_LED_PAGES = 10


def _note_led(led: list[dict[str, str]], live: _LiveForm, answer: _Answer) -> None:
    """Keep the page a form's valid submission led to, where it is a page of
    the target's own: its address and its text, for whoever reads the run's
    pages (the runner adds its forms to the scan's inventory, and names it in
    the check's coverage). A crawl never sends a form by POST; this is the
    one submission of it the run makes anyway, and no request is added."""
    if live.method == "GET" or len(led) >= MAX_LED_PAGES:
        return
    final = answer.final
    if final.status != 200 or not final.text:
        return
    if not markup.looks_like_html(final.headers.get("content-type", ""), final.text):
        return
    url = (final.url or "").split("#", 1)[0]
    if _origin(url) != _origin(live.action) or any(p["url"] == url for p in led):
        return
    led.append({"url": url, "form": live.action, "html": final.text[:_TEXT_CHARS]})


def _hit(body: str, marker: str) -> reflection.Reflection | None:
    """Where a marked value stands in ``body`` with the characters that end
    its context left as they were sent — None when it is not there, or is
    there encoded for its place."""
    if marker not in body.lower():
        return None
    return reflection.worst(reflection.find(body, marker))


def _stored(
    results: list[dict[str, Any]], p: _Planted, hit: reflection.Reflection, where: str
) -> RawFinding:
    """The finding for a marked value found again on another page (or on the
    form's own, once it kept it), and the test's line in the scan's results
    turned from "no effect" into what was seen."""
    p.found = True
    why = f"the value was kept, and came back on {where} {hit.describe()}"
    seen = _Outcome(p.outcome.case, REFLECTED, why, p.outcome.value_shown, p.outcome.status)
    seen.hit, seen.led = hit, True
    for row in reversed(results):
        if (
            row.get("test") == "special_characters"
            and row.get("name") == p.name
            and row.get("key") == str(p.outcome.case.get("key", ""))[:64]
            and row.get("outcome") == HANDLED
        ):
            row["outcome"], row["why"] = REFLECTED, why[:400]
            break
    path = urlsplit(p.live.action).path or "/"
    unsure = hit.context in ("comment", "text-element") or (
        hit.context == "tag" and bool(hit.attr) and not hit.raw
    )
    return RawFinding(
        title=f"Stored value of '{p.name}' is written back unescaped",
        description=(
            f"Sent with the form at {path}, the value of '{p.name}' was kept by the "
            f"application and is written back on {where} {hit.describe().split(';')[0]}, with "
            "characters that end that context left as they were sent. A value crafted for "
            "that place would be parsed as markup or script in the browser of whoever opens "
            "the page: stored cross-site scripting. What was sent is a harmless marker, not a "
            "script — a human must confirm what a script there can do, and who is shown the "
            "page."
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM if unsure else Confidence.HIGH,
        cwe="CWE-79",
        owasp_category="A03:2021",
        cvss_vector=_CVSS_XSS,
        endpoint=path,
        param=p.name,
        evidence=_evidence(p.live, p.name, [seen]),
        remediation=(
            "Encode every stored value for the place it is written into (HTML text, an "
            "attribute, a script) when the page is built — not when it is saved — and set a "
            "Content-Security-Policy that allows no inline script."
        ),
        check="input_validation.stored_unescaped",
    )


def _sweep(
    client: ScopedHttpClient,
    base_url: str,
    plan: dict[str, Any] | None,
    planted: list[_Planted],
    results: list[dict[str, Any]],
) -> Iterator[RawFinding]:
    """Read the plan's pages again for the marked values its forms were sent
    and took without writing them back in their own answer: a value a form
    keeps is shown on another page as often as on its own — a comment on the
    page of comments, a name in a list of users. Each page once, whatever
    the number of values; nothing is sent but the read."""
    waiting = [p for p in planted if not p.found]
    if not waiting:
        return
    for page in sweep_pages(plan):
        if _origin(page) != _origin(base_url):
            continue
        resp = _send(client, "GET", page, {})
        if resp is None or resp.status != 200 or not resp.text or not _is_markup(resp):
            continue
        body = resp.text[:_TEXT_CHARS]
        where = urlsplit(page).path or "/"
        for p in waiting:
            if p.found:
                continue
            hit = _hit(body, p.marker)
            if hit is not None:
                yield _stored(results, p, hit, where)
        if all(p.found for p in waiting):
            return


def _record(results: list[dict[str, Any]], form: dict, o: _Outcome) -> None:
    results.append(
        {
            "key": str(o.case.get("key", ""))[:64],
            "name": str(o.case.get("name", ""))[:100],
            "test": str(o.case.get("test", ""))[:40],
            "method": str(form.get("method", ""))[:8],
            "action": (urlsplit(str(form.get("action", ""))).path or "/")[:300],
            "value": o.value_shown,
            "outcome": o.outcome,
            "why": o.why[:400],
            **({"status": o.status} if o.status is not None else {}),
            **({"page_says": o.said[:200]} if o.said is not None else {}),
        }
    )


def _failure(probe: _Reading, valid: _Reading, signatures: tuple[str, ...]) -> tuple[str, str]:
    """(kind, what shows it) when the answer to a test shows the application
    failing in a way its answer to the valid submission does not: a
    database's syntax error, an error message of the framework's, a 5xx."""
    usual = valid.bodies
    for body in probe.bodies:
        found = reflection.database_error(body)
        if found is not None and not any(reflection.database_error(b) for b in usual):
            return DATABASE, f"a syntax error from {found[0]}: {found[1]}"
    for body in probe.bodies:
        for sig in signatures:
            at = body.find(sig)
            if at != -1 and not any(sig in b for b in usual):
                return TRACE, f"{sig!r}: {' '.join(body[max(0, at - 40) : at + 160].split())}"
    if probe.failed and not valid.failed:
        return STATUS, f"HTTP {max(probe.status, probe.final_status)}"
    return "", ""


def _mapping(value: Any) -> dict[Any, Any]:
    return value if isinstance(value, dict) else {}


def _signed_in(client: ScopedHttpClient) -> bool:
    """Whether the scan signs in to its target. What a form does, it then
    does to the account the scan itself uses."""
    spec = getattr(getattr(client, "auth", None), "spec", None)
    return bool(getattr(spec, "active", False))


def _own_name(client: ScopedHttpClient) -> str:
    """The name the scan signs in with, lower-cased — "" when it signs in
    with none (a token, a cookie)."""
    spec = getattr(getattr(client, "auth", None), "spec", None)
    fields = getattr(spec, "login_fields", None) or {}
    return str(fields.get(getattr(spec, "username_field", "") or "", "")).strip().lower()


def _put_back(
    client: ScopedHttpClient,
    live: _LiveForm,
    samples: dict[str, str],
    conceal: frozenset[str],
    changed_kept: frozenset[str] = frozenset(),
    seen: Callable[[str], None] | None = None,
) -> str | None:
    """Leave a form as its page first showed it. Its page is read again: where
    it shows what it showed before the tests, there is nothing to put back
    (None) — the form makes something new each time, or took none of what it
    was sent. Where it shows something else, what it first had is sent once
    more, and the page read again to see it there ("") — or not (why).

    ``changed_kept`` names the fields the page keeps from its visitor that a
    test changed: they are held to what the page first had like a visitor's
    own, and one the page disables is sent along for once, with that.
    ``seen`` is handed the page as it stands before anything is put back:
    what the tests left on it is read there, or nowhere."""
    now = _live_form(client, live.page, live.method, live.action, live.script)
    if now is not None and seen is not None:
        seen(now.body)
    same = None if now is None or now.unsure else _same_values(live, now, conceal, changed_kept)
    if now is None or same is None:
        return "its page no longer shows the form as it was"
    if same:
        return None
    fields, _unsure, _spared = _filled(
        now, samples, conceal, no_password=True, spare=True, first=live, restore=changed_kept
    )
    for name in sorted(changed_kept - now.names):
        was = live.controls.get(name)
        if was is not None:
            fields.append((name, was.value))
    if now.script is not None:
        resp = _script_send(client, now, fields)
    else:
        headers = forms.browser_headers(now.page, now.cookies, post=True)
        resp = _send(client, "POST", now.action, headers, _encoded(now, fields).encode())
    if resp is None:
        return "the request was refused by the scan's policy or went unanswered"
    after = _live_form(client, live.page, live.method, live.action, live.script)
    if after is not None and not after.unsure and _same_values(live, after, conceal, changed_kept):
        return ""
    return f"it was answered {resp.status}, and its page does not show what it first did"


_NOT_PUT_BACK = (
    "input tests: the tests of the form at {path} were cut short — what they sent was not put back"
)


def _restore(
    client: ScopedHttpClient,
    live: _LiveForm,
    samples: dict[str, str],
    conceal: frozenset[str],
    path: str,
    gaps: list[str],
    put_back: list[str],
    changed_kept: frozenset[str] = frozenset(),
    seen: Callable[[str], None] | None = None,
) -> None:
    """Put back what the tests of a form changed (:func:`_put_back`), and say
    how that went: among the forms put back, or among the run's gaps — or
    nothing, where there was nothing to put back. A halt is not caught — but
    it is said what it left undone."""
    why: str | None
    try:
        why = _put_back(client, live, samples, conceal, changed_kept, seen)
    except (ScanHalted, RequestBudgetExhausted):
        gaps.append(_NOT_PUT_BACK.format(path=path))
        raise
    except Exception as e:  # not being able to put back must not cost the findings
        log.exception("putting back the values of %s failed", path[:200])
        why = f"the engine could not send them ({type(e).__name__})"
    if why:
        gaps.append(
            f"input tests: the form at {path} did not take back the values its page first "
            f"had ({why}) — what its tests sent may still be kept there"
        )
    elif why is not None:
        put_back.append(path)


def _ask_page(
    browser: Any,
    live: _LiveForm,
    page: str,
    valid_fields: list[tuple[str, str]],
    cases: list[dict[str, Any]],
) -> dict[tuple[str, str], str] | None:
    """What the page's script says of the values a form's tests would send:
    for each (field, value) it was seen to refuse, what it said. None when
    there is no browser, or the page could not be asked.

    Asked for the tests the script has a say in (:func:`asks_page`) — the
    values exactly as they will be sent. The browser fills the form with the
    values of the valid submission, types one test value at a time, and has
    the form submitted with nothing allowed out (app/scanning/render.py,
    ``probe``): it sends nothing, and neither does this."""
    if browser is None or not getattr(browser, "alive", False):
        return None
    if not hasattr(browser, "probe"):
        return None
    from app.scanning import render

    wanted: list[tuple[str, str]] = []
    for case in cases:
        name, test = str(case.get("name", "")), str(case.get("test", ""))
        spec = TESTS.get(test)
        control = live.controls.get(name)
        if spec is None or control is None or not asks_page(spec) or name not in live.names:
            continue
        value = case_value(test, _entry_of(control, live))
        if value is None or value in (MARKED, CHANGED) or (name, value) in wanted:
            continue
        wanted.append((name, value))
    if not wanted:
        return {}
    given: dict[str, str] = {}
    for name, value in valid_fields:
        given.setdefault(name, value)
    said: dict[tuple[str, str], str] = {}
    answered = False
    for load in range(ASK_LOADS_PER_FORM):
        batch = wanted[load * render.MAX_PROBE_CASES : (load + 1) * render.MAX_PROBE_CASES]
        if not batch:
            break
        got = browser.probe(page, sorted(live.names), given, batch)
        if got is None:
            break
        answered = True
        said.update(got)
        live.shots.update(getattr(browser, "shots", None) or {})
    return said if answered else None


def _test_form(
    client: ScopedHttpClient,
    base_url: str,
    form: dict[str, Any],
    cases: list[dict[str, Any]],
    signatures: tuple[str, ...],
    results: list[dict[str, Any]],
    asked: dict[str, list[str]],
    gaps: list[str],
    put_back: list[str],
    planted: list[_Planted] | None = None,
    browser: Any = None,
    callback: Callback | None = None,
    led: list[dict[str, str]] | None = None,
) -> Iterator[RawFinding]:
    planted = planted if planted is not None else []
    forgery = FORGERY in _form_tests(form)
    scripted = form.get("sent_by") == SCRIPT
    script: _ScriptForm | None = None
    method = str(form.get("method", "GET")).upper()
    action = str(form.get("action", ""))
    page = str(form.get("page", "") or action)
    samples = {str(k): v for k, v in _mapping(form.get("samples")).items() if isinstance(v, str)}
    purposes = {str(k): str(v)[:160] for k, v in _mapping(form.get("purposes")).items()}
    hidden = form.get("conceal")
    conceal = frozenset(str(n) for n in hidden) if isinstance(hidden, list) else frozenset()
    signed_in = _signed_in(client)
    own = _own_name(client)

    def skip_all(why: str) -> None:
        for case in cases:
            _record(results, form, _Outcome(case, NOT_SENT, why))
        for test in FORM_TESTS if forgery else ():
            _record(results, form, _Outcome(_form_case(test), NOT_SENT, why))

    if method not in ("GET", "POST") or not action:
        skip_all("the plan names no form to send")
        return
    if _origin(action) != _origin(base_url) or _origin(page) != _origin(base_url):
        # The scan's client would refuse it all the same; said here, in words.
        skip_all("the plan names a form that is not on this target")
        return
    word = _action_word(action)
    if word is not None:
        skip_all(f'the form is named for what sending it does ("{word}"): it is left alone')
        return
    if scripted:
        if browser is None or not getattr(browser, "alive", False):
            skip_all(
                "the form is sent by its page's script, and this run has no browser to see "
                "what that script sends"
            )
            return
        listed = form.get("fields")
        script = _ScriptForm(
            browser,
            tuple(str(n) for n in listed if isinstance(n, str))[:60]
            if isinstance(listed, list)
            else tuple(dict.fromkeys(str(c.get("name", "")) for c in cases)),
            f"{urlsplit(base_url).scheme}://{urlsplit(base_url).netloc}",
            max_loads=SCRIPT_LOADS_PER_FORM + len(cases),
        )
    live = _live_form(client, page, method, action, script)
    if live is None:
        skip_all("the form was not on its page any more (or the page did not answer)")
        return
    if live.unsure:
        skip_all(f"the form cannot be sent back as its page has it ({live.unsure}): left alone")
        return
    if live.has_file:
        skip_all("the form sends a file: that is the file-upload class's to test")
        return
    if live.password and _is_login(live):
        skip_all("the form is a login: that is brute force's to test")
        return
    if live.password and _only_passwords(live):
        skip_all(f"the form {SETS_A_PASSWORD}")
        return
    # A form that shows something kept goes back as its page shows it: the
    # valid submission then changes nothing.
    kept = _holds_values(live)
    no_password = _no_password(signed_in, kept)
    valid_fields, unsure, spared = _filled(
        live, samples, conceal, no_password=bool(no_password), spare=kept
    )
    word = _action_word(live.action + "?" + urlencode(valid_fields))
    if word is not None:
        skip_all(f'a field names what sending the form does ("{word}"): it is left alone')
        return
    if script is None:
        # A field that asks for an address is given the run's own: valid,
        # and the listener hears whether the server went there.
        valid_fields = _hand_address(live, valid_fields, callback)
    answer = _submit(client, live, valid_fields)
    if callback is not None and answer is not None:
        callback.ips.update(getattr(answer.first, "resolved_ips", None) or ())
    fell_back = False
    if answer is None and script is not None and script.why == SENT_BY_BROWSER:
        # Taken for a form its page's script sends — it names no address,
        # and a script listens — and it is not: the browser sends it, by GET,
        # to its own page. Tested as any form sent by GET, which is less
        # than the plan allowed for it.
        script, method = None, "GET"
        form = {**form, "method": method}
        plain = _live_form(client, page, method, action)
        if plain is None or plain.unsure:
            skip_all("the form was not on its page any more (or the page did not answer)")
            return
        live = plain
        kept = _holds_values(live)
        no_password = _no_password(signed_in, kept)
        valid_fields, unsure, spared = _filled(
            live, samples, conceal, no_password=bool(no_password), spare=kept
        )
        answer = _submit(client, live, valid_fields)
    if answer is None and script is not None and script.why and kept and spared:
        # A script that sends nothing for the values its page shows may be
        # refusing a field the page leaves empty. Once more, with every
        # field filled in — and then nothing is put back: it was never the
        # page's own values that were sent.
        script.why = ""
        valid_fields, unsure, spared = _filled(
            live, samples, conceal, no_password=bool(no_password)
        )
        kept, fell_back = False, True
        answer = _submit(client, live, valid_fields)
    if answer is None and script is not None and script.why:
        skip_all(f"what the form's script sends could not be captured: {script.why}")
        return
    if answer is None:
        skip_all(
            "the valid submission was refused by the scan's policy or went unanswered: "
            "nothing to hold the tests up against"
        )
        return
    if script is not None and script.captured is not None:
        # Where its script sends it, and how, is known now: what is recorded
        # of its tests says that, not the page the form is on.
        form = {**form, "method": live.method, "action": live.action}
    valid = _read(answer, live, [v for _n, v in valid_fields])
    refused = baseline_refused(valid, live)
    if (
        refused
        and kept
        and spared
        and not live.captcha
        and not valid.failed
        and valid.status not in (401, 403, 429)
    ):
        # The form does not take back what its own page shows: nothing is
        # kept as it is by sending that, and a field left empty may be what
        # was missing. Once more, with every field filled in.
        again: _LiveForm | None = live
        if live.renews:
            again = _live_form(client, page, method, action, script)
        if again is not None and not again.unsure:
            fields, unsure_now, _spared = _filled(
                again, samples, conceal, no_password=bool(no_password)
            )
            second = _submit(client, again, fields)
            if second is not None:
                live, valid_fields, unsure, kept = again, fields, unsure_now, False
                fell_back = True
                valid = _read(second, live, [v for _n, v in valid_fields])
                refused = baseline_refused(valid, live)
    if refused:
        refused = "the valid submission was refused as well (" + refused + ")"
        if live.captcha:
            refused += "; the page carries a CAPTCHA"
        if unsure:
            refused += (
                "; the engine could not make a value the page's own rules take for "
                + ", ".join(unsure[:5])
            )
        if no_password and live.password:
            refused += f"; no password was sent with it ({no_password})"
        refused += ": the answer to a broken value would prove nothing"
    else:
        refused = unread(valid, live)
    strong = moved_on(valid, live)
    path = endpoint_identity(live.action, keep_query=False)
    if led is not None and not refused:
        _note_led(led, live, answer)
    # What the page's own script says of the values the tests will send
    # where its markup states no rule: asked of the scan's browser, which
    # sends nothing for it. None where there is nobody to ask.
    page_says = None if refused else _ask_page(browser, live, page, valid_fields, cases)
    # A form that keeps what it is sent is left as its page first showed it
    # (:func:`_put_back`) — one that took those values back once already, and
    # so not one that had to be filled in after refusing them. That it keeps
    # things is known of a form that shows values; of another, it is seen
    # when its page, read again for a test, shows what the engine sent.
    can_restore = live.method != "GET" and not refused and not fell_back
    keeps = kept
    left_changed = False
    # The fields the page keeps from its visitor that a test changed: held to
    # what the page first had in every submission after it, and put back.
    changed_kept: set[str] = set()
    # The marked values this form took, and what was seen of them on its own
    # page before that page's values were put back.
    mine: list[_Planted] = []
    found_here: list[RawFinding] = []

    def seen(body: str) -> None:
        for p in mine:
            hit = None if p.found else _hit(body, p.marker)
            if hit is not None:
                found_here.append(_stored(results, p, hit, "the form's own page"))

    def restore() -> None:
        _restore(
            client, live, samples, conceal, path, gaps, put_back, frozenset(changed_kept), seen
        )

    def to_restore() -> bool:
        # Its page's own values changed nothing: only a test's did. Made-up
        # ones in the fields its page left empty are themselves a change.
        return can_restore and keeps and (left_changed or not kept)

    by_input: dict[str, list[_Outcome]] = {}

    def flush() -> Iterator[RawFinding]:
        for name, outcomes in by_input.items():
            yield from _findings(live, name, outcomes, purposes.get(name, ""))
        by_input.clear()

    try:
        for case in cases:
            name = str(case.get("name", ""))
            test = str(case.get("test", ""))
            if by_input and name not in by_input:
                # A field's tests are together in a plan: its findings are
                # filed as soon as they are done, whatever ends the run later.
                yield from flush()
            control = live.controls.get(name)
            entry = _entry_of(control, live) if control is not None else None
            # A field the page disables is one a browser sends nothing for:
            # only the test that sends it all the same has it in the form.
            unsent = test == "disabled_sent" and control is not None and control.disabled
            if control is None or entry is None or not (name in live.names or unsent):
                why = "the field is not in the form as the page has it now"
                _record(results, form, _Outcome(case, NOT_SENT, why))
                continue
            if no_password and _a_secret(control):
                why = f"no password or other secret is sent with this form: {no_password}"
                _record(results, form, _Outcome(case, NOT_SENT, why))
                continue
            placed = script.captured.places if script and script.captured else None
            if placed is not None and name not in placed:
                why = (
                    "what was typed into the field is nowhere in what the form's script "
                    "sends: the script leaves it out, or changes it on the way"
                )
                _record(results, form, _Outcome(case, NOT_SENT, why))
                continue
            if own and live.holds(name, own):
                why = (
                    "the field holds the name the scan signs in with: with another in it, "
                    "the scan could not sign in again"
                )
                _record(results, form, _Outcome(case, NOT_SENT, why))
                continue
            if test not in applicable(entry, asking=True):
                why = "the page no longer states this rule for the field, or keeps the field back"
                _record(results, form, _Outcome(case, NOT_SENT, why))
                continue
            proposed = case.get("value")
            value = case_value(test, entry, proposed if isinstance(proposed, str) else None)
            if value is None:
                why = "no value breaks this rule for the field as it is now"
                _record(results, form, _Outcome(case, NOT_SENT, why))
                continue
            spec = TESTS[test]
            if refused and spec.validation:
                # Not sent: each submission does what the form does, and this
                # one's answer could not be told from the valid one's refusal.
                _record(results, form, _Outcome(case, INCONCLUSIVE, refused))
                continue
            if value == CHANGED:
                # Another value of the kind the page first wrote there.
                other = changed(control.value)
                if other is None:
                    why = (
                        "its value is not one to change: empty, long, or made by a generator "
                        "(a token under another name)"
                    )
                    _record(results, form, _Outcome(case, NOT_SENT, why))
                    continue
                value = other
            marker = ""
            if value == MARKED:
                marker, value = marked(entry.maxlength)
            said = page_says.get((name, value)) if page_says is not None else None
            if spec.asked and said is None:
                # A rule only the page's script would know — and it has none
                # against this value, or could not be asked. Nothing to test.
                why = (
                    "this run had no browser to ask the page whether its script refuses the value"
                    if page_says is None
                    else "the page was not seen to refuse this value: no rule to test"
                )
                _record(results, form, _Outcome(case, NOT_SENT, why, _shown(value)))
                continue
            fresh: _LiveForm | None = live
            if live.renews:
                fresh = _live_form(client, page, method, action, script)
            there = fresh is not None and (
                name in fresh.names or (unsent and name in fresh.controls)
            )
            if fresh is None or fresh.unsure or not there:
                # Sent without the field, the form would be a valid submission
                # again, and its answer would be read as the test's.
                why = "the form's page did not show the form, or the field, again"
                _record(results, form, _Outcome(case, NOT_SENT, why, _shown(value)))
                continue
            if not keeps and fresh is not live and _same_values(live, fresh, conceal) is False:
                keeps = True  # its page shows what it was sent: it is kept
            if fresh is not live:
                # The page as the last test left it: a marked value that test
                # sent is there now, or — once the next one is sent — gone.
                seen(fresh.body)
            fields, _unsure, _spared = _filled(
                fresh,
                samples,
                conceal,
                no_password=bool(no_password),
                spare=kept,
                first=live,
                restore=frozenset(changed_kept),
            )
            alike = (
                frozenset(n for n, c in fresh.controls.items() if c.kind == "password")
                if control.kind == "password"
                else frozenset()
            )
            fields = _shaped(test, fields, name, value, alike)
            sent = _submit(client, fresh, fields)
            o = _judged(case, test, value, marker, sent, fresh, fields, valid, refused, signatures)
            o.strong = o.outcome == ACCEPTED and strong
            if asks_page(spec) and sent is not None:
                o.said = said
            if spec.kept and sent is not None:
                changed_kept.add(name)
                if o.outcome == ACCEPTED:
                    # Taken — and kept? The form's page says, read once more.
                    o.strong = _seen_again(client, fresh, name, value, sent, o)
                    keeps = keeps or o.strong
            _record(results, form, o)
            by_input.setdefault(name, []).append(o)
            if marker and live.method == "POST" and o.outcome == HANDLED:
                # Taken without a trace in its own answer: looked for again
                # where a kept value is shown (:func:`_sweep`).
                mine.append(_Planted(marker, live, form, name, o))
                planted.append(mine[-1])
                if keeps and not live.renews:
                    # A form that keeps one value has this one only until the
                    # next test: its page is read now (the reading a test of a
                    # form that renews its token would have made anyway).
                    kept_now = _live_form(client, page, method, action, script)
                    if kept_now is not None:
                        seen(kept_now.body)
            if sent is not None and o.outcome != REFUSED:
                left_changed = True
            if o.outcome not in (NOT_SENT, INCONCLUSIVE):
                tests = asked.setdefault(f"{path} {name}", [])
                # …and whether the page was asked about the value as well: a
                # finding that rests on what the page's script said was
                # looked for again only by a run that asked the page again.
                with_page = [test + PAGE_ASKED] if asks_page(spec) and page_says is not None else []
                tests.extend(t for t in (test, *with_page) if t not in tests)
        yield from flush()
        if forgery:
            # The form as a whole: is it taken from somewhere other than its
            # own page? Sent with the values its page has, as the valid one was.
            yield from _forgery_tests(
                client,
                form,
                live,
                samples,
                conceal,
                no_password=bool(no_password),
                kept=kept,
                valid=valid,
                valid_fields=valid_fields,
                refused=refused,
                strong=strong,
                results=results,
                asked=asked,
                changed_kept=frozenset(changed_kept),
            )
    except (ScanHalted, RequestBudgetExhausted):
        # What was judged before the run was cut short is kept, as everywhere.
        # Nothing more is sent: what the last test left is said to be there.
        if to_restore():
            gaps.append(_NOT_PUT_BACK.format(path=path))
        yield from flush()
        yield from found_here
        raise
    except Exception:
        # The engine tripped over this form. What it judged is filed all the
        # same, and what its tests changed is put back if it can be.
        yield from flush()
        if to_restore():
            restore()
        yield from found_here
        raise
    yield from flush()
    if to_restore():
        restore()
    yield from found_here


# What the tests of a form as a whole are recorded under, where a field's
# tests have the field's name.
FORM_FIELD = "(the form)"
_CVSS_FORGERY = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"
_CVSS_FORGERY_GUARDED = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"


def _form_case(test: str) -> dict[str, Any]:
    return {"key": "", "name": FORM_FIELD, "test": test}


def _session_cookies(client: ScopedHttpClient) -> list[str]:
    """The names of the cookies the scan's session is carried in — none for
    a scan that signs in nowhere, or with a token in a header: a request
    another site makes carries cookies, and nothing else of the visitor's."""
    auth = getattr(client, "auth", None)
    header = auth.cookie_header() if auth is not None and hasattr(auth, "cookie_header") else ""
    return [pair.split("=", 1)[0].strip() for pair in str(header).split(";") if "=" in pair]


def _seen_again(
    client: ScopedHttpClient,
    live: _LiveForm,
    name: str,
    value: str,
    sent: _Answer,
    o: _Outcome,
) -> bool:
    """Whether a changed value of a field the page keeps from its visitor was
    kept: the form's page, read once more, has it in that field. ``o`` is
    told what was seen."""
    after = _live_form(client, live.page, live.method, live.action, live.script)
    held = after.controls.get(name) if after is not None else None
    if held is not None and held.value.strip() == value:
        o.why += "; the form's page now has the value in that field: it was kept"
        return True
    before = live.controls.get(name)
    if (
        o.case.get("test") == "disabled_sent"
        and held is not None
        and before is not None
        and before.value.strip()
        and held.value == before.value
    ):
        # A disabled field shows what the application holds — an account's
        # address, its role — and a browser sends nothing for it. Shown again
        # as it was, what was sent in its place was not taken: nothing for a
        # person to confirm. (A hidden field is another matter: a price a
        # page shows again unchanged may still have been charged as sent.)
        o.outcome = HANDLED
        o.why += "; the form's page shows the field as it was: the value was not taken"
        return False
    if len(value) >= 6 and any(value in body for body in sent.bodies):
        o.why += "; the answer shows the value, the form's page does not"
    else:
        o.why += "; the value was not seen again"
    return False


def _tokens(live: _LiveForm, again: _LiveForm | None = None) -> list[str]:
    """The hidden fields of a form that carry a token of its own: named for
    one, holding what a generator made, or — where the page was read twice —
    holding something else the second time. Another site can read none of
    them, which is the whole of their use."""
    names: set[str] = set()
    for name, c in live.controls.items():
        if c.kind != "hidden" or name not in live.names:
            continue
        later = again.controls.get(name) if again is not None else None
        if (
            _TOKEN_NAME.search(name)
            or inventory.value_shape(c.value) == inventory.GENERATED
            or (later is not None and later.value != c.value)
        ):
            names.add(name)
    return sorted(names)


def _forgery_tests(
    client: ScopedHttpClient,
    form: dict[str, Any],
    live: _LiveForm,
    samples: dict[str, str],
    conceal: frozenset[str],
    *,
    no_password: bool,
    kept: bool,
    valid: _Reading,
    refused: str,
    strong: bool,
    results: list[dict[str, Any]],
    asked: dict[str, list[str]],
    changed_kept: frozenset[str],
    valid_fields: Sequence[tuple[str, str]] = (),
) -> Iterator[RawFinding]:
    """Is the form taken when it does not come from its own page? A form that
    changes something for a signed-in visitor must be: another site can make
    that visitor's browser send it, session cookie and all. Sent with the
    values the valid submission had, up to three times more — without the
    form's anti-forgery token; as a page of another site would send it (that
    site as ``Origin`` and ``Referer``); and both at once, which is the
    request another site can really make. Only the last being taken is the
    weakness: a token nobody checks is no loss where the origin is, and a
    token another site cannot read is no use to it."""
    cookies = _session_cookies(client)
    why = ""
    if live.method != "POST":
        why = "the form is sent by GET: it is not one that changes anything"
    elif not cookies:
        why = (
            "the scan carries no session cookie: there is no signed-in visitor for another "
            "site to act as"
        )
    if why or refused:
        _record(
            results,
            form,
            _Outcome(
                _form_case("csrf_cross_site"), NOT_SENT if why else INCONCLUSIVE, why or refused
            ),
        )
        return
    # The form's page, read again: a hidden field that holds something else
    # now is a token of the form's, whatever it is called.
    again = (
        _live_form(client, live.page, live.method, live.action, live.script)
        if live.renews
        else None
    )
    tokens = _tokens(live, again)
    # Without a token in the form there is nothing to leave out: one request.
    variants = [t for t in FORM_TESTS if tokens or t == "csrf_cross_site"]
    outcomes: list[_Outcome] = []
    for at, test in enumerate(variants):
        fresh: _LiveForm | None = live
        if live.renews:
            # The reading just made serves the first submission.
            fresh = (
                again
                if at == 0
                else _live_form(client, live.page, live.method, live.action, live.script)
            )
        if fresh is None or fresh.unsure:
            why = "the form's page did not show the form again"
            _record(results, form, _Outcome(_form_case(test), NOT_SENT, why))
            continue
        fields, _unsure, _spared = _filled(
            fresh,
            samples,
            conceal,
            no_password=no_password,
            spare=kept,
            first=live,
            restore=changed_kept,
        )
        without = test != "csrf_cross_site"
        if without:
            fields = [(n, v) for n, v in fields if n not in tokens]
        foreign = test != "csrf_no_token"
        shown = " and ".join(
            part
            for part in (
                f"without {', '.join(tokens)}" if without else "",
                f"from {FOREIGN_SITE}" if foreign else "",
            )
            if part
        )
        # A value of this submission's own, where the valid submission's was
        # shown back: what tells a form that was acted on from one that was
        # only answered. (A page that answers a forged request with the same
        # page, and keeps nothing of it, was taken for one that took it.)
        witness = _witness(fields, tokens, valid, valid_fields)
        if witness is not None:
            fields = [(n, witness[1] if n == witness[0] else v) for n, v in fields]
        sent = _submit(client, fresh, fields, foreign=foreign)
        if sent is None:
            why = "the request was refused by the scan's policy or went unanswered"
            _record(results, form, _Outcome(_form_case(test), NOT_SENT, why, shown))
            continue
        probe = _read(sent, fresh, [v for _n, v in fields])
        o = _Outcome(_form_case(test), INCONCLUSIVE, "", shown, status=sent.first.status)
        if probe.failed and not valid.failed:
            o.why = (
                f"the server answered HTTP {max(probe.status, probe.final_status)}: neither "
                "taken nor refused"
            )
        else:
            o.outcome, o.why = judge(valid, probe)
            o.strong = o.outcome == ACCEPTED and strong
            if o.outcome == ACCEPTED and witness is not None:
                if any(witness[1] in body for body in sent.bodies):
                    o.strong = True
                    o.why += f"; what it sent in '{witness[0]}' is shown back, as kept"
                else:
                    o.outcome, o.strong = REFUSED, False
                    o.why = (
                        f"answered {probe.status} like the valid submission, but what it sent "
                        f"in '{witness[0]}' is not shown back where the valid submission's "
                        "was: it was not kept"
                    )
        _record(results, form, o)
        outcomes.append(o)
    page_path = urlsplit(live.page).path or "/"
    judged = [str(o.case["test"]) for o in outcomes if o.outcome in (ACCEPTED, REFUSED)]
    if judged:
        key = f"{endpoint_identity(live.page, keep_query=False)} {FORGERY_PARAM}"
        asked[key] = list(dict.fromkeys([*asked.get(key, []), *judged]))
    decisive = "csrf_forged" if tokens else "csrf_cross_site"
    taken = next(
        (o for o in outcomes if o.case["test"] == decisive and o.outcome == ACCEPTED), None
    )
    if taken is None:
        return
    held = getattr(getattr(client, "auth", None), "same_site", None) or {}
    guarded = all(str(held.get(name, "")).lower() in ("lax", "strict") for name in cookies)
    action_path = urlsplit(live.action).path or "/"
    lines = [f"POST {action_path} — the form on {page_path}"]
    for o in outcomes:
        test = str(o.case["test"])
        status = f" [{o.status}]" if o.status is not None else ""
        lines.append(
            f"- {test} · {FORM_TESTS[test]}: sent {o.value_shown}{status} → {o.outcome}: {o.why}"
        )
    yield RawFinding(
        title="Form is taken when another site sends it",
        description=(
            f"The form on {page_path} (POST {action_path}) changes something for the "
            "signed-in visitor, and the application took it "
            + ("without its anti-forgery token and " if tokens else "")
            + "with another site named as where the request came from, just as it took the "
            "form sent from its own page"
            + ("" if tokens else " — the form carries no anti-forgery token at all")
            + ". A page of any other site can therefore make a signed-in visitor's browser "
            "send it, with the visitor's session cookie: cross-site request forgery. "
            + (
                "The session cookie is marked SameSite, so a current browser leaves it out of "
                "such a request and the request arrives signed out; an older browser, or a "
                "request from a sibling site, does not. "
                if guarded
                else "The session cookie is not seen to be marked SameSite=Lax or Strict, "
                "which would make a browser leave it out. "
            )
            + (
                "The valid submission was seen to be processed, and this one was answered the "
                "same way."
                if taken.strong
                else "Both answers show the same page: that the forged request was acted on "
                "is inferred from nothing having refused it — a person confirms it."
            )
        ),
        severity=Severity.LOW if guarded else Severity.MEDIUM,
        confidence=Confidence.HIGH if taken.strong else Confidence.MEDIUM,
        cwe="CWE-352",
        owasp_category="A01:2021",
        cvss_vector=_CVSS_FORGERY_GUARDED if guarded else _CVSS_FORGERY,
        endpoint=page_path,
        param=FORGERY_PARAM,
        evidence="\n".join(lines)[:4000],
        remediation=(
            "Check an anti-forgery token on every request that changes state — a value of "
            "the session's that another site cannot read — or refuse a request whose Origin "
            "is not the application's own; and mark the session cookie SameSite=Lax."
        ),
        check="input_validation.cross_site_form_taken",
    )


_PLAIN_TEXT = re.compile(r"^[A-Za-z][A-Za-z0-9 ]{7,}$")


def _witness(
    fields: list[tuple[str, str]],
    tokens: Iterable[str],
    valid: _Reading,
    valid_fields: Sequence[tuple[str, str]],
) -> tuple[str, str] | None:
    """(a field, the value this submission sends in it), for a field whose
    value in the valid submission was shown back in its answer: what the
    page is seen to keep. The value is this submission's own — the engine
    writes a fresh text each time, and where it did not, the end of it is
    changed to letters nobody sent before. None where no field's value came
    back: nothing then tells kept from not."""
    skip = set(tokens)
    shown_back = {
        name
        for name, value in valid_fields
        if name not in skip
        and _PLAIN_TEXT.match(value)
        and any(value in body for body in valid.bodies)
    }
    before = dict(valid_fields)
    for name, value in fields:
        if name not in shown_back or not _PLAIN_TEXT.match(value):
            continue
        if value == before.get(name) or any(value in body for body in valid.bodies):
            mark = "".join(secrets.choice("abcdefghijkmnpqrstuvwxyz") for _ in range(6))
            value = value[:-6] + mark
        return name, value
    return None


def _judged(
    case: dict[str, Any],
    test: str,
    value: str,
    marker: str,
    sent: _Answer | None,
    live: _LiveForm,
    fields: list[tuple[str, str]],
    valid: _Reading,
    refused: str,
    signatures: tuple[str, ...],
) -> _Outcome:
    """One test's outcome, from the answer its submission got."""
    shown = _shown(value)
    if sent is None:
        why = "the request was refused by the scan's policy or went unanswered"
        return _Outcome(case, NOT_SENT, why, shown)
    probe = _read(sent, live, [v for _n, v in fields])
    o = _Outcome(case, INCONCLUSIVE, refused, shown, status=sent.first.status)
    kind, detail = _failure(probe, valid, signatures)
    if kind == DATABASE:
        o.outcome, o.failure, o.detail = SERVER_ERROR, kind, detail
        o.why = "the answer shows " + detail
        return o
    answers = [sent.first] if sent.final is sent.first else [sent.first, sent.final]
    for answer in answers if marker else ():
        body = answer.text or ""
        if marker in body.lower() and _is_markup(answer):
            hit = reflection.worst(reflection.find(body, marker))
            if hit is not None:
                o.outcome, o.hit = REFLECTED, hit
                o.led = answer is not sent.first
                o.why = "the value came back " + hit.describe()
                return o
    if kind:
        o.outcome, o.failure, o.detail = SERVER_ERROR, kind, detail
        o.why = (
            f"the server answered {detail}"
            if kind == STATUS
            else "the answer shows an error message: " + detail
        )
        return o
    if probe.failed:
        o.why = "the form fails with valid values too: this failure is not the value's doing"
        return o
    if refused:
        return o
    o.outcome, o.why = judge(valid, probe)
    if o.outcome == ACCEPTED and not TESTS[test].validation:
        o.outcome = HANDLED
        o.why = "no failure, and the value was not written back as it was sent"
    return o


def _no_password(signed_in: bool, kept: bool) -> str:
    """Why no password is the engine's to send with a form ("" when one is: a
    form that makes something new, sent by a scan that signs in nowhere — a
    sign-up, as a stranger). A password a form takes otherwise replaces one
    that is in use, and nobody would know the new one."""
    if signed_in:
        return "the scan signs in, and it would be set for the account it signs in with"
    if kept:
        return "the form shows what is kept, and it would replace what is kept with it"
    return ""


def _only_passwords(live: _LiveForm) -> bool:
    """A form with passwords and nothing else to type: it sets one."""
    shown = [
        c for c in live.controls.values() if c.kind not in ("hidden", "submit", "checkbox", "radio")
    ]
    return bool(shown) and all(c.kind == "password" for c in shown)


def _is_login(live: _LiveForm) -> bool:
    """A form with a password and little else: a sign-in, not a sign-up."""
    shown = [
        c for c in live.controls.values() if c.kind not in ("hidden", "submit", "checkbox", "radio")
    ]
    passwords = sum(1 for c in shown if c.kind == "password")
    return passwords == 1 and len(shown) <= 3


def _entry_of(control: markup.Control, live: _LiveForm) -> InputEntry:
    return InputEntry(
        key="",
        page=live.page,
        name=control.name,
        tag=control.tag,
        kind=control.kind,
        id=control.id,
        form_method=live.method,
        form_action=live.action,
        submit=SUBMIT_HTTP,
        label=control.label,
        required=control.required,
        pattern=control.pattern,
        minlength=control.minlength,
        maxlength=control.maxlength,
        min=control.min,
        max=control.max,
        step=control.step,
        readonly=control.readonly,
        disabled=control.disabled,
        visible=False if control.concealed else None,
        inputmode=control.inputmode,
        options=list(control.options),
        value_shape=(
            inventory.value_shape(control.value) if inventory.kept_from_visitor(control) else ""
        ),
    )


# ── Findings ─────────────────────────────────────────────────────────────────

_CVSS_BUSINESS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N"
_CVSS_FORMAT = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N"
_CVSS_NONE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
# As the reflection check rates the same things (app/scanning/checks.py): a
# finding of either is one finding.
_CVSS_SQL = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
_CVSS_TRACE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
_CVSS_5XX = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L"
_CVSS_XSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"

_SERVER_SIDE = (
    "Validate every field on the server against the same rules the page states (required, "
    "length, pattern, type, range, the choices offered), and refuse the request when a value "
    "breaks one. Client-side checks are for the visitor's convenience only."
)


def _evidence(live: _LiveForm, name: str, outcomes: list[_Outcome]) -> str:
    """One line per test, each beginning with the test's name in the catalog
    (:func:`tests_behind` reads them back)."""
    lines = [f"{live.method} {urlsplit(live.action).path or '/'} — field '{name}'"]
    for o in outcomes:
        test = str(o.case.get("test", ""))
        title = TESTS[test].title if test in TESTS else test
        status = f" [{o.status}]" if o.status is not None else ""
        page = ""
        if o.said is not None:
            page = f" {_PAGE_SAID}" + (f': "{o.said}")' if o.said else ")")
        lines.append(
            f"- {test} · {title}: sent {o.value_shown}{status} → {o.outcome}: {o.why}{page}"
        )
    return "\n".join(lines)[:4000]


def _spec(o: _Outcome) -> TestSpec:
    return TESTS[str(o.case.get("test", ""))]


_EVIDENCE_LINE = re.compile(
    r"^- ([a-z_]+) · .*? → (accepted|refused|server_error|reflected|handled|inconclusive|"
    r"not_sent):",
    re.M,
)
# The outcome a finding of each kind rests on.
_OUTCOME_BEHIND = {
    "CWE-602": ACCEPTED,
    "CWE-1284": ACCEPTED,
    "CWE-472": ACCEPTED,
    "CWE-352": ACCEPTED,
    "CWE-79": REFLECTED,
    "CWE-89": SERVER_ERROR,
    "CWE-209": SERVER_ERROR,
    "CWE-20": SERVER_ERROR,
}


# In a run's record of what it judged: the page was asked about the test's
# value too (``zero_amount`` judged, ``zero_amount@page`` with the page asked).
PAGE_ASKED = "@page"
_PAGE_SAID = "(the page itself refuses it"


def tests_behind(evidence: str, cwe: str, *, with_page: bool = False) -> set[str]:
    """The tests an input-test finding rests on, read off its evidence: those
    whose outcome is the one a finding of this kind is filed for. A later run
    asked about the finding again only if it judged all of them.

    ``with_page``: where the finding rests on what the page's own script
    said of a value, that is named as well (the test, and the test with
    :data:`PAGE_ASKED`) — a run that sent the value without asking the page
    cannot say the page's rule is kept now."""
    wanted = _OUTCOME_BEHIND.get(cwe)
    behind: set[str] = set()
    for line in (evidence or "").splitlines():
        found = _EVIDENCE_LINE.match(line)
        if found is None or found.group(2) != wanted:
            continue
        test = found.group(1)
        if test not in TESTS and test not in FORM_TESTS:
            continue
        behind.add(test)
        if with_page and _PAGE_SAID in line:
            behind.add(test + PAGE_ASKED)
    return behind


def _findings(
    live: _LiveForm, name: str, outcomes: list[_Outcome], purpose: str = ""
) -> Iterator[RawFinding]:
    path = urlsplit(live.action).path or "/"
    about = f" ({purpose})" if purpose else ""
    # Three kinds of test, three findings: a rule the page states, a value
    # the field should not hold though no rule says so, and a field that is
    # not the visitor's to change. Each rests on its own tests' answers.
    yield from _purpose_finding(live, path, name, about, outcomes)
    yield from _kept_finding(live, path, name, about, outcomes)
    outcomes = [o for o in outcomes if _a_rule(o) or o.outcome != ACCEPTED]
    taken = [o for o in outcomes if o.outcome == ACCEPTED]
    if taken:
        business = any(TESTS[str(o.case.get("test"))].business for o in taken)
        strong = any(o.strong for o in taken)
        control = live.controls.get(name)
        rules = [
            rule_text(str(o.case.get("test")), control)
            for o in taken
            if control is not None and o.said is None and TESTS[str(o.case.get("test"))].rule
        ] + _script_rules(taken)
        if business:
            severity, vector = Severity.MEDIUM, _CVSS_BUSINESS
        elif live.method == "POST":
            severity, vector = Severity.LOW, _CVSS_FORMAT
        else:
            # A format a search or a filter does not check again is a lead,
            # not a weakness by itself.
            severity, vector = Severity.INFO, _CVSS_NONE
        yield RawFinding(
            # The page refusing a value in this field, as the browser saw it.
            screenshot=next(
                (
                    shot
                    for (field_name, _value), shot in live.shots.items()
                    if field_name == name and any(o.said is not None for o in taken)
                ),
                None,
            ),
            title=f"Server accepts values the page refuses in field '{name}'",
            description=(
                f"The form at {path} limits what its field '{name}'{about} takes, but the "
                "server answered a request that broke "
                + ("that limit" if len(taken) == 1 else f"{len(taken)} of its limits")
                + " just as it answered a valid one"
                + (f" ({'; '.join(dict.fromkeys(rules))})" if rules else "")
                + ". The page's checks hold a browser to them; nothing holds a request "
                "to them, so the application must check the value again on the server. "
                + (
                    "The broken rule is a business rule (an amount, a choice offered): "
                    "a value outside it may be acted on. "
                    if business
                    else ""
                )
                + (
                    "The valid submission was seen to be processed (it led on, or was answered "
                    "with something other than the form), and the broken one was answered the "
                    "same way — a person confirms what the application did with the value."
                    if strong
                    else "Both answers show the same page, so that the value was taken is "
                    "inferred from nothing having refused it — a person confirms that the "
                    "value was kept or used."
                )
            ),
            severity=severity,
            confidence=Confidence.MEDIUM if strong else Confidence.LOW,
            cwe="CWE-602",
            owasp_category="A04:2021",
            cvss_vector=vector,
            endpoint=path,
            param=name,
            evidence=_evidence(live, name, outcomes),
            remediation=_SERVER_SIDE,
            check="input_validation.page_rule_not_enforced",
        )
    failed = sorted(
        (o for o in outcomes if o.outcome == SERVER_ERROR),
        key=lambda o: _FAILURE_ORDER.get(o.failure, 9),
    )
    if failed:
        yield _failure_finding(live, path, name, failed)
    echoed = [o for o in outcomes if o.outcome == REFLECTED]
    hit = next((o.hit for o in echoed if o.hit is not None), None)
    if hit is not None:
        yield _reflection_finding(live, path, name, echoed, hit)


def _a_rule(o: _Outcome) -> bool:
    """Whether the test broke a rule of the page: one its markup states, or
    one its script was seen to enforce."""
    return _spec(o).stated or o.said is not None


def _script_rules(taken: list[_Outcome]) -> list[str]:
    """The rules a page's script was seen to enforce, in words: what it
    refused, and what it said — once for all it said the same of."""
    by_reason: dict[str, list[str]] = {}
    for o in taken:
        if o.said is not None:
            by_reason.setdefault(o.said, []).append(_spec(o).title)
    return [
        "the page itself refuses " + ", ".join(titles) + (f': "{said}"' if said else "")
        for said, titles in by_reason.items()
    ]


def _purpose_finding(
    live: _LiveForm, path: str, name: str, about: str, outcomes: list[_Outcome]
) -> Iterator[RawFinding]:
    """A value the field should not hold — zero or twenty digits where it
    holds an amount, a day the calendar does not have — that the server took.
    The page states no rule against it, so nothing here says the application
    is wrong: it says what a person should look at."""
    mine = [o for o in outcomes if not _a_rule(o) and not _spec(o).kept]
    taken = [o for o in mine if o.outcome == ACCEPTED]
    if not taken:
        return
    strong = any(o.strong for o in taken)
    sent = "; ".join(f"{_spec(o).title} ({o.value_shown})" for o in taken)
    yield RawFinding(
        title=f"Field '{name}' takes values outside what it holds",
        description=(
            f"The form at {path} was sent, in its field '{name}'{about}, {sent} — and the "
            "server answered as it answers a valid submission. The page states no rule "
            "against these values, so this is not a rule broken; it is a value an "
            "application that acts on the field (charges it, counts it, stores it as a date) "
            "would be expected to refuse. "
            + (
                "The valid submission was seen to be processed, and these were answered the "
                "same way. "
                if strong
                else "Both answers show the same page, so that the value was taken is "
                "inferred from nothing having refused it. "
            )
            + "A person confirms what the application did with it: an order of zero, a price "
            "rounded in the buyer's favour, a number too large for where it is kept."
        ),
        severity=Severity.LOW if live.method == "POST" else Severity.INFO,
        confidence=Confidence.LOW,
        cwe="CWE-1284",
        owasp_category="A04:2021",
        cvss_vector=_CVSS_FORMAT if live.method == "POST" else _CVSS_NONE,
        endpoint=path,
        param=name,
        evidence=_evidence(live, name, mine),
        remediation=(
            "Decide on the server what the field may hold — its smallest and largest value, "
            "how many decimal places, which notations — and refuse a request outside that, "
            "whatever the page lets a visitor type."
        ),
        check="input_validation.value_outside_purpose",
    )


def _kept_finding(
    live: _LiveForm, path: str, name: str, about: str, outcomes: list[_Outcome]
) -> Iterator[RawFinding]:
    """A field the page keeps from its visitor — hidden, read-only, disabled
    — sent with another value, and taken. Seen again on the form's page it
    was kept: the visitor decides what the page meant to decide. Taken and
    not seen again, it is a lead."""
    mine = [o for o in outcomes if _spec(o).kept]
    taken = [o for o in mine if o.outcome == ACCEPTED]
    if not taken:
        return
    kept_there = any(o.strong for o in taken)
    how = {
        "hidden_changed": "is hidden from the visitor",
        "readonly_changed": "is read-only for the visitor",
        "disabled_sent": "is disabled, so that a browser sends nothing for it",
    }[str(taken[0].case.get("test"))]
    yield RawFinding(
        title=f"Server takes a changed value for field '{name}', which its page fixes",
        description=(
            f"In the form at {path} the field '{name}'{about} {how}: its value is the "
            f"page's to write. Sent with another value ({taken[0].value_shown}), the form "
            "was answered as a valid submission is"
            + (
                ", and the form's page then showed the changed value in that field: the "
                "application kept it. Whatever the page fixes there — a price, a role, a "
                "state — is the visitor's to set."
                if kept_there
                else ". The changed value was not seen again on the form's page, so that it "
                "was kept or acted on is not shown — a person confirms what the application "
                "did with it."
            )
            + " Nothing holds a request to what a page wrote into a field: the server must "
            "take such a value from its own records, or check it against them."
        ),
        severity=Severity.MEDIUM if kept_there else Severity.LOW,
        confidence=Confidence.MEDIUM if kept_there else Confidence.LOW,
        cwe="CWE-472",
        owasp_category="A04:2021",
        cvss_vector=_CVSS_BUSINESS if kept_there else _CVSS_FORMAT,
        endpoint=path,
        param=name,
        evidence=_evidence(live, name, mine),
        remediation=(
            "Do not read from the request what the visitor may not choose: take a price, a "
            "role or a state from the server's own records for the session and the object "
            "in question, and ignore (or refuse) a field the page did not offer for editing."
        ),
        check="input_validation.fixed_value_changed",
    )


def _failure_finding(live: _LiveForm, path: str, name: str, failed: list[_Outcome]) -> RawFinding:
    """The worst of what the tests of one field made the application do.
    Titled and rated as the reflection check files the same thing for a
    parameter of an address: seen by either, it is one finding."""
    worst = failed[0]
    evidence = _evidence(live, name, failed) + (f"\n{worst.detail}" if worst.detail else "")
    how = f"Sent with the form at {path}, a value in '{name}' the page would not let a visitor send"
    if worst.failure == DATABASE:
        return RawFinding(
            title=f"Parameter '{name}' causes a database error (possible SQL injection)",
            description=(
                f"{how} made the application show a database's syntax error, which it does "
                "not show for a valid submission. The value is then being placed into the "
                "text of a query rather than passed as a parameter — the condition SQL "
                "injection needs. Nothing was sent to steer the query: a human must confirm "
                "what can be done with it (the destructive SQL injection class can show it)."
            ),
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            cwe="CWE-89",
            owasp_category="A03:2021",
            cvss_vector=_CVSS_SQL,
            endpoint=path,
            param=name,
            evidence=evidence[:4000],
            remediation=(
                "Pass every value to the database as a bound parameter of a prepared "
                "statement; never build the text of a query from input. " + _SERVER_SIDE
            ),
            check="input_validation.sql_error",
        )
    if worst.failure == TRACE:
        return RawFinding(
            title=f"Verbose error message exposes internals: parameter '{name}'",
            description=(
                f"{how} made the application answer with a stack trace or framework error "
                "that it does not show for a valid submission. The message gives away "
                "implementation details, and the value reached code that did not expect it "
                "— a human must confirm what else it can be made to do."
            ),
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            cwe="CWE-209",
            owasp_category="A05:2021",
            cvss_vector=_CVSS_TRACE,
            endpoint=path,
            param=name,
            evidence=evidence[:4000],
            remediation=(
                "Refuse the value with a message of the application's own, and show visitors "
                "a generic error page: details belong in the server's log. " + _SERVER_SIDE
            ),
            check="input_validation.verbose_error",
        )
    return RawFinding(
        title=f"Parameter '{name}' triggers a server error",
        description=(
            f"{how} was answered with a server error, where a valid submission is not. This "
            "may indicate missing input validation — a human must confirm."
        ),
        severity=Severity.LOW,
        confidence=Confidence.LOW,
        cwe="CWE-20",
        owasp_category="A03:2021",
        cvss_vector=_CVSS_5XX,
        endpoint=path,
        param=name,
        evidence=evidence[:4000],
        remediation=_SERVER_SIDE,
        check="input_validation.server_error",
    )


def _reflection_finding(
    live: _LiveForm, path: str, name: str, echoed: list[_Outcome], hit: reflection.Reflection
) -> RawFinding:
    first = echoed[0]
    # Less sure where leaving the context takes characters the probe does not
    # carry (a comment's "-->", a space), as the reflection check has it.
    unsure = hit.context in ("comment", "text-element") or (
        hit.context == "tag" and bool(hit.attr) and not hit.raw
    )
    return RawFinding(
        title=f"Unescaped reflection of parameter '{name}'",
        description=(
            f"Sent with the form at {path}, the value of '{name}' is written back "
            + (
                "on the page the submission leads to — kept, then, at least for the next "
                "page, and for every visitor of it if the application stores it — "
                if first.led
                else "into the answer "
            )
            + hit.describe().split(";")[0]
            + ", with characters that end that context left as they were sent. A value "
            "crafted for that place would be parsed as markup or script: cross-site "
            "scripting"
            + (", stored if the value is shown to others" if first.led else "")
            + " — a human must confirm."
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.LOW if unsure else Confidence.MEDIUM,
        cwe="CWE-79",
        owasp_category="A03:2021",
        cvss_vector=_CVSS_XSS,
        endpoint=path,
        param=name,
        evidence=_evidence(live, name, echoed),
        remediation=(
            "Encode every value for the place it is written into (HTML text, an attribute, "
            "a script) when the page is built, and set a Content-Security-Policy that "
            "allows no inline script."
        ),
        check="input_validation.unescaped_reflection",
    )
