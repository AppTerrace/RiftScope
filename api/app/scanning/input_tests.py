"""Input tests: what the server does with a value the page itself would refuse.

A page tells its visitor what it wants — a field is *required*, at most 64
characters long, an e-mail address, a number from 1 to 500, one of three
plans — and the browser holds the visitor to it. Nothing holds anyone else to
it: a request can carry any value. An application that leaves the checking to
the page takes an empty name, a negative amount or a plan it does not sell.

An input-test plan names, for inputs of the scan's inventory
(app/scanning/inputs.py), tests from the fixed catalog below (:data:`TESTS`).
Who chooses them — the AI input-test designer (app/ai/agents/input_tests.py)
or its heuristic — only chooses: the value each test sends is made here, from
the rule the page states, and a value proposed with a plan (a string that
breaks a pattern, a choice the page does not offer) is used only after it is
checked to break exactly that rule (:func:`case_value`). Nothing a model
writes is sent as it wrote it.

How a form is tested, with the scan's own client (scope, window, rate,
request budget, kill switch — every request):

  1. its page is read, and the form found on it as the page has it now (a
     fresh token, the values the page fills in);
  2. it is sent once with every field valid — what a visitor would send —
     which is what each test is held up against;
  3. for each test, the page is read again (another fresh token) and the form
     sent with that one field broken.

How an answer is judged (:func:`judge`): refused (a 4xx, the form shown again
with words of refusal it did not have before, a redirect elsewhere), accepted
(the same answer as the valid submission), or worse — a server error, a
database's error message, or the value written back unencoded. A test whose
valid submission was itself refused proves nothing and says so.

What is sent, and under which authorization. A GET form is read like any
page with a query, as the other probes do. A POST form is a state-changing
request: it is sent only by a scan that carries the destructive
authorization (both keys), and each submission does what the form does — an
account registered, a message sent — once for the valid submission and once
per test. The plan says so to whoever approves it. A form named for what it
does (delete, cancel, purchase: ``actions.ACTION_WORDS``), a login (brute force's)
and a form that sends a file (file upload's) are left alone.

Everything is bounded: :data:`MAX_FORMS` forms and :data:`MAX_CASES` tests a
run, two requests a form and two a test (:func:`request_bound`), which is
what the plan's estimate counts.
"""

from __future__ import annotations

import html
import re
import secrets
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import date, timedelta
from decimal import Decimal, InvalidOperation
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit, urlunsplit

from app.enums import Confidence, Severity
from app.scanning import markup
from app.scanning.actions import action_word
from app.scanning.inputs import SUBMIT_HTTP, InputEntry
from app.scanning.normalize import RawFinding
from app.scanning.transport import (
    EgressDenied,
    NonDestructiveViolation,
    RequestFailed,
    ScopedHttpClient,
    ScopedResponse,
)
from app.urls import endpoint_identity

# ── Bounds ───────────────────────────────────────────────────────────────────

MAX_FORMS = 20
MAX_CASES = 80
# A form: its page read, and the valid submission. A test: the page read
# again (a fresh token), and the submission with one field broken.
REQUESTS_PER_FORM = 2
REQUESTS_PER_CASE = 2
RUN_BOUND = MAX_FORMS * REQUESTS_PER_FORM + MAX_CASES * REQUESTS_PER_CASE
# The longest value a test sends: "too long" past a page's maxlength, and the
# oversized value where a page gives none.
MAX_VALUE_CHARS = 5000
OVERSIZED_CHARS = 5000
# A value a plan proposes (a pattern breaker, an option not offered).
MAX_PROPOSED_CHARS = 200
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
# Field names that hold an amount of something: a negative one is a business
# rule broken, not only a format.
_AMOUNT_NAME = re.compile(
    r"amount|qty|quantity|price|count|total|sum|balance|credit|points|discount|"
    r"age|years|days|seats|units|items|number_of|num_",
    re.I,
)


# An input as the inventory has it, or a control as a page shows it now: the
# rules read from either are the same attributes.
Field = InputEntry | markup.Control


@dataclass(frozen=True)
class TestSpec:
    """One test of the catalog: the rule it breaks, and to whom it applies."""

    kind: str
    title: str  # what is sent, in a few words ("an empty value for a required field")
    rule: str  # the rule as the page states it, for the finding ("the page marks it required")
    applies: Callable[[InputEntry], bool]
    # Whether a server that takes the value has a business rule broken (an
    # amount below zero, a choice that is not offered), not only a format.
    business: bool = False
    # Whether the test asks the server to keep to a rule. "Oversized" and
    # "special characters" break none: only a failure or an echo counts.
    validation: bool = True


def _number(value: str) -> Decimal | None:
    try:
        n = Decimal(value.strip())
    except (InvalidOperation, AttributeError):
        return None
    return n if n.is_finite() else None


def _day(value: str) -> date | None:
    try:
        return date.fromisoformat(value.strip())
    except ValueError:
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
    """The page's pattern as a regular expression that must match the whole
    value (HTML anchors it so), or None when it cannot be read here."""
    if not entry.pattern or len(entry.pattern) > 200:
        return None
    try:
        return re.compile(f"(?:{entry.pattern})", re.ASCII)
    except (re.error, RecursionError, OverflowError):
        return None


def _numberish(entry: Field) -> bool:
    return entry.kind in _NUMERIC or (
        entry.kind in ("text", "") and entry.inputmode in ("numeric", "decimal")
    )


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
            lambda e: _numberish(e) and not e.min,
            business=True,
        ),
        TestSpec(
            "not_an_option",
            "a choice the page does not offer",
            "the page offers only {options}",
            lambda e: e.tag == "select" and bool(e.options),
            business=True,
        ),
        TestSpec(
            "special_characters",
            "quotes and angle brackets",
            "",
            lambda e: e.kind in _FREE_TEXT,
            validation=False,
        ),
        TestSpec(
            "oversized",
            f"a value of {OVERSIZED_CHARS:,} characters",
            "",
            lambda e: e.maxlength is None and e.kind in _FREE_TEXT,
            validation=False,
        ),
    )
}


def applicable(entry: InputEntry) -> list[str]:
    """The tests of the catalog that apply to ``entry``, in catalog order —
    none for an input the engine does not send: one its page's script sends,
    one of another site, one whose form is named for what it does."""
    if entry.submit != SUBMIT_HTTP or entry.kind in ("hidden", "file", "checkbox", "radio"):
        return []
    if _action_word(entry.form_action) is not None:
        return []
    return [kind for kind, spec in TESTS.items() if spec.applies(entry)]


def rule_text(kind: str, entry: InputEntry) -> str:
    spec = TESTS[kind]
    options = ", ".join(entry.options[:5]) + (" …" if len(entry.options) > 5 else "")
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

_SAFE_PROPOSED = re.compile(r"^[\x20-\x7e]*$")


def _token() -> str:
    return secrets.token_hex(3)


def valid_value(entry: Field, proposed: str | None = None) -> str:
    """A value the page would take for ``entry``: ``proposed`` when it keeps
    to every rule the page states, else one made for the field's type. Text
    carries a fresh token each time, so that a field the application wants
    unique (an e-mail, a user name) is not refused as taken."""
    if proposed is not None and keeps_rules(entry, proposed):
        return proposed
    kind = entry.kind
    name = entry.name.lower()
    if entry.tag == "select" or kind == "select":
        # The first real choice: a list often opens on an empty "Choose…".
        return next((o for o in entry.options if o), "")
    if kind == "email":
        value = f"rs.{_token()}@example.com"
    elif kind == "url":
        value = "https://example.com/"
    elif kind == "tel":
        value = "5550100"
    elif kind in _NUMERIC:
        value = _in_range(entry)
    elif kind in _DATES:
        value = entry.min if _day(entry.min) else entry.max if _day(entry.max) else "2021-01-01"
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
    elif re.search(r"user|login|handle|nick", name):
        value = f"rs_{_token()}"
    elif _numberish(entry):
        value = _in_range(entry)
    else:
        value = f"RiftScope test {_token()}"
    pattern = _pattern(entry)
    if pattern is not None and not pattern.fullmatch(value):
        value = next((c for c in _PATTERN_GUESSES if pattern.fullmatch(c)), value)
    return _fit(value, entry)


# Values tried, in order, for a field whose pattern the made-up value breaks.
_PATTERN_GUESSES = (
    "12345", "1234", "123456", "A1", "ab", "abc", "ABC", "abc123", "AB12 3CD", "a@b.co",
    "2021-01-01", "1",
)  # fmt: skip


def _fit(value: str, entry: Field) -> str:
    if entry.maxlength is not None and len(value) > entry.maxlength:
        value = value[: entry.maxlength]
    if entry.minlength is not None and len(value) < entry.minlength:
        value = value + "x" * (entry.minlength - len(value))
    return value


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
    """Whether ``value`` keeps to every rule the page states for ``entry``."""
    if len(value) > MAX_PROPOSED_CHARS or not _SAFE_PROPOSED.match(value):
        return False
    if entry.maxlength is not None and len(value) > entry.maxlength:
        return False
    if entry.minlength is not None and len(value) < entry.minlength:
        return False
    if (entry.tag == "select" or entry.kind == "select") and entry.options:
        return value in entry.options
    pattern = _pattern(entry)
    if pattern is not None and value and not pattern.fullmatch(value):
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
    the page states — or None when the test cannot be made for it. A value a
    plan proposes is taken only for a pattern breaker or a choice not offered,
    and only when it breaks exactly that rule."""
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
        guesses = [proposed] if proposed is not None else []
        guesses += ["rs!?", "0", "a", "ZZZZ", "-1", "RiftScope test", "1234567890123", "a b"]
        for guess in guesses:
            if (
                guess
                and len(guess) <= MAX_PROPOSED_CHARS
                and _SAFE_PROPOSED.match(guess)
                and not pattern.fullmatch(guess)
                and (entry.maxlength is None or len(guess) <= entry.maxlength)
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
        if (
            proposed
            and proposed not in entry.options
            and len(proposed) <= MAX_PROPOSED_CHARS
            and _SAFE_PROPOSED.match(proposed)
        ):
            return proposed
        return "riftscope-not-an-option"
    if kind == "special_characters":
        # Filled in with the case's own marker when it is sent (:func:`_marker`).
        return "{marker}"
    if kind == "oversized":
        return "A" * OVERSIZED_CHARS
    return None


def _longer(entry: InputEntry, length: int) -> str:
    """A value of the field's own kind, ``length`` characters long."""
    if entry.kind == "email":
        domain = "@example.com"
        return "r" * max(1, length - len(domain)) + domain
    if entry.kind == "url":
        start = "https://example.com/"
        return start + "a" * max(0, length - len(start))
    if entry.kind == "tel":
        return "5" * length
    return "a" * length


def _past(entry: InputEntry, bound: str, step: int) -> str | None:
    if entry.kind in _DATES:
        day = _day(bound)
        return (day + timedelta(days=step)).isoformat() if day is not None else None
    n = _number(bound)
    if n is None:
        return None
    unit = _number(entry.step) if entry.step and entry.step != "any" else None
    unit = unit if unit is not None and unit > 0 else Decimal(1)
    return _plain(n + unit * step)


def _marker() -> str:
    return f"rs{secrets.token_hex(4)}"


# ── The plan ─────────────────────────────────────────────────────────────────


def request_bound(plan: dict[str, Any] | None) -> int:
    """The most an input-test plan sends: two requests a form, two a test."""
    forms = (plan or {}).get("forms") or []
    cases = sum(len(f.get("cases") or []) for f in forms if isinstance(f, dict))
    return REQUESTS_PER_FORM * min(len(forms), MAX_FORMS) + REQUESTS_PER_CASE * min(
        cases, MAX_CASES
    )


def counts(plan: dict[str, Any] | None) -> tuple[int, int]:
    """(forms, tests) of an input-test plan."""
    forms = [f for f in (plan or {}).get("forms") or [] if isinstance(f, dict)]
    return len(forms), sum(len(f.get("cases") or []) for f in forms)


def for_destructive(plan: dict[str, Any], destructive: bool) -> dict[str, Any]:
    """``plan`` as a scan may run it: the POST forms are kept only in a scan
    that carries the destructive authorization; without it they are listed
    as left out, with why."""
    if destructive:
        return plan
    kept, left = [], list(plan.get("left_out") or [])
    for form in plan.get("forms") or []:
        if str(form.get("method", "GET")).upper() == "GET":
            kept.append(form)
            continue
        for case in form.get("cases") or []:
            left.append(
                {
                    "key": case.get("key", ""),
                    "name": case.get("name", ""),
                    "test": case.get("test", ""),
                    "reason": "the form is sent by POST: only a scan with the destructive "
                    "authorization sends it",
                }
            )
    return {**plan, "forms": kept, "left_out": left}


# ── Running it ───────────────────────────────────────────────────────────────

_FORM_TYPE = {"Content-Type": "application/x-www-form-urlencoded"}
# Controls a browser does not send.
_NOT_SENT = frozenset({"file", "image", "reset", "button"})
_CHOICES = frozenset({"checkbox", "radio"})
# Words a form shown again uses to refuse a value.
_REFUSAL = re.compile(
    r"\b(invalid|required|must|not valid|too long|too short|at least|at most|"
    r"exceeds?|incorrect|please (?:enter|provide|select|choose|use|fill)|not allowed|"
    r"not a valid|out of range|maximum|minimum|wrong|error|failed|cannot be|can't be|"
    r"is not|isn't|should be|has to be|only)\b",
    re.I,
)
_TAG = re.compile(r"<[^>]+>")
_SCRIPT_OR_STYLE = re.compile(r"<(script|style)\b.*?</\1\s*>", re.I | re.S)
_INVALID_MARK = re.compile(r'aria-invalid\s*=\s*["\']?true|role\s*=\s*["\']?alert', re.I)

ACCEPTED = "accepted"
REFUSED = "refused"
SERVER_ERROR = "server_error"
REFLECTED = "reflected"
INCONCLUSIVE = "inconclusive"
NOT_SENT = "not_sent"


@dataclass
class _LiveForm:
    """A form as its page has it now."""

    method: str
    action: str
    fields: list[tuple[str, str]]  # what a browser sends, page values in place
    controls: dict[str, markup.Control]
    password: bool
    has_file: bool
    cookie: str


def _send(
    client: ScopedHttpClient,
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    max_body: int | None = None,
) -> ScopedResponse | None:
    """One request, or None when it was refused or went unanswered. A halt
    and a spent request budget are not caught: they end the check."""
    try:
        if max_body is not None:
            return client.request(method, url, headers or None, body=body, max_body=max_body)
        return client.request(method, url, headers or None, body=body)
    except (EgressDenied, RequestFailed, NonDestructiveViolation):
        return None


def _action_word(url: str) -> str | None:
    try:
        return action_word(url)
    except ValueError:
        return None


def _cookies(resp: ScopedResponse | None) -> str:
    if resp is None:
        return ""
    pairs = []
    for line in resp.headers.get("set-cookie", "").split("\n"):
        pair = line.split(";", 1)[0].strip()
        if "=" in pair and all(32 < ord(c) < 127 for c in pair):
            pairs.append(pair)
    return "; ".join(pairs)


def _same_place(a: str, b: str) -> bool:
    pa, pb = urlsplit(a), urlsplit(b)
    return (pa.scheme, pa.netloc.lower(), pa.path or "/") == (
        pb.scheme,
        pb.netloc.lower(),
        pb.path or "/",
    )


def _live_form(client: ScopedHttpClient, page: str, method: str, action: str) -> _LiveForm | None:
    """The form that sends to ``action`` by ``method``, as ``page`` has it
    now, or None when the page does not show it (any more)."""
    resp = _send(client, "GET", page, {}, None, max_body=_PAGE_BYTES)
    if resp is None or resp.status != 200 or not resp.text:
        return None
    if not markup.looks_like_html(resp.headers.get("content-type", ""), resp.text):
        return None
    doc = markup.parse(resp.text)
    base = urljoin(page, doc.base_href) if doc.base_href else page
    for form in doc.forms:
        form_method = form.method if form.method in ("GET", "POST") else "GET"
        target = urljoin(base, form.action.strip()) if form.action.strip() else page
        if form_method != method or not _same_place(target, action):
            continue
        fields: list[tuple[str, str]] = []
        seen: set[str] = set()
        submitted = False
        for name, kind, value in form.inputs:
            if kind in _NOT_SENT or name in seen:
                continue
            if kind == "submit":
                if submitted:
                    continue
                submitted = True
            elif kind in _CHOICES:
                value = value or "on"
            seen.add(name)
            fields.append((name, value))
        return _LiveForm(
            method=form_method,
            action=target.split("#", 1)[0],
            fields=fields,
            controls={c.name: c for c in form.controls if c.name},
            password=form.password,
            has_file=any(kind == "file" for _n, kind, _v in form.inputs),
            cookie=_cookies(resp),
        )
    return None


def _filled(live: _LiveForm, samples: dict[str, str]) -> list[tuple[str, str]]:
    """Every field with a value the page would take: the page's own where it
    wrote one, else the plan's sample (when it keeps the rules), else one made
    for the field. All password fields get the same one (a confirmation
    field must match)."""
    password = f"Rs-{secrets.token_urlsafe(9)}9!"
    out = []
    for name, value in live.fields:
        control = live.controls.get(name)
        if control is not None and control.kind == "password":
            value = password
        elif not value and control is not None:
            value = valid_value(control, samples.get(name))
        out.append((name, value))
    return out


def _submit(
    client: ScopedHttpClient, live: _LiveForm, fields: list[tuple[str, str]]
) -> ScopedResponse | None:
    headers = {"Cookie": live.cookie} if live.cookie else {}
    if live.method == "GET":
        parts = urlsplit(live.action)
        url = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", urlencode(fields), ""))
        return _send(client, "GET", url, headers, None)
    return _send(client, "POST", live.action, {**_FORM_TYPE, **headers}, urlencode(fields).encode())


def _text(resp: ScopedResponse) -> str:
    body = (resp.text or "")[:_TEXT_CHARS]
    return html.unescape(_TAG.sub(" ", _SCRIPT_OR_STYLE.sub(" ", body)))


def _refusals(text: str) -> set[str]:
    return {m.group(0).lower() for m in _REFUSAL.finditer(text)}


def _location_path(resp: ScopedResponse) -> str:
    return urlsplit(resp.headers.get("location", "")).path


def judge(valid: ScopedResponse | None, probe: ScopedResponse | None) -> tuple[str, str]:
    """(outcome, why) of one test: how the answer to the broken value stands
    against the answer to the valid submission."""
    if probe is None:
        return NOT_SENT, "the request was refused by the scan's policy or went unanswered"
    if probe.status >= 500:
        return SERVER_ERROR, f"the server answered {probe.status}"
    if valid is None or valid.status >= 400:
        return INCONCLUSIVE, (
            "the valid submission was refused as well"
            + (f" ({valid.status})" if valid is not None else "")
            + ": the answer proves nothing"
        )
    if probe.status >= 400:
        return REFUSED, f"answered {probe.status}"
    if probe.status // 100 != valid.status // 100:
        return REFUSED, f"answered {probe.status} where the valid submission had {valid.status}"
    if 300 <= probe.status < 400:
        if _location_path(probe) == _location_path(valid):
            return ACCEPTED, f"redirected to {_location_path(probe) or '/'}, as the valid one was"
        return REFUSED, f"redirected to {_location_path(probe) or '/'} instead"
    new = _refusals(_text(probe)) - _refusals(_text(valid))
    if new:
        return REFUSED, "the answer has words of refusal the valid one did not: " + ", ".join(
            sorted(new)[:4]
        )
    if _INVALID_MARK.search(probe.text or "") and not _INVALID_MARK.search(valid.text or ""):
        return REFUSED, "the answer marks a field invalid"
    return ACCEPTED, f"answered {probe.status}, as the valid submission was, with no refusal"


@dataclass
class _Outcome:
    case: dict[str, Any]
    outcome: str
    why: str
    value_shown: str = ""
    status: int | None = None
    signature: str = ""


def _shown(value: str) -> str:
    """A value as the evidence shows it: a long one by its length."""
    if len(value) > 60:
        return f"{value[:20]}… ({len(value):,} characters)"
    return value if value else "(empty)"


def check_input_validation(
    client: ScopedHttpClient,
    base_url: str,
    plan: dict[str, Any] | None,
    error_signatures: tuple[str, ...] = (),
    results: list[dict[str, Any]] | None = None,
    asked: list[str] | None = None,
) -> Iterator[RawFinding]:
    """Run an approved input-test plan. ``results`` receives each test's
    outcome (the scan's coverage shows them), ``asked`` the inputs whose
    tests were sent and judged — what a later scan's "no longer observed"
    rests on."""
    results = results if results is not None else []
    asked = asked if asked is not None else []
    cases_left = MAX_CASES
    for form in ((plan or {}).get("forms") or [])[:MAX_FORMS]:
        if not isinstance(form, dict):
            continue
        cases = [c for c in form.get("cases") or [] if isinstance(c, dict)][:cases_left]
        cases_left -= len(cases)
        if not cases:
            continue
        yield from _test_form(client, form, cases, error_signatures, results, asked)
        if cases_left <= 0:
            break


def _record(results: list[dict[str, Any]], form: dict, o: _Outcome) -> None:
    results.append(
        {
            "key": o.case.get("key", ""),
            "name": o.case.get("name", ""),
            "test": o.case.get("test", ""),
            "method": form.get("method", ""),
            "action": urlsplit(str(form.get("action", ""))).path or "/",
            "value": o.value_shown,
            "outcome": o.outcome,
            "why": o.why,
            **({"status": o.status} if o.status is not None else {}),
        }
    )


def _test_form(
    client: ScopedHttpClient,
    form: dict[str, Any],
    cases: list[dict[str, Any]],
    signatures: tuple[str, ...],
    results: list[dict[str, Any]],
    asked: list[str],
) -> Iterator[RawFinding]:
    method = str(form.get("method", "GET")).upper()
    action = str(form.get("action", ""))
    page = str(form.get("page", "") or action)
    samples = {str(k): str(v) for k, v in (form.get("samples") or {}).items()}

    def skip_all(why: str) -> None:
        for case in cases:
            _record(results, form, _Outcome(case, NOT_SENT, why))

    if method not in ("GET", "POST") or not action:
        skip_all("the plan names no form to send")
        return
    word = _action_word(action)
    if word is not None:
        skip_all(f'the form is named for what sending it does ("{word}"): it is left alone')
        return
    live = _live_form(client, page, method, action)
    if live is None:
        skip_all("the form was not on its page any more (or the page did not answer)")
        return
    if live.has_file:
        skip_all("the form sends a file: that is the file-upload class's to test")
        return
    if live.password and _is_login(live):
        skip_all("the form is a login: that is brute force's to test")
        return
    valid_fields = _filled(live, samples)
    word = _action_word(live.action + "?" + urlencode(valid_fields))
    if word is not None:
        skip_all(f'a field names what sending the form does ("{word}"): it is left alone')
        return
    valid = _submit(client, live, valid_fields)
    if valid is None:
        skip_all(
            "the valid submission was refused by the scan's policy or went unanswered: "
            "nothing to hold the tests up against"
        )
        return
    plain = valid.text or ""

    by_input: dict[str, list[_Outcome]] = {}
    for case in cases:
        name = str(case.get("name", ""))
        test = str(case.get("test", ""))
        control = live.controls.get(name)
        if test not in TESTS or control is None or name not in dict(live.fields):
            o = _Outcome(case, NOT_SENT, "the field is not in the form as the page has it now")
            _record(results, form, o)
            continue
        entry = _entry_of(control, live)
        proposed = case.get("value")
        value = case_value(test, entry, proposed if isinstance(proposed, str) else None)
        if value is None:
            o = _Outcome(case, NOT_SENT, "no value breaks this rule for the field as it is now")
            _record(results, form, o)
            continue
        marker = ""
        if value == "{marker}":
            marker = _marker()
            value = f"{marker}'\"<{marker}>"
        fresh = _live_form(client, page, method, action) or live
        fields = _filled(fresh, samples)
        fields = [(n, value if n == name else v) for n, v in fields]
        probe = _submit(client, fresh, fields)
        outcome, why = judge(valid, probe)
        signature = ""
        if probe is not None and outcome != NOT_SENT:
            body = probe.text or ""
            signature = next((s for s in signatures if s in body and s not in plain), "")
            if signature and outcome != SERVER_ERROR:
                outcome, why = SERVER_ERROR, f'the answer shows an error message ("{signature}")'
            if marker and f"<{marker}>" in body:
                outcome, why = (
                    REFLECTED,
                    "the value is written back with its angle brackets as sent",
                )
        o = _Outcome(
            case,
            outcome,
            why,
            value_shown=_shown(value),
            status=probe.status if probe is not None else None,
            signature=signature,
        )
        _record(results, form, o)
        by_input.setdefault(name, []).append(o)
    for name, outcomes in by_input.items():
        judged = [o for o in outcomes if o.outcome not in (NOT_SENT, INCONCLUSIVE)]
        if judged:
            # Written as a finding's endpoint is compared (app/findings_scope.py).
            asked.append(f"{endpoint_identity(live.action, keep_query=False)} {name}")
        yield from _findings(live, name, outcomes)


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
        page="",
        name=control.name,
        tag=control.tag,
        kind=control.kind,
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
        inputmode=control.inputmode,
        options=list(control.options),
    )


# ── Findings ─────────────────────────────────────────────────────────────────

_CVSS_LOW = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N"
_CVSS_LOW_HARD = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N"
_CVSS_ERROR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
_CVSS_XSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"


def _evidence(live: _LiveForm, name: str, outcomes: list[_Outcome]) -> str:
    lines = [f"{live.method} {urlsplit(live.action).path or '/'} — field '{name}'"]
    for o in outcomes:
        test = str(o.case.get("test", ""))
        title = TESTS[test].title if test in TESTS else test
        status = f" [{o.status}]" if o.status is not None else ""
        lines.append(f"- {title}: sent {o.value_shown}{status} → {o.outcome}: {o.why}")
    return "\n".join(lines)[:4000]


def _findings(live: _LiveForm, name: str, outcomes: list[_Outcome]) -> Iterator[RawFinding]:
    path = urlsplit(live.action).path or "/"
    purpose = next((str(o.case.get("purpose", "")) for o in outcomes if o.case.get("purpose")), "")
    about = f" ({purpose})" if purpose else ""
    taken = [
        o for o in outcomes if o.outcome == ACCEPTED and TESTS[str(o.case.get("test"))].validation
    ]
    if taken:
        business = any(TESTS[str(o.case.get("test"))].business for o in taken)
        control = live.controls.get(name)
        entry = _entry_of(control, live) if control is not None else None
        rules = [
            rule_text(str(o.case.get("test")), entry)
            for o in taken
            if entry is not None and TESTS[str(o.case.get("test"))].rule
        ]
        yield RawFinding(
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
                    "a value outside it may be acted on — a person confirms what the "
                    "application did with it."
                    if business
                    else "A person confirms that the value was kept or used."
                )
            ),
            severity=Severity.MEDIUM if business else Severity.LOW,
            confidence=Confidence.MEDIUM,
            cwe="CWE-602",
            owasp_category="A04:2021",
            cvss_vector=_CVSS_LOW if business else _CVSS_LOW_HARD,
            endpoint=path,
            param=name,
            evidence=_evidence(live, name, outcomes),
            remediation=(
                "Validate every field on the server against the same rules the page states "
                "(required, length, pattern, type, range, the choices offered), and refuse the "
                "request when a value breaks one. Client-side checks are for the visitor's "
                "convenience only."
            ),
        )
    failed = [o for o in outcomes if o.outcome == SERVER_ERROR]
    if failed:
        sql = any(_sql_signature(o.signature) for o in failed)
        yield RawFinding(
            title=(
                f"A quote in field '{name}' breaks a database query"
                if sql
                else f"Unexpected input in field '{name}' makes the server fail"
            ),
            description=(
                f"Sent to the form at {path}, a value the page would refuse made the server "
                + (
                    "answer with a database's error message: the value appears to be placed "
                    "into the text of a query (possible SQL injection — the destructive SQL "
                    "injection class can show whether the query can be steered)."
                    if sql
                    else "fail (an error status or an error message) instead of refusing it. "
                    "An unhandled error can reveal internals and shows the value reached "
                    "code that did not expect it."
                )
            ),
            severity=Severity.MEDIUM if sql else Severity.LOW,
            confidence=Confidence.MEDIUM,
            cwe="CWE-89" if sql else "CWE-20",
            owasp_category="A03:2021" if sql else "A04:2021",
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N" if sql else _CVSS_ERROR,
            endpoint=path,
            param=name,
            evidence=_evidence(live, name, failed),
        )
    echoed = [o for o in outcomes if o.outcome == REFLECTED]
    if echoed:
        yield RawFinding(
            title=f"Form field '{name}' is written back unencoded",
            description=(
                f"Sent to the form at {path}, angle brackets in '{name}' came back in the "
                "answer as they were sent, not encoded. If that place in the page is read as "
                "HTML, a script in the value runs in the visitor's browser (cross-site "
                "scripting). A person confirms where the value lands."
            ),
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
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
        )


def _sql_signature(signature: str) -> bool:
    return bool(signature) and re.search(r"SQL|ORA-0|psycopg|SQLSTATE", signature) is not None
