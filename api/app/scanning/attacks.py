"""The destructive classes: what a scan sends once it is authorized to attack.

Four classes, each registered in ``destructive.DESTRUCTIVE_CHECKS``:

  - active SQL injection: a condition written into a parameter that the
    database answers (true and false give different pages), or a pause it
    takes when told to;
  - command injection: a command written into a parameter whose output comes
    back, or whose pause is taken;
  - brute force: a short list of default credentials tried on a login form;
  - file-upload abuse: a file with a script's name sent to an upload form,
    and asked for again to see whether it is served, or run.

They run only behind the two-key authorization (``destructive.py``), through
the scan's own client: every request passes the scope, the window, the request
budget, the rate limit and the kill switch, exactly as a read does.

What they do not do. Each proves that a weakness is there and stops:

  - the SQL conditions are ``AND`` conditions. One written with ``OR`` would
    be true for every row, and in an UPDATE or a DELETE that is every row
    changed or gone;
  - no data is read out of the database, no table is named;
  - the commands are ``echo`` of a sum, ``sleep`` and their Windows
    counterparts. Nothing is read, written or started;
  - an uploaded file holds a marker and one multiplication. A file that was
    sent stays where the application put it: the stage says which, so that
    they can be removed;
  - a login that accepts a default password is reported, and nothing is done
    with the session it gave;
  - a form or a link that is named for what sending it does (``/cart/add``,
    ``/account/delete``: ``actions.ACTION_WORDS``), and a form that asks for a
    password and is not a login, are left alone: an attack class shows that a
    door opens, it does not press the button behind it.

How a form is sent. As its page has it and as a browser sends it
(app/scanning/forms.py): the boxes the page ticks and no others, the option
a list shows as chosen, the text in a text area, the button the form is sent
with; the cookies its page set, the page it is sent from (``Referer``) and
the site (``Origin``), in the page's encoding. One field holds what the
class writes; a text field the page leaves empty is filled with something of
its kind, a field the page keeps from its visitor is left as it is. Sent any
other way, an application that guards its forms against forged requests, or
catches robots with a field no visitor sees, refuses the form before it
reads the value under test — and a form sent with every box ticked changes
more than the field that is attacked.

What they do all the same, and the plan says to whoever approves it
(:data:`EFFECTS`): a form that is attacked is sent dozens of times, and what
sending it does — a comment posted, a message mailed — happens each time; a
login is sent wrong passwords, and an account that locks after a few may lock;
uploaded files stay.

Everything a class sends is bounded for the run, and the bounds are what the
plan's estimate counts (:data:`RUN_BOUND`).
"""

from __future__ import annotations

import html
import re
import secrets
import weakref
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from app.enums import Confidence, DestructiveClass, Severity, TestClass
from app.scanning import attack_values, filters, forms, markup, proof, reflection
from app.scanning.actions import NOWHERE, action_word
from app.scanning.answers import Usual as _Usual
from app.scanning.crawl import path_template
from app.scanning.normalize import RawFinding
from app.scanning.transport import (
    EgressDenied,
    NonDestructiveViolation,
    RequestFailed,
    ScopedHttpClient,
    ScopedResponse,
)
from app.urls import endpoint_identity

# Whose turn it is in what a run remembers: an attack class — or the check
# whose state-changing tactics write to the same forms and functions
# (app/scanning/write_tactics.py), and are held to the same allowances.
Tested = DestructiveClass | TestClass

# ── Bounds ───────────────────────────────────────────────────────────────────

# Parameters one class attacks in the whole run. A site shows the same search
# box and the same links on every page; a parameter is attacked once, where it
# was first seen, and past this number the class says that it left some.
MAX_POINTS_PER_RUN = 30
# …and, beside those, of the places a page's forms and links do not show: a
# segment of a path, a cookie the application set, a request header, a field
# of a body a page's script sends (app/scanning/places.py).
MAX_PLACE_POINTS_PER_RUN = 16
# How long a pause a time-based probe asks for, in seconds. Long enough to
# stand out from a page's own time, short enough to stay inside one request's
# timeout — a probe is left out when the scan's timeout would not cover it.
DELAY_SECONDS = 3
# How often a condition the page seemed to follow is asked again before it is
# believed: each time the page as it is, the condition true, the condition
# false. A page can vary by itself in a piece its first readings happened to
# agree on — the time it took to make, a counter — and a false condition that
# "took it away" twice did nothing of the kind.
CONFIRM_ROUNDS = 4
# How many of the values a class has (app/scanning/attack_values.py) one
# place is sent: a set may hold more, and those that fit what is known of the
# place — the database an error named — are the ones tried.
MAX_CONDITIONS_PER_POINT = 4
MAX_SQL_PAUSES_PER_POINT = 6
MAX_PRINTS_PER_POINT = 8
MAX_COMMAND_PAUSES_PER_POINT = 6
# The most one parameter costs: the page twice as it is, the quote, the true
# and false pairs and the repeat of one, the confirmation of one that was
# followed, the pauses and the two requests that confirm one.
# …and, where a filter refused the value and filters are in scope, a control
# and the other spellings of it (app/scanning/filters.py).
SQL_REQUESTS_PER_POINT = (
    2
    + 1
    + 2 * MAX_CONDITIONS_PER_POINT
    + 2
    + 3 * CONFIRM_ROUNDS
    + MAX_SQL_PAUSES_PER_POINT
    + 2
    + filters.REQUESTS_PER_PLACE
)
# …the page as it is, the commands that print, the repeat, those that pause
# and the two that confirm one; and a filter's control and spellings.
COMMAND_REQUESTS_PER_POINT = (
    1 + MAX_PRINTS_PER_POINT + 1 + MAX_COMMAND_PAUSES_PER_POINT + 2 + filters.REQUESTS_PER_PLACE
)
# Login forms a run guesses at, and the sign-in addresses it asks for when no
# page it was given holds one.
MAX_LOGIN_FORMS = 2
LOGIN_PATHS = ("/login", "/signin", "/admin/login", "/user/login", "/admin", "/wp-login.php")
# Upload forms a run sends files to, and where it looks for each file when
# the answer does not say.
MAX_UPLOAD_FORMS = 2
MAX_UPLOAD_LOOKUPS = 3

# The user names and passwords products ship with and people leave in place.
# A dozen: enough to find the door left open, not a dictionary.
DEFAULT_CREDENTIALS: tuple[tuple[str, str], ...] = (
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "admin123"),
    ("admin", "123456"),
    ("admin", "changeme"),
    ("administrator", "administrator"),
    ("root", "root"),
    ("root", "toor"),
    ("test", "test"),
    ("user", "user"),
    ("guest", "guest"),
    ("demo", "demo"),
)
# What a finding shows in place of a default password that was accepted. The
# finding names the account and the entry of DEFAULT_CREDENTIALS instead, as
# the network services' default credentials do (app/scanning/netcreds.py):
# a credential that worked is not written down in clear.
MASK = "********"


def default_entry(user: str, password: str) -> str:
    """How a finding names a pair of DEFAULT_CREDENTIALS without its password."""
    entry = DEFAULT_CREDENTIALS.index((user, password)) + 1
    return (
        f"the password {MASK} (entry {entry} of the {len(DEFAULT_CREDENTIALS)} "
        "default credentials the scan tries)"
    )


# One form: its page read before each attempt (for a fresh token), a wrong
# password first and last, each guess, and the wrong password again after a
# guess that looked accepted.
LOGIN_REQUESTS_PER_FORM = 2 * (len(DEFAULT_CREDENTIALS) + 3)
# One form: each file sent, and looked for — and two more files that are
# only sent: an SVG image and an XML document with an external entity that
# names the callback listener (app/scanning/xml_entities.py).
UPLOAD_KINDS = 5
UPLOAD_ENTITY_KINDS = 2
UPLOAD_REQUESTS_PER_FORM = UPLOAD_KINDS * (1 + MAX_UPLOAD_LOOKUPS) + UPLOAD_ENTITY_KINDS

# What the tests of the target's own sign-in send at most in one run
# (app/scanning/signin_tests.py, ``REQUEST_BOUND``; a test holds the two equal):
# wrong passwords for a name that does not exist and for one that does, the
# sign-in that follows, wrong one-time codes, and the reset form.
SIGN_IN_TEST_REQUESTS = 92
SIGN_IN_WRONG_PASSWORDS = 3
SIGN_IN_WRONG_CODES = 10
# Wrong passwords in a row for one further account, to see whether a sign-in
# ever limits them.
SIGN_IN_PASSWORD_TRIES = 10
# What the SQL injection class sends the target's own sign-in at most
# (signin_tests.SQL_REQUEST_BOUND; a test holds the two equal): for each of
# the two fields, sign-ins as a user that does not exist — unattacked twice,
# with a quote and with two, and the pauses.
SIGN_IN_SQL_REQUESTS = 88

# The most each class sends in one run, beyond the one read of each page the
# classes share (:func:`page_reads`). The planner's estimate adds these up.
RUN_BOUND: dict[DestructiveClass, int] = {
    DestructiveClass.ACTIVE_SQL_INJECTION: (
        (MAX_POINTS_PER_RUN + MAX_PLACE_POINTS_PER_RUN) * SQL_REQUESTS_PER_POINT
        + SIGN_IN_SQL_REQUESTS
    ),
    DestructiveClass.COMMAND_INJECTION: (
        (MAX_POINTS_PER_RUN + MAX_PLACE_POINTS_PER_RUN) * COMMAND_REQUESTS_PER_POINT
    ),
    DestructiveClass.BRUTE_FORCE: (
        len(LOGIN_PATHS) + MAX_LOGIN_FORMS * LOGIN_REQUESTS_PER_FORM + SIGN_IN_TEST_REQUESTS
    ),
    DestructiveClass.FILE_UPLOAD_ABUSE: MAX_UPLOAD_FORMS * UPLOAD_REQUESTS_PER_FORM,
}


# What a class does to the target beside showing a weakness, for the plan a
# reviewer approves: one clause each.
EFFECTS: dict[DestructiveClass, str] = {
    DestructiveClass.ACTIVE_SQL_INJECTION: (
        f"each form and link it attacks is sent up to {SQL_REQUESTS_PER_POINT} times per "
        "field, and whatever sending it does (a comment posted, a message mailed) happens "
        "each time. Where the scan signs in with a form: the target's own sign-in is also "
        "sent sign-ins as a user that does not exist, with a quote or a pause written into "
        "the user name and into the password — failed sign-ins all, for no account of the "
        "target, and never a condition that could sign anyone in. Beside forms and links, up "
        f"to {MAX_PLACE_POINTS_PER_RUN} other places are attacked the same way: path segments "
        "that hold an id, cookies the application set that are not the session, the request "
        "headers Referer, X-Forwarded-For and User-Agent, and the fields of a body a page's "
        "script was seen to send"
    ),
    DestructiveClass.COMMAND_INJECTION: (
        f"each form and link it attacks is sent up to {COMMAND_REQUESTS_PER_POINT} times per "
        f"field, with the same effect; and up to {MAX_PLACE_POINTS_PER_RUN} other places (path "
        "segments, cookies, request headers, fields of a body a page's script sends)"
    ),
    DestructiveClass.BRUTE_FORCE: (
        f"a login is sent up to {len(DEFAULT_CREDENTIALS) + 2} wrong sign-ins, "
        f"{sum(1 for user, _ in DEFAULT_CREDENTIALS if user == 'admin')} of them for the user "
        "name admin: an account that locks after a few may be locked. Where the scan signs "
        f"in with a form: the target's own sign-in is also sent {SIGN_IN_WRONG_PASSWORDS} "
        f"wrong passwords for a user name that does not exist and {SIGN_IN_WRONG_PASSWORDS} "
        "for an account of the target, turn about, to see whether it tells them apart — and "
        "that account is then signed in once, properly: AN ACCOUNT THAT LOCKS AFTER "
        f"{SIGN_IN_WRONG_PASSWORDS} WRONG PASSWORDS IS LOCKED, and the run says so. Where "
        "the target has a further account that signs in with a form, that account — never "
        f"the scan's own — is then sent {SIGN_IN_PASSWORD_TRIES} more wrong passwords in a "
        "row and signed in once more, to see whether the sign-in ever limits them: AN "
        "ACCOUNT THAT LOCKS IS LOCKED, AND THE RUN CANNOT UNLOCK IT. Where a "
        "login asks for a one-time code on a step of its own, a second session of that "
        f"account is sent up to {SIGN_IN_WRONG_CODES} wrong codes and then the right one"
    ),
    DestructiveClass.FILE_UPLOAD_ABUSE: (
        f"up to {UPLOAD_KINDS + UPLOAD_ENTITY_KINDS} small files per upload form are left on "
        "the target, named in the scan's timeline: a page of markup, scripts that hold one "
        "multiplication, and — where the form takes such a file and a callback listener is "
        "configured — an SVG image and an XML document whose one external entity names the "
        "listener. An upload form its page's script sends is sent the same files, to "
        "where the scan's browser saw the script send one (the browser itself sends "
        "nothing)"
    ),
}


def page_reads(pages: int, signed_in: bool = False) -> int:
    """What reading ``pages`` pages for their forms and links costs: one GET
    each, shared by every class that runs — and one more each in a scan that
    is signed in, where the brute-force class reads a page again as a visitor
    who is not (a signed-in visitor is not shown the login form)."""
    return max(pages, 0) * (2 if signed_in else 1)


_CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
_FORM_TYPE = {"Content-Type": "application/x-www-form-urlencoded"}

# ── What a run remembers ─────────────────────────────────────────────────────


@dataclass
class RunState:
    """What the destructive classes of one run know between pages: the pages
    read, what was already attacked, and what is to be said beside findings."""

    pages: dict[str, ScopedResponse | None] = field(default_factory=dict)
    # Per class: the (method, path, parameter) or form already attacked.
    done: dict[str, set[tuple[str, ...]]] = field(default_factory=dict)
    looked_for_logins: bool = False
    # What this run's uploaded files are named by, and how many it has sent:
    # one name for all of them, so that they can be found and removed.
    tag: str = field(default_factory=lambda: secrets.token_hex(4))
    uploaded: int = 0
    # Per class: sentences for the stage's detail — files left on the target,
    # forms left alone, a login that began to refuse.
    notes: dict[str, list[str]] = field(default_factory=dict)
    # The parts of a class that sent what they ask, by class (:meth:`ran`).
    parts: dict[str, set[str]] = field(default_factory=dict)
    # What the classes write after a value (app/scanning/attack_values.py):
    # the built-in values, unless the run was given a set of its own.
    values: attack_values.AttackValues = field(default_factory=lambda: attack_values.DEFAULT)
    # The project's switch for proof of impact (app/scanning/proof.py): off
    # unless a person set it. And what such a proof read, for the run.
    proof_allowed: bool = False
    proofs: list[proof.Read] = field(default_factory=list)
    # The project's Rules of Engagement put filters in scope
    # (app/scanning/filters.py): a value a filter refuses is then tried in
    # other spellings.
    filters_in_scope: bool = False
    # Findings that a filter can be passed, for the run to file (one a run).
    filter_findings: list[RawFinding] = field(default_factory=list)
    filter_reported: bool = False
    # What the classes learned on the way (app/scanning/facts.py): (kind,
    # value, where), for the run's notes.
    learned: list[tuple[str, str, str]] = field(default_factory=list)
    # The run's out-of-band session (app/oast/session.py), where a callback
    # address is configured: the upload class hands the target files whose
    # external entity names it. And the run's browser, while the upload
    # class runs, where there is one: it says what a page's script sends of
    # an upload form (it sends none of it).
    oob: Any = None
    browser: Any = None
    # The upload forms a page's script sends that the browser was asked
    # about in this run, by kind of page and file field: each once, and no
    # more of them than the plan counts loads of a page for.
    script_reads: set[tuple[str, str]] = field(default_factory=set)
    # The one place a run is aimed at — the retest of one finding
    # (app/scanning/retest_plans.py): its path, and the parameter or place
    # there ("" for a form or a function taken as a whole). None: a run
    # attacks whatever it comes across, as it always has.
    aim: tuple[str, str] | None = None

    def aimed_at(self, key: tuple[str, ...]) -> bool:
        """Whether ``key`` — what a class is about to claim: (method, path),
        (method, path, parameter), (method, path, kind, name) or (path,) — is
        the place the run is aimed at. A run aimed at nothing attacks all."""
        if self.aim is None:
            return True
        path, name = self.aim
        parts = [str(part) for part in key]
        if path not in {endpoint_identity(part, keep_query=False) for part in parts[:2]}:
            return False
        return not name or len(parts) <= 2 or name in parts[2:]

    def claim(self, test_class: Tested, key: tuple[str, ...], limit: int, kind: str = "") -> bool:
        """Whether ``key`` is this class's to attack now: not attacked before
        in this run, and the run's allowance for the class not yet spent.
        ``kind`` names an allowance of its own beside the class's first (a
        sign-in function of an API beside a login form). In a run aimed at
        one place, nothing else is anybody's to attack."""
        if not self.aimed_at(key):
            return False
        seen = self.done.setdefault(f"{test_class.value} {kind}".strip(), set())
        if key in seen:
            return False
        if len(seen) >= limit:
            self.left_beyond(test_class, limit)
            return False
        seen.add(key)
        return True

    def left_beyond(self, test_class: Tested, limit: int) -> None:
        """Say that more was found than the class attacks in one run."""
        self.note(
            test_class,
            f"more than the {limit} this class attacks in one run were found: the rest were left",
        )

    def note(self, test_class: Tested, text: str) -> None:
        said = self.notes.setdefault(test_class.value, [])
        if text not in said:
            said.append(text)

    def ran(self, test_class: Tested, part: str) -> None:
        """A part of ``test_class`` sent what it asks: what the coverage
        catalog reads (app/methodology.py, ``SUBTESTS``)."""
        self.parts.setdefault(test_class.value, set()).add(part)


# A scan has one client, and the client lives as long as the run.
_RUNS: weakref.WeakKeyDictionary[ScopedHttpClient, RunState] = weakref.WeakKeyDictionary()


def state_of(client: ScopedHttpClient) -> RunState:
    state = _RUNS.get(client)
    if state is None:
        state = _RUNS[client] = RunState()
    return state


def parts_for(client: ScopedHttpClient, test_class: Tested) -> set[str]:
    """The parts of ``test_class`` that sent what they ask in this run."""
    state = _RUNS.get(client)
    return set(state.parts.get(test_class.value, ())) if state is not None else set()


def notes_for(client: ScopedHttpClient, test_class: Tested) -> list[str]:
    """What ``test_class`` has to say of this run beside its findings."""
    state = _RUNS.get(client)
    return list(state.notes.get(test_class.value, ())) if state is not None else []


# The most places a class's coverage entry names: a run's allowance for every
# class together is well under it.
MAX_ASKED_PATHS = 200


def asked_by(client: ScopedHttpClient, test_class: DestructiveClass) -> dict[str, list[str]]:
    """Where ``test_class`` attacked in this run: per path, the parameters it
    tried there, and "" where it took a form or a function as a whole. Read
    off what the classes claimed (:meth:`RunState.claim`), whose keys are
    (method, path) or (method, path, parameter) — a deployment's own function
    claims nothing, and so says nothing here."""
    state = _RUNS.get(client)
    if state is None:
        return {}
    out: dict[str, set[str]] = {}
    for allowance, keys in state.done.items():
        if allowance.split(" ", 1)[0] != test_class.value:
            continue
        for key in keys:
            if len(key) < 2:
                continue
            out.setdefault(str(key[1]), set()).add(str(key[2]) if len(key) > 2 else "")
    return {path: sorted(names) for path, names in sorted(out.items())[:MAX_ASKED_PATHS]}


# ── Sending ──────────────────────────────────────────────────────────────────


def _send(
    client: ScopedHttpClient,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    *,
    anonymous: bool = False,
) -> ScopedResponse | None:
    """One request, or None when it was refused or went unanswered. A halt
    and a spent request budget are not caught: they end the class."""
    try:
        return client.request(method, url, headers, body=body, anonymous=anonymous)
    except (EgressDenied, RequestFailed, NonDestructiveViolation):
        return None


def _read(client: ScopedHttpClient, url: str) -> ScopedResponse | None:
    """The page at ``url``, read once per run for every class."""
    state = state_of(client)
    if url not in state.pages:
        state.pages[url] = _send(client, "GET", url)
    return state.pages[url]


def _read_signed_out(client: ScopedHttpClient, url: str) -> ScopedResponse | None:
    """The page at ``url`` as a visitor who is not signed in is given it, read
    once per run. A scan without a session reads every page that way."""
    if getattr(client, "auth", None) is None:
        return _read(client, url)
    state = state_of(client)
    key = f"signed out {url}"
    if key not in state.pages:
        state.pages[key] = _send(client, "GET", url, anonymous=True)
    return state.pages[key]


def _document(resp: ScopedResponse | None) -> markup.Document | None:
    if resp is None or resp.status != 200 or not resp.text:
        return None
    if not markup.looks_like_html(resp.headers.get("content-type", ""), resp.text):
        return None
    return markup.parse(resp.text)


def _origin(url: str) -> tuple[str, str, int]:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    try:
        port = parts.port
    except ValueError:
        port = -1
    return scheme, (parts.hostname or "").lower(), port or (443 if scheme == "https" else 80)


def _resolve(page_url: str, doc: markup.Document, ref: str) -> str | None:
    """The address ``ref`` names on this page when it is on the page's own
    site, else None."""
    try:
        base = urljoin(page_url, doc.base_href) if doc.base_href else page_url
        target = urljoin(base, ref.strip() or page_url)
        if urlsplit(target).scheme.lower() not in ("http", "https"):
            return None
        return target if _origin(target) == _origin(page_url) else None
    except ValueError:
        return None


def _without_query(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))


def _cookies(resp: ScopedResponse | None) -> str:
    """The cookies an answer set, as the header that sends them back: an
    anonymous scan keeps no session, and a form's token is often bound to the
    cookie its page came with."""
    if resp is None:
        return ""
    pairs: list[str] = []
    for line in resp.headers.get("set-cookie", "").split("\n"):
        pair = line.split(";", 1)[0].strip()
        if "=" in pair and all(32 < ord(c) < 127 for c in pair):
            pairs.append(pair)
    return "; ".join(pairs)


# ── Forms and parameters ─────────────────────────────────────────────────────

# Controls a browser does not send, or that are not text to write into.
_NOT_SENT = frozenset({"file", "image", "reset", "button"})
_FILLERS = {
    "email": f"riftscope@{NOWHERE}",
    "url": f"http://{NOWHERE}/",
    "tel": "5550100",
    "date": "2020-01-01",
    "color": "#000000",
}
# A field that carries a token of the form's own: written into, the form is
# refused before the value under test is read.
_TOKEN_NAME = re.compile(r"csrf|xsrf|token|nonce|authenticity|viewstate|eventvalidation", re.I)


def _form_fields(form: markup.Form) -> list[tuple[str, str]]:
    """What a browser sends for ``form`` as its page has it — the values the
    page wrote, the boxes it ticks, the option a list shows as chosen, the
    text in a text area (app/scanning/forms.py) — once a visitor has done
    what the form needs to be taken at all: a text control that is empty
    filled with something of its kind, a box ticked where the page requires
    it or it is the consent to the page's terms, the first of a group of
    radio buttons with none chosen, the first real choice of a list that
    shows none. A field that is the page's own — hidden, read-only, kept from
    its visitor — is left as it is, and so is a password. Last, the button
    the form is sent with (a browser sends the one that was pressed)."""
    items = forms.items(form)
    groups: dict[str, list[int]] = {}
    for at, item in enumerate(items):
        if item.control.kind == "radio":
            groups.setdefault(item.control.name, []).append(at)
    first_of_none = {
        members[0] for members in groups.values() if not any(items[at].on for at in members)
    }
    out: list[tuple[str, str]] = []
    for at, item in enumerate(items):
        control, values, on = item.control, item.values, item.on
        if forms.pages_own(control) or control.kind == "password":
            pass
        elif control.kind == "checkbox":
            on = on or control.required or forms.consent(control)
        elif control.kind == "radio":
            on = on or at in first_of_none
        elif not on or not any(values):
            if control.tag == "select":
                choice = next((option for option in control.options if option), "")
                if choice:
                    values, on = [choice], True
            else:
                values, on = [_FILLERS.get(control.kind, "1")], True
        if on:
            out.extend((control.name, value) for value in values)
    if form.cut:
        # More controls than a page's are read in full: the rest go as they
        # are written, each once, rather than not at all.
        seen = {control.name for control in form.controls}
        for name, kind, value in form.inputs:
            if name not in seen and kind not in _NOT_SENT and kind != "submit":
                seen.add(name)
                filled = value or ("" if kind in ("hidden", "password") else "1")
                out.append((name, filled))
    if form.submitter is not None:
        out.append(form.submitter)
    return out


def _injectable(form: markup.Form) -> list[str]:
    """The fields of ``form`` a value can be written into and read by the
    application: not its tokens, its buttons or its tick boxes."""
    names: list[str] = []
    for name, kind, _value in form.inputs:
        if kind in _NOT_SENT or kind in forms.CHOICES or kind in ("submit", "password"):
            continue
        if _TOKEN_NAME.search(name) or name in names:
            continue
        names.append(name)
    return names


def _has_file(form: markup.Form) -> bool:
    return any(kind == "file" for _name, kind, _value in form.inputs)


def _deletes(url: str, fields: list[tuple[str, str]]) -> str | None:
    """The word that names what sending this would remove, or None: the
    address (``/account/delete``) or a field (``delete=1``)."""
    try:
        return action_word(url + ("&" if "?" in url else "?") + urlencode(fields))
    except ValueError:
        return None


@dataclass(frozen=True)
class Point:
    """One parameter to attack: where it is sent, with what beside it."""

    method: str  # GET or POST
    url: str  # where it is sent: without a query for a GET, which brings its own
    fields: tuple[tuple[str, str], ...]  # every field as it is sent unattacked
    name: str  # the one under test
    cookie: str = ""
    # The page it was found on: what a browser names as where the request
    # comes from. And the encoding a form on that page is sent in.
    page: str = ""
    charset: str = "utf-8"

    @property
    def value(self) -> str:
        return next((v for n, v in self.fields if n == self.name), "")

    @property
    def path(self) -> str:
        return urlsplit(self.url).path or "/"

    def send(self, client: ScopedHttpClient, value: str) -> ScopedResponse | None:
        fields = [(n, value if n == self.name else v) for n, v in self.fields]
        post = self.method != "GET"
        headers = {"Cookie": self.cookie} if self.cookie else {}
        if self.page:
            headers.update(forms.sent_from(self.page, post=post))
        sent = forms.encoded(fields, self.charset)
        if not post:
            return _send(client, "GET", f"{self.url}?{sent}", headers or None)
        return _send(client, "POST", self.url, {**_FORM_TYPE, **headers}, sent.encode())

    def where(self) -> str:
        return f"{self.method} {self.path}"


def _points(
    client: ScopedHttpClient, page_url: str, test_class: DestructiveClass
) -> Iterator[Point]:
    """The parameters of one page that are this class's to attack: those of
    its own address, of its forms and of the links it offers to its own site."""
    state = state_of(client)
    for point in points_of(client, page_url, lambda text: state.note(test_class, text)):
        if state.claim(test_class, (point.method, point.path, point.name), MAX_POINTS_PER_RUN):
            yield point


def points_of(
    client: ScopedHttpClient, page_url: str, note: Callable[[str], None] | None = None
) -> list[Point]:
    """Every parameter of one page that may be attacked, whoever attacks it:
    those of its own address, of its forms and of the links it offers to its
    own site — without a login (brute force's), a form that sends a file
    (the upload class's), a logout or an excluded path, and without anything
    named for what sending it does (``note`` is told of each of those)."""
    page = _read(client, page_url)
    found: list[Point] = []

    def add(
        method: str,
        url: str,
        fields: list[tuple[str, str]],
        names: list[str],
        charset: str = "utf-8",
        unsent: dict[str, str] | None = None,
    ) -> None:
        # A browser sends a GET form's fields in place of its action's query,
        # and a POST form's beside it.
        target = _without_query(url) if method == "GET" else url.split("#", 1)[0]
        if client.would_skip(target) is not None:
            return
        word = _deletes(url, fields)
        if word is not None:
            if note is not None:
                note(
                    f"{urlsplit(target).path or '/'} is named for what sending it does "
                    f'("{word}") and was not attacked: each probe would do it again'
                )
            return
        sent = {n for n, _v in fields}
        for name in names:
            if _TOKEN_NAME.search(name):
                continue
            # A field a browser sends nothing for as the page stands (one the
            # page disables) is attacked all the same — whoever attacks sends
            # it — beside the form as it is otherwise sent, with what the
            # page has in it.
            its = fields if name in sent else [*fields, (name, (unsent or {}).get(name, ""))]
            found.append(Point(method, target, tuple(its), name, _cookies(page), page_url, charset))

    try:
        own = parse_qsl(urlsplit(page_url).query, keep_blank_values=True)
    except ValueError:
        own = []
    if own:
        add("GET", page_url, own, list(dict.fromkeys(n for n, _ in own)))
    doc = _document(page)
    if doc is not None:
        for form in doc.forms:
            if form.method not in ("GET", "POST") or form.password or _has_file(form):
                continue  # a login is brute force's, an upload is the upload class's
            action = _resolve(page_url, doc, form.action)
            if action is not None:
                add(
                    form.method,
                    action,
                    _form_fields(form),
                    _injectable(form),
                    forms.page_charset(page),  # a form is sent in the encoding of its page
                    {name: value for name, _kind, value in reversed(form.inputs)},
                )
        for href in doc.links[:500]:
            link = _resolve(page_url, doc, href)
            if link is None or "?" not in link:
                continue
            try:
                query = parse_qsl(urlsplit(link).query, keep_blank_values=True)
            except ValueError:
                continue
            add("GET", link, query, list(dict.fromkeys(n for n, _ in query)))
    return found


def requests_of(
    client: ScopedHttpClient, page_urls: Sequence[str], limit: int
) -> tuple[list[tuple[str, str, str]], list[str]]:
    """The requests the pages of a run offer an engine to attack — each page
    as it is asked for, and each of its forms and links as a browser would
    send it: (method, address, body), without repeats, ``limit`` at most.
    And what was left out, in sentences. The same rules as the attack
    classes keep (:func:`points_of`): what they leave alone, an engine is
    not handed either."""
    out: list[tuple[str, str, str]] = []
    left: list[str] = []
    seen: set[tuple[str, str, str]] = set()

    def add(method: str, url: str, body: str = "") -> None:
        key = (method, url, body)
        if key not in seen and len(out) < limit:
            seen.add(key)
            out.append(key)

    for page_url in page_urls:
        if client.would_skip(page_url) is not None or _deletes(page_url, []) is not None:
            continue
        add("GET", page_url)
        for point in points_of(client, page_url, left.append):
            sent = forms.encoded(list(point.fields), point.charset)
            if point.method == "GET":
                add("GET", f"{point.url}?{sent}" if sent else point.url)
            else:
                add("POST", point.url, sent)
    return out, list(dict.fromkeys(left))


def _number() -> int:
    return 10_000 + secrets.randbelow(80_000)


def _took_the_pause(resp: ScopedResponse | None, usual_ms: int) -> bool:
    return resp is not None and resp.elapsed_ms >= usual_ms + DELAY_SECONDS * 900


def _did_not_pause(resp: ScopedResponse | None, usual_ms: int) -> bool:
    return resp is not None and resp.elapsed_ms < usual_ms + DELAY_SECONDS * 500


def _can_wait(client: ScopedHttpClient) -> bool:
    """Whether a request that pauses would be waited for at all."""
    return float(getattr(client, "timeout", 0) or 0) >= DELAY_SECONDS + 2


# ── Active SQL injection ─────────────────────────────────────────────────────

# A pause, per database, written after a text value and after a number. Each
# is one row's worth: a subquery the database works out once, not a pause for
# every row of a table.
_SQL_PAUSES: tuple[tuple[str, str, str], ...] = (
    ("MySQL", "' AND (SELECT 1 FROM (SELECT SLEEP({d}))riftscope) AND 'a' LIKE 'a", "text"),
    ("MySQL", " AND (SELECT 1 FROM (SELECT SLEEP({d}))riftscope)", "number"),
    ("PostgreSQL", "' AND 1=(SELECT 1 FROM pg_sleep({d})) AND 'a' LIKE 'a", "text"),
    ("PostgreSQL", " AND 1=(SELECT 1 FROM pg_sleep({d}))", "number"),
    ("SQL Server", "'; WAITFOR DELAY '0:0:{d}'--", "text"),
    ("SQL Server", "; WAITFOR DELAY '0:0:{d}'--", "number"),
)


def _sql_finding(point: Point, how: str, evidence: str, *, proven: bool) -> RawFinding:
    return RawFinding(
        title=f"SQL injection in parameter '{point.name}'"
        if proven
        else f"Parameter '{point.name}' causes a database error (possible SQL injection)",
        description=(
            f"The value of '{point.name}' is placed into the text of a database query. " + how
        ),
        severity=Severity.CRITICAL if proven else Severity.HIGH,
        confidence=Confidence.HIGH if proven else Confidence.MEDIUM,
        cwe="CWE-89",
        owasp_category="A03:2021",
        # AC:H where it was seen and not made to answer.
        cvss_vector=_CRITICAL if proven else "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        endpoint=point.path,
        param=point.name,
        evidence=evidence,
        check="active_sql_injection.in_parameter",
    )


def _sql_conditions(
    point: Point, values: attack_values.AttackValues | None = None
) -> list[tuple[str, str]]:
    """(what is written after the value for a true condition, for a false
    one), with ``{n}`` and ``{m}`` two different numbers: after a number where
    the value is one, after a text value, and after a text value the
    application wraps in wildcards (``LIKE '%value%'``: the value's own
    closing wildcard is written back, and the query's lands on the condition,
    which ``LIKE`` still holds with). From the run's values
    (app/scanning/attack_values.py), a bounded number a place."""
    values = values or attack_values.DEFAULT
    after_text = [
        v
        for v in values.of(attack_values.SQL_CONDITION, context=attack_values.TEXT)
        if v.context != attack_values.NUMBER
    ]
    chosen = after_text
    if point.value.isascii() and point.value.isdigit():
        # After a number: the first form written for one, then those for
        # text (a number is as often compared as text), then the rest.
        after_number = [
            v
            for v in values.of(attack_values.SQL_CONDITION, context=attack_values.NUMBER)
            if v.context == attack_values.NUMBER
        ]
        chosen = [*after_number[:1], *after_text[:2], *after_number[1:], *after_text[2:]]
    return [(v.text, v.pair) for v in chosen[:MAX_CONDITIONS_PER_POINT]]


def check_active_sql_injection(client: ScopedHttpClient, base_url: str) -> Iterator[RawFinding]:
    """Per parameter: a quote (does the database complain?), a condition that
    is true and one that is false (does the page follow it?), and — where
    neither showed anything — a pause (does the database take it?). Only
    ``AND`` conditions, and nothing is read out of the database."""
    for point in _points(client, base_url, DestructiveClass.ACTIVE_SQL_INJECTION):
        finding = _sql_point(client, point)
        if finding is not None:
            yield finding


def _past_the_filter(
    client: ScopedHttpClient,
    point: Any,
    usual_status: int,
    refused: ScopedResponse | None,
    test_class: DestructiveClass,
    tail: str,
) -> filters.Spelled | None:
    """The point, respelled so that the filter in front of the application
    serves it — or None: filters are not in scope for this project (noted,
    and nothing more is tried), or every spelling was refused."""
    state = state_of(client)
    where = f"{point.where()}, {point.name}"
    state.learned.append(
        (
            "filter",
            f"refuses a value that looks like an attack (HTTP "
            f"{refused.status if refused is not None else '—'})",
            where,
        )
    )
    if not state.filters_in_scope:
        state.note(
            test_class,
            f"a filter in front of the application refused the value at {where} (HTTP "
            f"{refused.status if refused is not None else '—'}): the place was not tested. "
            "Other spellings of a value are tried only where the project's Rules of "
            "Engagement put filters in scope",
        )
        return None
    respelled, reads_the_value = filters.passing(client, point, usual_status, tail)
    if respelled is None:
        state.note(
            test_class,
            f"a filter in front of the application refused the value at {where}"
            + (
                f" in every one of {len(filters.SPELLINGS)} spellings: the place was not tested"
                if reads_the_value
                else " whatever it held: the place was not tested"
            ),
        )
        return None
    if not state.filter_reported and refused is not None:
        state.filter_reported = True
        state.filter_findings.append(
            filters.can_be_passed(
                point.where(), point.name, refused.status, respelled.spelling, test_class.value
            )
        )
    return respelled


def filter_findings(client: ScopedHttpClient) -> list[RawFinding]:
    """What the classes of this run found of a filter that can be passed,
    handed over once."""
    state = state_of(client)
    found, state.filter_findings = list(state.filter_findings), []
    return found


def _proof_of_impact(
    client: ScopedHttpClient, point: Point, usual: _Usual, true: str, database: str
) -> proof.Read | None:
    """One harmless fact, read through the condition the page was just shown
    to follow: the database's version (app/scanning/proof.py). Only where the
    project allows proof, and only so many a run."""
    state = state_of(client)
    put = proof.question(true)
    if not state.proof_allowed or put is None:
        return None
    if not state.claim(
        DestructiveClass.ACTIVE_SQL_INJECTION,
        (point.method, point.path, point.name),
        proof.MAX_PROOFS_PER_RUN,
        kind="proof",
    ):
        return None
    plain = point.value

    def ask(predicate: str) -> bool | None:
        sent = plain + put(predicate)
        resp = point.send(client, sent)
        return None if resp is None else usual.same(resp, sent, plain)

    read = proof.sql_version(ask, database)
    if read is not None:
        state.proofs.append(read)
        where = f"{point.where()}, {point.name}"
        state.learned.append(("database", read.database, where))
        state.learned.append(("proof", read.says(), where))
    return read


def _sql_point(client: ScopedHttpClient, point: Point) -> RawFinding | None:
    plain = point.value
    first = point.send(client, plain)
    second = point.send(client, plain) if first is not None else None
    if first is None or second is None:
        return None
    usual = _Usual.of(first, second)

    # The quote. A database error the page does not show otherwise is a
    # finding of its own when nothing stronger follows.
    suspected: RawFinding | None = None
    values = state_of(client).values
    # The database an error names: which of the pauses is tried first.
    database = ""
    broken = plain + "'\"("
    resp = point.send(client, broken)
    if filters.blocked(resp, first.status):
        # A filter answered, not the application: nothing is known of it yet.
        climbed = _past_the_filter(
            client,
            point,
            first.status,
            resp,
            DestructiveClass.ACTIVE_SQL_INJECTION,
            "' AND '1' LIKE '1",
        )
        if climbed is None:
            return None
        point = climbed  # type: ignore[assignment]
        resp = point.send(client, broken)
    if resp is not None and reflection.database_error(first.text or "") is None:
        error = reflection.database_error(resp.text or "")
        if error is not None:
            database = attack_values.database_named(error[0])
            state_of(client).learned.append(
                ("database", database or error[0], f"{point.where()}, {point.name}")
            )
            suspected = _sql_finding(
                point,
                f"A quote in it made the page show a syntax error from {error[0]}, which it "
                "does not show otherwise. Conditions and pauses written into the value were "
                "not followed, so what can be done with it was not shown: a human must confirm.",
                f"{point.where()} with {point.name}={broken!r} -> HTTP {resp.status}\n{error[1]}",
                proven=False,
            )

    # A condition the page follows.
    conditions = _sql_conditions(point, values)
    if (
        usual is not None
        and conditions
        and state_of(client).filters_in_scope
        and not isinstance(point, filters.Spelled)
    ):
        # A filter may let a quote through and refuse a condition: asked
        # with the first one, as it is written.
        true_tail = conditions[0][0].format(n=1, m=1)
        tried = point.send(client, plain + true_tail)
        if filters.blocked(tried, first.status):
            climbed = _past_the_filter(
                client,
                point,
                first.status,
                tried,
                DestructiveClass.ACTIVE_SQL_INJECTION,
                true_tail,
            )
            if climbed is None:
                return suspected
            point = climbed  # type: ignore[assignment]
    if usual is not None:
        for true, false in conditions:
            seen = _follows_the_condition(client, point, usual, true, false)
            if seen is _VARIES:
                # The page changes by itself in what a condition seemed to
                # take away: another condition would only be another chance.
                break
            if seen is not None:
                read = _proof_of_impact(client, point, usual, true, database)
                return _sql_finding(
                    point,
                    "A condition written into the value is evaluated by the database: with "
                    "one that is true the page is the one the value alone gives, with one "
                    f"that is false it is another — {2 + CONFIRM_ROUNDS} times over with "
                    "different numbers, the page asked as it is in between. Whoever "
                    "can write a condition can ask the database anything, one answer at a "
                    "time. "
                    + (
                        f"Proof of impact, which this project allows: {read.says()} — read "
                        "through the same condition, one character at a time. Nothing else "
                        "was read from the database."
                        if read is not None
                        else "Nothing was read from it."
                    ),
                    seen
                    + (
                        f"\nProof of impact: {read.says()} ({read.requests} questions of "
                        "the kind \"is character 3 above 'm'?\")"
                        if read is not None
                        else ""
                    ),
                    proven=True,
                )

    # A pause the database takes.
    if _can_wait(client):
        usual_ms = max(first.elapsed_ms, second.elapsed_ms)
        numeric = plain.isascii() and plain.isdigit()
        pauses = [
            v
            for v in values.of(attack_values.SQL_PAUSE, database=database)
            if numeric or v.context != attack_values.NUMBER
        ][:MAX_SQL_PAUSES_PER_POINT]
        for pause in pauses:
            database, tail = pause.database or "a database", pause.text
            slow = point.send(client, plain + tail.format(d=DELAY_SECONDS))
            if not _took_the_pause(slow, usual_ms):
                continue
            quick = point.send(client, plain + tail.format(d=0))
            again = point.send(client, plain + tail.format(d=DELAY_SECONDS))
            if _did_not_pause(quick, usual_ms) and _took_the_pause(again, usual_ms):
                assert slow is not None and quick is not None and again is not None  # noqa: S101
                return _sql_finding(
                    point,
                    f"A pause written into the value in {database}'s syntax is taken by the "
                    "database: the answer came that much later, twice, and at once when the "
                    "pause asked for was zero. Whoever can make the database wait can ask it "
                    "anything, one answer at a time. Nothing was read from it.",
                    f"{point.where()} with {point.name}={plain + tail.format(d=DELAY_SECONDS)!r}"
                    f" -> answered after {slow.elapsed_ms} ms and {again.elapsed_ms} ms; with a "
                    f"pause of 0 after {quick.elapsed_ms} ms; unattacked after {usual_ms} ms",
                    proven=True,
                )
    return suspected


# What :func:`_follows_the_condition` answers for a page that seemed to follow
# a condition and, asked again, turned out to vary by itself.
_VARIES = "\x00the page varies by itself"


def _follows_the_condition(
    client: ScopedHttpClient, point: Point, usual: _Usual, true: str, false: str
) -> str | None:
    """Evidence that the page follows a condition written after the value, or
    None. Asked twice, with different numbers: the first pair may differ by
    chance, the second must differ the same way. A page that did both is then
    asked ``CONFIRM_ROUNDS`` times more — as it is, with the condition true,
    with it false — and has to answer the same way every time: a piece the
    page changes by itself shows itself there, in the page as it is or in the
    one whose condition is true, and what was taken for the database's answer
    is no finding."""
    plain = point.value
    before: tuple[int, frozenset[str]] | None = None
    shown = ""
    for round_ in range(2 + CONFIRM_ROUNDS):
        # Past the first two pairs, an answer that does not fit is the page
        # varying by itself — which ends the questions about this parameter.
        no_finding = _VARIES if round_ >= 2 else None
        n = _number()
        m = n + 1 + secrets.randbelow(1000)
        yes, no = plain + true.format(n=n, m=m), plain + false.format(n=n, m=m)
        if round_ >= 2:
            # The page as it is, once more: it must still be the page it was.
            unattacked = point.send(client, plain)
            if unattacked is None or not usual.same(unattacked, plain, plain):
                return no_finding
        with_true = point.send(client, yes)
        if with_true is None or not usual.same(with_true, yes, plain):
            return no_finding
        with_false = point.send(client, no)
        if with_false is None or usual.same(with_false, no, plain):
            return no_finding
        gone = usual.missing(with_false, no, plain)
        if with_false.status == usual.status and not gone:
            return no_finding  # it differs, but by nothing of the page that can be named
        if before is not None and before != (with_false.status, gone):
            return no_finding
        before = (with_false.status, gone)
        if round_ >= 2:
            continue  # the evidence is what the first two pairs showed
        shown = (
            f"{point.where()} with {point.name}={yes!r} -> the page as it is "
            f"(HTTP {with_true.status}); with {point.name}={no!r} -> "
            + (
                f"HTTP {with_false.status}"
                if with_false.status != usual.status
                else f"{len(gone)} part(s) of the page gone, e.g. {sorted(gone)[0][:120]!r}"
            )
        )
    return shown


# ── Command injection ────────────────────────────────────────────────────────

# A command that prints a sum, written after the value in the ways a shell is
# given one: after a separator, out of a quoted argument, in a substitution,
# on a line of its own; and Windows' own. ``{a}`` and ``{b}`` are two numbers;
# what comes back is their product, which the value itself never holds.
_PRINTS: tuple[str, ...] = (
    ";echo $(({a}*{b}))",
    "|echo $(({a}*{b}))",
    "&&echo $(({a}*{b}))",
    "';echo $(({a}*{b}));'",
    '";echo $(({a}*{b}));"',
    "$(echo $(({a}*{b})))",
    "\necho $(({a}*{b}))",
    "&set /a {a}*{b}&",
)
_PAUSES: tuple[str, ...] = (
    ";sleep {d};",
    "|sleep {d}",
    "$(sleep {d})",
    "';sleep {d};'",
    '";sleep {d};"',
    "&ping -n {n} 127.0.0.1&",
)


def _command_finding(point: Point, how: str, evidence: str, sure: bool) -> RawFinding:
    return RawFinding(
        title=f"Command injection in parameter '{point.name}'",
        description=(
            f"The value of '{point.name}' is placed into a command the server runs. " + how
        ),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH if sure else Confidence.MEDIUM,
        cwe="CWE-78",
        owasp_category="A03:2021",
        cvss_vector=_CRITICAL,
        endpoint=point.path,
        param=point.name,
        evidence=evidence,
        check="command_injection.in_parameter",
    )


def check_command_injection(client: ScopedHttpClient, base_url: str) -> Iterator[RawFinding]:
    """Per parameter: a command that prints the product of two numbers (does
    the product come back?), then one that pauses (is the pause taken?). The
    commands are ``echo``, ``sleep`` and Windows' ``set /a`` and ``ping`` of
    the machine itself: nothing is read, written or started."""
    for point in _points(client, base_url, DestructiveClass.COMMAND_INJECTION):
        finding = _command_point(client, point)
        if finding is not None:
            yield finding


def _printed(client: ScopedHttpClient, point: Point, tail: str, usual: str) -> str | None:
    """Evidence that the command in ``tail`` ran and its output came back."""
    a, b = _number(), _number()
    product = str(a * b)
    if product in usual:
        return None
    sent = point.value + tail.format(a=a, b=b)
    resp = point.send(client, sent)
    if resp is None or product not in (resp.text or ""):
        return None
    at = (resp.text or "").find(product)
    return (
        f"{point.where()} with {point.name}={sent!r} -> HTTP {resp.status}, and the page "
        f"holds {product} ({a} × {b}): "
        f"{(resp.text or '')[max(0, at - 60) : at + len(product) + 60]!r}"
    )


def _command_point(client: ScopedHttpClient, point: Point) -> RawFinding | None:
    plain = point.value
    usual = point.send(client, plain)
    if usual is None:
        return None
    values = state_of(client).values
    prints = [v.text for v in values.of(attack_values.COMMAND_PRINT)][:MAX_PRINTS_PER_POINT]
    if prints and state_of(client).filters_in_scope:
        # Does a filter answer for the application? Asked with the first echo;
        # where it does, the same commands are written another way.
        tried = point.send(client, plain + prints[0].format(a=3, b=5))
        if filters.blocked(tried, usual.status):
            climbed = _past_the_filter(
                client,
                point,
                usual.status,
                tried,
                DestructiveClass.COMMAND_INJECTION,
                prints[0].format(a=3, b=5),
            )
            if climbed is None:
                return None
            point = climbed  # type: ignore[assignment]
    for tail in prints:
        first = _printed(client, point, tail, usual.text or "")
        if first is None:
            continue
        again = _printed(client, point, tail, usual.text or "")
        if again is not None:
            return _command_finding(
                point,
                "A command written after the value ran, and what it printed came back in "
                "the page: the product of two numbers that were sent apart, twice with "
                "different numbers. Whoever can do that runs commands as the application "
                "does. The command was an echo; nothing else was run.",
                first + "\n" + again,
                sure=True,
            )
        break  # it came back once and not again: not a command's doing
    if not _can_wait(client):
        return None
    waits = [v.text for v in values.of(attack_values.COMMAND_PAUSE)]
    for tail in waits[:MAX_COMMAND_PAUSES_PER_POINT]:
        pause = {"d": DELAY_SECONDS, "n": DELAY_SECONDS + 1}
        none = {"d": 0, "n": 1}
        slow = point.send(client, plain + tail.format(**pause))
        if not _took_the_pause(slow, usual.elapsed_ms):
            continue
        quick = point.send(client, plain + tail.format(**none))
        repeat = point.send(client, plain + tail.format(**pause))
        if _did_not_pause(quick, usual.elapsed_ms) and _took_the_pause(repeat, usual.elapsed_ms):
            assert slow is not None and quick is not None and repeat is not None  # noqa: S101
            return _command_finding(
                point,
                "A command written after the value that only waits made the answer come "
                "that much later, twice, and at once when the wait asked for was zero. "
                "Nothing came back in the page, so this rests on timing alone: a human "
                "must confirm. The command was a sleep; nothing else was run.",
                f"{point.where()} with {point.name}={plain + tail.format(**pause)!r} -> "
                f"answered after {slow.elapsed_ms} ms and {repeat.elapsed_ms} ms; with a wait "
                f"of 0 after {quick.elapsed_ms} ms; unattacked after {usual.elapsed_ms} ms",
                sure=False,
            )
    return None


# ── Brute force ──────────────────────────────────────────────────────────────

_USER_FIELD = re.compile(r"user|login|email|mail|account|name|ident", re.I)
# What a login says once it has had enough.
_REFUSING = re.compile(
    r"too many|locked|temporarily (?:blocked|disabled)|try again (?:later|in)|captcha|rate limit",
    re.I,
)


@dataclass(frozen=True)
class _Login:
    """A form that signs someone in: where it posts and the two fields."""

    page: str
    action: str
    user: str
    user_kind: str
    password: str

    @property
    def path(self) -> str:
        return urlsplit(self.action).path or "/"


def _login_of(page_url: str, doc: markup.Document, form: markup.Form) -> _Login | None:
    """``form`` as a login, or None: one password field (two are a sign-up or
    a change of password), a field for the name before it, and sent by POST
    to this site."""
    passwords = [name for name, kind, _ in form.inputs if kind == "password"]
    if len(passwords) != 1 or form.method != "POST":
        return None
    before = form.inputs[: [n for n, _k, _v in form.inputs].index(passwords[0])]
    named = [(n, k) for n, k, _ in before if k in ("text", "email") and _USER_FIELD.search(n)]
    texts = named or [(n, k) for n, k, _ in before if k in ("text", "email")]
    action = _resolve(page_url, doc, form.action)
    if not texts or action is None:
        return None
    return _Login(page_url, _without_query(action), texts[-1][0], texts[-1][1], passwords[0])


@dataclass(frozen=True)
class _Answer:
    """What a login's answer is, as far as accepting and refusing differ:
    the status, where it sends the visitor, and whether it asks again."""

    status: int
    location: str
    asks_again: bool
    cookies: frozenset[str]
    refusing: bool

    @property
    def shape(self) -> tuple[int, str, bool]:
        return self.status, self.location, self.asks_again


def _answer(resp: ScopedResponse) -> _Answer:
    location = resp.headers.get("location", "")
    try:
        location = urlsplit(urljoin(resp.url, location)).path if location else ""
    except ValueError:
        location = ""
    doc = markup.parse(resp.text or "")
    names = frozenset(pair.split("=", 1)[0] for pair in _cookies(resp).split("; ") if pair)
    return _Answer(
        resp.status,
        location,
        any(f.password for f in doc.forms),
        names,
        resp.status == 429 or bool(_REFUSING.search(resp.text or "")),
    )


def _attempt(
    client: ScopedHttpClient, login: _Login, user: str, password: str
) -> ScopedResponse | None:
    """One sign-in, as a visitor who is not signed in: the form's page read
    for the token and the cookie it comes with, then the form sent."""
    page = _send(client, "GET", login.page, anonymous=True)
    doc = _document(page)
    if doc is None:
        return None
    form = next(
        (
            f
            for f in doc.forms
            if (found := _login_of(login.page, doc, f)) is not None and found.action == login.action
        ),
        None,
    )
    if form is None:
        return None
    fields = [
        (n, user if n == login.user else password if n == login.password else v)
        for n, v in _form_fields(form)
    ]
    headers = dict(_FORM_TYPE)
    if cookie := _cookies(page):
        headers["Cookie"] = cookie
    headers.update(forms.sent_from(login.page, post=True))
    sent = forms.encoded(fields, forms.page_charset(page))
    return _send(client, "POST", login.action, headers, sent.encode(), anonymous=True)


def _own_names(client: ScopedHttpClient) -> set[str]:
    """What the run's accounts sign in with: not guessed at, so that an
    account the run needs is not the one that gets locked — the scan's own,
    and each further account, whether it signs in with a form or a browser."""
    spec = getattr(getattr(client, "auth", None), "spec", None)
    fields = getattr(spec, "login_fields", None) or {}
    names = {str(v).lower() for v in fields.values() if v}
    held = getattr(client, "account_names", None)
    return names | (held() if callable(held) else set())


# ── Places beyond a page's forms and links ───────────────────────────────────

# The classes that attack a place whatever kind it is: they send a value and
# read the answer, and ask nothing else of where the value goes.
PLACE_CLASSES = frozenset(
    {DestructiveClass.ACTIVE_SQL_INJECTION, DestructiveClass.COMMAND_INJECTION}
)


class _PlaceAsPoint:
    """A place (app/scanning/places.py), handed to a routine written for a
    :class:`Point`. Its name stands in for the place until the finding is
    worded for what the place is (a header is not "parameter 'Referer'")."""

    def __init__(self, place: Any, stand_in: str) -> None:
        self._place = place
        self.name = stand_in
        self.method = place.method
        self.path = place.path
        self.value = place.value

    def send(self, client: ScopedHttpClient, value: str) -> ScopedResponse | None:
        return self._place.send(client, value)

    def where(self) -> str:
        return self._place.where()


def check_place(
    test_class: DestructiveClass, client: ScopedHttpClient, place: Any
) -> RawFinding | None:
    """One place that no form and no link of a page shows — a path segment,
    a cookie, a request header, a field of a body a script sends — attacked
    as this class attacks a form field. Out of an allowance of its own
    (MAX_PLACE_POINTS_PER_RUN); never an address the scan leaves alone or
    one named for what sending it does."""
    from app.scanning import place_probes

    if test_class not in PLACE_CLASSES or client.would_skip(place.url) is not None:
        return None
    state = state_of(client)
    word = _deletes(place.url, [])
    if word is not None:
        state.note(
            test_class,
            f'{place.path} is named for what sending it does ("{word}") and was not '
            "attacked: each probe would do it again",
        )
        return None
    if not state.claim(
        test_class,
        (place.method, place.path, place.kind, place.name),
        MAX_PLACE_POINTS_PER_RUN,
        kind="places",
    ):
        return None
    point = _PlaceAsPoint(place, place_probes._FIELD)
    finding = (
        _sql_point(client, point)  # type: ignore[arg-type]
        if test_class == DestructiveClass.ACTIVE_SQL_INJECTION
        else _command_point(client, point)  # type: ignore[arg-type]
    )
    return place_probes._reworded(finding, place) if finding is not None else None


def check_brute_force(client: ScopedHttpClient, base_url: str) -> Iterator[RawFinding]:
    """Default credentials on a login form: a dozen pairs, each tried once,
    as a visitor who is not signed in. Stops at the first pair that is
    accepted and when the login begins to refuse. Nothing is done with a
    session a guess was given."""
    state = state_of(client)
    pages = [base_url]
    if not state.looked_for_logins:
        state.looked_for_logins = True
        root = _without_query(base_url)
        pages += [urljoin(root, path) for path in LOGIN_PATHS]
    for page_url in pages:
        if client.would_skip(page_url) is not None:
            continue
        doc = _document(_read_signed_out(client, page_url))
        if doc is None:
            continue
        for form in doc.forms:
            login = _login_of(page_url, doc, form)
            if login is None or client.would_skip(login.action) is not None:
                continue
            if not state.claim(DestructiveClass.BRUTE_FORCE, ("POST", login.path), MAX_LOGIN_FORMS):
                continue
            yield from _guess(client, login)


def _guess(client: ScopedHttpClient, login: _Login) -> Iterator[RawFinding]:
    state = state_of(client)
    host = (urlsplit(login.action).hostname or "example.com").removeprefix("www.")

    def name(user: str) -> str:
        return f"{user}@{host}" if login.user_kind == "email" else user

    nobody = f"riftscope{secrets.token_hex(4)}"
    wrong = secrets.token_urlsafe(12)
    first = _attempt(client, login, name(nobody), wrong)
    if first is None:
        return
    refused = _answer(first)
    if refused.refusing:
        state.note(
            DestructiveClass.BRUTE_FORCE,
            f"{login.path} refused the first attempt (HTTP {first.status}): nothing was guessed",
        )
        return
    tried = 0
    own = _own_names(client)
    for user, password in DEFAULT_CREDENTIALS:
        if name(user).lower() in own or user in own:
            continue
        resp = _attempt(client, login, name(user), password)
        if resp is None:
            return
        tried += 1
        state.ran(DestructiveClass.BRUTE_FORCE, "default_passwords")
        got = _answer(resp)
        if got.refusing:
            state.note(
                DestructiveClass.BRUTE_FORCE,
                f"{login.path} began to refuse after {tried} attempt(s) (HTTP {resp.status}): "
                "it limits guessing, and the rest of the list was not tried",
            )
            return
        if got.shape == refused.shape:
            continue
        # It answered as it does not answer a wrong password. A wrong one
        # once more: if that is now answered differently too, the login has
        # changed its mind about everyone, not let this pair in.
        check = _attempt(client, login, name(nobody), wrong)
        if check is None or _answer(check).shape != refused.shape:
            state.note(
                DestructiveClass.BRUTE_FORCE,
                f"{login.path} answered differently after {tried} attempt(s), to a wrong "
                "password as well: taken for a limit on guessing, not for a password accepted",
            )
            return
        yield RawFinding(
            title=f"Login accepts default credentials ({user})",
            description=(
                f"The sign-in form at {login.path} accepted the user name '{name(user)}' with "
                "a password that products ship with and guessing lists start with. Anyone "
                "who finds the form can sign in as that account. The scan did nothing with "
                "the session it was given."
            ),
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH
            if got.cookies - refused.cookies or got.location != refused.location
            else Confidence.MEDIUM,
            cwe="CWE-1392",
            owasp_category="A07:2021",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            endpoint=login.path,
            param=login.user,
            evidence=(
                f"POST {login.path} with {login.user}={name(user)!r} and "
                f"{default_entry(user, password)} -> HTTP {resp.status}"
                + (f", sent on to {got.location}" if got.location else "")
                + f"; a wrong password before and after it -> HTTP {refused.status}"
                + (f", sent on to {refused.location}" if refused.location else "")
                + (", the form shown again" if refused.asks_again else "")
            ),
            check="brute_force.default_credentials",
        )
        return
    last = _attempt(client, login, name(nobody), wrong)
    if tried >= 5 and last is not None and _answer(last).shape == refused.shape:
        yield RawFinding(
            title="Login does not limit repeated failed attempts",
            description=(
                f"The sign-in form at {login.path} answered {tried + 2} wrong sign-ins in a "
                "row from one address the way it answered the first: none was slowed, "
                "refused or met with a challenge. Passwords can then be guessed at whatever "
                "rate the server answers. More attempts than these may still trip a limit: "
                "a human must confirm where it lies."
            ),
            severity=Severity.MEDIUM,
            confidence=Confidence.LOW,
            cwe="CWE-307",
            owasp_category="A07:2021",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            endpoint=login.path,
            param=login.user,
            evidence=(
                f"{tried + 2} POSTs to {login.path} with wrong passwords (the default list, "
                f"none accepted) -> each answered HTTP {refused.status}"
                + (", the form shown again" if refused.asks_again else "")
            ),
            check="brute_force.no_attempt_limit",
        )


# ── File-upload abuse ────────────────────────────────────────────────────────


@dataclass(frozen=True)
class _Upload:
    suffix: str
    mime: str
    # The file's text, with ``{tag}`` a marker and ``{a}``, ``{b}`` two
    # numbers: a server that runs the file answers with their product.
    text: str
    runs_as: str  # what would run it ("" = nothing: it is markup)


_UPLOADS: tuple[_Upload, ...] = (
    _Upload(".html", "text/html", "<!doctype html><title>{tag}</title><p>{tag}</p>", ""),
    _Upload(".php", "application/octet-stream", "{tag} <?php echo {a}*{b}; ?>", "PHP"),
    _Upload(".jsp", "application/octet-stream", "{tag} <%= {a}*{b} %>", "JSP"),
    _Upload(".aspx", "application/octet-stream", "{tag} <%= {a}*{b} %>", "ASP.NET"),
    # A script that says it is a picture, to an upload that goes by what the
    # browser says the file is.
    _Upload(".php", "image/gif", "GIF89a; {tag} <?php echo {a}*{b}; ?>", "PHP"),
)
assert len(_UPLOADS) == UPLOAD_KINDS  # noqa: S101 — the plan's estimate counts them
_RANK = {Severity.LOW: 1, Severity.MEDIUM: 2, Severity.CRITICAL: 3}


def _multipart(
    fields: list[tuple[str, str]],
    file_field: str,
    filename: str,
    mime: str,
    content: str,
    charset: str = "utf-8",
) -> tuple[dict[str, str], bytes]:
    """The form's fields and one file, as a browser writes them: in the
    encoding of the form's page (``charset``), a character that encoding
    lacks as a numeric reference."""
    boundary = f"----riftscope{secrets.token_hex(12)}"
    parts: list[bytes] = []
    for name, value in fields:
        safe = name.replace('"', "%22").replace("\r", "").replace("\n", "")
        parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{safe}"\r\n\r\n'
            f"{value}\r\n".encode(charset, "xmlcharrefreplace")
        )
    safe = file_field.replace('"', "%22").replace("\r", "").replace("\n", "")
    parts.append(
        f'--{boundary}\r\nContent-Disposition: form-data; name="{safe}"; '
        f'filename="{filename}"\r\nContent-Type: {mime}\r\n\r\n{content}\r\n'.encode()
    )
    parts.append(f"--{boundary}--\r\n".encode())
    return {"Content-Type": f"multipart/form-data; boundary={boundary}"}, b"".join(parts)


def _where_it_went(resp: ScopedResponse, action: str, filename: str) -> list[str]:
    """Where to look for a file that was just sent: what the answer names,
    then where uploads are commonly kept."""
    found: list[str] = []
    named = re.findall(
        r"""[^\s"'<>()]{0,300}""" + re.escape(filename), resp.headers.get("location", "")
    ) + re.findall(r"""[^\s"'<>()]{0,300}""" + re.escape(filename), resp.text or "")
    for ref in named:
        try:
            target = urljoin(resp.url, html.unescape(ref))
        except ValueError:
            continue
        if _origin(target) == _origin(action) and target not in found:
            found.append(target)
    for guess in (f"uploads/{filename}", f"/uploads/{filename}", filename):
        target = urljoin(action, guess)
        if target not in found:
            found.append(target)
    return found[:MAX_UPLOAD_LOOKUPS]


def check_file_upload_abuse(client: ScopedHttpClient, base_url: str) -> Iterator[RawFinding]:
    """An upload form is sent a page of markup and small scripts (PHP, JSP,
    ASP.NET; PHP once more named as a picture), each holding a marker and one
    multiplication, and each is asked for again: is it served, and does the
    server run it? The files stay where the application put them; the stage
    says which were sent.

    A form with no address of its own is one its page's script sends: where
    the run has a browser, the script's request is read there (never sent
    from there) and the files go where it would have sent one. Where the
    form takes such a file, an SVG image and an XML document with an
    external entity that names the callback listener are sent as well. And a
    form that takes the files without any of them being found again is
    reported as a lead, not left unsaid."""
    state = state_of(client)
    page = _read(client, base_url)
    doc = _document(page)
    if doc is None:
        return
    for form in doc.forms:
        file_fields = [name for name, kind, _ in form.inputs if kind == "file"]
        if not file_fields:
            continue
        action = _resolve(base_url, doc, form.action)
        if action is not None and form.method == "POST":
            to: _UploadTo | None = _UploadTo(
                "POST",
                action.split("#", 1)[0],
                _form_fields(form),
                file_fields[0],
                charset=forms.page_charset(page),
            )
        else:
            # No address of its own to post to: a form its page's script
            # sends. The scan's browser is asked what that script sends —
            # once for each kind of page and form, and no more often in a
            # run than the class attacks forms: the loads the plan counts.
            read = (path_template(urlsplit(base_url).path or "/"), file_fields[0])
            if read in state.script_reads:
                continue
            attacked = state.done.get(DestructiveClass.FILE_UPLOAD_ABUSE.value, ())
            if len(state.script_reads) >= MAX_UPLOAD_FORMS or len(attacked) >= MAX_UPLOAD_FORMS:
                state.left_beyond(DestructiveClass.FILE_UPLOAD_ABUSE, MAX_UPLOAD_FORMS)
                continue
            state.script_reads.add(read)
            to = _script_upload(client, state, base_url, form, file_fields[0])
        if to is None or client.would_skip(to.action) is not None:
            continue
        if not state.claim(
            DestructiveClass.FILE_UPLOAD_ABUSE, (to.method, to.path), MAX_UPLOAD_FORMS
        ):
            continue
        if cookie := _cookies(page):
            to.headers["Cookie"] = cookie
        to.headers.update(forms.sent_from(base_url, post=True))
        path, field_name = to.path, to.file_field
        worst: RawFinding | None = None
        sent_names: list[str] = []
        taken: list[str] = []
        for upload in _UPLOADS:
            state.uploaded += 1
            tag = f"riftscope-upload-{state.tag}-{state.uploaded}"
            a, b = _number(), _number()
            filename = f"{tag}{upload.suffix}"
            resp = to.send(client, filename, upload.mime, upload.text.format(tag=tag, a=a, b=b))
            if resp is None or resp.status >= 400:
                continue
            sent_names.append(filename)
            if not _says_no(resp):
                taken.append(filename)
            finding = _served(
                client, upload, resp, to.action, path, field_name, filename, tag, a, b
            )
            if finding is not None and (
                worst is None or _RANK[finding.severity] > _RANK[worst.severity]
            ):
                worst = finding
                if finding.severity == Severity.CRITICAL:
                    break  # it runs what it is sent: nothing more to show
        # …and, where the form takes such a file, an SVG image and a small
        # XML document whose one external entity names the callback listener.
        fetched = list(
            _entity_uploads(client, state, to, _accept_of(page.text if page else "", field_name))
        )
        sent_names += [name for name in to.sent if name not in sent_names]
        if sent_names:
            state.note(
                DestructiveClass.FILE_UPLOAD_ABUSE,
                f"{len(sent_names)} file(s) named riftscope-upload-{state.tag}-* were sent "
                f"to {path} and are still there (" + ", ".join(sent_names) + ")",
            )
        yield from fetched
        if worst is not None:
            yield worst
        elif taken:
            # Taken, and nowhere to be found: not nothing. A person who can
            # see where uploads are kept can say whether one is served.
            yield _taken_finding(to, taken)


@dataclass
class _UploadTo:
    """Where one upload form's file is sent, and what goes with it."""

    method: str
    action: str
    fields: list[tuple[str, str]]
    file_field: str
    headers: dict[str, str] = field(default_factory=dict)
    charset: str = "utf-8"
    # Its page's script sends it: the request was read in the scan's browser.
    by_script: bool = False
    # The files that were sent and not refused outright, by name.
    sent: list[str] = field(default_factory=list)

    @property
    def path(self) -> str:
        return urlsplit(self.action).path or "/"

    def send(
        self, client: ScopedHttpClient, filename: str, mime: str, content: str
    ) -> ScopedResponse | None:
        headers, body = _multipart(
            self.fields, self.file_field, filename, mime, content, self.charset
        )
        resp = _send(client, self.method, self.action, {**self.headers, **headers}, body)
        if resp is not None and resp.status < 400:
            self.sent.append(filename)
        return resp


# What an upload's answer says when it does not take the file, though it
# answers 200: read before a file is called "taken".
_UPLOAD_REFUSED = re.compile(
    r"not allowed|not permitted|not supported|unsupported|not accepted|rejected|refused|"
    r"invalid|forbidden|too large|only [\w ,./*]{1,60} (?:files?|images?|types?)|\berror\b|"
    r"\bfailed\b|tidak diizinkan|tidak didukung|ditolak|gagal",
    re.I,
)
_FILE_INPUT = re.compile(r"<input\b[^>]*>", re.I)
_ATTRIBUTE = r"""\b{name}\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"""
_PART_NAME = re.compile(r'name="([^"\r\n]*)"(?:; filename="([^"\r\n]*)")?')


def _says_no(resp: ScopedResponse) -> bool:
    """Whether an answer that is not an error still reads as a refusal."""
    return _UPLOAD_REFUSED.search((resp.text or "")[:8000]) is not None


def _attribute(tag: str, name: str) -> str:
    found = re.search(_ATTRIBUTE.format(name=name), tag, re.I)
    return next((g for g in found.groups() if g is not None), "") if found else ""


def _accept_of(page_text: str, field_name: str) -> str:
    """What a page says its file field accepts ("" = it does not say)."""
    for found in _FILE_INPUT.finditer(page_text or ""):
        tag = found.group(0)
        if _attribute(tag, "type").lower() == "file" and _attribute(tag, "name") == field_name:
            return html.unescape(_attribute(tag, "accept"))
    return ""


def _script_upload(
    client: ScopedHttpClient, state: RunState, page_url: str, form: markup.Form, file_field: str
) -> _UploadTo | None:
    """An upload form its page's script sends, as the script sends it: the
    scan's browser chooses a small file of the scan's own in the form and
    submits it, and hands back the request the script made — which is
    stopped in the browser and never sent (app/scanning/render.py,
    ``capture``). None, with the reason noted, where there is no browser to
    ask, or the script sends the file in a way this class does not send."""
    from app.scanning import script_forms

    tested = DestructiveClass.FILE_UPLOAD_ABUSE
    path = urlsplit(page_url).path or "/"
    browser = state.browser
    if browser is None or not getattr(browser, "alive", False):
        state.note(
            tested,
            f"an upload form on {path} names no address a browser posts it to — a script of "
            "its page sends it, where anything does — and was not tested: no browser in "
            "this run to see what the script sends",
        )
        return None
    names = [name for name, _kind, _value in form.inputs if name]
    seen = browser.capture(
        page_url,
        names,
        {},
        submit=True,
        file={"name": f"riftscope-upload-{state.tag}.txt", "mime": "text/plain", "text": "rs"},
    )
    request = seen.get("request") if isinstance(seen, dict) else None
    if not isinstance(request, dict):
        state.note(
            tested,
            f"an upload form on {path} is sent by its page's script, and the script sent "
            "nothing when the form was submitted with a file: not tested",
        )
        return None
    method, url = str(request.get("method") or "").upper(), str(request.get("url") or "")
    headers = {
        str(k).lower(): str(v)
        for k, v in (request.get("headers") or {}).items()
        if isinstance(k, str) and isinstance(v, str)
    }
    kind = headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if method not in ("POST", "PUT") or _origin(url) != _origin(page_url):
        state.note(
            tested,
            f"an upload form on {path} is sent by its page's script "
            + ("to another site" if method in ("POST", "PUT") else f"by {method or 'no method'}")
            + ": not tested",
        )
        return None
    if kind != "multipart/form-data":
        state.note(
            tested,
            f"an upload form on {path} is sent by its page's script as "
            f"{kind[:60] or 'a body of no stated kind'}, which this class does not send: not "
            "tested",
        )
        return None
    # What the script called each part: the file's, and the fields beside it.
    body = str(request.get("body") or "")
    parts = _PART_NAME.findall(body)
    named = next((name for name, filename in parts if filename), "")
    typed = seen.get("typed") if isinstance(seen.get("typed"), dict) else {}
    beside = [(name, str(typed.get(name, ""))) for name, filename in parts if not filename and name]
    return _UploadTo(
        method,
        url.split("#", 1)[0],
        beside if parts else _form_fields(form),
        named or str(seen.get("file_field") or "") or file_field,
        # What the page's own script added to its request, and the
        # application may ask for. Never its cookie: the session is the scan's.
        headers={
            k: v
            for k, v in headers.items()
            if k in script_forms._KEPT_HEADERS and k != "content-type"
        },
        by_script=True,
    )


def _entity_uploads(
    client: ScopedHttpClient, state: RunState, to: _UploadTo, accept: str
) -> Iterator[RawFinding]:
    """An SVG image and a small XML document, each with one external entity
    that names an address of the callback listener, sent to an upload form
    that takes such a file. A request arriving at the listener means
    something on the server opens uploaded files with a parser that resolves
    external entities (app/scanning/xml_entities.py)."""
    from app.scanning import xml_entities

    tested = DestructiveClass.FILE_UPLOAD_ABUSE
    kinds = xml_entities.accepts(accept)
    oob = state.oob
    if not kinds or oob is None:
        return  # not a form for such a file, or no callback address is configured
    if not oob.listening():
        state.note(
            tested,
            "no file with an external entity was sent: the callback listener is not "
            "running (python -m app.oast), and nobody would have heard it fetched",
        )
        return
    planted_as: dict[str, str] = {}
    # The addresses the target answered from: a callback from one of them is
    # the target's own doing.
    answered_from: set[str] = set()
    for kind, suffix, mime in xml_entities.UPLOAD_FILES:
        if kind not in kinds:
            continue
        state.uploaded += 1
        tag = f"riftscope-upload-{state.tag}-{state.uploaded}"
        filename = f"{tag}{suffix}"
        planted = oob.plant(
            to.path,
            to.file_field,
            f"{to.method} {to.path} with the file {filename} in '{to.file_field}', whose "
            "external entity names {url}",
            owner=xml_entities.UPLOAD_OWNER,
        )
        resp = to.send(client, filename, mime, xml_entities.upload_file(kind, planted.url, tag))
        if resp is not None and resp.status < 400:
            planted_as[planted.token] = kind
            answered_from.update(resp.resolved_ips or ())
    if not planted_as:
        return
    if oob.unanswered_of(xml_entities.UPLOAD_OWNER):
        oob.wait()
    for planted, hits in oob.heard(xml_entities.UPLOAD_OWNER):
        if planted.token in planted_as:
            yield xml_entities.uploaded_finding(
                planted, hits, answered_from, planted_as[planted.token]
            )


def _taken_finding(to: _UploadTo, taken: list[str]) -> RawFinding:
    scripts = [name for name in taken if not name.endswith(".html")]
    return RawFinding(
        title="Upload takes files with a script's name; where they went was not found",
        description=(
            f"The upload at {to.path}"
            + (" — a form its page's script sends —" if to.by_script else "")
            + " was sent small files named as scripts and as a page of markup, and "
            f"answered {len(taken)} of them as taken — no error, no word of refusal. None of "
            "them was found again where the answer pointed or where uploads are commonly "
            "served, so whether one is served, or run, is not known: this is a lead. An "
            "upload that takes a file by any name stores what a visitor chooses; if the "
            "folder is ever served, or another function reads from it, that is stored "
            "script. A person who can see where uploads are kept must say where these "
            "went and whether they can be reached. The files are still on the server."
        ),
        severity=Severity.LOW,
        confidence=Confidence.MEDIUM,
        cwe="CWE-434",
        owasp_category="A04:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
        endpoint=to.path,
        param=to.file_field,
        evidence=(
            f"{to.method} {to.path} with a file in '{to.file_field}' was answered as taken "
            f"for: {', '.join(taken)}"
            + (f" ({len(scripts)} of them named as a script)" if scripts else "")
            + ". Asked for again, none was found; where it went was not found."
        ),
        check="file_upload_abuse.script_name_taken",
    )


def _served(
    client: ScopedHttpClient,
    upload: _Upload,
    resp: ScopedResponse,
    action: str,
    path: str,
    field_name: str,
    filename: str,
    tag: str,
    a: int,
    b: int,
) -> RawFinding | None:
    """What became of one file: the finding for it, or None when it could not
    be found again."""
    for target in _where_it_went(resp, action, filename):
        got = _send(client, "GET", target)
        if got is None or got.status != 200 or tag not in (got.text or ""):
            continue
        text = got.text or ""
        served_at = urlsplit(target).path
        ctype = got.headers.get("content-type", "").split(";")[0].strip().lower()
        sent_as = f" (sent as {upload.mime})" if upload.mime.startswith("image/") else ""
        evidence = (
            f"POST {path} with the file {filename}{sent_as} in '{field_name}' -> "
            f"HTTP {resp.status}; GET {served_at} -> HTTP 200, {ctype or 'no content type'}"
        )
        if upload.runs_as and str(a * b) in text and f"{a}*{b}" not in text:
            return RawFinding(
                title="Uploaded script is executed by the server",
                description=(
                    f"The upload form at {path} took a {upload.runs_as} file, stored it where "
                    "the web server serves it, and the server ran it: asked for, it answered "
                    "with the product of two numbers the file only held apart. Whoever can "
                    "upload can run code as the application. The file computed that product "
                    "and nothing else; it is still on the server and should be removed."
                ),
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                cwe="CWE-434",
                owasp_category="A04:2021",
                cvss_vector=_CRITICAL,
                endpoint=path,
                param=field_name,
                evidence=evidence + f", holding {a * b} ({a} × {b})",
                check="file_upload_abuse.script_executed",
            )
        if not upload.runs_as and "html" in ctype:
            return RawFinding(
                title="Uploaded HTML is served from the application's own origin",
                description=(
                    f"The upload form at {path} took an HTML file and serves it back as a "
                    "page of this site. Script in such a file runs with the site's own "
                    "origin in the browser of whoever is sent its address: a stored "
                    "cross-site scripting hole that needs no flaw in any page. The file "
                    "held a marker and no script; it is still on the server."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                cwe="CWE-434",
                owasp_category="A04:2021",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                endpoint=path,
                param=field_name,
                evidence=evidence,
                check="file_upload_abuse.html_served",
            )
        if upload.runs_as:
            return RawFinding(
                title="Upload accepts and serves files with a script extension",
                description=(
                    f"The upload form at {path} took a file named as a {upload.runs_as} "
                    "script and serves it back under that name. This server showed its "
                    "text and did not run it; whether it would be run depends on how the "
                    "server is set up for that folder, which a change of configuration or "
                    "a second server in front can alter. The file is still on the server."
                ),
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                cwe="CWE-434",
                owasp_category="A04:2021",
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                endpoint=path,
                param=field_name,
                evidence=evidence,
                check="file_upload_abuse.script_extension_served",
            )
    return None
