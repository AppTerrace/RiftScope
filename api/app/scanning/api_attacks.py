"""The destructive classes on an API: what a scan sends to the functions it is
scoped to once it is authorized to attack.

``attacks.py`` reads pages: it attacks the forms and links a page shows. An
API shows neither. What a mobile app talks to is a list of functions — a
method, a path with placeholders (``/users/{id}/orders``), the names of its
query parameters — and that list is what a Focus scan is scoped to: imported
from a specification, or from the paths an analysed APK names
(``app/apk/endpoints.py``), and approved by a person in the Function Catalog.
A path with a placeholder is not an address, so the page classes leave it out.
Here the placeholder is filled in, and the function is attacked as what it is.

Per class, on each approved function:

  - active SQL injection and command injection: the value of each placeholder
    and of each query parameter of a function that is read (GET), with the
    same conditions, pauses and echoes ``attacks.py`` writes into a form's
    field, judged the same way;
  - brute force: a function that signs in (``POST /auth/login``) is sent the
    same dozen default credentials, as JSON, by someone who is not signed in;
  - API access control (a class of its own, :data:`API_ONLY`): a function
    that is read is asked for with the scan's session and without it, and for
    the object numbers next to the first; and the scan's own token is sent
    once with its signature replaced and once with none — and, where it is
    a signed token, signed in the ways a backend can be made to accept
    without checking nothing at all (``token_attacks.py``).

They run only behind the two-key authorization (``destructive.py``), through
the scan's own client: every request passes the scope, the window, the request
budget, the rate limit and the kill switch.

What they do not do:

  - a function that writes (POST, PUT, PATCH) is sent only where its
    specification states the fields of its body (app/specs/parsers.py) and
    its path names no object — which one is the scan's own is not known.
    Such a function is sent once with a valid body and then, by the class
    of its own (API input validation), once per rule the specification
    states with that rule broken; the injection classes write their values
    into its text fields. Each request does what the function does. Where
    the same path can be read, the body goes back as it was read when the
    tests are done. A DELETE is never sent, nor a function with a password
    or another secret in its body by a scan that signs in. The stage says
    how many were left;
  - a function named for what asking for it does (``/orders/{id}/cancel``:
    ``actions.ACTION_WORDS``) is left alone, read or not;
  - an answer that held another account's object is compared and dropped. A
    finding names the fields that came back, never what was in them;
  - a token that is accepted with a forged signature is the scan's own, with
    what it already said: nothing is claimed that the session did not have.

Everything is bounded for the run (:data:`RUN_BOUND`, beside the bounds of
``attacks.py``), and the plan counts it.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import secrets
import weakref
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

from app.enums import Confidence, DestructiveClass, Severity
from app.scanning import attacks, exchanges, input_tests, reflection
from app.scanning.actions import NOWHERE
from app.scanning.auth import find_bearer_token
from app.scanning.normalize import RawFinding
from app.scanning.transport import (
    RequestBudgetExhausted,
    ScanHalted,
    ScopedHttpClient,
    ScopedResponse,
)
from app.specs.parsers import (
    BODY_PLACES,
    FIELD_TYPES,
    IN_BODY,
    IN_FORM,
    MAX_BODY_FIELDS,
    SECRET_FIELD,
)

# ── Bounds ───────────────────────────────────────────────────────────────────

# Sign-in functions a run guesses at.
MAX_API_LOGINS = 2
# One sign-in function: a wrong password first (as JSON, and once more as a
# form where JSON is not taken), each guess, and a wrong password again after
# a guess that looked accepted or at the end of the list.
API_LOGIN_REQUESTS = len(attacks.DEFAULT_CREDENTIALS) + 3
# Functions the access-control class asks for in one run, and the object
# numbers it asks for beside the first.
MAX_ACCESS_FUNCTIONS = 40
NEIGHBOURS = 2
# One function: with the session, without it, and each neighbour.
ACCESS_REQUESTS_PER_FUNCTION = 2 + NEIGHBOURS
# The scan's token with its signature replaced, and with none.
FORGED_TOKENS = 2
# …and signed in the ways a tester tries on a JSON Web Token
# (app/scanning/token_attacks.py, which holds the sum to this figure).
TOKEN_ATTACK_REQUESTS = 40
# Objects one run sends back as they were read, as someone who is not
# signed in, where the address says it takes a write: the question (OPTIONS),
# the object as it is, the object with a marker in one text, the object read,
# what it held put back, and the object read once more.
MAX_ANONYMOUS_WRITES = 4
ANONYMOUS_WRITE_REQUESTS = 6
# Functions that write to an object which one run sends as another account
# (app/scanning/api_objects.py), and what one of them takes at most: the
# object read before and after for each asker, the write as each, what is
# put back, and — where the body is a password — the sign-ins that show
# whether it still holds. A DELETE is sent for an object the run made: the
# POST that makes it, the DELETE as each asker, and the one that cleans up.
MAX_OBJECT_WRITES = 6
# (…and, where a password was changed, the logged-in check asked with no
# session and with the session the account held before: session_lifetime.py.)
OBJECT_WRITE_REQUESTS = 26
OBJECT_REMOVE_REQUESTS = 6
# Properties an object shows and its write's specification does not offer,
# sent back changed (app/scanning/api_properties.py): the functions of one
# run, the properties of one function, and what one function is sent — its
# lists and its object read, then for each property the write, the object
# read, the write that puts it back and the object read once more.
# Accounts one run registers to see whether a registration takes a property
# it does not offer, and a password shorter than eight characters
# (app/scanning/api_registration.py): they stay.
MAX_REGISTRATIONS = 4
REGISTRATION_PROPERTIES = MAX_REGISTRATIONS - 2
REGISTRATION_REQUESTS = MAX_REGISTRATIONS * 6
MAX_PROPERTY_FUNCTIONS = 6
MAX_PROPERTIES_PER_FUNCTION = 3
PROPERTY_REQUESTS = 4 + MAX_PROPERTIES_PER_FUNCTION * 4
# Collections one run sends as a lower account, to see whether it makes an
# account with a higher role or removes one (app/scanning/function_writes.py),
# the lower accounts that make one each, and what one collection takes at
# most: the list read, and searched for two accounts it did not show (3); the
# control made, sent again without the privilege fields, read back twice (4),
# and both once more without the fields nobody has to send, where the first
# were refused as a body (2);
# each lower account the same, and what it made removed and read twice (7
# each); the removal as two askers, each read twice (6); the control removed
# and read twice (3). And, to raise an account's role: an account made with a
# low role and read back twice (3), each function that changes one sent by
# each lower account and the account read twice (3 each), that account
# removed and read twice (3).
MAX_ROLE_COLLECTIONS = 4
MAX_ROLE_ASKERS = 2
MAX_ROLE_CHANGERS = 2
ROLE_REQUESTS = (
    3 + 4 + 2 + MAX_ROLE_ASKERS * 7 + 6 + 3 + 3 + MAX_ROLE_CHANGERS * MAX_ROLE_ASKERS * 3 + 3
)

# Functions that write which one run sends, the rules of one function's body
# it breaks, and the text fields of one the injection classes write into.
MAX_WRITE_FUNCTIONS = 12
MAX_WRITE_TESTS = 12
MAX_BODY_POINTS = 2
# One function: read where it can be, a valid body (twice where the first is
# refused), each test, and the body put back.
WRITE_REQUESTS_PER_FUNCTION = 1 + 2 + MAX_WRITE_TESTS + 1
# Functions that write where their path names an object, which one run sends
# for an object of the scan's own account (app/scanning/api_object_validation.py):
# the lists that say whose an object is (the scan's own and those of up to
# three other accounts, each read once a run), the object read, sent back as
# read, each test, sent back once more and read again.
MAX_OBJECT_VALIDATIONS = 6
OBJECT_VALIDATION_LISTS = 1 + 3
OBJECT_VALIDATION_REQUESTS = OBJECT_VALIDATION_LISTS + 1 + 1 + MAX_WRITE_TESTS + 1 + 1

# Classes that have nothing to attack without a list of functions: they are
# planned and run only in a scan that is scoped to some.
API_ONLY: frozenset[DestructiveClass] = frozenset(
    {DestructiveClass.API_ACCESS_CONTROL, DestructiveClass.API_INPUT_VALIDATION}
)

# The most each class sends to an API's functions in one run, on top of what
# it sends to pages (``attacks.RUN_BOUND``). The injection classes attack a
# function's parameters out of the same allowance as a page's, so they add
# nothing here.
RUN_BOUND: dict[DestructiveClass, int] = {
    DestructiveClass.BRUTE_FORCE: MAX_API_LOGINS * API_LOGIN_REQUESTS,
    DestructiveClass.API_ACCESS_CONTROL: (
        MAX_ACCESS_FUNCTIONS * ACCESS_REQUESTS_PER_FUNCTION
        + FORGED_TOKENS
        + TOKEN_ATTACK_REQUESTS
        + MAX_ANONYMOUS_WRITES * ANONYMOUS_WRITE_REQUESTS
        + MAX_OBJECT_WRITES * (OBJECT_WRITE_REQUESTS + OBJECT_REMOVE_REQUESTS)
        + MAX_PROPERTY_FUNCTIONS * PROPERTY_REQUESTS
        + REGISTRATION_REQUESTS
        + MAX_ROLE_COLLECTIONS * ROLE_REQUESTS
    ),
    DestructiveClass.API_INPUT_VALIDATION: (
        MAX_WRITE_FUNCTIONS * WRITE_REQUESTS_PER_FUNCTION
        + MAX_OBJECT_VALIDATIONS * OBJECT_VALIDATION_REQUESTS
    ),
}

# What a class does to the target beside showing a weakness, for the plan.
EFFECTS: dict[DestructiveClass, str] = {
    DestructiveClass.API_ACCESS_CONTROL: (
        f"each function that is read is asked for up to {ACCESS_REQUESTS_PER_FUNCTION} times "
        "— with the scan's session, without it, and for the object numbers after the first "
        "— and the scan's own token is sent with a forged signature; an answer that holds "
        "another account's object is compared and not kept, a finding names its fields only. "
        "Where the scan's session is a signed token (a JSON Web Token), that token is also "
        "sent to one function signed in ways the target should refuse — with the target's "
        "published public key as a shared secret, with a kid that names an empty file, with "
        "a key the token carries, with a key address at the callback listener — and, where "
        "one is taken or the token's secret is a well-known one, once saying it has expired "
        "and once saying it is a further account of the target: THE ANSWER MEANT FOR ANOTHER "
        "ACCOUNT IS THEN READ ONCE, compared and not kept. Every one of these is a GET. "
        f"Up to {MAX_ANONYMOUS_WRITES} objects whose address says it takes a write (PUT, "
        "PATCH) are sent back as they were read by someone who is not signed in — which "
        "changes nothing; where that is taken, a marker is added to one text of the object "
        "to show it and the object is sent back what it held: FOR A MOMENT ONE TEXT OF AN "
        "OBJECT CARRIES A MARKER, and the run says so if it could not be taken back. "
        "Where the target has a further account: each function that writes to an object "
        f"(PUT, PATCH; up to {MAX_OBJECT_WRITES}) is sent, for an object of one account, by "
        "another account with that other account's own values — a function that checks "
        "refuses and nothing changes; where the object then reads differently it is sent "
        "back what it held, as its owner. A function that sets a password is sent the other "
        "account's own password the same way: if the first account can then no longer sign "
        "in, its password is set back — AN ACCOUNT MAY BE LEFT WITH ANOTHER'S PASSWORD if "
        "that fails, and the run says so. Between that change and its restore, the session "
        "the account had opened before is asked once whether it is still signed in. "
        "A DELETE is sent as another account only for an "
        "object this run made itself (a POST of its collection), never for one that was "
        "there. Where an earlier run noted properties an object shows and its write's "
        f"specification does not offer: up to {MAX_PROPERTIES_PER_FUNCTION} of them a "
        f"function, for up to {MAX_PROPERTY_FUNCTIONS} functions — the ones this plan lists "
        "— are sent changed one at a time by the lowest-ranked further account for an object "
        "of its own (a boolean that is off turned on, a number raised by one, a marker added "
        "to a text), read back, and sent back what they held: FOR A MOMENT THAT ACCOUNT HOLDS "
        "WHAT IT WAS GIVEN, and the run says so if it could not be taken back. Where a "
        "function registers an account and the scan signs in with a form: an account is "
        "registered as specified, one more with a made-up password of seven characters "
        "(made only where the registration takes it), and up to "
        f"{REGISTRATION_PROPERTIES} more with a property the registration does not offer "
        f"(admin, role) — UP TO {MAX_REGISTRATIONS} ACCOUNTS ARE MADE AND STAY ON THE "
        "TARGET, ONE OF THEM AN ADMINISTRATOR IF THE PROPERTY IS TAKEN; the run cannot "
        "remove them, and names each. Where the target has accounts of different rank: a "
        "function that makes accounts — or one the catalog marks for an administrative "
        "role, or a rule of the target's design says is not for every account — whose "
        "collection has an approved function that removes and one that reads "
        f"(up to {MAX_ROLE_COLLECTIONS} collections) is sent by the highest-ranked account "
        f"for an account with its own role, then by up to {MAX_ROLE_ASKERS} lower accounts "
        "asking for that role, each read back as the highest-ranked account; for a "
        "collection of accounts, the lowest account and then a call with no session are "
        "sent the function that removes, for the account the highest-ranked one made; and "
        "where an approved function changes an account, the highest-ranked account makes one "
        "more with a low role, and the lower accounts send that function the highest "
        "account's role for it. "
        "ACCOUNTS ARE MADE ON THE TARGET, ONE OF THEM WITH THE HIGHEST ACCOUNT'S ROLE, and "
        "each is removed again by the highest-ranked account: ONE THAT COULD NOT BE REMOVED "
        "STAYS, and the run names it. Nothing that was there before is changed or removed"
    ),
    DestructiveClass.API_INPUT_VALIDATION: (
        "each function that writes and whose specification states its body (POST, PUT, "
        f"PATCH; up to {MAX_WRITE_FUNCTIONS}) is sent a valid body and then up to "
        f"{MAX_WRITE_TESTS} more with one stated rule broken — each does what the function "
        "does: one that creates something creates one each time, and that stays; one "
        "whose path can also be read is sent back what was read when the tests are done. "
        "A function whose path names an object (PUT /orders/{id}; up to "
        f"{MAX_OBJECT_VALIDATIONS}) is sent only for an object of the scan's own account "
        "that the run could read: the object as it was read — which changes nothing — then "
        f"up to {MAX_WRITE_TESTS} times with one stated rule broken, and then as it was "
        "read once more: FOR A MOMENT THE SCAN'S OWN OBJECT HOLDS A VALUE ITS SPECIFICATION "
        "FORBIDS, and the run says so if it could not be put back. A DELETE, and — on a "
        "scan that signs in — a function that takes a password are not sent"
    ),
}

_ACCESS = DestructiveClass.API_ACCESS_CONTROL
_VALIDATION = DestructiveClass.API_INPUT_VALIDATION
_READS = "GET"
_WRITES = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_SENDABLE_WRITES = frozenset({"POST", "PUT", "PATCH"})

# ── Functions ────────────────────────────────────────────────────────────────

_PLACEHOLDER = re.compile(r"\{([^{}/]+)\}")
_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")


@dataclass(frozen=True)
class BodyField:
    """One field of the body a function takes, as its specification states
    it: where it is, what it holds, and the rules it is given."""

    name: str  # its path in the body: "qty", "ship.city"
    place: str = IN_BODY  # a property of a JSON document, or a field of a form
    type: str = "string"
    required: bool = False
    min: float | None = None
    max: float | None = None
    min_length: int | None = None
    max_length: int | None = None
    enum: tuple[str, ...] = ()
    format: str = ""
    example: str = ""
    # A password, a token: no example of it is kept, and it is never tested.
    secret: bool = False


def _field_of(raw: Mapping[str, Any]) -> BodyField | None:
    """A body field as a plan carries it — read again, since a plan is a
    document: only the shapes this module uses are taken."""
    name, place, kind = str(raw.get("name") or ""), raw.get("in"), raw.get("type")
    if not name or len(name) > 200 or place not in BODY_PLACES or kind not in FIELD_TYPES:
        return None

    def number(key: str) -> float | None:
        value = raw.get(key)
        ok = isinstance(value, (int, float)) and not isinstance(value, bool) and abs(value) < 1e15
        return value if ok else None

    def length(key: str) -> int | None:
        value = raw.get(key)
        ok = isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 1_000_000
        return value if ok else None

    options = raw.get("enum")
    example = raw.get("example")
    return BodyField(
        name=name,
        place=str(place),
        type=str(kind),
        required=raw.get("required") is True,
        min=number("min"),
        max=number("max"),
        min_length=length("min_length"),
        max_length=length("max_length"),
        enum=tuple(str(o)[:100] for o in options[:20] if isinstance(o, str))
        if isinstance(options, list)
        else (),
        format=str(raw.get("format") or "")[:30],
        example=example[:200] if isinstance(example, str) else "",
        secret=raw.get("secret") is True or bool(SECRET_FIELD.search(name)),
    )


@dataclass(frozen=True)
class ApiFunction:
    """One function of an API as the catalog has it: a method, a path that may
    hold placeholders, the names of its query parameters and — for one that
    writes, where its specification states them — the fields of its body."""

    method: str
    path: str
    query: tuple[str, ...] = ()
    # What the specification says of who may call it ("" when it does not say:
    # paths read off an app carry no such word).
    role: str = ""
    function_id: str = ""
    body: tuple[BodyField, ...] = ()
    # Whether the same path is also among the functions as one that is read:
    # what a write changed there can then be read first, and put back.
    readable: bool = False
    # A person said this function, sent by POST, only reads: the read-only
    # probes may send it a body without the destructive authorization.
    reads_only: bool = False
    # The media type its specification states for a body whose fields the
    # catalog does not hold ("" = none stated, or one whose fields it holds):
    # an XML body is sent whole (app/scanning/xml_entities.py).
    media: str = ""
    # A person said this function hands what it is sent to a language model
    # (app/scanning/prompt_canary.py).
    takes_prompt: bool = False

    @property
    def placeholders(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(_PLACEHOLDER.findall(self.path)))

    def url(self, base_url: str, values: Mapping[str, str] | None = None) -> str:
        """The address of one call: each placeholder and each query parameter
        with the value given for it, or with one of its kind."""
        values = values or {}

        def fill(match: re.Match[str]) -> str:
            name = match.group(1)
            return quote(values.get(name, sample(name)), safe="")

        path = _PLACEHOLDER.sub(fill, self.path)
        url = base_url.rstrip("/") + "/" + path.lstrip("/")
        if self.query:
            pairs = [(n, values.get(f"?{n}", sample(n))) for n in self.query]
            url += "?" + urlencode(pairs)
        return url


def functions_of(scoped: Sequence[Any]) -> list[ApiFunction]:
    """The functions a scan is scoped to (the plan's ``scoped_endpoints``),
    one for each method of each path. An entry from before a plan carried a
    function's parameters has its method and its path, and that is enough to
    fill a placeholder."""
    out: list[ApiFunction] = []
    seen: set[tuple[str, str]] = set()
    for ep in scoped:
        if not isinstance(ep, Mapping):
            continue
        path = str(ep.get("path") or "")
        if not path:
            continue
        path = "/" + path.lstrip("/")
        methods = [str(m).upper() for m in ep.get("methods") or [ep.get("method") or _READS]]
        params = [p for p in ep.get("params") or [] if isinstance(p, Mapping)]
        query = tuple(
            dict.fromkeys(
                str(p.get("name"))
                for p in params
                if p.get("name") and str(p.get("in") or "query") == "query"
            )
        )
        bodies = ep.get("bodies")
        bodies = bodies if isinstance(bodies, Mapping) else {}
        media = ep.get("media")
        media = media if isinstance(media, Mapping) else {}
        # Who each method is for, where it is not who the path's first is for
        # (scanning/focus.py); a plan from before carries one for the path.
        roles = ep.get("roles")
        roles = roles if isinstance(roles, Mapping) else {}
        for method in methods:
            if method not in _METHODS or (method, path) in seen:
                continue
            seen.add((method, path))
            stated = bodies.get(method)
            fields = [
                f
                for raw in (stated if isinstance(stated, list) else [])[:MAX_BODY_FIELDS]
                if isinstance(raw, Mapping) and (f := _field_of(raw)) is not None
            ]
            # One encoding a body: the first field says which.
            fields = [f for f in fields if f.place == fields[0].place]
            out.append(
                ApiFunction(
                    method,
                    path,
                    query if method == _READS else (),
                    str(roles.get(method, ep.get("role")) or ""),
                    str(ep.get("function_id") or ""),
                    tuple(fields) if method in _SENDABLE_WRITES else (),
                    readable=_READS in methods,
                    reads_only=method == "POST" and "POST" in (ep.get("reads_only") or ()),
                    media=str(media.get(method) or "")[:100] if method in _SENDABLE_WRITES else "",
                    takes_prompt=method != "DELETE" and method in (ep.get("takes_prompt") or ()),
                )
            )
    return out


def reads_only_addresses(functions: Sequence[ApiFunction], base_url: str) -> list[str]:
    """The addresses of the functions a person marked as only reading, each
    as a pattern of its path (a placeholder stands for one segment): what the
    scan's client admits a POST to without the destructive authorization
    (``ScopedHttpClient.reads_only``)."""
    prefix = urlsplit(base_url.rstrip("/")).path.rstrip("/")
    out: list[str] = []
    for fn in functions:
        if fn.reads_only and fn.method == "POST":
            path = "/".join(
                "[^/]+" if _PLACEHOLDER.fullmatch(segment) else re.escape(segment)
                for segment in ("/" + fn.path.lstrip("/")).split("/")
            )
            out.append(re.escape(prefix) + path)
    return list(dict.fromkeys(out))


def read_only_places(fn: ApiFunction, base_url: str) -> list[Any]:
    """The text fields of the body of a function a person marked as only
    reading, as places (app/scanning/places.py): each sent in a body the
    specification's rules take, with the others as that body has them. Free
    text only — no choice, no format, no secret — a few a function. Empty
    for every function nobody marked."""
    from app.scanning import places

    if not (fn.reads_only and fn.method == "POST" and fn.body):
        return []
    values = {f.name: _made(f) for f in fn.body if f.required or f.example or f.type == "string"}
    wanted = [
        f.name
        for f in fn.body
        if f.type == "string" and not f.secret and not f.enum and not f.format
    ][:MAX_BODY_POINTS]
    url = fn.url(base_url)
    if fn.body[0].place == IN_FORM:
        fields = tuple((name, str(value)) for name, value in values.items())
        return [
            places.Place(
                "POST",
                url,
                places.FORM,
                name,
                str(values[name]),
                fields,
                source=places.FUNCTION,
                function_id=fn.function_id,
            )  # fmt: skip
            for name in wanted
        ]
    _headers, body = _encoded(fn, values)
    found = places.of_json(
        "POST", url, json.loads(body), source=places.FUNCTION,
        changes_state=False, function_id=fn.function_id, most=40,
    )  # fmt: skip
    return [p for p in found if p.name in wanted]


_UUID_NAME = re.compile(r"uuid|guid", re.I)
_WORD_NAME = re.compile(r"(?:^|[_\-.])(?:name|slug|key|code|type|kind|lang|locale|tag|sort)$", re.I)
_SEARCH_NAME = re.compile(r"(?:^|[_\-.])(?:q|query|search|term|keyword|filter|text)$", re.I)
_FIRST_UUID = "00000000-0000-4000-8000-000000000001"


def sample(name: str) -> str:
    """A value of the kind a parameter of this name takes: a number for what
    names an object, a word for what names a text — and for what is searched
    for, a letter most texts hold: a search that finds something is one whose
    answer can be seen to change."""
    if _UUID_NAME.search(name):
        return _FIRST_UUID
    if _SEARCH_NAME.search(name):
        return "a"
    if _WORD_NAME.search(name):
        return "test"
    return "1"


def _left_alone(
    client: ScopedHttpClient, base_url: str, fn: ApiFunction, test_class: attacks.Tested
) -> bool:
    """Whether ``fn`` is not to be asked for at all: under an excluded path,
    or named for what asking for it does."""
    url = fn.url(base_url)
    if client.would_skip(url) is not None:
        return True
    word = attacks._deletes(url, [])
    if word is not None:
        attacks.state_of(client).note(
            test_class,
            f'{fn.path} is named for what asking for it does ("{word}") and was not attacked',
        )
        return True
    return False


def _note_writes(client: ScopedHttpClient, fn: ApiFunction, test_class: attacks.Tested) -> None:
    """Says once per run and class that the functions that write were left."""
    state = attacks.state_of(client)
    left = state.done.setdefault(f"{test_class.value} left", set())
    left.add((fn.method, fn.path))
    for said in list(state.notes.get(test_class.value, ())):
        if said.endswith(_WRITES_NOTE):
            state.notes[test_class.value].remove(said)
    state.note(test_class, f"{len(left)} {_WRITES_NOTE}")


_WRITES_NOTE = (
    "function(s) that write were not attacked: a DELETE, one whose body the specification "
    "does not state, one whose path names an object, a sign-in, or one that takes a "
    "password on a scan that signs in"
)

# ── Injection: a placeholder or a query parameter of a function ──────────────


@dataclass(frozen=True)
class ApiPoint:
    """One parameter of a function to attack, as ``attacks.Point`` is one of a
    form: the injection classes send it a value and read the answer."""

    fn: ApiFunction
    base_url: str
    name: str
    in_query: bool = False

    method = _READS

    @property
    def value(self) -> str:
        return sample(self.name)

    @property
    def path(self) -> str:
        return self.fn.path

    def send(self, client: ScopedHttpClient, value: str) -> ScopedResponse | None:
        key = f"?{self.name}" if self.in_query else self.name
        return attacks._send(client, _READS, self.fn.url(self.base_url, {key: value}))

    def where(self) -> str:
        return f"{_READS} {self.fn.path}"


def _points(
    client: ScopedHttpClient, base_url: str, fn: ApiFunction, test_class: DestructiveClass
) -> Iterator[ApiPoint | BodyPoint]:
    """The parameters of ``fn`` that are this class's to attack: its
    placeholders and its query parameters, out of the run's allowance."""
    if fn.method in _WRITES:
        yield from _body_points(client, base_url, fn, test_class)
        return
    if fn.method != _READS or _left_alone(client, base_url, fn, test_class):
        return
    state = attacks.state_of(client)
    found = [ApiPoint(fn, base_url, name) for name in fn.placeholders]
    found += [
        ApiPoint(fn, base_url, name, in_query=True)
        for name in fn.query
        if not attacks._TOKEN_NAME.search(name)
    ]
    for point in found:
        if state.claim(test_class, (_READS, fn.path, point.name), attacks.MAX_POINTS_PER_RUN):
            yield point


def check_sql_injection(
    client: ScopedHttpClient, base_url: str, fn: ApiFunction
) -> Iterator[RawFinding]:
    """``attacks.check_active_sql_injection`` for the parameters of a function."""
    for point in _points(client, base_url, fn, DestructiveClass.ACTIVE_SQL_INJECTION):
        finding = attacks._sql_point(client, point)  # type: ignore[arg-type]
        if finding is not None:
            yield finding


def check_command_injection(
    client: ScopedHttpClient, base_url: str, fn: ApiFunction
) -> Iterator[RawFinding]:
    """``attacks.check_command_injection`` for the parameters of a function."""
    for point in _points(client, base_url, fn, DestructiveClass.COMMAND_INJECTION):
        finding = attacks._command_point(client, point)  # type: ignore[arg-type]
        if finding is not None:
            yield finding


# ── Brute force: a function that signs in ────────────────────────────────────

_SIGNS_IN = re.compile(
    r"(?:^|/)(?:log[-_]?in|sign[-_]?in|auth(?:enticate|entication)?|sessions?|tokens?)(?:/|$)",
    re.I,
)
# …and what stands on the same path without being a sign-in with a password.
_NOT_A_SIGN_IN = re.compile(
    r"refresh|log[-_]?out|sign[-_]?out|register|sign[-_]?up|reset|forgot|revoke|verify|"
    r"otp|introspect|callback|social|sso|device",
    re.I,
)
# What a sign-in says of a wrong password, when its status alone does not.
_SAYS_WRONG = re.compile(
    r"invalid|incorrect|not correct|wrong|unauthori[sz]ed|denied|not found|no such|"
    r"does not exist|doesn't exist|unknown user|failed|bad credentials|mismatch",
    re.I,
)
_JSON_TYPE = {"Content-Type": "application/json", "Accept": "application/json"}


@dataclass(frozen=True)
class _SignIn:
    """What a sign-in function's answer is, as far as accepting and refusing
    differ: its status and whether it hands out a session."""

    status: int
    session: bool
    refusing: bool

    @property
    def shape(self) -> tuple[int, bool]:
        return self.status, self.session

    @classmethod
    def of(cls, resp: ScopedResponse) -> _SignIn:
        return cls(
            resp.status,
            bool(find_bearer_token(resp.headers, resp.text or "") or attacks._cookies(resp)),
            resp.status == 429 or bool(attacks._REFUSING.search(resp.text or "")),
        )


def _sign_in(
    client: ScopedHttpClient, url: str, user: str, email: str, password: str, as_form: bool
) -> ScopedResponse | None:
    """One sign-in, as someone who is not signed in. The names an API reads
    its credentials from are not known, so the usual ones are all sent."""
    if as_form:
        body = urlencode({"username": user, "email": email, "password": password}).encode()
        headers = dict(attacks._FORM_TYPE)
    else:
        body = json.dumps(
            {"username": user, "email": email, "login": user, "password": password}
        ).encode()
        headers = dict(_JSON_TYPE)
    return attacks._send(client, "POST", url, headers, body, anonymous=True)


def check_brute_force(
    client: ScopedHttpClient, base_url: str, fn: ApiFunction
) -> Iterator[RawFinding]:
    """Default credentials on a function that signs in: the dozen pairs of
    ``attacks.DEFAULT_CREDENTIALS``, each tried once. Stops at the first pair
    accepted and when the function begins to refuse. Nothing is done with a
    session a guess was given."""
    brute = DestructiveClass.BRUTE_FORCE
    if fn.method != "POST" or fn.placeholders:
        return
    if not _SIGNS_IN.search(fn.path) or _NOT_A_SIGN_IN.search(fn.path):
        return
    url = fn.url(base_url)
    if client.would_skip(url) is not None:
        return
    state = attacks.state_of(client)
    if not state.claim(brute, ("POST", fn.path), MAX_API_LOGINS, kind="api"):
        return
    host = (urlsplit(url).hostname or "example.com").removeprefix("www.")
    nobody = f"riftscope{secrets.token_hex(4)}"
    wrong = secrets.token_urlsafe(12)

    def attempt(user: str, password: str, as_form: bool) -> ScopedResponse | None:
        return _sign_in(client, url, user, f"{user}@{host}", password, as_form)

    as_form = False
    first = attempt(nobody, wrong, as_form)
    if first is not None and first.status == 415:
        as_form = True
        first = attempt(nobody, wrong, as_form)
    if first is None:
        return
    refused = _SignIn.of(first)
    if refused.refusing:
        state.note(
            brute, f"{fn.path} refused the first attempt (HTTP {first.status}): nothing was guessed"
        )
        return
    if refused.session or first.status in (404, 405, 415) or first.status >= 500:
        state.note(
            brute,
            f"{fn.path} answered a made-up user with HTTP {first.status}"
            + (" and a session" if refused.session else "")
            + ": not taken for a sign-in, and nothing was guessed",
        )
        return
    # Whether that answer says "wrong password", or only "not what I read":
    # an API that takes its credentials under other names refuses everything
    # alike, and that says nothing of its passwords.
    understood = first.status in (401, 403) or bool(_SAYS_WRONG.search(first.text or ""))
    tried = 0
    own = attacks._own_names(client)
    for user, password in attacks.DEFAULT_CREDENTIALS:
        if user in own or f"{user}@{host}".lower() in own:
            continue
        resp = attempt(user, password, as_form)
        if resp is None:
            return
        tried += 1
        state.ran(brute, "default_passwords")
        got = _SignIn.of(resp)
        if got.refusing:
            state.note(
                brute,
                f"{fn.path} began to refuse after {tried} attempt(s) (HTTP {resp.status}): "
                "it limits guessing, and the rest of the list was not tried",
            )
            return
        if got.shape == refused.shape or not (200 <= got.status < 300 and got.session):
            continue
        check = attempt(nobody, wrong, as_form)
        if check is None or _SignIn.of(check).shape != refused.shape:
            state.note(
                brute,
                f"{fn.path} answered differently after {tried} attempt(s), to a wrong "
                "password as well: taken for a limit on guessing, not for a password accepted",
            )
            return
        yield RawFinding(
            title=f"Login accepts default credentials ({user})",
            description=(
                f"The sign-in function at {fn.path} accepted the user name '{user}' with a "
                "password that products ship with and guessing lists start with, and answered "
                "with a session. Anyone who finds the function — it is named in the app that "
                "calls it — can sign in as that account. The scan did nothing with the session "
                "it was given."
            ),
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            cwe="CWE-1392",
            owasp_category="A07:2021",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            endpoint=fn.path,
            param="username",
            evidence=(
                f"POST {fn.path} with the user name {user!r} and "
                f"{attacks.default_entry(user, password)} "
                f"-> HTTP {resp.status} and a session; a wrong password before and after it "
                f"-> HTTP {refused.status} and none"
            ),
            check="brute_force.default_credentials",
        )
        return
    if not understood:
        state.note(
            brute,
            f"{fn.path} answered every attempt with HTTP {first.status} and no word of a wrong "
            "password: the names it reads its credentials from are not known to the scan, and "
            "nothing can be said of its passwords",
        )
        return
    last = attempt(nobody, wrong, as_form)
    if tried >= 5 and last is not None and _SignIn.of(last).shape == refused.shape:
        yield RawFinding(
            title="Login does not limit repeated failed attempts",
            description=(
                f"The sign-in function at {fn.path} answered {tried + 2} wrong sign-ins in a "
                "row from one address the way it answered the first: none was slowed, "
                "refused or met with a challenge. Passwords — and the short codes an app "
                "sends by SMS — can then be guessed at whatever rate the server answers. "
                "More attempts than these may still trip a limit: a human must confirm where "
                "it lies."
            ),
            severity=Severity.MEDIUM,
            confidence=Confidence.LOW,
            cwe="CWE-307",
            owasp_category="A07:2021",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            endpoint=fn.path,
            param="username",
            evidence=(
                f"{tried + 2} POSTs to {fn.path} with wrong passwords (the default list, none "
                f"accepted) -> each answered HTTP {refused.status}"
            ),
            check="brute_force.no_attempt_limit",
        )


# ── API access control ───────────────────────────────────────────────────────

# A path that names what belongs to someone.
_PERSONAL_PATH = re.compile(
    r"(?:^|/)(?:me|users?|accounts?|profiles?|customers?|members?|patients?|employees?|"
    r"orders?|invoices?|payments?|transactions?|transfers?|wallets?|cards?|messages?|"
    r"chats?|inbox|addresses|tickets?|documents?|bookings?|reservations?|subscriptions?|"
    r"notifications?|devices?|admin)(?:/|$)",
    re.I,
)
# A field that holds what belongs to someone.
_PERSONAL_FIELD = re.compile(
    r"e[-_]?mail|phone|mobile|msisdn|address|passw|token|secret|ssn|birth|(?:^|_)dob(?:_|$)|"
    r"iban|card|balance|salary|national[-_]?id|passport|tax[-_]?id",
    re.I,
)
# A field that says whose an object is.
_OWNER_FIELD = re.compile(
    r"^(?:user|owner|account|customer|member|patient|employee)(?:[-_]?id|[-_]?uuid)?$|"
    r"^e[-_]?mail$|^user[-_]?name$|^login$",
    re.I,
)
# A field an answer changes by itself from one asking to the next.
_VARIES = re.compile(
    r"time|date|(?:^|_)(?:now|at|ts)$|nonce|request[-_]?id|trace|expir|ttl|elapsed", re.I
)
# A placeholder that names an object by something that can be counted on from.
_COUNTED = re.compile(r"(?:^|[_\-.])(?:id|no|num|number|pk|index|seq)$|^id|id$", re.I)
# Specifications that say a function is for everyone.
_PUBLIC_ROLES = frozenset({"", "public", "anonymous", "none", "guest"})


def _json(resp: ScopedResponse | None) -> Any:
    """What a JSON answer holds, or None for one that is not JSON."""
    if resp is None or not (resp.text or "").lstrip().startswith(("{", "[")):
        return None
    try:
        return json.loads(resp.text)
    except ValueError:
        return None


def _steady(value: Any, depth: int = 0) -> Any:
    """``value`` without the fields an answer changes by itself."""
    if depth > 6:
        return None
    if isinstance(value, dict):
        return {k: _steady(v, depth + 1) for k, v in value.items() if not _VARIES.search(str(k))}
    if isinstance(value, list):
        return [_steady(v, depth + 1) for v in value]
    return value


def _fields(value: Any, depth: int = 0) -> dict[str, Any]:
    """The named fields of an answer, an object's own and those of what it
    holds, three levels down: name -> the first value seen under it."""
    out: dict[str, Any] = {}
    if depth > 3:
        return out
    if isinstance(value, list):
        for item in value[:3]:
            for k, v in _fields(item, depth).items():
                out.setdefault(k, v)
    elif isinstance(value, dict):
        for k, v in value.items():
            if isinstance(v, (dict, list)):
                for inner, held in _fields(v, depth + 1).items():
                    out.setdefault(inner, held)
            else:
                out.setdefault(str(k), v)
    return out


def _holds_something(resp: ScopedResponse | None) -> bool:
    """Whether an answer handed anything over: 2xx, and more in it than an
    empty object or list."""
    if resp is None or not 200 <= resp.status < 300:
        return False
    doc = _json(resp)
    if doc is None:
        return len((resp.text or "").strip()) > 2
    return bool(doc) and bool(_fields(doc) or not isinstance(doc, (dict, list)))


def _same_answer(a: ScopedResponse, b: ScopedResponse) -> bool:
    if a.status != b.status:
        return False
    da, db = _json(a), _json(b)
    if da is None or db is None:
        return (a.text or "") == (b.text or "")
    return bool(_steady(da) == _steady(db))


def _names(fields: Mapping[str, Any], pattern: re.Pattern[str] | None = None) -> str:
    """Field names for a finding's evidence: never what was in them."""
    names = sorted(k for k in fields if pattern is None or pattern.search(k))
    shown = ", ".join(names[:12])
    return shown + (f" and {len(names) - 12} more" if len(names) > 12 else "")


def _signed_in(client: ScopedHttpClient, url: str) -> bool:
    auth = getattr(client, "auth", None)
    return auth is not None and auth.carries_to(url)


def check_access_control(
    client: ScopedHttpClient, base_url: str, fn: ApiFunction
) -> Iterator[RawFinding]:
    """Who a function that is read answers, and for whose objects: with the
    scan's session and without it, and for the object numbers after the first.
    The first function that needs the session is also sent the scan's token
    with a forged signature."""
    if fn.method in _WRITES:
        _note_writes(client, fn, _ACCESS)
        return
    if fn.method != _READS or _left_alone(client, base_url, fn, _ACCESS):
        return
    state = attacks.state_of(client)
    if not state.claim(_ACCESS, (_READS, fn.path), MAX_ACCESS_FUNCTIONS):
        return
    url = fn.url(base_url)
    signed_in = _signed_in(client, url)
    mine = attacks._send(client, _READS, url)
    if not _holds_something(mine):
        return
    assert mine is not None  # noqa: S101
    fields = _fields(_json(mine))
    personal = _names(fields, _PERSONAL_FIELD)
    says_guarded = fn.role.strip().lower() not in _PUBLIC_ROLES

    if not signed_in:
        # A scan with no session is the anonymous asker itself.
        state.ran(_ACCESS, "unauthenticated")
        yield from _written_by_nobody(client, fn, url, mine)
        if says_guarded or personal:
            finding = _open_function(fn, mine, None, fields, personal, says_guarded)
            finding.proof = exchanges.proof(mine, "asked with no session")
            yield finding
        return

    anonymous = attacks._send(client, _READS, url, anonymous=True)
    if anonymous is None:
        return
    state.ran(_ACCESS, "unauthenticated")
    yield from _written_by_nobody(client, fn, url, mine)
    if _same_answer(mine, anonymous):
        if says_guarded or personal or _PERSONAL_PATH.search(fn.path):
            finding = _open_function(fn, mine, anonymous, fields, personal, says_guarded)
            finding.proof = exchanges.proof(anonymous, "asked with no session") + (
                exchanges.compared(mine, "the same function with the scan's session")
            )
            yield finding
        return  # whoever asks is answered: whose the object is no longer matters

    if anonymous.status in (401, 403) and not state.done.get("forged token"):
        state.done["forged token"] = {(fn.path,)}
        forged = _forged_token(client, url, fn, mine)
        if forged is not None:
            yield forged

    yield from _neighbours(client, base_url, fn, mine, fields)


# A field of an object that is the object's own to say, or that the server
# sets: not sent back.
_SET_BY_SERVER = re.compile(
    r"^(?:id|uuid|_id)$|(?:creat|updat|modif|delet)ed(?:[-_]?(?:at|on|by))?$|time|date|version|etag",
    re.I,
)
# A text of an object a marker can be added to and read back.
_PLAIN_TEXT = re.compile(r"descr|note|comment|title|name|text|label|remark|memo|bio|about", re.I)
_TAKES_A_WRITE = re.compile(r"\b(PUT|PATCH)\b", re.I)


def _the_object(doc: Any, ident: str) -> dict[str, Any] | None:
    """The object an answer holds for the id in its address: the answer
    itself, or the one object an envelope holds ({"status": …, "data": {…}})."""
    if not isinstance(doc, dict):
        return None
    for candidate in (doc, *(v for v in doc.values() if isinstance(v, dict))):
        named = candidate.get("id", candidate.get("uuid"))
        if isinstance(named, (str, int)) and not isinstance(named, bool) and str(named) == ident:
            return candidate
    return None


def _written_by_nobody(
    client: ScopedHttpClient, fn: ApiFunction, url: str, mine: ScopedResponse
) -> Iterator[RawFinding]:
    """Whether an object that is read can be written by someone who is not
    signed in. Asked only where the address itself says it takes a write
    (its answer to OPTIONS names PUT or PATCH): the object is sent back as
    it was read, which changes nothing. Where that is taken, one text of it
    is sent with a marker, read back, and sent back what it held — the proof
    that the write was applied and not only answered. Answered and not
    applied, nothing is reported; an object with no text to mark is a lead."""
    if not fn.path.rstrip("/").endswith("}") or "?" in url:
        return  # not an object named by the last part of its address
    if not getattr(getattr(client, "ctx", None), "allow_destructive", False):
        return  # a write is not this run's to send: nothing is asked either
    ident = urlsplit(url).path.rstrip("/").rsplit("/", 1)[-1]
    held = _the_object(_json(mine), ident)
    if not held:
        return
    state = attacks.state_of(client)
    if not state.claim(_ACCESS, (fn.path,), MAX_ANONYMOUS_WRITES, "written by nobody"):
        return
    asked = attacks._send(client, "OPTIONS", url, anonymous=True)
    if asked is None:
        return
    said = " ".join(
        asked.headers.get(name, "") for name in ("allow", "access-control-allow-methods")
    )
    takes = _TAKES_A_WRITE.search(said)
    if takes is None:
        return  # nothing says this address is written to: it is not guessed at
    method = "PUT" if re.search(r"\bPUT\b", said, re.I) else "PATCH"
    as_read = {
        k: v
        for k, v in held.items()
        if not _SET_BY_SERVER.search(str(k)) and not isinstance(v, (dict, list)) and v is not None
    }
    if not as_read or any(SECRET_FIELD.search(str(k)) for k in as_read):
        return
    where = f"{method} {fn.path}"

    def send(body: Mapping[str, Any]) -> ScopedResponse | None:
        return attacks._send(
            client, method, url, dict(_JSON_BODY), json.dumps(body).encode(), anonymous=True
        )

    first = send(as_read)
    if first is None or not 200 <= first.status < 300:
        return  # refused, as it should be
    seen = [f"{where} with no session, the object as it was read -> HTTP {first.status}"]
    proof = exchanges.proof(first, "the object sent back as it was read, with no session")
    confidence = Confidence.MEDIUM
    text = next(
        (k for k, v in as_read.items() if isinstance(v, str) and _PLAIN_TEXT.search(str(k))), None
    )
    if text is not None:
        marker = f" rs-{secrets.token_hex(4)}"
        marked = send({**as_read, text: f"{as_read[text]}{marker}"})
        now = _the_object(_json(attacks._send(client, _READS, url)), ident) or {}
        if marked is not None and marker.strip() in str(now.get(text, "")):
            confidence = Confidence.HIGH
            seen.append(
                f"the same with a marker added to '{text}' -> HTTP {marked.status}; read "
                "again, the object held the marker"
            )
            proof += exchanges.proof(marked, f"a marker added to '{text}', with no session")
            back = send(as_read)
            after = _the_object(_json(attacks._send(client, _READS, url)), ident) or {}
            if (
                back is not None
                and back.status < 400
                and marker.strip() not in str(after.get(text, ""))
            ):
                seen.append("it was sent back what it held, and holds it again")
                state.note(_ACCESS, f"{where} was sent back what the object first held")
            else:
                seen.append("IT COULD NOT BE SENT BACK WHAT IT HELD: the marker stays")
                state.note(
                    _ACCESS,
                    f"{where}: the marker written into '{text}' could not be taken back",
                )
        else:
            # Answered as done, and the object read again does not hold what
            # was sent: the write was not applied (an address that answers
            # every method alike, a demonstration that keeps nothing). What
            # was seen speaks against a finding, and none is filed.
            state.note(
                _ACCESS,
                f"{where} with no session was answered as done, and the object read again "
                "did not hold what was sent: not shown to be applied, and not reported",
            )
            return
    yield RawFinding(
        title="API function takes a write from someone who is not signed in",
        description=(
            f"{fn.path} names an object, and {method} to it is answered as done for a "
            "request that carries no session at all. Whoever knows the address can change "
            "the object: a price, a text, a link shown to every visitor."
            + (
                ""
                if confidence == Confidence.HIGH
                else " Nothing was changed to show it: the object was sent back as it was "
                "read, and the answer said it was taken. A human must confirm that a "
                "different value is applied."
            )
        ),
        severity=Severity.HIGH,
        confidence=confidence,
        cwe="CWE-306",
        owasp_category="A01:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
        endpoint=fn.path,
        param="",
        evidence="\n".join(seen) + f"\nfields sent: {_names(as_read)}",
        remediation=(
            "Require a session for every method of the address, not for reading alone, and "
            "check that the account may change this object. A framework that makes a "
            "resource's write methods by itself has to be told which of them are open."
        ),
        proof=proof,
        check="api_access_control.write_without_session",
    )


def _open_function(
    fn: ApiFunction,
    mine: ScopedResponse,
    anonymous: ScopedResponse | None,
    fields: Mapping[str, Any],
    personal: str,
    says_guarded: bool,
) -> RawFinding:
    if anonymous is not None:
        seen = (
            f"GET {fn.path} with the scan's session -> HTTP {mine.status}; without it -> HTTP "
            f"{anonymous.status} and the same answer"
        )
        how = "It gives someone who is not signed in the answer it gives the scan's own account."
    else:
        seen = f"GET {fn.path} with no session -> HTTP {mine.status}"
        how = "It answers someone who is not signed in."
    if says_guarded:
        why = f" Its specification says it is for: {fn.role}."
    elif personal:
        why = f" The answer holds fields that belong to someone ({personal})."
    else:
        why = (
            " Its path names something that belongs to an account; whether the answer is "
            "meant for everyone a human must confirm."
        )
    return RawFinding(
        title="API function answers without authentication",
        description=(
            f"{fn.path} is answered whoever asks. {how}{why} A mobile app sends its session "
            "with every call, so a function that never checks it works in the app and is "
            "open to everyone else: the path is in the app for anyone to read."
        ),
        severity=Severity.HIGH if (says_guarded or personal) else Severity.MEDIUM,
        confidence=Confidence.HIGH
        if says_guarded
        else (Confidence.MEDIUM if personal else Confidence.LOW),
        cwe="CWE-306",
        owasp_category="A01:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        endpoint=fn.path,
        param="",
        evidence=seen + (f"\nfields of the answer: {_names(fields)}" if fields else ""),
        check="api_access_control.function_without_authentication",
    )


def _neighbours(
    client: ScopedHttpClient,
    base_url: str,
    fn: ApiFunction,
    mine: ScopedResponse,
    fields: Mapping[str, Any],
) -> Iterator[RawFinding]:
    """The objects next to the first, asked for with the scan's one session.
    An account's own objects are seldom numbered one after another."""
    counted = [name for name in fn.placeholders if _COUNTED.search(name) and sample(name) == "1"]
    doc = _json(mine)
    if not counted or not isinstance(doc, dict):
        return
    name = counted[-1]
    answered: list[tuple[str, dict[str, Any]]] = [("1", dict(fields))]
    shown: list[exchanges.Proof] = []
    attacks.state_of(client).ran(_ACCESS, "object_numbers")
    for step in range(NEIGHBOURS):
        number = str(2 + step)
        resp = attacks._send(client, _READS, fn.url(base_url, {name: number}))
        if not _holds_something(resp) or resp is None or _same_answer(resp, mine):
            continue
        other = _json(resp)
        if not isinstance(other, dict):
            continue
        theirs = _fields(other)
        # The same kind of object: most of its fields are the first one's.
        if len(set(theirs) & set(fields)) * 2 < len(fields):
            continue
        answered.append((number, theirs))
        shown = shown or exchanges.proof(resp, f"'{name}' = {number}, with the scan's session")
    if len(answered) < 2:
        return
    owners = sorted(
        k
        for k in fields
        if _OWNER_FIELD.search(k) and len({str(obj.get(k)) for _n, obj in answered}) > 1
    )
    personal = _names(fields, _PERSONAL_FIELD)
    if not owners and not personal and not _PERSONAL_PATH.search(fn.path):
        return  # a catalogue: products are numbered and handed to everyone
    numbers = ", ".join(n for n, _obj in answered)
    yield RawFinding(
        proof=shown + exchanges.compared(mine, f"'{name}' = 1, the object asked for first"),
        title=f"Objects of other accounts are served by number ('{name}')",
        description=(
            f"With the scan's one session, {fn.path} answered for {len(answered)} different "
            f"values of '{name}' ({numbers}), each with an object of its own. "
            + (
                f"The objects name different owners (the field {', '.join(owners[:3])} "
                "differs), so at most one of them is the scan's own account's: the function "
                "checks that the caller is signed in, not that the object is the caller's."
                if owners
                else "Unless every one of them belongs to the scan's own account, the function "
                "checks that the caller is signed in and not that the object is the caller's: "
                "a human must confirm whose they are."
            )
            + " Whoever has any account can then read every account's, one number at a time. "
            "What the neighbouring objects held was compared and not kept."
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH if owners else Confidence.LOW,
        cwe="CWE-639",
        owasp_category="A01:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        endpoint=fn.path,
        param=name,
        evidence=(
            f"GET {fn.path} with {name} = {numbers} and the scan's session -> HTTP "
            f"{mine.status} each, {len(answered)} different objects\n"
            f"fields of each: {_names(fields)}"
            + (f"\nfields that differ and say whose it is: {', '.join(owners)}" if owners else "")
        ),
        check="api_access_control.objects_by_number",
    )


# ── A token with a forged signature ──────────────────────────────────────────

_B64URL = re.compile(r"^[A-Za-z0-9_\-]+$")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _jwt_parts(token: str) -> tuple[str, str, str] | None:
    """(header, payload, signature) of a signed JSON Web Token, or None for a
    token that is not one."""
    parts = token.split(".")
    if len(parts) != 3 or not all(_B64URL.match(p) for p in parts):
        return None
    try:
        header = json.loads(base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4)))
    except (ValueError, binascii.Error):
        return None
    if not isinstance(header, dict) or not isinstance(header.get("alg"), str):
        return None
    if header["alg"].lower() == "none":
        return None  # nothing to forge: it is not signed to begin with
    return parts[0], parts[1], parts[2]


def _forged_token(
    client: ScopedHttpClient, url: str, fn: ApiFunction, mine: ScopedResponse
) -> RawFinding | None:
    """The scan's own token, sent to a function that refuses a visitor with
    none: once with another signature, once declared unsigned. It says what
    the session's token says; only who vouches for it is taken away."""
    auth = getattr(client, "auth", None)
    token = auth.bearer_token() if auth is not None else ""
    parts = _jwt_parts(token) if token else None
    if parts is None:
        return None
    header, payload, signature = parts
    attacks.state_of(client).ran(_ACCESS, "forged_token")
    unsigned = _b64url(json.dumps({"alg": "none", "typ": "JWT"}, separators=(",", ":")).encode())
    forgeries = (
        (
            f"{header}.{payload}.{_b64url(secrets.token_bytes(max(len(signature) * 3 // 4, 16)))}",
            "its signature replaced by random bytes",
            "API accepts a session token with a forged signature",
        ),
        (
            f"{unsigned}.{payload}.",
            'its header changed to "alg": "none" and no signature',
            "API accepts a session token that declares itself unsigned",
        ),
    )
    for forged, what, title in forgeries:
        resp = attacks._send(
            client, _READS, url, {"Authorization": f"Bearer {forged}"}, anonymous=True
        )
        if resp is None or not _same_answer(resp, mine):
            continue
        return RawFinding(
            title=title,
            description=(
                f"{fn.path} refuses a call with no token, and answered one that carried the "
                f"scan's own token with {what} exactly as it answers the token itself. What a "
                "token says — which account, which role, until when — is then whatever its "
                "sender writes into it: anyone can call the API as any account. The forged "
                "token said what the scan's own says; nothing was "
                "claimed that the session did not have."
            ),
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            cwe="CWE-347",
            owasp_category="A07:2021",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            endpoint=fn.path,
            param="Authorization",
            evidence=(
                f"GET {fn.path} with the scan's token -> HTTP {mine.status}; with no token -> "
                f"refused; with the token and {what} -> HTTP {resp.status} and the same answer"
            ),
            check="api_access_control.token_forged",
        )
    return None


# ── Functions that write ─────────────────────────────────────────────────────

_OMIT = object()  # a field left out of the body
_JSON_BODY = {"Content-Type": "application/json", "Accept": "application/json"}
_FORM_BODY = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
_QUANTITY_RULES = frozenset({"below_min", "above_max", "too_short", "too_long"})
_CVSS_BUSINESS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N"
_CVSS_FORMAT = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N"
_CVSS_SQL = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
_CVSS_5XX = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L"
_CHECK_THE_BODY = (
    "Check every request against the function's own contract on the server — the type, "
    "the range, the length and the choices of each field, and which fields must be there — "
    "and refuse one that does not fit with a 4xx answer. A specification tells a client "
    "what to send; it holds nobody to it."
)


@dataclass
class _Write:
    """A function that writes, as one run sends it: the body it takes when
    every field is valid, and what its path held before anything was sent."""

    fn: ApiFunction
    url: str
    valid: dict[str, Any]  # the valid body, by field
    usual: ScopedResponse  # what the valid body was answered with
    # What the function's path showed for its fields before the first write
    # (a function that can also be read): what is put back afterwards.
    held: dict[str, Any] = field(default_factory=dict)
    changed: bool = False


# What each run knows of its functions that write: prepared once, whichever
# class comes first, so that the valid body is sent once a run.
_WRITES_OF: weakref.WeakKeyDictionary[ScopedHttpClient, dict[tuple[str, str], _Write | None]] = (
    weakref.WeakKeyDictionary()
)


def _coerced(text: str, kind: str) -> Any:
    """An example, which a specification's document keeps as text, as a value
    of the field's type."""
    try:
        if kind == "integer":
            return int(Decimal(text))
        if kind == "number":
            return float(Decimal(text))
    except (ArithmeticError, ValueError):
        return text
    if kind == "boolean":
        return text.strip().lower() == "true"
    return text


def _made(f: BodyField) -> Any:
    """A value the specification's rules for ``f`` take."""
    # A yes or no, or a number, named for a secret is not one
    # (must_change_password): it takes a value of its own type.
    if f.secret and f.type in ("string", ""):
        return "Rs!" + secrets.token_hex(6)
    if f.example:
        return _coerced(f.example, f.type)
    if f.enum:
        return _coerced(f.enum[0], f.type)
    if f.type in ("integer", "number"):
        low = f.min if f.min is not None else (min(1.0, f.max) if f.max is not None else 1.0)
        return int(-(-low // 1)) if f.type == "integer" else float(low)
    if f.type == "boolean":
        return True
    if f.type == "array":
        return []
    if f.type == "object":
        return {}
    by_format = {
        "email": f"rs.{secrets.token_hex(3)}@{NOWHERE}",
        "uuid": _FIRST_UUID,
        "date": "2024-01-15",
        "date-time": "2024-01-15T10:00:00Z",
        "uri": f"https://{NOWHERE}/",
        "url": f"https://{NOWHERE}/",
    }
    text = by_format.get(f.format) or f"RiftScope test {secrets.token_hex(3)}"
    if f.max_length is not None and len(text) > f.max_length:
        text = text[: f.max_length]
    if f.min_length is not None and len(text) < f.min_length <= 5000:
        text = text + "a" * (f.min_length - len(text))
    return text


def _encoded(fn: ApiFunction, values: Mapping[str, Any]) -> tuple[dict[str, str], bytes]:
    """The body of one call: a JSON document — a field named by a path
    (``ship.city``) is put where its path says — or the pairs of a form."""
    if fn.body and fn.body[0].place == IN_FORM:
        pairs = [
            (name, json.dumps(v) if isinstance(v, (bool, list, dict)) else str(v))
            for name, v in values.items()
        ]
        return dict(_FORM_BODY), urlencode(pairs).encode()
    document: dict[str, Any] = {}
    for name, value in values.items():
        node = document
        *above, last = name.split(".")
        for part in above:
            inner = node.get(part)
            if not isinstance(inner, dict):
                inner = node[part] = {}
            node = inner
        node[last] = value
    return dict(_JSON_BODY), json.dumps(document, ensure_ascii=False).encode()


def _sent(
    client: ScopedHttpClient, fn: ApiFunction, url: str, values: Mapping[str, Any]
) -> ScopedResponse | None:
    headers, body = _encoded(fn, values)
    return attacks._send(client, fn.method, url, headers, body)


def _written(
    client: ScopedHttpClient, write: _Write, values: Mapping[str, Any]
) -> ScopedResponse | None:
    return _sent(client, write.fn, write.url, values)


def _held(client: ScopedHttpClient, fn: ApiFunction, url: str) -> dict[str, Any]:
    """What the function's path shows for the fields of its body, read
    before anything is written: what the body is filled with — the valid
    write then changes nothing — and what is put back."""
    if not fn.readable:
        return {}
    shown = _json(attacks._send(client, _READS, url))
    out: dict[str, Any] = {}
    for f in fn.body:
        node: Any = shown
        for part in f.name.split("."):
            node = node.get(part) if isinstance(node, dict) else _OMIT
        if node is not _OMIT and node is not None and not isinstance(node, dict) and not f.secret:
            out[f.name] = node
    return out


def _writable(
    client: ScopedHttpClient, base_url: str, fn: ApiFunction, test_class: attacks.Tested
) -> _Write | None:
    """``fn`` ready to be written to, or None when it is not sent: a DELETE,
    a body the specification does not state, a path that names an object, a
    sign-in, a secret in the body of a scan that signs in, or a function the
    server refuses a valid body for."""
    state = attacks.state_of(client)
    left = (
        fn.method not in _SENDABLE_WRITES
        or not fn.body
        or bool(fn.placeholders)
        or (_SIGNS_IN.search(fn.path) is not None and _NOT_A_SIGN_IN.search(fn.path) is None)
        or (getattr(client, "auth", None) is not None and any(f.secret for f in fn.body))
    )
    if left:
        # (A function whose path names an object is this class's all the
        # same, for an object of the scan's own: api_object_validation.py
        # says there what became of it. Imported here: it reads this module.)
        from app.scanning import api_object_validation

        signs_in = _SIGNS_IN.search(fn.path) is not None and _NOT_A_SIGN_IN.search(fn.path) is None
        its_own = (
            test_class is _VALIDATION
            and not signs_in
            and bool(api_object_validation.candidates([fn]))
        )
        if not its_own:
            _note_writes(client, fn, test_class)
        return None
    if _left_alone(client, base_url, fn, test_class):
        return None
    known = _WRITES_OF.setdefault(client, {})
    key = (fn.method, fn.path)
    if key in known:
        return known[key]
    if len(known) >= MAX_WRITE_FUNCTIONS:
        state.note(
            test_class,
            f"more than the {MAX_WRITE_FUNCTIONS} functions that write which one run sends "
            "were approved: the rest were left",
        )
        return None
    known[key] = None
    url = fn.url(base_url)
    held = _held(client, fn, url)
    wanted = {
        f.name: held[f.name] if f.name in held else _made(f)
        for f in fn.body
        if f.name in held or f.required or f.example or f.enum
    }
    resp = _sent(client, fn, url, wanted)
    if (resp is None or resp.status >= 400) and len(wanted) < len(fn.body):
        # Refused: a field the specification calls optional may be what was
        # missing. Once more, with every field in it.
        wanted = {f.name: wanted.get(f.name, _made(f)) for f in fn.body}
        resp = _sent(client, fn, url, wanted)
    if resp is None or resp.status >= 400:
        said = f"answered {resp.status}" if resp is not None else "not answered"
        state.note(
            test_class,
            f"{fn.method} {fn.path}: a body made to the specification was {said} — nothing "
            "to hold its tests up against, and it was not attacked",
        )
        return None
    write = known[key] = _Write(fn, url, wanted, resp, held)
    return write


def _put_back(client: ScopedHttpClient, write: _Write, test_class: attacks.Tested) -> None:
    """Send the function the body its path first showed, where a test may
    have changed it and the path could be read."""
    if not write.changed:
        return
    state = attacks.state_of(client)
    where = f"{write.fn.method} {write.fn.path}"
    if not write.held:
        state.note(
            test_class,
            f"{where} was written to and what it held before could not be read: what the "
            "tests wrote stays",
        )
        return
    resp = _written(client, write, write.valid)
    if resp is not None and resp.status < 400:
        write.changed = False
        state.note(test_class, f"{where} was sent back what its path first showed")
    else:
        state.note(test_class, f"{where} could not be sent back what its path first showed")


def _rule_tests(f: BodyField) -> list[tuple[str, str, Any, bool]]:
    """The rules the specification states for ``f``, each with a value that
    breaks it: (test, the rule in words, the value, whether it is a rule of
    the business — a range, a choice — and not only of the format)."""
    if f.secret:
        return []
    out: list[tuple[str, str, Any, bool]] = []
    if f.required:
        out.append(("missing", "the field is required", _OMIT, False))
    if f.type in ("integer", "number", "boolean"):
        out.append(("wrong_type", f"its type is {f.type}", "abc", False))
    whole = f.type == "integer"
    if f.type in ("integer", "number"):
        if f.min is not None:
            below = f.min - 1
            out.append(
                ("below_min", f"its minimum is {f.min:g}", int(below) if whole else below, True)
            )
        if f.max is not None:
            above = f.max + 1
            out.append(
                ("above_max", f"its maximum is {f.max:g}", int(above) if whole else above, True)
            )
    if f.type == "string":
        if f.min_length is not None and 1 <= f.min_length <= 5000:
            rule = f"it has at least {f.min_length} character(s)"
            out.append(("too_short", rule, "a" * (f.min_length - 1), False))
        if f.max_length is not None and f.max_length < 5000:
            rule = f"it has at most {f.max_length} character(s)"
            out.append(("too_long", rule, "a" * (f.max_length + 1), False))
        wrong = {"email": "not-an-email", "uuid": "not-a-uuid", "date": "2023-02-31"}.get(f.format)
        if wrong is not None and not f.enum:
            out.append(("wrong_format", f"its format is {f.format}", wrong, False))
    if f.enum:
        offered = ", ".join(f.enum[:5]) + (" …" if len(f.enum) > 5 else "")
        out.append(("not_an_option", f"it is one of: {offered}", "riftscope-not-an-option", True))
    return out


def _shown(value: Any) -> str:
    if value is _OMIT:
        return "(left out)"
    text = value if isinstance(value, str) else json.dumps(value)
    return f"{text[:40]}… ({len(text)} characters)" if len(text) > 60 else (text or "(empty)")


def check_input_validation(
    client: ScopedHttpClient, base_url: str, fn: ApiFunction
) -> Iterator[RawFinding]:
    """Whether a function that writes keeps to its own specification: sent a
    valid body once, and then one body per stated rule with that rule broken
    — a required field left out, a number past its range, a text past its
    length, a choice that is not offered, a value of another type. A body
    the server answers as it answered the valid one was taken; one it fails
    on (a 5xx) reached code that did not expect it."""
    if fn.method not in _WRITES:
        return
    write = _writable(client, base_url, fn, _VALIDATION)
    if write is None:
        return
    state = attacks.state_of(client)
    where = f"{fn.method} {fn.path}"
    sent = 0
    try:
        for f in fn.body:
            tests = _rule_tests(f)
            if not tests:
                continue
            if sent >= MAX_WRITE_TESTS:
                state.note(
                    _VALIDATION,
                    f"{where} states more rules than the {MAX_WRITE_TESTS} one function is "
                    "tested for: the rest were left",
                )
                break
            state.claim(_VALIDATION, (fn.method, fn.path, f.name), 10**6)
            taken: list[tuple[str, str, str, int, bool]] = []
            failed: list[tuple[str, str, ScopedResponse]] = []
            for test, rule, value, business in tests:
                if sent >= MAX_WRITE_TESTS:
                    break
                values = dict(write.valid)
                if value is _OMIT:
                    values.pop(f.name, None)
                else:
                    values[f.name] = value
                sent += 1
                resp = _written(client, write, values)
                if resp is None:
                    continue
                if resp.status >= 500:
                    failed.append((test, _shown(value), resp))
                elif (
                    resp.status < 400
                    and resp.status // 100 == write.usual.status // 100
                    and not input_tests._json_refusal(resp.text or "")
                ):
                    write.changed = True
                    taken.append((test, rule, _shown(value), resp.status, business))
            if taken:
                yield _accepted_finding(write, f, taken)
            if failed:
                yield _failed_finding(write, f, failed)
    except (ScanHalted, RequestBudgetExhausted):
        if write.changed and write.held:
            state.note(
                _VALIDATION,
                f"{where}: the run was stopped before what its path first showed could be "
                "sent back",
            )
        raise
    _put_back(client, write, _VALIDATION)


def _accepted_finding(
    write: _Write, f: BodyField, taken: list[tuple[str, str, str, int, bool]]
) -> RawFinding:
    fn = write.fn
    business = any(t[4] for t in taken)
    quantity = any(t[0] in _QUANTITY_RULES for t in taken)
    rules = "; ".join(dict.fromkeys(t[1] for t in taken))
    evidence = [f"{fn.method} {fn.path} — field '{f.name}'"]
    evidence.append(f"- a body made to the specification -> HTTP {write.usual.status}")
    evidence += [f"- {t[0]}: sent {t[2]} -> HTTP {t[3]}" for t in taken]
    return RawFinding(
        title=f"API function accepts values its specification forbids in field '{f.name}'",
        description=(
            f"{fn.method} {fn.path} was sent a body in which '{f.name}' broke "
            + ("a rule" if len(taken) == 1 else f"{len(taken)} rules")
            + f" its specification states ({rules}), and the server answered as it answers "
            f"a valid body (HTTP {taken[0][3]}). A specification tells a client what to send; "
            "nothing holds a request to it, so the function must check its body itself. "
            + (
                "A broken rule is one of the business (a range, a choice offered): a value "
                "outside it may be acted on. "
                if business
                else ""
            )
            + "That the value was taken is read off the answer — a person confirms what the "
            "application did with it."
        ),
        severity=Severity.MEDIUM if business else Severity.LOW,
        confidence=Confidence.MEDIUM,
        cwe="CWE-1284" if quantity else "CWE-1287",
        owasp_category="A04:2021",
        cvss_vector=_CVSS_BUSINESS if business else _CVSS_FORMAT,
        endpoint=fn.path,
        param=f.name,
        evidence="\n".join(evidence)[:4000],
        remediation=_CHECK_THE_BODY,
        check="api_input_validation.forbidden_value_accepted",
    )


def _failed_finding(
    write: _Write, f: BodyField, failed: list[tuple[str, str, ScopedResponse]]
) -> RawFinding:
    """What a broken value made the function do beyond refusing it. Titled as
    the input tests title the same thing for a form's field."""
    fn = write.fn
    how = f"Sent to {fn.method} {fn.path} with a value in '{f.name}' that its specification forbids"
    lines = [f"{fn.method} {fn.path} — field '{f.name}'"]
    lines += [f"- {test}: sent {shown} -> HTTP {resp.status}" for test, shown, resp in failed]
    for _test, _shown_value, resp in failed:
        error = reflection.database_error(resp.text or "")
        if error is not None and reflection.database_error(write.usual.text or "") is None:
            return RawFinding(
                title=f"Parameter '{f.name}' causes a database error (possible SQL injection)",
                description=(
                    f"{how}, the function answered with a syntax error from {error[0]}, which "
                    "it does not show for a valid body. The value is then being placed into "
                    "the text of a query rather than passed as a parameter — the condition "
                    "SQL injection needs. Nothing was sent to steer the query: a human must "
                    "confirm what can be done with it (the SQL injection class can show it)."
                ),
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                cwe="CWE-89",
                owasp_category="A03:2021",
                cvss_vector=_CVSS_SQL,
                endpoint=fn.path,
                param=f.name,
                evidence=("\n".join(lines) + "\n" + error[1])[:4000],
                remediation=(
                    "Pass every value to the database as a bound parameter of a prepared "
                    "statement; never build the text of a query from input. " + _CHECK_THE_BODY
                ),
                check="api_input_validation.sql_error",
            )
    return RawFinding(
        title=f"Parameter '{f.name}' triggers a server error",
        description=(
            f"{how}, the function answered with a server error, where a valid body is "
            "answered normally. This may indicate missing input validation — a human must "
            "confirm."
        ),
        severity=Severity.LOW,
        confidence=Confidence.LOW,
        cwe="CWE-20",
        owasp_category="A03:2021",
        cvss_vector=_CVSS_5XX,
        endpoint=fn.path,
        param=f.name,
        evidence="\n".join(lines)[:4000],
        remediation=_CHECK_THE_BODY,
        check="api_input_validation.server_error",
    )


# ── Injection: a text field of a function's body ─────────────────────────────


@dataclass(frozen=True)
class BodyPoint:
    """One text field of the body of a function that writes, to attack as
    :class:`ApiPoint` is one parameter of a function that is read. Each value
    sent does what the function does, once more."""

    write: _Write
    name: str

    @property
    def method(self) -> str:
        return self.write.fn.method

    @property
    def path(self) -> str:
        return self.write.fn.path

    @property
    def value(self) -> str:
        held = self.write.valid.get(self.name)
        return held if isinstance(held, str) else "test"

    def send(self, client: ScopedHttpClient, value: str) -> ScopedResponse | None:
        return _written(client, self.write, {**self.write.valid, self.name: value})

    def where(self) -> str:
        return f"{self.method} {self.path}"


def _body_points(
    client: ScopedHttpClient, base_url: str, fn: ApiFunction, test_class: DestructiveClass
) -> Iterator[BodyPoint]:
    """The text fields of the body of ``fn`` that are this class's to attack:
    free text — no choice, no format, no secret — a few a function, out of
    the run's allowance. When the class is done with them, the body goes
    back as the function's path first showed it."""
    write = _writable(client, base_url, fn, test_class)
    if write is None:
        return
    state = attacks.state_of(client)
    texts = [
        f for f in fn.body if f.type == "string" and not f.secret and not f.enum and not f.format
    ][:MAX_BODY_POINTS]
    for f in texts:
        if state.claim(test_class, (fn.method, fn.path, f.name), attacks.MAX_POINTS_PER_RUN):
            write.changed = True
            yield BodyPoint(write, f.name)
    _put_back(client, write, test_class)
