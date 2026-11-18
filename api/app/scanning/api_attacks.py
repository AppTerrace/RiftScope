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
    once with its signature replaced and once with none.

They run only behind the two-key authorization (``destructive.py``), through
the scan's own client: every request passes the scope, the window, the request
budget, the rate limit and the kill switch.

What they do not do:

  - a function that writes (POST, PUT, PATCH, DELETE) is not attacked, except
    for a sign-in: what it takes in its body is not known, and every probe
    would write once more. The stage says how many were left;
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
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

from app.enums import Confidence, DestructiveClass, Severity
from app.scanning import attacks
from app.scanning.auth import find_bearer_token
from app.scanning.normalize import RawFinding
from app.scanning.transport import ScopedHttpClient, ScopedResponse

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

# Classes that have nothing to attack without a list of functions: they are
# planned and run only in a scan that is scoped to some.
API_ONLY: frozenset[DestructiveClass] = frozenset({DestructiveClass.API_ACCESS_CONTROL})

# The most each class sends to an API's functions in one run, on top of what
# it sends to pages (``attacks.RUN_BOUND``). The injection classes attack a
# function's parameters out of the same allowance as a page's, so they add
# nothing here.
RUN_BOUND: dict[DestructiveClass, int] = {
    DestructiveClass.BRUTE_FORCE: MAX_API_LOGINS * API_LOGIN_REQUESTS,
    DestructiveClass.API_ACCESS_CONTROL: (
        MAX_ACCESS_FUNCTIONS * ACCESS_REQUESTS_PER_FUNCTION + FORGED_TOKENS
    ),
}

# What a class does to the target beside showing a weakness, for the plan.
EFFECTS: dict[DestructiveClass, str] = {
    DestructiveClass.API_ACCESS_CONTROL: (
        f"each function that is read is asked for up to {ACCESS_REQUESTS_PER_FUNCTION} times "
        "— with the scan's session, without it, and for the object numbers after the first "
        "— and the scan's own token is sent with a forged signature; an answer that holds "
        "another account's object is compared and not kept, a finding names its fields only"
    ),
}

_ACCESS = DestructiveClass.API_ACCESS_CONTROL
_READS = "GET"
_WRITES = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# ── Functions ────────────────────────────────────────────────────────────────

_PLACEHOLDER = re.compile(r"\{([^{}/]+)\}")
_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")


@dataclass(frozen=True)
class ApiFunction:
    """One function of an API as the catalog has it: a method, a path that may
    hold placeholders, and the names of its query parameters."""

    method: str
    path: str
    query: tuple[str, ...] = ()
    # What the specification says of who may call it ("" when it does not say:
    # paths read off an app carry no such word).
    role: str = ""
    function_id: str = ""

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
        for method in methods:
            if method not in _METHODS or (method, path) in seen:
                continue
            seen.add((method, path))
            out.append(
                ApiFunction(
                    method,
                    path,
                    query if method == _READS else (),
                    str(ep.get("role") or ""),
                    str(ep.get("function_id") or ""),
                )
            )
    return out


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
    client: ScopedHttpClient, base_url: str, fn: ApiFunction, test_class: DestructiveClass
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


def _note_writes(client: ScopedHttpClient, fn: ApiFunction, test_class: DestructiveClass) -> None:
    """Says once per run and class that the functions that write were left."""
    state = attacks.state_of(client)
    left = state.done.setdefault(f"{test_class.value} left", set())
    left.add((fn.method, fn.path))
    for said in list(state.notes.get(test_class.value, ())):
        if said.endswith(_WRITES_NOTE):
            state.notes[test_class.value].remove(said)
    state.note(test_class, f"{len(left)} {_WRITES_NOTE}")


_WRITES_NOTE = (
    "function(s) that write (POST, PUT, PATCH, DELETE) were not attacked: what they take in "
    "their body is not known, and each probe would write once more"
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
) -> Iterator[ApiPoint]:
    """The parameters of ``fn`` that are this class's to attack: its
    placeholders and its query parameters, out of the run's allowance."""
    if fn.method in _WRITES:
        _note_writes(client, fn, test_class)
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
    r"invalid|incorrect|wrong|unauthori[sz]ed|denied|not found|no such|failed|bad credentials",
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
                f"POST {fn.path} with the user name {user!r} and the password {password!r} "
                f"-> HTTP {resp.status} and a session; a wrong password before and after it "
                f"-> HTTP {refused.status} and none"
            ),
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
        if says_guarded or personal:
            yield _open_function(fn, mine, None, fields, personal, says_guarded)
        return

    anonymous = attacks._send(client, _READS, url, anonymous=True)
    if anonymous is None:
        return
    if _same_answer(mine, anonymous):
        if says_guarded or personal or _PERSONAL_PATH.search(fn.path):
            yield _open_function(fn, mine, anonymous, fields, personal, says_guarded)
        return  # whoever asks is answered: whose the object is no longer matters

    if anonymous.status in (401, 403) and not state.done.get("forged token"):
        state.done["forged token"] = {(fn.path,)}
        forged = _forged_token(client, url, fn, mine)
        if forged is not None:
            yield forged

    yield from _neighbours(client, base_url, fn, mine, fields)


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
        severity=Severity.HIGH,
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
        )
    return None
