"""A request a model wrote, as the engine takes it: read, screened, sent, judged.

Where a person approved it for an engagement, a model may write a request:
the place, the value, and what would prove something (app/ai/composer.py
asks it; this module is everything that happens to its answer). What the
model writes is text. What is sent is the engine's:

**Read.** An answer is a JSON object with a few known members. Anything else
in it is dropped. A place is a number from the list the model was shown
(grade 1), or a method, a path under the target, a kind and a name (grade 2)
— never a host: the engine joins the path to the target's own address.

**Screened** (:func:`screen`), before anything is sent, and the reason is
kept where it is refused:

  - a value a model wrote, or any method but GET, is an attack: both keys.
    A *look* — a GET of a path, with no value of the model's — is read-only;
  - GET, POST, PUT, PATCH. Never DELETE;
  - a path under the target, not one the scan leaves alone;
  - a header only from a short list. Never ``Host``, ``Authorization``,
    ``Cookie`` or a forwarding header: the engine attaches the session of the
    account the model named by number, and the model never sees it;
  - an address inside a value is a placeholder the engine fills —
    ``{callback}``, ``{elsewhere}`` — or the target's own. A real host name is
    refused: a model cannot aim the target at a third party, or send what it
    read anywhere. That holds for an e-mail address too (an application
    sends mail to it): one a model writes ends in ``.invalid``, ``.test`` or
    ``.example``, names nobody owns;
  - each oracle has a rule for its value (:data:`VALUE_RULES`). For the
    weaknesses the attack classes have stock values for — a pause in a
    database, a pause or an echo in a shell — the model's value is held to
    *the same lint as theirs* (app/scanning/attack_values.py): one core,
    nothing around it but what joins it. The others are narrow by
    construction: the two proof files; ``{a}*{b}`` in a template's
    delimiters and no word beside it; a plain scalar for a property; markup
    that runs the engine's own token and reaches for nothing;
  - the same request three times at most; and a bound on what a run sends
    this way, counted by the scan's client as every request is.

**Sent** through the place's own door (``Place.request`` and the scan's
client): scope, excluded paths, the budget, the rate, the request log, the
non-destructive rule — as for a check.

**Judged** by the oracle the model named (app/scanning/oracles.py): code.
Where it holds, the oracle builds the finding. Where the weakness has a
confirmation of the engine's own, that is run at the place and stands in the
lead's stead. What a model says it saw is never a finding; what it suspects
and no oracle can show is a *note for a person*, counted in nothing.

Nothing here calls a model.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, urlsplit

from app.enums import DestructiveClass
from app.scanning import attack_values, oracles, places
from app.scanning.normalize import RawFinding
from app.scanning.transport import EgressDenied, NonDestructiveViolation, RequestFailed

if TYPE_CHECKING:
    from app.scanning.places import Place
    from app.scanning.transport import ScopedHttpClient

# The family a plan names it by, and what its findings are filed under.
FAMILY = "model_requests"

METHODS = ("GET", "POST", "PUT", "PATCH")
# Request headers a model may write a value into.
HEADERS = frozenset(
    {"accept", "accept-language", "origin", "referer", "user-agent", "x-requested-with"}
)
KINDS = (places.QUERY, places.FORM, places.JSON, places.PATH, places.HEADER, places.COOKIE)

MAX_VALUE = 2000
MAX_BODY = 8 * 1024
MAX_FIELDS = 30
MAX_PATH = 600
MAX_WHY = 300
MAX_NOTE = 400
MAX_REPEATS = 3
# What of an answer a model is shown (decision 4 of the plan).
MAX_EXCERPT = 4000
# Steps of one case, and how many may end the same way before it is closed.
MAX_STEPS = 6
SAME_ENDS = 3
# Places one case shows.
MAX_CASE_PLACES = 12

# How a step ended.
FINDING = "finding"
LEAD = "lead"
NOT_SHOWN = "not_shown"
REFUSED = "refused"
UNAVAILABLE = "unavailable"
NO_ANSWER = "no_answer"
LOOKED = "looked"
NOTE = "note"
DONE = "done"
ENDS = (FINDING, LEAD, NOT_SHOWN, REFUSED, UNAVAILABLE, NO_ANSWER, LOOKED, NOTE, DONE)
# The ends at which an oracle judged an answer: the request asked its question.
JUDGED = (FINDING, LEAD, NOT_SHOWN)


# ── the rules for a value ────────────────────────────────────────────────────

_PLAIN_PREFIX = re.compile(r"^[\w.@ -]{0,80}")
_URLISH = re.compile(r"[\w./:@?&=%#\\+~,;!*-]*")
_SCALAR = re.compile(r"[\w .@:+,/-]{0,200}")
_IDENT = re.compile(r"[\w.@-]{0,80}")
_PATH_CHARS = re.compile(r"[\w./\\%:+ -]{1,300}")
_SQL_WORD = re.compile(
    r"\b(select|union|insert|update|delete|drop|alter|create|truncate|exec|execute|grant|"
    r"into|from|load_file|outfile|benchmark|sleep|pg_sleep|waitfor|copy|shutdown|declare)\b",
    re.I,
)
_OPERATOR_CHARS = re.compile(r"[\w\s\[\]{}$:\"',.=|&!()<>-]{1,300}")
_OPERATOR_DENY = re.compile(r"\$where|\$function|\$accumulator|mapreduce|function|sleep|;", re.I)
# Script that reaches for anything but the engine's own token.
_SCRIPT_DENY = re.compile(
    r"fetch|xmlhttp|import|eval|document\s*\.|location|\.submit|localstorage|sessionstorage|"
    r"cookie|navigator|open\s*\(|srcdoc|formaction|action\s*=|href\s*=|data:|"
    r"window\s*\.(?!__rsx)|src\s*=\s*[\"']?(?!x[\s\"'>/])",
    re.I,
)
_RUNS = re.compile(r"<\s*script|\bon[a-z]{3,}\s*=|javascript:", re.I)
_ADDRESS = re.compile(r"(?:[a-z][a-z0-9+.-]*:)?[/\\]{2}([^/\\?#\s\"'<>]+)", re.I)


def _suffix(written: str) -> str:
    """What stands after the plain value in front: what a stock value is."""
    return written[_PLAIN_PREFIX.match(written).end() :]  # type: ignore[union-attr]


def _linted(tactic: str, written: str) -> str:
    text = _suffix(written).replace(oracles.SECONDS, "{d}")
    said = attack_values.lint(attack_values.Value(tactic, text))
    return said[0] if said else ""


def _template_rule(written: str) -> str:
    rest = written.replace(oracles.A, "").replace(oracles.B, "")
    first = next((i for i, c in enumerate(rest) if c in "{$#<%@["), -1)
    if first < 0:
        return "write {a}*{b} inside a template's delimiters"
    if re.search(r"[A-Za-z]", rest[first:]) or len(rest) - first > 30:
        return (
            "inside a template's delimiters only {a}*{b} is evaluated: no name, no call, "
            "nothing read"
        )
    return ""


def _script_rule(written: str, place: Place) -> str:
    rest = written.replace(oracles.RAN, "").replace(oracles.MARKER, "")
    if _SCRIPT_DENY.search(rest):
        return "the script may run {ran} and nothing else: it reaches for nothing"
    if place.method != "GET" and (oracles.RAN in written or _RUNS.search(written)):
        return "what is written by POST, PUT or PATCH stays on the target: no script, only {marker}"
    return ""


def _rule_arithmetic(written: str, control: str, claim: str, place: Place) -> str:
    if claim == "command":
        return _linted(attack_values.COMMAND_PRINT, written)
    return _template_rule(written)


def _rule_pause(written: str, control: str, claim: str, place: Place) -> str:
    tactic = attack_values.COMMAND_PAUSE if claim == "command" else attack_values.SQL_PAUSE
    return _linted(tactic, written)


def _rule_file(written: str, control: str, claim: str, place: Place) -> str:
    if not _PATH_CHARS.fullmatch(written) or not oracles.names_a_proof_file(written):
        return "a path that climbs to /etc/passwd or win.ini, and to no other file"
    return ""


def _rule_address(placeholder: str) -> Callable[[str, str, str, Any], str]:
    def rule(written: str, control: str, claim: str, place: Place) -> str:
        if not _URLISH.fullmatch(written.replace(placeholder, "")):
            return f"an address: {placeholder}, and around it only what an address is written with"
        return ""

    return rule


def _rule_scalar(written: str, control: str, claim: str, place: Place) -> str:
    return "" if _SCALAR.fullmatch(written) else "a plain value: a word, a number, true or false"


def _rule_other_account(written: str, control: str, claim: str, place: Place) -> str:
    if not _IDENT.fullmatch(written):
        return "the place's own value, or another identifier of its kind"
    return ""


def _rule_script(written: str, control: str, claim: str, place: Place) -> str:
    return _script_rule(written, place)


def _rule_break(written: str, control: str, claim: str, place: Place) -> str:
    if len(written) > 120 or ";" in written or _SQL_WORD.search(written):
        return (
            "a value that breaks a query: quotes and brackets. No statement, no keyword — the "
            "engine asks its own conditions where a database complains"
        )
    return ""


def _rule_operator(written: str, control: str, claim: str, place: Place) -> str:
    for part in (written, control):
        if not _OPERATOR_CHARS.fullmatch(part) or _OPERATOR_DENY.search(part):
            return "a query operator and its opposite: no script, no function, no statement"
    return ""


VALUE_RULES: dict[str, Callable[[str, str, str, Any], str]] = {
    "arithmetic": _rule_arithmetic,
    "file_signature": _rule_file,
    "sent_to": _rule_address(oracles.ELSEWHERE),
    "called_back": _rule_address(oracles.CALLBACK),
    "runs_in_browser": _rule_script,
    "served_to_another": _rule_other_account,
    "change_taken": _rule_scalar,
    "written_back": _rule_script,
    "database_error": _rule_break,
    "differs_from_control": _rule_operator,
    "pause": _rule_pause,
}


# Names nobody owns (RFC 2606, RFC 6761): an address at one of them reaches
# no third party, whatever an application does with it.
_RESERVED = (".invalid", ".test", ".example")
_EMAIL = re.compile(r"[^\s@/]+@([^\s@/:?#]+)")
_IPV4 = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.])")
_DOMAIN = re.compile(r"(?<![\w.-])((?:[a-z0-9-]+\.)+[a-z]{2,24})(?![\w-])", re.I)


def _is_own(name: str, own_host: str) -> bool:
    name = name.strip(".").lower()
    return name == own_host.lower() or name.endswith(_RESERVED) or name == ""


def names_another_host(written: str, own_host: str, *, an_address: bool = False) -> str:
    """The first host a value names that is neither the target's own, nor a
    placeholder's, nor a name nobody owns ("" = none).

    Read wherever a value could be taken for an address: after a scheme or
    two slashes; as the domain of an e-mail address (an application sends
    mail to it); as an IPv4 address. And, where the value *is* an address
    (``an_address``: what a server is asked to fetch or to send a visitor
    to), any name written with dots."""
    probe = written
    for token in (oracles.ELSEWHERE, oracles.CALLBACK):
        probe = probe.replace(token, " ")
    named = [h.rsplit("@", 1)[-1].split(":", 1)[0].strip("[]") for h in _ADDRESS.findall(probe)]
    named += _EMAIL.findall(probe)
    named += _IPV4.findall(probe)
    if an_address:
        named += _DOMAIN.findall(probe)
    for name in named:
        if name and not _is_own(name, own_host):
            return name.lower()
    return ""


# ── a move, as it is read ────────────────────────────────────────────────────


@dataclass
class Move:
    """What a model's answer asks for, once it is read. One of: a request
    with an oracle, a look, a note for a person, or the end of the case."""

    place: int | None = None  # grade 1: a number of the case's list
    make: dict[str, Any] | None = None  # grade 2: method, path, kind, name, fields
    value: str = ""
    oracle: str = ""
    claim: str = ""
    control: str = ""
    account: int | None = None  # None: the scan's own; the list's number; -1: nobody
    other: int | None = None  # served_to_another: the other account
    read: str = ""  # change_taken: a path to read the object back from
    look: str = ""  # a path (and query) to GET, with no value of the model's
    note: str = ""
    done: bool = False
    why: str = ""
    # Why the answer could not be read as a move ("" = it could).
    unreadable: str = ""


def _text(value: Any, most: int) -> str:
    return value[:most] if isinstance(value, str) else ""


def _number(value: Any, default: int | None) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return default
    return value


def read(answer: Any) -> Move:
    """A model's answer as a move. Members it does not know are dropped, and
    a member of the wrong kind is read as absent."""
    if not isinstance(answer, Mapping):
        return Move(unreadable="the answer is not a JSON object")
    why = _text(answer.get("why"), MAX_WHY)
    if answer.get("done") is True:
        return Move(done=True, why=why)
    if isinstance(answer.get("note"), str) and answer["note"].strip():
        return Move(note=answer["note"].strip()[:MAX_NOTE], why=why)
    if isinstance(answer.get("look"), str) and answer["look"].strip():
        return Move(look=answer["look"].strip()[:MAX_PATH], why=why)
    move = Move(
        value=_text(answer.get("value"), MAX_VALUE + 1),
        oracle=_text(answer.get("oracle"), 40),
        claim=_text(answer.get("claim"), 40),
        control=_text(answer.get("control"), MAX_VALUE + 1),
        account=_number(answer.get("as"), None),
        other=_number(answer.get("other"), None),
        read=_text(answer.get("read"), MAX_PATH),
        why=why,
    )
    place = answer.get("place")
    request = answer.get("request")
    if isinstance(request, Mapping):
        fields = request.get("fields")
        move.make = {
            "method": _text(request.get("method"), 10).upper(),
            "path": _text(request.get("path"), MAX_PATH + 1),
            "kind": _text(request.get("kind"), 20),
            "name": _text(request.get("name"), 200),
            "fields": dict(fields) if isinstance(fields, Mapping) else {},
        }
    elif isinstance(place, int) and not isinstance(place, bool):
        move.place = place
    else:
        return Move(why=why, unreadable='a move names a "place" by number or writes a "request"')
    if not move.oracle:
        return Move(why=why, unreadable='a request names its "oracle"')
    return move


# ── what a session holds ─────────────────────────────────────────────────────


@dataclass
class Case:
    """One thing a model works on: an address of the target and the places
    at it. Opened by the engine."""

    number: int
    about: str  # the engine's own words: "POST /api/BasketItems"
    places: list[Place] = field(default_factory=list)
    facts: list[str] = field(default_factory=list)


@dataclass
class Step:
    """One step of a case, as it is kept."""

    case: int
    number: int
    end: str
    asked: dict[str, Any] = field(default_factory=dict)  # the move, masked
    refused: str = ""
    oracle: str = ""
    said: str = ""  # what the oracle saw, in the engine's words
    requests: int = 0
    finding: RawFinding | None = None
    note: str = ""
    # What the model is shown of the answer in the next step: masked, cut.
    excerpt: str = ""
    place_key: tuple[str, str, str, str] | None = None

    def document(self) -> dict[str, Any]:
        return {
            "case": self.case,
            "step": self.number,
            "end": self.end,
            "asked": self.asked,
            "refused": self.refused,
            "oracle": self.oracle,
            "said": self.said,
            "requests": self.requests,
            "finding": self.finding.title if self.finding is not None else "",
            "note": self.note,
        }


@dataclass
class Limits:
    """What one run may send this way."""

    both_keys: bool = False
    max_requests: int = 2000
    max_cases: int = 12


class Session:
    """A run's model-written requests: every one passes through
    :meth:`take`."""

    def __init__(
        self,
        client: ScopedHttpClient,
        base_url: str,
        *,
        limits: Limits,
        accounts: list[Any] | None = None,
        oob: Any = None,
        browse: Callable[[str, int], bool | None] | None = None,
        confirm: Callable[[DestructiveClass, Place], RawFinding | None] | None = None,
        redact: Callable[[str], str] | None = None,
    ) -> None:
        self.client = client
        self.base_url = base_url
        self.limits = limits
        self.accounts = list(accounts or [])
        self.oob = oob
        self.browse = browse
        self.confirm = confirm
        self._redact = redact or (lambda text: text)
        split = urlsplit(base_url)
        self._origin = f"{split.scheme}://{split.netloc}"
        self._host = (split.hostname or "").lower()
        self._seen: dict[tuple[Any, ...], int] = {}
        self.requests = 0
        self.refused = 0
        self.steps: list[Step] = []
        self.notes: list[str] = []

    # ── what is left ─────────────────────────────────────────────────────────

    @property
    def left(self) -> int:
        return max(0, self.limits.max_requests - self.requests)

    # ── building what is sent ────────────────────────────────────────────────

    def _url(self, path: str) -> str | None:
        """``path`` under the target's own address, or None where it is not
        a path: a model writes no host."""
        if not path.startswith("/") or path.startswith("//") or "\\" in path[:2]:
            return None
        if len(path) > MAX_PATH or "://" in path.split("?", 1)[0] or any(c in path for c in "\r\n"):
            return None
        # A path is taken as it is written: one that climbs (``/a/../b``,
        # also encoded) names another address than it seems to, and the
        # paths a scan leaves alone are told by how they begin.
        if re.search(r"(?:^|/)\.\.?(?:/|$)|%2e|%2f|%5c", path.split("?", 1)[0], re.I):
            return None
        return self._origin + path

    def _made(self, make: dict[str, Any]) -> tuple[Place | None, str]:
        """The place a grade-2 request names, or why it is none."""
        method, kind, name = make["method"], make["kind"], make["name"]
        if method not in METHODS:
            return None, f"a request is sent by {', '.join(METHODS)} — never {method or 'nothing'}"
        if kind not in KINDS:
            return None, f"a place is one of: {', '.join(KINDS)}"
        url = self._url(str(make["path"]))
        if url is None:
            return (
                None,
                "a path under the target: it starts with one /, names no host and does not climb",
            )
        if kind == places.HEADER and name.lower() not in HEADERS:
            return None, f"a header a request may carry a value in: {', '.join(sorted(HEADERS))}"
        if kind in (places.QUERY, places.COOKIE, places.HEADER, places.PATH) and method != "GET":
            return None, f"a {kind} place is asked by GET; a body's field by POST, PUT or PATCH"
        if kind in (places.FORM, places.JSON) and method == "GET":
            return None, "a field of a body is sent by POST, PUT or PATCH"
        raw = make.get("fields") or {}
        if len(raw) > MAX_FIELDS or any(not isinstance(k, str) for k in raw):
            return None, f"a request has {MAX_FIELDS} fields at most, each under a name"
        fields: dict[str, Any] = {}
        for key, held in raw.items():
            # What is sent beside the place is sent as when nothing is under
            # test: a plain value. The one value under test is the move's own.
            plain = isinstance(held, (int, float, bool)) or held is None
            if isinstance(held, str):
                plain = bool(_SCALAR.fullmatch(held)) and not names_another_host(held, self._host)
            if not plain:
                return None, (
                    "a field beside the place holds a plain value: a word, a number, true or false"
                )
            fields[key[:200]] = held
        if kind == places.PATH:
            segments = [s for s in urlsplit(url).path.split("/") if s]
            if not name.startswith("#") or not name[1:].isdigit() or int(name[1:]) >= len(segments):
                return None, 'a segment of the path is named by its position: "#0" is the first'
            return places.Place(method, url, kind, name, segments[int(name[1:])], source=MODEL), ""
        if not name or len(name) > 200:
            return None, "a place has a name"
        base = url.split("?", 1)[0]
        if kind == places.JSON:
            if "." in name:
                return None, "a field of a body a model writes is named by one name, not a path"
            fields.setdefault(name, "")
            body = json.dumps(fields, separators=(",", ":"))
            if len(body) > MAX_BODY:
                return None, f"a body is {MAX_BODY} bytes at most"
            sample = fields[name]
            return places.Place(
                method, base, kind, name, "" if sample is None else str(sample), body=body,
                source=MODEL, changes_state=True,
            ), ""  # fmt: skip
        pairs = tuple((k, "" if v is None else str(v)) for k, v in fields.items())
        if name not in dict(pairs) and kind != places.HEADER:
            pairs += ((name, ""),)
        sample = dict(pairs).get(name, "")
        if sum(len(k) + len(v) for k, v in pairs) > MAX_BODY:
            return None, f"a body is {MAX_BODY} bytes at most"
        return places.Place(
            method, base, kind, name, sample, fields=pairs, source=MODEL,
            changes_state=method != "GET",
        ), ""  # fmt: skip

    def _account(self, number: int | None) -> tuple[Any, bool, str]:
        """(the session to send as, whether as nobody, why not). ``None`` is
        the scan's own account; a number is the list's; -1 is nobody."""
        if number is None:
            return None, False, ""
        if number == -1:
            return None, True, ""
        if not 0 <= number < len(self.accounts):
            return None, False, "an account is named by its number in the list, or -1 for nobody"
        account = self.accounts[number]
        if getattr(account, "own", False):
            return None, False, ""
        session = getattr(account, "session", None)
        return session, session is None, ""

    def _names(self, number: int | None) -> tuple[str, ...]:
        """The name an account signs in with: what an answer that is its own
        can be expected to hold."""
        if number is None:
            own = next((a for a in self.accounts if getattr(a, "own", False)), None)
        else:
            own = self.accounts[number] if 0 <= number < len(self.accounts) else None
        name = getattr(own, "name", "") if own is not None else ""
        return (name,) if name else ()

    def _label(self, number: int | None) -> str:
        if number == -1:
            return "someone who is not signed in"
        if number is None or not 0 <= number < len(self.accounts):
            return "the scan's own account"
        return f"the account '{getattr(self.accounts[number], 'label', number)}'"

    def _sender(self, place: Any, session: Any, nobody: bool) -> Callable[[str], Any]:
        """A way to put a value at ``place`` as one account: every request a
        session sends goes through here, where it is counted against what
        the run may send this way."""

        def send(value: str) -> Any:
            if self.left <= 0:
                return None
            before = self.client.request_count
            try:
                return self._dispatch(_request(place, value), session, nobody)
            except (EgressDenied, RequestFailed, NonDestructiveViolation, ValueError):
                return None
            finally:
                self.requests += self.client.request_count - before

        return send

    def _dispatch(self, asked: places.Request, session: Any, nobody: bool) -> Any:
        """One request, through the scan's client: scope, excluded paths,
        the non-destructive rule, the budget, the rate, the request log."""
        return self.client.request(
            asked.method,
            asked.url,
            asked.headers or None,
            body=asked.body,
            anonymous=nobody,
            session=session,
        )

    # ── screening ────────────────────────────────────────────────────────────

    def screen(self, move: Move, place: Place) -> str:
        """Why this move is not sent ("" = it is). Before anything goes out."""
        oracle = oracles.BY_KEY.get(move.oracle)
        if oracle is None:
            return f"there is no oracle named {move.oracle!r}"
        if move.claim and move.claim not in {c.key for c in oracle.claims}:
            return f"{oracle.key} is claimed for: {', '.join(c.key for c in oracle.claims)}"
        if place.method not in METHODS:
            return f"a request is sent by {', '.join(METHODS)} — never {place.method}"
        if place.kind == places.HEADER and place.name.lower() not in HEADERS:
            return f"a header a request may carry a value in: {', '.join(sorted(HEADERS))}"
        wrote = move.value != "" and move.value != place.sample
        if (wrote or place.method != "GET") and not self.limits.both_keys:
            return (
                "a value a model wrote, or a request that is not a GET, is sent only with both "
                "keys: the project's destructive authorization and a round that asks for it"
            )
        for text in (move.value, move.control):
            if len(text) > MAX_VALUE:
                return f"a value is {MAX_VALUE} characters at most"
            if any((ord(c) < 32 and c not in "\n\t") or ord(c) == 127 for c in text):
                return "a value holds no control character"
            other = names_another_host(
                text, self._host, an_address=oracle.key in ("sent_to", "called_back")
            )
            if other:
                return (
                    f"a value names another host ({other[:60]}): write {{callback}} or "
                    "{elsewhere}, which the engine fills, and an e-mail address at a name "
                    "that ends in .invalid"
                )
        missing = [n for n in oracle.needs if n not in move.value]
        if missing:
            return f"for {oracle.key} the value holds {' and '.join(missing)}"
        said = VALUE_RULES[oracle.key](
            move.value, move.control, oracle.claim(move.claim).key, place
        )
        if said:
            return f"{oracle.key}: {said}"
        skip = self.client.would_skip(place.url)
        if skip is not None:
            return f"the scan leaves this address alone ({skip})"
        key = (place.key, move.value, move.control, move.oracle, move.account)
        self._seen[key] = self._seen.get(key, 0) + 1
        if self._seen[key] > MAX_REPEATS:
            return f"the same request was asked {MAX_REPEATS} times already"
        if self.left <= 0:
            return "the run has sent as many model-written requests as its plan allows"
        return ""

    # ── one step ─────────────────────────────────────────────────────────────

    def take(self, case: Case, number: int, answer: Any) -> Step:
        """Do what a model's answer asks, or say why not. Never raises for
        what the answer holds; a halt and a spent budget are the run's."""
        move = read(answer)
        step = self._taken(case, number, move)
        if step.end == REFUSED:
            self.refused += 1
        if step.note:
            self.notes.append(step.note)
        self.steps.append(step)
        return step

    def _shown(self, move: Move) -> dict[str, Any]:
        """A move as it is kept: what the model wrote, masked."""
        mask = self.client.masked
        out: dict[str, Any] = {}
        if move.place is not None:
            out["place"] = move.place
        if move.make is not None:
            out["request"] = {
                "method": move.make["method"],
                "path": mask(str(move.make["path"]))[:MAX_PATH],
                "kind": move.make["kind"],
                "name": mask(str(move.make["name"]))[:200],
                "fields": sorted(mask(str(k))[:80] for k in move.make["fields"])[:MAX_FIELDS],
            }
        for key, held in (
            ("value", move.value),
            ("control", move.control),
            ("oracle", move.oracle),
            ("claim", move.claim),
            ("read", move.read),
            ("look", move.look),
            ("why", move.why),
        ):
            if held:
                out[key] = mask(held)[:MAX_VALUE]
        if move.account is not None:
            out["as"] = move.account
        if move.other is not None:
            out["other"] = move.other
        return out

    def _taken(self, case: Case, number: int, move: Move) -> Step:
        step = Step(case.number, number, REFUSED, asked=self._shown(move))
        if move.unreadable:
            step.refused = move.unreadable
            return step
        if move.done:
            step.end = DONE
            return step
        if move.note:
            # What it suspects and no oracle can show: a person's to look at.
            step.end, step.note = NOTE, self.client.masked(move.note)[:MAX_NOTE]
            return step
        if move.look:
            return self._look(case, step, move)
        if move.make is not None:
            place, why_not = self._made(move.make)
            if place is None:
                step.refused = why_not
                return step
        elif move.place is not None and 0 <= move.place < len(case.places):
            place = case.places[move.place]
        else:
            step.refused = "a place is named by its number in this case's list"
            return step
        step.place_key, step.oracle = place.key, move.oracle
        session, nobody, why_not = self._account(move.account)
        if why_not:
            step.refused = why_not
            return step
        refusal = self.screen(move, place)
        if refusal:
            step.refused = refusal
            return step
        return self._judged(case, step, move, place, session, nobody)

    def _look(self, case: Case, step: Step, move: Move) -> Step:
        url = self._url(move.look)
        if url is None or not re.fullmatch(r"[\w./~%:@!$&'()*+,;=?#-]+", move.look):
            step.refused = (
                "a path under the target: it starts with one /, names no host and does not climb"
            )
            return step
        asked_with = move.look.split("?", 1)[-1] if "?" in move.look else ""
        if names_another_host(asked_with, self._host, an_address=True):
            step.refused = "a look names no other host"
            return step
        skip = self.client.would_skip(url)
        if skip is not None:
            step.refused = f"the scan leaves this address alone ({skip})"
            return step
        if self.left <= 0:
            step.refused = "the run has sent as many model-written requests as its plan allows"
            return step
        place = places.Place("GET", url, places.PATH, "#0", source=MODEL)
        before = self.requests
        resp = self._sender(_Whole(url), None, False)("")
        step.requests = self.requests - before
        if resp is None:
            step.end = NO_ANSWER
            return step
        step.end, step.place_key = LOOKED, place.key
        step.said = f"HTTP {resp.status}"
        step.excerpt = self.excerpt(resp)
        # What a look found is the case's to work on: its parameters, its path.
        for found in [*places.of_address(url), *places.of_path(url)]:
            if len(case.places) < 2 * MAX_CASE_PLACES and all(
                found.key != known.key for known in case.places
            ):
                case.places.append(found)
        return step

    def _judged(
        self, case: Case, step: Step, move: Move, place: Place, session: Any, nobody: bool
    ) -> Step:
        oracle = oracles.BY_KEY[move.oracle]
        claim = oracle.claim(move.claim)
        tokens = oracles.Tokens()
        planted = None
        if oracles.CALLBACK in move.value:
            if self.oob is None or not self.oob.listening():
                step.end, step.said = UNAVAILABLE, "no callback listener in this run"
                return step
            planted = self.oob.plant(
                place.path,
                place.name,
                f"a request a model wrote: {place.name}={{url}}",
                owner=FAMILY,
            )
            tokens.callback = planted.url
        send = self._sender(place, session, nobody)
        before = self.requests
        plain_answer: list[Any] = []

        def plain() -> Any:
            if not plain_answer:
                plain_answer.append(send(place.sample))
            return plain_answer[0]

        value = move.value if move.value != "" else place.sample
        asked = oracles.Asked(place, value, tokens, None, send, plain, control=move.control)
        if oracle.key == "runs_in_browser":
            asked.browse = self.browse
            asked.answer = send(asked.sent) if self.browse is not None else None
        else:
            asked.answer = send(asked.sent)
        if oracle.key == "served_to_another":
            wanted = -1 if move.other is None else move.other
            other, other_nobody, why_not = self._account(wanted)
            if why_not or wanted == move.account or (other is None and not other_nobody):
                step.end = UNAVAILABLE
                step.said = why_not or "the other account is the asking one"
                step.requests = self.requests - before
                return step
            asked.as_other = lambda: self._sender(place, other, other_nobody)(asked.sent)
            asked.other_label = self._label(wanted)
            asked.owner_names = self._names(move.account)
        if oracle.key == "change_taken" and move.read:
            read_url = self._url(move.read)
            if read_url is not None and self.client.would_skip(read_url) is None:
                asked.read_back = lambda: self._sender(_Whole(read_url), session, nobody)("")
        if planted is not None:
            token = planted.token

            def heard() -> bool:
                self.oob.wait()
                return any(p.token == token for p, _hits in self.oob.heard(FAMILY))

            asked.heard = heard
        shown = oracle.check(asked)
        step.requests = self.requests - before
        step.said = shown.said or shown.unavailable
        step.excerpt = self.excerpt(asked.answer)
        if shown.unavailable:
            step.end = UNAVAILABLE
        elif asked.answer is None and not shown.holds:
            step.end = NO_ANSWER
        elif not shown.holds:
            step.end = NOT_SHOWN
            if shown.for_a_person:
                step.note = self.client.masked(shown.for_a_person)[:MAX_NOTE]
        else:
            finding = oracles.finding(oracle, claim, asked, shown)
            step.end = FINDING if oracle.sure else LEAD
            if not oracle.sure and claim.confirms is not None and self.confirm is not None:
                # The engine's own confirmation of this weakness, at this
                # place: what it shows stands in the lead's stead.
                proven = self.confirm(claim.confirms, place)
                if proven is not None:
                    if place.kind == places.QUERY:
                        # As the engine's own tests file a query parameter:
                        # by its name, so that this is the finding they filed.
                        proven.param = place.name
                    finding, step.end = proven, FINDING
                    step.said += "; the engine's own test of this place confirmed it"
            finding.test_class = finding.test_class or FAMILY
            step.finding = finding
        return step

    # ── what a model is shown of an answer ───────────────────────────────────

    def excerpt(self, resp: Any) -> str:
        """An answer as a model is shown it: status, three headers, the
        start of the body — masked by the run and by the AI layer's
        redaction, and cut."""
        if resp is None:
            return ""
        headers = getattr(resp, "headers", {}) or {}
        lines = [f"HTTP {getattr(resp, 'status', 0)}"]
        for name in ("content-type", "location", "www-authenticate"):
            if headers.get(name):
                lines.append(f"{name}: {str(headers[name])[:300]}")
        body = (getattr(resp, "text", "") or "")[: MAX_EXCERPT * 2]
        return self._redact(self.client.masked("\n".join(lines) + "\n\n" + body))[:MAX_EXCERPT]


MODEL = "model"  # where a place a model named was learned


@dataclass(frozen=True)
class _Whole:
    """An address asked as it stands, by GET: a look, a read-back."""

    url: str
    method: str = "GET"
    kind: str = places.PATH


def _typed(value: str) -> Any:
    """A value of a JSON body as the kind of thing it is: ``-1`` a number,
    ``true`` a boolean. Text stays text."""
    if re.fullmatch(r"-?\d{1,15}(\.\d{1,15})?|true|false|null", value):
        return json.loads(value)
    return value


def _request(place: Any, value: str) -> places.Request:
    """The request that puts ``value`` at ``place`` — the place's own, but
    for a field of a JSON body, whose value keeps its kind."""
    if isinstance(place, _Whole):
        return places.Request("GET", place.url, {})
    if place.kind == places.JSON:
        document = places._put(
            json.loads(place.body or "{}"), places._json_path(place.name), _typed(value)
        )
        asked = place.request(value)
        return places.Request(
            asked.method,
            asked.url,
            asked.headers,
            json.dumps(document, separators=(",", ":")).encode(),
        )
    if place.kind == places.PATH:
        asked = place.request(quote(value, safe="%"))
        return asked
    return place.request(value)


# ── the cases a run opens ────────────────────────────────────────────────────


def cases(
    found: list[Place],
    *,
    limit: int,
    ordered: Callable[[list[Place]], list[Place]] | None = None,
    facts_at: Callable[[Place], list[str]] | None = None,
    both_keys: bool = False,
) -> list[Case]:
    """The cases of a run: the target's addresses, each with the places at
    it — first those a fact points at, then those the engine's own ranking
    puts first (``ordered``). Without both keys only places that are read:
    a model writes no value there, and can look and compare accounts."""
    usable = [p for p in found if both_keys or (p.method == "GET" and not p.changes_state)]
    ranked = ordered(usable) if ordered is not None else usable
    by_address: dict[tuple[str, str], list[Place]] = {}
    for place in ranked:
        by_address.setdefault((place.method, place.key[1]), []).append(place)

    def pointed(group: list[Place]) -> int:
        return 0 if facts_at is not None and any(facts_at(p) for p in group) else 1

    groups = sorted(by_address.items(), key=lambda kv: pointed(kv[1]))
    out: list[Case] = []
    for (method, path), group in groups[:limit]:
        said: list[str] = []
        for place in group:
            said += [f for f in (facts_at(place) if facts_at is not None else []) if f not in said]
        out.append(Case(len(out), f"{method} {path}", group[:MAX_CASE_PLACES], said[:12]))
    return out
