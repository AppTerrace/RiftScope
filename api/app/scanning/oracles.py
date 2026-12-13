"""Oracles: what an answer showed, decided by code.

Where an engagement allows it, a model may write a request
(app/scanning/composed.py). A model that writes requests could also be left
to say what they showed — and then a finding would be a model's opinion of
an answer it read. It is not left to. With each request it names one
*oracle* from the list here and nothing else: the engine sends the request,
and the oracle — code — reads the answer and says whether it holds.

An oracle is a fact about an answer that needs no judgement:

    arithmetic        the product of two numbers the engine chose is in the
                      answer, and another product where it chose others
    file_signature    the first lines of one of the two proof files are
    sent_to           the answer sends the visitor to a name the engine made
    called_back       the callback listener heard the engine's own token
    runs_in_browser   the scan's browser ran the engine's own script
    served_to_another what one account was served, another was served too —
                      and it names the first
    change_taken      a value that was written is read back
    written_back      the value is in a page as it was sent, unescaped
    database_error    a database's own error answers, and not without the value
    differs_from_control  the value and a control are answered differently,
                      three times over
    pause             the answer is late by the seconds asked, twice, and not
                      without

The first seven are *sure*: what they show cannot be there by accident, so
the finding they build is one the engine is sure of. The last four are
*leads*: true of an injection and of other things too. Their finding is
filed as a lead — and where the engine has a confirmation of its own for the
weakness (the SQL class, the command class), that is run at the place and
its finding stands instead.

A status code alone is no oracle. "200 where 403 was expected", with the
same page, is the commonest false report there is.

Every token an oracle looks for is the engine's: a marker, two numbers, a
host name that cannot exist, a callback address. A model writes ``{marker}``
or ``{a}*{b}`` where it wants one and never sees what was put there until
the answer comes — so text of the target cannot stage a proof.

Nothing here sends anything a place's own ``send`` would not, and every
request goes through the scan's client.
"""

from __future__ import annotations

import json
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote, urlsplit

from app.enums import Confidence, DestructiveClass, Severity
from app.scanning import answers, exchanges, reflection
from app.scanning.normalize import RawFinding

if TYPE_CHECKING:
    from app.scanning.places import Place
    from app.scanning.transport import ScopedResponse

# ── tokens: what the engine puts where a model wrote a placeholder ───────────
MARKER = "{marker}"
A, B = "{a}", "{b}"
ELSEWHERE = "{elsewhere}"
CALLBACK = "{callback}"
SECONDS = "{seconds}"
RAN = "{ran}"
PLACEHOLDERS = (MARKER, A, B, ELSEWHERE, CALLBACK, SECONDS, RAN)

# How long a pause is asked for, and how often it is asked.
PAUSE_SECONDS = 4
ROUNDS = 3

_PASSWD_LINE = re.compile(r"root:[^:\n]{0,40}:0:0:[^\n]{0,120}")
_WIN_INI = re.compile(r"(?i)for 16-bit app support|\[fonts\][\s\S]{0,400}\[extensions\]")
_PROOF_FILES = ("etc/passwd", "win.ini")


@dataclass
class Tokens:
    """One request's own tokens. Made by the engine for each request, never
    shown to a model before the answer."""

    marker: str = field(default_factory=lambda: f"rsmk{secrets.token_hex(4)}")
    a: int = field(default_factory=lambda: 1000 + secrets.randbelow(9000))
    b: int = field(default_factory=lambda: 1000 + secrets.randbelow(9000))
    elsewhere_host: str = field(default_factory=lambda: f"rs-{secrets.token_hex(5)}.invalid")
    callback: str = ""  # the listener's address for this request, where there is one
    seconds: int = PAUSE_SECONDS
    ran: int = field(default_factory=lambda: 100_000 + secrets.randbelow(900_000))

    def fill(self, text: str, *, seconds: int | None = None) -> str:
        """``text`` with each placeholder as this request carries it."""
        pause = self.seconds if seconds is None else seconds
        return (
            text.replace(MARKER, self.marker)
            .replace(A, str(self.a))
            .replace(B, str(self.b))
            .replace(ELSEWHERE, f"https://{self.elsewhere_host}/")
            .replace(CALLBACK, self.callback)
            .replace(SECONDS, str(pause))
            .replace(RAN, f"window.__rsx={self.ran}")
        )

    def others(self) -> Tokens:
        """The same request's tokens with other numbers: what an arithmetic
        answer is compared with."""
        return Tokens(
            marker=self.marker,
            elsewhere_host=self.elsewhere_host,
            callback=self.callback,
            seconds=self.seconds,
            ran=self.ran,
        )


@dataclass
class Asked:
    """What an oracle is handed: the place, what was written for it (with
    its placeholders), the tokens it was sent with and the answer — and a way
    to ask the same place again, as the same account, through the same
    client."""

    place: Place
    written: str
    tokens: Tokens
    answer: ScopedResponse | None
    send: Callable[[str], ScopedResponse | None]
    # The place's request with the value it is known to take: asked once, kept.
    plain: Callable[[], ScopedResponse | None]
    # The model's control value (``differs_from_control``), as it was written.
    control: str = ""
    # ``served_to_another``: the same request as another account, and the
    # names that account and the asking one sign in with.
    as_other: Callable[[], ScopedResponse | None] | None = None
    owner_names: tuple[str, ...] = ()
    other_label: str = ""
    # ``change_taken``: reads the object back, where the model named a place.
    read_back: Callable[[], ScopedResponse | None] | None = None
    # ``runs_in_browser``: loads an address in the scan's browser and says
    # whether the script with this token ran (None: no browser, or no load).
    browse: Callable[[str, int], bool | None] | None = None
    # ``called_back``: whether the listener heard this request's token.
    heard: Callable[[], bool] | None = None

    @property
    def sent(self) -> str:
        return self.tokens.fill(self.written)


@dataclass
class Shown:
    """What an oracle says of one answer."""

    holds: bool = False
    said: str = ""  # what was seen, in the engine's words
    proof: list = field(default_factory=list)
    # Not shown, and still worth a person's look (never a finding).
    for_a_person: str = ""
    # The oracle could not be asked in this run, and why.
    unavailable: str = ""
    # Requests the oracle sent beside the first (for the step's record).
    asked_again: int = 0


@dataclass(frozen=True)
class Claim:
    """A weakness an oracle can show: what the finding it builds is filed
    as. Where an oracle has several, the model names one by its key — from
    this list, and it changes nothing of what is checked."""

    key: str
    cwe: str
    owasp: str
    title: str  # with {where}
    severity: Severity
    cvss: str
    # The engine's own confirmation of this weakness at a place, where it
    # has one (both keys).
    confirms: DestructiveClass | None = None


@dataclass(frozen=True)
class Oracle:
    key: str
    # What it shows, in a sentence: read by the model and by a person.
    shows: str
    # The placeholders the written value must hold, each at least once.
    needs: tuple[str, ...]
    claims: tuple[Claim, ...]
    check: Callable[[Asked], Shown]
    # Sure: cannot be there by accident. Otherwise its finding is a lead.
    sure: bool = False

    def claim(self, key: str = "") -> Claim:
        return next((c for c in self.claims if c.key == key), self.claims[0])


_HIGH = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
_CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
_WRITES = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N"
_REDIRECT = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
_SCRIPT = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
_FETCH = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N"

_SQL = Claim(
    "sql",
    "CWE-89",
    "A03:2021",
    "A value written into {where} reaches a database query",
    Severity.HIGH,
    _HIGH,
    DestructiveClass.ACTIVE_SQL_INJECTION,
)
_NOSQL = Claim(
    "query_operator",
    "CWE-943",
    "A03:2021",
    "A value written into {where} is read as part of a query",
    Severity.HIGH,
    _HIGH,
)
_COMMAND = Claim(
    "command",
    "CWE-78",
    "A03:2021",
    "A value written into {where} is run by a shell",
    Severity.CRITICAL,
    _CRITICAL,
    DestructiveClass.COMMAND_INJECTION,
)
_TEMPLATE = Claim(
    "template",
    "CWE-1336",
    "A03:2021",
    "A value written into {where} is evaluated as a template expression",
    Severity.HIGH,
    _CRITICAL,
)


def _text(resp: Any) -> str:
    return (getattr(resp, "text", "") or "") if resp is not None else ""


def _status(resp: Any) -> int:
    return int(getattr(resp, "status", 0) or 0) if resp is not None else 0


# ── the sure ones ────────────────────────────────────────────────────────────


def _arithmetic(a: Asked) -> Shown:
    if a.answer is None:
        return Shown()
    product = str(a.tokens.a * a.tokens.b)
    if product not in _text(a.answer):
        return Shown(said=f"{a.tokens.a}*{a.tokens.b} did not come back multiplied")
    # The same value with other numbers: another product, and not this one.
    other = a.tokens.others()
    again = a.send(other.fill(a.written))
    theirs = str(other.a * other.b)
    if again is None or theirs not in _text(again) or product in _text(again):
        return Shown(
            said=f"{product} is in the answer, and it does not follow the numbers that are sent",
            asked_again=1,
        )
    return Shown(
        holds=True,
        said=(
            f"{a.tokens.a}*{a.tokens.b} was sent and {product} came back; "
            f"{other.a}*{other.b} was sent and {theirs} came back"
        ),
        proof=exchanges.proof(a.answer, f"{product} in the answer", around=product)
        + exchanges.compared(again, f"other numbers, and {theirs}"),
        asked_again=1,
    )


def names_a_proof_file(value: str) -> bool:
    """Whether a value, however it is spelled, climbs to one of the two
    files every user of their system may read — and to nothing else."""
    spelled = value
    for _ in range(3):  # a path encoded twice is decoded twice
        spelled = unquote(spelled)
    spelled = spelled.replace("\\", "/").replace("\x00", "").lower()
    spelled = re.sub(r"/+", "/", re.sub(r"\.{2,}/?|/\./", "/", spelled))
    return any(spelled.strip("/").endswith(name) for name in _PROOF_FILES)


def _file_signature(a: Asked) -> Shown:
    if a.answer is None:
        return Shown()
    body = _text(a.answer)
    hit = _PASSWD_LINE.search(body) or _WIN_INI.search(body)
    if hit is None:
        return Shown(said="neither proof file's first lines are in the answer")
    plain = a.plain()
    if plain is not None and (_PASSWD_LINE.search(_text(plain)) or _WIN_INI.search(_text(plain))):
        return Shown(said="the page shows such lines to everyone: not this value's doing")
    return Shown(
        holds=True,
        said="the first lines of a file outside the application are in the answer",
        proof=exchanges.proof(a.answer, "the file's own lines", around=hit.group(0)[:60])
        + (exchanges.compared(plain, "the same request with its own value") if plain else []),
    )


def _sent_to(a: Asked) -> Shown:
    if a.answer is None:
        return Shown()
    location = a.answer.headers.get("location", "") if hasattr(a.answer, "headers") else ""
    host = (urlsplit(location if "//" in location else f"//{location}").hostname or "").lower()
    if 300 <= _status(a.answer) < 400 and host == a.tokens.elsewhere_host:
        return Shown(
            holds=True,
            said=f"the answer sends the visitor to {a.tokens.elsewhere_host}, a name the scan made",
            proof=exchanges.proof(a.answer, "the redirect"),
        )
    return Shown(said="the answer does not send the visitor to the name that was written")


def _called_back(a: Asked) -> Shown:
    if a.heard is None or not a.tokens.callback:
        return Shown(unavailable="no callback listener in this run")
    if a.answer is None:
        return Shown()
    if a.heard():
        return Shown(
            holds=True,
            said="the callback listener received a request for the address that was written",
            proof=exchanges.proof(a.answer, "the request that carried the address"),
        )
    return Shown(said="the callback listener heard nothing for this address")


def _runs_in_browser(a: Asked) -> Shown:
    if a.browse is None:
        return Shown(unavailable="no browser in this run")
    asked = a.place.request(a.sent)
    if asked.method != "GET":
        return Shown(unavailable="a browser is asked for an address: a GET")
    ran = a.browse(asked.url, a.tokens.ran)
    if ran is None:
        return Shown(unavailable="the browser could not load the page")
    if ran:
        return Shown(
            holds=True,
            said="the scan's browser ran the script that was written",
            proof=exchanges.proof(a.answer, "the page that ran it") if a.answer else [],
            asked_again=1,
        )
    return Shown(said="the script that was written did not run", asked_again=1)


def _served_to_another(a: Asked) -> Shown:
    if a.as_other is None:
        return Shown(unavailable="the target has no second account to ask as")
    mine = a.answer
    if mine is None or not 200 <= _status(mine) < 300:
        return Shown(said="the asking account is not served this itself")
    theirs = a.as_other()
    if theirs is None or _status(theirs) != _status(mine):
        return Shown(said=f"{a.other_label} is not served it", asked_again=1)
    if answers.pieces(_text(theirs)) != answers.pieces(_text(mine)):
        return Shown(said=f"{a.other_label} is answered with something else", asked_again=1)
    body = _text(mine).lower()
    named = next((n for n in a.owner_names if n and len(n) >= 3 and n.lower() in body), "")
    if not named:
        # The same answer for both, and nothing in it says whose it is: it
        # may be meant for everyone.
        return Shown(
            said=f"{a.other_label} is served the same answer; nothing in it names an account",
            for_a_person=(
                f"{a.place.where()} answers {a.other_label} as it answers the asking account. "
                "Nothing in the answer names whose it is: whether it is meant for everyone, a "
                "person must say."
            ),
            asked_again=1,
        )
    return Shown(
        holds=True,
        said=f"what names the asking account is served to {a.other_label} as well",
        proof=exchanges.proof(theirs, f"asked as {a.other_label}")
        + exchanges.compared(mine, "asked as the account it belongs to"),
        asked_again=1,
    )


def _leaf(document: Any, path: tuple[str, ...]) -> Any:
    """The value at ``path`` of a JSON document, also where the document
    wraps what it answers in one more object (``{"data": {…}}``)."""
    found: list[Any] = []

    def walk(node: Any, depth: int) -> None:
        if depth > 6 or len(found) > 4:
            return
        if isinstance(node, dict):
            at: Any = node
            for part in path:
                at = at.get(part) if isinstance(at, dict) else None
                if at is None:
                    break
            else:
                found.append(at)
            for child in node.values():
                walk(child, depth + 1)
        elif isinstance(node, list):
            for child in node[:20]:
                walk(child, depth + 1)

    walk(document, 0)
    return found[0] if found else None


def _holds_value(resp: Any, name: str, value: str) -> bool:
    """Whether an answer carries ``value`` under the name it was written at."""
    try:
        document = json.loads(_text(resp))
    except ValueError:
        return False
    path = tuple(p for p in name.split(".") if p and not p.isdigit())
    if not path:
        return False
    got = _leaf(document, path[-1:])
    return got is not None and str(got).lower() == value.lower()


def _change_taken(a: Asked) -> Shown:
    if a.answer is None:
        return Shown()
    if a.place.method == "GET":
        return Shown(unavailable="a change is written by POST, PUT or PATCH")
    if not 200 <= _status(a.answer) < 300:
        return Shown(said=f"the write was refused (HTTP {_status(a.answer)})")
    if a.read_back is not None:
        after = a.read_back()
        if after is not None and _holds_value(after, a.place.name, a.sent):
            return Shown(
                holds=True,
                said="the value that was written is read back from the object",
                proof=exchanges.proof(after, "read back")
                + exchanges.compared(a.answer, "the write"),
                asked_again=1,
            )
        return Shown(said="the value that was written is not what is read back", asked_again=1)
    if _holds_value(a.answer, a.place.name, a.sent):
        return Shown(
            holds=True,
            said="the answer to the write holds the value under the name it was written at",
            proof=exchanges.proof(a.answer, "the write, and what it says was stored"),
        )
    return Shown(said="the write was answered, and nothing says the value was kept")


# ── the leads ────────────────────────────────────────────────────────────────


def _written_back(a: Asked) -> Shown:
    from app.scanning import checks

    if a.answer is None:
        return Shown()
    sent = a.sent
    if not any(c in sent for c in "<>\"'"):
        return Shown(unavailable="the value holds no character that ends a context")
    if not checks._is_markup(a.answer):
        return Shown(said="the answer is not a page a browser draws")
    if sent not in _text(a.answer):
        return Shown(said="the value is not in the page as it was sent")
    found = reflection.find(_text(a.answer), a.tokens.marker)
    where = found[0].context if found else "the page"
    return Shown(
        holds=True,
        said=f"the value is in the page as it was sent, unescaped ({where}); whether it runs "
        "is not shown by this",
        proof=exchanges.proof(a.answer, "the value, unescaped", around=a.tokens.marker),
    )


def _database_error(a: Asked) -> Shown:
    if a.answer is None:
        return Shown()
    error = reflection.database_error(_text(a.answer))
    if error is None:
        return Shown(said="no database's error is in the answer")
    plain = a.plain()
    if plain is None or reflection.database_error(_text(plain)) is not None:
        return Shown(said="the page shows such an error to everyone: not this value's doing")
    dbms, line = error
    return Shown(
        holds=True,
        said=f"{dbms} answers with a syntax error for this value, and not without it",
        proof=exchanges.proof(a.answer, "the database's error", around=line[:60])
        + exchanges.compared(plain, "the same request with its own value"),
        asked_again=1,
    )


def _differs_from_control(a: Asked) -> Shown:
    if a.answer is None:
        return Shown()
    if not a.control or a.control == a.written:
        return Shown(unavailable="a control value is needed, other than the value")
    control_sent = a.tokens.fill(a.control)
    with_value: list[Any] = [a.answer]
    with_control: list[Any] = []
    for i in range(ROUNDS):
        with_control.append(a.send(control_sent))
        if i < ROUNDS - 1:
            with_value.append(a.send(a.sent))
    asked_again = 2 * ROUNDS - 1
    if any(r is None for r in with_value + with_control):
        return Shown(said="a request of the comparison went unanswered", asked_again=asked_again)

    def page(resp: Any, sent: str) -> tuple[int, Any]:
        body = answers.written_back(_text(resp), sent, "")
        return _status(resp), frozenset(answers.pieces(body).items())

    of_value = {page(r, a.sent) for r in with_value}
    of_control = {page(r, control_sent) for r in with_control}
    if len(of_value) != 1 or len(of_control) != 1:
        return Shown(
            said="the page varies by itself: the two values cannot be told apart by it",
            asked_again=asked_again,
        )
    if of_value == of_control:
        return Shown(said="both values are answered alike", asked_again=asked_again)
    return Shown(
        holds=True,
        said=f"the value and its control are answered differently, {ROUNDS} times each, "
        "each the same every time",
        proof=exchanges.proof(with_value[-1], "the value")
        + exchanges.compared(with_control[-1], "the control"),
        asked_again=asked_again,
    )


def _pause(a: Asked) -> Shown:
    if a.answer is None:
        return Shown()
    wanted_ms = a.tokens.seconds * 1000

    def took(resp: Any) -> int:
        return int(getattr(resp, "elapsed_ms", 0) or 0)

    if took(a.answer) < wanted_ms - 500:
        return Shown(said="the answer was not late")
    without = a.send(a.tokens.fill(a.written, seconds=0))
    again = a.send(a.sent)
    if without is None or again is None:
        return Shown(said="a request of the comparison went unanswered", asked_again=2)
    if took(without) >= wanted_ms // 2:
        return Shown(said="the answer is late without the pause too", asked_again=2)
    if took(again) < wanted_ms - 500:
        return Shown(said="the answer was late once and not the second time", asked_again=2)
    return Shown(
        holds=True,
        said=f"the answer is {a.tokens.seconds} s late with the pause, twice, and "
        f"{took(without)} ms without",
        proof=exchanges.proof(again, f"with a pause of {a.tokens.seconds} s")
        + exchanges.compared(without, "with a pause of 0 s"),
        asked_again=2,
    )


# ── the list ─────────────────────────────────────────────────────────────────

ORACLES: tuple[Oracle, ...] = (
    Oracle(
        "arithmetic",
        "Write {a}*{b} where a value is evaluated. Holds when the product of two numbers the "
        "engine chose comes back, and another product for other numbers.",
        (A, B),
        (_TEMPLATE, _COMMAND),
        _arithmetic,
        sure=True,
    ),
    Oracle(
        "file_signature",
        "Write a path that climbs to /etc/passwd or win.ini (no other file). Holds when the "
        "file's first lines are in the answer and not in the page without the value.",
        (),
        (
            Claim(
                "traversal",
                "CWE-22",
                "A01:2021",
                "A value written into {where} reads a file outside the application",
                Severity.HIGH,
                _HIGH,
            ),
        ),
        _file_signature,
        sure=True,
    ),
    Oracle(
        "sent_to",
        "Write {elsewhere} where an address is expected. Holds when the answer redirects the "
        "visitor to that address.",
        (ELSEWHERE,),
        (
            Claim(
                "redirect",
                "CWE-601",
                "A01:2021",
                "A value written into {where} decides where the visitor is sent",
                Severity.MEDIUM,
                _REDIRECT,
            ),
        ),
        _sent_to,
        sure=True,
    ),
    Oracle(
        "called_back",
        "Write {callback} where the server may fetch an address. Holds when the callback "
        "listener receives a request for it.",
        (CALLBACK,),
        (
            Claim(
                "fetch",
                "CWE-918",
                "A10:2021",
                "The server fetches an address written into {where}",
                Severity.HIGH,
                _FETCH,
            ),
        ),
        _called_back,
        sure=True,
    ),
    Oracle(
        "runs_in_browser",
        "Write markup or script that runs {ran}. Holds when the scan's browser loads the "
        "address and that script runs. GET only.",
        (RAN,),
        (
            Claim(
                "script",
                "CWE-79",
                "A03:2021",
                "A script written into {where} runs in the page",
                Severity.MEDIUM,
                _SCRIPT,
            ),
        ),
        _runs_in_browser,
        sure=True,
    ),
    Oracle(
        "served_to_another",
        'Ask for an object of the asking account, and name another account ("other"). Holds '
        "when that account is served the same answer and it names the first.",
        (),
        (
            Claim(
                "object_of_another",
                "CWE-639",
                "A01:2021",
                "What belongs to one account is served to another at {where}",
                Severity.HIGH,
                _HIGH,
            ),
        ),
        _served_to_another,
        sure=True,
    ),
    Oracle(
        "change_taken",
        "Write a value into a field of a body the application should not take from this "
        'account. Holds when the answer, or a place read back ("read"), carries the value '
        "under that field's name.",
        (),
        (
            Claim(
                "property_not_offered",
                "CWE-915",
                "A04:2021",
                "The application takes a property it does not offer at {where}",
                Severity.HIGH,
                _WRITES,
            ),
            Claim(
                "value_out_of_range",
                "CWE-1284",
                "A04:2021",
                "The application takes a value outside what the field holds at {where}",
                Severity.MEDIUM,
                _WRITES,
            ),
            Claim(
                "write_of_another",
                "CWE-639",
                "A01:2021",
                "The application lets an account change what is not its own at {where}",
                Severity.HIGH,
                _WRITES,
            ),
        ),
        _change_taken,
        sure=True,
    ),
    Oracle(
        "written_back",
        "Write {marker} with the characters that would end its context. Holds when the value "
        "is in a page exactly as sent. A lead: it does not show that anything runs.",
        (MARKER,),
        (
            Claim(
                "reflection",
                "CWE-79",
                "A03:2021",
                "A value written into {where} is written back unescaped",
                Severity.MEDIUM,
                _SCRIPT,
            ),
        ),
        _written_back,
    ),
    Oracle(
        "database_error",
        "Write a value that would break a query. Holds when a database's own syntax error "
        "answers, and not for the place's usual value. A lead.",
        (),
        (_SQL,),
        _database_error,
    ),
    Oracle(
        "differs_from_control",
        'Write a value and a "control" that should mean the opposite. Holds when each is '
        "answered the same every time and the two differently. A lead. (For SQL, break the "
        "query with database_error: the engine then asks its own conditions there.)",
        (),
        (_NOSQL,),
        _differs_from_control,
    ),
    Oracle(
        "pause",
        "Write a wait of {seconds} seconds. Holds when the answer is that late, twice, and "
        "not when 0 is written. A lead.",
        (SECONDS,),
        (_SQL, _COMMAND),
        _pause,
    ),
)
BY_KEY: dict[str, Oracle] = {o.key: o for o in ORACLES}


def finding(oracle: Oracle, claim: Claim, a: Asked, shown: Shown) -> RawFinding:
    """The finding an oracle that holds builds — every word of it the
    engine's. What a model wrote beside its request is not in it."""
    from app.scanning import place_probes

    where = place_probes.said_of(a.place)
    lead = "" if oracle.sure else " This is a lead: it is true of the weakness and of other things."
    return RawFinding(
        title=claim.title.format(where=where),
        description=(
            f"{a.place.where()}: {shown.said}.{lead} The request was written by a model inside "
            "the limits of an approved engagement; the engine sent it and read the answer "
            f"(oracle: {oracle.key})."
        ),
        severity=claim.severity,
        confidence=Confidence.HIGH if oracle.sure else Confidence.MEDIUM,
        cwe=claim.cwe,
        owasp_category=claim.owasp,
        cvss_vector=claim.cvss,
        endpoint=a.place.path,
        # Filed as the engine's own tests file a finding at this place: one
        # weakness found twice, by a check and by a model's request, is one.
        param=a.place.name if a.place.kind == "query" else place_probes.param_of(a.place),
        evidence=f"{a.place.where()} — {shown.said}",
        proof=list(shown.proof),
        check="model_requests.claim",
    )


def menu() -> list[dict[str, Any]]:
    """The oracles as a model is shown them: each by key, what it shows,
    what its value must hold and which weaknesses it may be claimed for."""
    return [
        {
            "oracle": o.key,
            "shows": o.shows,
            "value_must_hold": list(o.needs),
            "claims": [c.key for c in o.claims],
            "sure": o.sure,
        }
        for o in ORACLES
    ]
