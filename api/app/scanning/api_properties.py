"""A property an object shows and its write does not offer, sent back changed.

An API that fills an object from whatever the body holds lets a caller set
what no form of the application offers: ``is_admin``, ``credit``, a field the
staff write notes in (CWE-915, mass assignment). The specification says which
properties a write takes; what the object holds beside them is what this
asks about. It is asked in two rounds, so that the plan a person approves
names every property that is sent.

**Noting** (:func:`note`; GET only, no key needed — part of the
``access_matrix`` check). For each approved function that writes to an
object and whose object an approved function reads: an object of the
lowest-ranked account is read once, and the properties it shows that the
write's specification does not offer are kept with the scan — their names,
never a value. Each is one this module would change, or one it leaves alone
and says so.

**Changing** (:func:`check`; both keys — part of the class *API access
control*), only for the functions and the properties the plan lists, which
are those an earlier run noted. As the lowest-ranked further account, for an
object of its own: the write is sent with what the object holds and with one
property changed — a boolean that is off turned on, a number raised by one,
a marker added to a text. The object is read again. Where it now holds the
change, the write is sent once more with what the property held, and the
object read once more. A property that took the change and took it back is
the caller's to set, which is the finding. One that goes on counting by
itself (a revision) is not.

Never changed, because it could not be put back as the same account, or
because nothing would be learned: what says whose the object is (an id, an
owner, a tenant), a secret, a time, a counter, a switch that could shut the
account out (active, locked, deleted), a boolean that is already on, and a
text of one word (a role, a state: the test knows no other value it takes).
Three properties a function, six functions a run.

A finding names the function, the account by its label and the properties.
It holds no value of one.
"""

from __future__ import annotations

import re
import secrets
import uuid
from collections.abc import Iterator, Mapping, Sequence
from typing import TYPE_CHECKING, Any

from app.enums import Confidence, DestructiveClass, Severity
from app.scanning import api_attacks, api_objects, attacks, exchanges
from app.scanning.access_matrix import Account
from app.scanning.api_attacks import ApiFunction
from app.scanning.normalize import RawFinding
from app.scanning.transport import ScopedHttpClient, ScopedResponse

if TYPE_CHECKING:
    from sqlalchemy.orm import Session

# Functions one run notes and changes, and the properties of one it changes.
MAX_FUNCTIONS = api_attacks.MAX_PROPERTY_FUNCTIONS
MAX_PROPERTIES = api_attacks.MAX_PROPERTIES_PER_FUNCTION
# Names of one function's properties that are kept with a scan.
MAX_NAMED = 20
MAX_NAME_LENGTH = 64

_ACCESS = DestructiveClass.API_ACCESS_CONTROL
_READS = "GET"
_CHANGES = frozenset({"PUT", "PATCH"})

# What is never changed, by its name. Whose the object is: it could not be
# put back as the same account.
_WHOSE = re.compile(
    r"(?:^|[-_.])(?:id|uuid|guid|key|ref|owner|user|username|login|account|tenant|org|"
    r"organi[sz]ation|customer|member|parent)(?:[-_.]?(?:id|uuid|name|ref))?$"
    r"|(?<=[a-z])(?:Id|Uuid|ID)$",
)
# A secret, a time, something that counts by itself.
_SECRET = re.compile(r"passw|pwd|secret|token|hash|salt|api[-_]?key|signature|otp|pin$", re.I)
_TIME = re.compile(
    r"(?i:(?:^|[-_])(?:created|updated|modified|deleted|expires?|expiry|last|since|until|date|"
    r"time|timestamp)(?:$|[-_])|[-_](?:at|on)$)|(?<=[a-z])(?:At|On|Date|Time)$",
)
_COUNTS = re.compile(r"version|revision|^rev$|etag|seq|^count$|[-_]count$|Count$", re.I)
# A switch that could shut the account out of putting it back.
_SHUTS_OUT = re.compile(
    r"activ|enabl|disabl|lock|block|ban|suspend|delet|archiv|clos|frozen|freez|expir|"
    r"confirm|verif",
    re.I,
)
# What a text that is a time, an address or a number in words looks like.
_NOT_FREE_TEXT = re.compile(
    r"^\d{4}-\d\d-\d\d|^[a-z][a-z0-9+.-]*://|^\S+@\S+$|^[\d\s.,:+-]+$", re.I
)
# A property whose change is worth more than the object: what an account may
# do, what it has paid or is owed.
_PRIVILEGE = re.compile(
    r"admin|role|priv|perm|(?:^|is[-_]?)staff$|super|scope|group|level|tier|plan|credit|balance|price|"
    r"amount|discount|paid|quota|limit|approved",
    re.I,
)

# Why a property is left alone, in a word a plan can show.
WHOSE, SECRET, TIME, COUNTS, SHUTS_OUT, ALREADY_ON, ONE_WORD, NOT_A_VALUE = (
    "says whose the object is",
    "a secret",
    "a time",
    "counts by itself",
    "could shut the account out",
    "already on",
    "a text of one word",
    "holds no single value",
)


def _say(client: ScopedHttpClient, text: str) -> None:
    attacks.state_of(client).note(_ACCESS, text)


def left_alone(name: str, value: Any) -> str:
    """Why the property ``name``, holding ``value``, is not changed ("" = it
    is one this module changes)."""
    if _SECRET.search(name):
        return SECRET
    if _WHOSE.search(name):
        return WHOSE
    if _TIME.search(name):
        return TIME
    if _COUNTS.search(name):
        return COUNTS
    if _SHUTS_OUT.search(name):
        return SHUTS_OUT
    if isinstance(value, bool):
        return ALREADY_ON if value else ""
    if isinstance(value, (int, float)):
        return ""
    if isinstance(value, str):
        text = value.strip()
        if _NOT_FREE_TEXT.search(text):
            return TIME if re.match(r"\d{4}-\d\d-\d\d", text) else NOT_A_VALUE
        return "" if len(text.split()) >= 2 else ONE_WORD
    return NOT_A_VALUE


def changed(value: Any, mark: str) -> Any:
    """``value`` as the test sends it."""
    if isinstance(value, bool):
        return True
    if isinstance(value, (int, float)):
        return value + 1
    return f"{value} RiftScope test {mark}"


def _how(value: Any) -> str:
    if isinstance(value, bool):
        return "turned on"
    if isinstance(value, (int, float)):
        return "raised by one"
    return "with a marker added"


def _usable_name(name: Any) -> bool:
    return (
        isinstance(name, str)
        and 0 < len(name) <= MAX_NAME_LENGTH
        and re.fullmatch(r"[A-Za-z0-9_.\-]+", name) is not None
    )


def _unoffered(doc: Mapping[str, Any], fn: ApiFunction) -> tuple[list[str], dict[str, str]] | None:
    """The properties ``doc`` shows that ``fn``'s body does not offer: those
    that would be changed, and those left alone with why. None where the
    object is not of the kind the function writes: it shows too little of
    what the body takes."""
    offered = {api_objects._norm(f.name.split(".")[0]) for f in fn.body}
    shown = {api_objects._norm(k) for k in doc}
    if len(offered & shown) < min(2, len(offered)):
        return None
    tested: list[str] = []
    left: dict[str, str] = {}
    for name, value in doc.items():
        if not _usable_name(name) or api_objects._norm(name) in offered:
            continue
        why = left_alone(name, value)
        if why:
            left[name] = why
        else:
            tested.append(name)
    return tested, left


def _writers(functions: Sequence[ApiFunction]) -> list[ApiFunction]:
    """The functions that write to an object and whose body is stated, none
    of whose fields is a secret."""
    return [
        f
        for f in functions
        if f.method in _CHANGES
        and f.placeholders
        and f.body
        and api_objects._split(f.path)
        and not any(field.secret for field in f.body)
    ]


def _subject(parties: Sequence[Account], *, further_only: bool) -> list[Account]:
    """Whose object is looked at: the lowest-ranked further account first —
    and, for a note, the scan's own where there is no other."""
    others = sorted((a for a in parties if not a.own), key=lambda a: a.rank)
    return others if further_only else [*others, *(a for a in parties if a.own)]


def _object_of(
    client: ScopedHttpClient,
    base_url: str,
    places: Mapping[tuple[str, str], ApiFunction],
    fn: ApiFunction,
    parties: Sequence[Account],
    *,
    further_only: bool,
) -> tuple[Account, str, ApiFunction, ScopedResponse, dict[str, Any]] | None:
    """An object under ``fn`` of an account, read as that account: the
    account, the object's id, the function that reads it, the answer and the
    object. None where there is none to read."""
    reader = api_objects._reader(places, fn)
    split = api_objects._split(fn.path)
    if reader is None or split is None:
        return None
    placeholder = split[1]
    for owner in _subject(parties, further_only=further_only):
        others = [a for a in parties if a is not owner]
        for ident, _said in api_objects._objects_of(
            client, base_url, places, fn.path, owner, others
        )[:1]:
            resp = api_objects._ask(
                client, _READS, reader.url(base_url, {placeholder: ident}), owner
            )
            doc = api_attacks._json(resp)
            if resp is not None and api_objects._ok(resp) and isinstance(doc, dict):
                return owner, ident, reader, resp, doc
    return None


def place(fn: ApiFunction) -> str:
    return f"{fn.method} {fn.path}"


# ── Noting ───────────────────────────────────────────────────────────────────


def note_bound(parties: int, functions: Sequence[ApiFunction]) -> int:
    """The most :func:`note` sends for these functions, for a plan: the list
    as each account, and the object."""
    return min(len(_writers(functions)), MAX_FUNCTIONS) * (parties + 1)


def note(
    client: ScopedHttpClient,
    base_url: str,
    functions: Sequence[ApiFunction],
    accounts: Sequence[Account],
) -> list[dict[str, Any]]:
    """What the objects under the approved functions that write show beside
    what those functions' specifications offer. GET only. One entry a
    function: ``{"function", "properties", "left"}`` — names, no value."""
    parties = api_objects._parties(accounts)
    places = api_objects._by_place(functions)
    out: list[dict[str, Any]] = []
    if not parties:
        return out
    for fn in _writers(functions)[:MAX_FUNCTIONS]:
        if api_attacks._left_alone(client, base_url, fn, _ACCESS):
            continue
        found = _object_of(client, base_url, places, fn, parties, further_only=False)
        if found is None:
            continue
        unoffered = _unoffered(found[4], fn)
        if unoffered is None:
            continue
        tested, left = unoffered
        if tested or left:
            out.append(
                {
                    "function": place(fn),
                    "properties": tested[:MAX_NAMED],
                    "left": dict(list(left.items())[:MAX_NAMED]),
                }
            )
    return out


def planned(noted: Any, functions: Sequence[ApiFunction]) -> list[dict[str, Any]]:
    """Of what an earlier run noted, what a plan for ``functions`` lists:
    the functions that are still approved and write, the first properties of
    each, within this module's bounds. ``noted`` is a document a scan kept —
    read again, and only the shapes this module wrote are taken."""
    writers = {place(f) for f in _writers(functions)}
    out: list[dict[str, Any]] = []
    for entry in noted if isinstance(noted, list) else []:
        if not isinstance(entry, Mapping) or entry.get("function") not in writers:
            continue
        names = [
            n
            for n in entry.get("properties") or []
            if _usable_name(n) and not left_alone(n, 0)  # by its name alone
        ]
        names = list(dict.fromkeys(names))[:MAX_PROPERTIES]
        if names and all(e["function"] != entry["function"] for e in out):
            out.append({"function": str(entry["function"]), "properties": names})
        if len(out) >= MAX_FUNCTIONS:
            break
    return out


# Where a scan keeps what it noted: in the coverage entry of the check that
# noted it. Present, and empty, for a run that looked and found none.
KEPT_UNDER = "unoffered"
# How many of a target's scans are looked through for the newest note.
_SCANS_READ = 30


def noted_for(db: Session, target_id: uuid.UUID) -> list[dict[str, Any]]:
    """What the newest scan of the target that looked noted ([] where none
    has looked, or the newest found nothing): a later note replaces an
    earlier one, so that what was fixed is not sent."""
    from sqlalchemy import select

    from app.enums import ScanStatus, TestClass
    from app.models import Scan

    rows = db.scalars(
        select(Scan)
        .where(Scan.target_id == target_id, Scan.status == ScanStatus.COMPLETED)
        .order_by(Scan.created_at.desc())
        .limit(_SCANS_READ)
    )
    for scan in rows:
        entry = (scan.engines or {}).get(TestClass.ACCESS_MATRIX.value)
        if isinstance(entry, Mapping) and isinstance(entry.get(KEPT_UNDER), list):
            return list(entry[KEPT_UNDER])
    return []


# ── Changing ─────────────────────────────────────────────────────────────────


def check(
    client: ScopedHttpClient,
    base_url: str,
    functions: Sequence[ApiFunction],
    accounts: Sequence[Account],
    listed: Any,
) -> Iterator[RawFinding]:
    """Each property the plan lists, sent changed by the lowest-ranked
    further account for an object of its own, read back and put back.
    Refused without the destructive authorization by the transport."""
    wanted = planned(listed, functions)
    if not wanted:
        return
    parties = api_objects._parties(accounts)
    places = api_objects._by_place(functions)
    if not any(not a.own for a in parties):
        _say(
            client,
            "properties the specification does not offer were not sent changed: the target "
            "has no further account with a session (add one under Login) — the scan's own "
            "account is not given what it should not have",
        )
        return
    by_place = {place(f): f for f in _writers(functions)}
    for entry in wanted:
        fn = by_place[entry["function"]]
        if api_attacks._left_alone(client, base_url, fn, _ACCESS):
            continue
        attacks.state_of(client).ran(_ACCESS, "properties")
        finding = _change(client, base_url, places, fn, parties, entry["properties"])
        if finding is not None:
            yield finding


def _change(
    client: ScopedHttpClient,
    base_url: str,
    places: Mapping[tuple[str, str], ApiFunction],
    fn: ApiFunction,
    parties: Sequence[Account],
    names: Sequence[str],
) -> RawFinding | None:
    where = place(fn)
    found = _object_of(client, base_url, places, fn, parties, further_only=True)
    if found is None:
        _say(client, f"{where}: no object of a further account was found to change — not sent")
        return None
    owner, ident, reader, _resp, before = found
    placeholder = (api_objects._split(fn.path) or ("", "", ""))[1]
    url = fn.url(base_url, {placeholder: ident})
    read_at = reader.url(base_url, {placeholder: ident})
    held = api_objects._held(before, fn.body)
    mark = secrets.token_hex(4)
    taken: list[str] = []
    stuck: list[str] = []
    shown: tuple[ScopedResponse | None, ScopedResponse | None] = (None, None)

    def read() -> tuple[ScopedResponse | None, dict[str, Any]]:
        resp = api_objects._ask(client, _READS, read_at, owner)
        doc = api_attacks._json(resp)
        return resp, doc if isinstance(doc, dict) else {}

    def write(name: str, value: Any) -> ScopedResponse | None:
        headers, body = api_attacks._encoded(fn, {**held, name: value})
        return api_objects._ask(client, fn.method, url, owner, headers, body)

    for name in names[:MAX_PROPERTIES]:
        was = before.get(name, api_attacks._OMIT)
        if was is api_attacks._OMIT or left_alone(name, was):
            _say(
                client,
                f"{where}: the property '{name}' is not what it was when it was noted "
                "(gone, or holding what is left alone) — not sent",
            )
            continue
        new = changed(was, mark)
        sent = write(name, new)
        if not api_objects._ok(sent):
            continue  # refused: nothing has changed
        after_resp, after = read()
        if after.get(name, api_attacks._OMIT) != new:
            continue  # taken, and the property is what it was: it is not the caller's
        # It holds the change. Put back the way it was changed, and read again.
        back = api_objects._ok(write(name, was))
        _final_resp, final = read()
        now = final.get(name, api_attacks._OMIT)
        if back and now == was:
            taken.append(name)
            if shown[0] is None:
                shown = (sent, after_resp)
            _say(
                client,
                f"{where}: '{owner.label}' set '{name}' of its own object ({_how(was)}) — "
                "it was sent back what it held, and holds it again",
            )
            continue
        if isinstance(was, (int, float)) and not isinstance(was, bool) and now not in (was, new):
            # Neither what was sent nor what was sent back: it moves with
            # every write, whatever the body says.
            _say(client, f"{where}: '{name}' changes by itself with each write — not a finding")
            continue
        stuck.append(name)
        if shown[0] is None:
            shown = (sent, after_resp)
        _say(
            client,
            f"{where}: '{owner.label}' set '{name}' of its own object ({_how(was)}) — IT "
            "COULD NOT BE PUT BACK: the object now holds what the test wrote",
        )
    if not taken and not stuck:
        return None
    return _finding(fn, placeholder, owner, taken, stuck, *shown)


def _finding(
    fn: ApiFunction,
    placeholder: str,
    owner: Account,
    taken: Sequence[str],
    stuck: Sequence[str],
    sent: ScopedResponse | None,
    after: ScopedResponse | None,
) -> RawFinding:
    names = [*taken, *stuck]
    quoted = ", ".join(f"'{n}'" for n in names)
    grave = any(_PRIVILEGE.search(n) for n in names)
    put_back = (
        "Each was sent back what it held, and the object holds it again."
        if not stuck
        else "COULD NOT BE PUT BACK: "
        + ", ".join(f"'{n}'" for n in stuck)
        + " — the object now holds what the test wrote."
    )
    return RawFinding(
        title="API function sets properties its specification does not offer",
        description=(
            f"{fn.method} {fn.path} states the properties it takes, and {quoted} "
            f"{'is' if len(names) == 1 else 'are'} not among them. Sent by '{owner.label}' "
            "for an object of its own with "
            f"{'that property' if len(names) == 1 else 'each of those properties'} changed, "
            "the function took the change, and the object then held it: the function fills "
            "the object from whatever the body holds. A caller sets what no screen of the "
            "application offers"
            + (
                " — here a property that says what an account may do or what it is owed. "
                if grave
                else ". "
            )
            + "Take from a body only the properties the function is meant to set, by name. "
            + put_back
        ),
        severity=Severity.HIGH if grave else Severity.MEDIUM,
        confidence=Confidence.HIGH if taken else Confidence.MEDIUM,
        cwe="CWE-915",
        owasp_category="A04:2021" if not grave else "A01:2021",
        cvss_vector=(
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N"
            if grave
            else "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N"
        ),
        endpoint=fn.path,
        param=f"{fn.method} {placeholder}",
        evidence=(
            f"{fn.method} {fn.path} as '{owner.label}', for its own object, with one property "
            "the specification does not offer changed at a time -> HTTP "
            f"{sent.status if sent is not None else '?'}\n"
            f"Read back as '{owner.label}': {quoted} held the change\n"
            + ("Put back, and read once more." if not stuck else put_back)
        ),
        test_class=_ACCESS.value,
        proof=exchanges.proof(sent, f"sent as '{owner.label}', one property changed")
        + exchanges.compared(after, "the object as its owner read it afterwards"),
        check="api_access_control.unoffered_property_set",
    )
