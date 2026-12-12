"""An object of one account, asked for as another — and, with both keys,
written to as another.

The access matrix asks for pages: one account's, as the accounts below it and
as nobody. An API does not have pages, it has objects under a function
(``GET /orders/{id}``), and what goes wrong most in one is that the function
checks who is asking and not whose object it is. This is the same question
asked of the approved functions of a target.

**Reading** (:func:`check_reads`; GET only, no key needed — part of the
``access_matrix`` check). For a function whose path names an object, an
object of one account is found — in what the function's list shows that
account, by the field that says whose each is, or by being in its list and
not in another's; or, where the placeholder names the account itself, by the
account's own user name. It is read as its owner, twice, and then as the
accounts of the same rank and below, and as nobody. Served the same object,
the function does not ask whose it is.

**Writing** (:func:`check_writes`; both keys — part of the class *API access
control*). For a function that writes to an object (PUT, PATCH), another
account sends the owner's object **its own values** — what that other
account's own object holds. A function that checks refuses, and nothing has
changed. One that applies a write to whoever is asking has changed nothing
either. Only one that writes to the object named in the address has written
— and then the owner's object reads differently, which is the proof, and it
is sent back what it held. Where the body is a password, the proof is that
the owner can no longer sign in with their own; it is set back the same way.

A DELETE is sent as another account only for an object this run itself made
(a POST of the collection, as the owner), and only where both keys allow.

A finding names the function, the accounts by their labels and the fields of
the object. It holds no value of one.
"""

from __future__ import annotations

import re
import secrets
import weakref
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from app.enums import Confidence, DestructiveClass, Severity, TestClass
from app.scanning import api_attacks, attacks, exchanges
from app.scanning.access_matrix import NOBODY, Account
from app.scanning.api_attacks import ApiFunction, BodyField
from app.scanning.auth import AuthError, AuthSession
from app.scanning.normalize import RawFinding
from app.scanning.transport import (
    EgressDenied,
    NonDestructiveViolation,
    RequestFailed,
    ScopedHttpClient,
    ScopedResponse,
)

# Functions that name an object which one run reads as another account, and
# of those that write, how many it writes to.
MAX_READ_FUNCTIONS = 12
MAX_WRITE_FUNCTIONS = api_attacks.MAX_OBJECT_WRITES
# Accounts whose object is tried for one function, and who asks for each.
MAX_OWNERS = 2
MAX_ASKERS = 3
# Entries of a list that are looked at for an object.
MAX_LISTED = 200

_ACCESS = DestructiveClass.API_ACCESS_CONTROL
_READS = "GET"
_CHANGES = frozenset({"PUT", "PATCH"})

# A placeholder that names an account, not an object of one.
_NAMES_A_USER = re.compile(r"^(?:user(?:[-_]?name)?|login|account(?:[-_]?name)?|handle)$", re.I)
# A field of a body that is a password to sign in with.
_PASSWORD = re.compile(r"passw|pwd", re.I)
# A field a marker can be written into and read back.
_FREE_TEXT = re.compile(r"note|comment|descr|title|name|text|label|remark|memo|bio|about", re.I)


def request_bound(parties: int, functions: Sequence[ApiFunction]) -> int:
    """The most :func:`check_reads` sends for these functions, for a plan."""
    named = sum(1 for f in functions if f.method == _READS and f.placeholders)
    per_function = parties + MAX_OWNERS * (2 + MAX_ASKERS)
    return min(named, MAX_READ_FUNCTIONS) * per_function


def write_bound(functions: Sequence[ApiFunction]) -> int:
    """The most :func:`check_writes` sends for these functions: what is read
    before and after, the writes, what is put back, and — for a password —
    the sign-ins that show whether it still holds. The class's bound for a
    whole run (``api_attacks.RUN_BOUND``) allows for the most there can be."""
    changing = sum(1 for f in functions if f.method in _CHANGES and f.placeholders and f.body)
    removing = sum(1 for f in functions if f.method == "DELETE" and f.placeholders)
    return (
        min(changing, MAX_WRITE_FUNCTIONS) * api_attacks.OBJECT_WRITE_REQUESTS
        + min(removing, MAX_WRITE_FUNCTIONS) * api_attacks.OBJECT_REMOVE_REQUESTS
    )


@dataclass
class _Run:
    """What one run has read, so that nothing is asked for twice."""

    lists: dict[tuple[str, str], list[dict[str, Any]] | None] = field(default_factory=dict)
    reads: int = 0
    writes: int = 0
    # What a write showed beside what it was sent for: a session that stood
    # after the password it was opened with was changed (session_lifetime.py).
    also: list[RawFinding] = field(default_factory=list)


_RUNS: weakref.WeakKeyDictionary[ScopedHttpClient, _Run] = weakref.WeakKeyDictionary()


def _run(client: ScopedHttpClient) -> _Run:
    run = _RUNS.get(client)
    if run is None:
        run = _RUNS[client] = _Run()
    return run


def _say(client: ScopedHttpClient, text: str) -> None:
    """Something the class says of this run beside its findings."""
    attacks.state_of(client).note(_ACCESS, text)


def _ask(
    client: ScopedHttpClient,
    method: str,
    url: str,
    account: Account,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> ScopedResponse | None:
    """One request as ``account`` — the scan's own session, another account's,
    or nobody's. None when it was refused or went unanswered; a halt and a
    spent budget are not caught."""
    try:
        if account.own:
            return client.request(method, url, headers, body=body)
        if account.session is None:
            return client.request(method, url, headers, body=body, anonymous=True)
        return client.request(method, url, headers, body=body, session=account.session)
    except (EgressDenied, RequestFailed, NonDestructiveViolation):
        return None


def _ok(resp: ScopedResponse | None) -> bool:
    """Whether an answer is a function doing what it was asked: 2xx, and not
    a body that says it failed."""
    if resp is None or not 200 <= resp.status < 300:
        return False
    doc = api_attacks._json(resp)
    if isinstance(doc, dict):
        said = str(doc.get("status") or doc.get("result") or "").lower()
        if said in ("fail", "failed", "error") or doc.get("success") is False or doc.get("error"):
            return False
    return True


# ── Whose object ─────────────────────────────────────────────────────────────


def _split(path: str) -> tuple[str, str, str] | None:
    """A path that names an object as (the path of its collection, the
    placeholder that names the object, what follows it): ``/users/{name}/email``
    is ``("/users", "name", "/email")``. None for a path that names none, or
    names the object in the middle of a segment."""
    parts = path.split("/")
    for at, part in enumerate(parts):
        whole = re.fullmatch(r"\{([^{}/]+)\}", part)
        if whole:
            return "/".join(parts[:at]) or "/", whole.group(1), "/".join(["", *parts[at + 1 :]])
        if "{" in part:
            return None
    return None


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _entries(doc: Any) -> list[dict[str, Any]]:
    """The objects a list answer holds: a list at the top, or the one list
    under a name of an object that holds nothing else of its kind."""
    if isinstance(doc, list):
        return [e for e in doc[:MAX_LISTED] if isinstance(e, dict)]
    if isinstance(doc, dict):
        lists = [v for v in doc.values() if isinstance(v, list) and v and isinstance(v[0], dict)]
        if len(lists) == 1:
            return [e for e in lists[0][:MAX_LISTED] if isinstance(e, dict)]
    return []


def _id_in(entry: Mapping[str, Any], placeholder: str) -> str | None:
    """What names this entry in the function's address: the field called as
    the placeholder is, else its ``id``."""
    wanted = _norm(placeholder)
    for key in (*(k for k in entry if _norm(str(k)) == wanted), "id", "uuid", "slug"):
        value = entry.get(key)
        if isinstance(value, (str, int)) and not isinstance(value, bool) and str(value):
            return str(value)
    return None


def _owner_in(entry: Mapping[str, Any]) -> str | None:
    """The account an entry says it belongs to, lower-cased, where a field of
    it says whose it is."""
    for key, value in entry.items():
        if api_attacks._OWNER_FIELD.search(str(key)) and isinstance(value, str) and value:
            return value.lower()
    for key in ("user", "owner", "author", "created_by", "createdBy"):
        value = entry.get(key)
        if isinstance(value, str) and value:
            return value.lower()
        if isinstance(value, dict):
            inner = _owner_in(value)
            if inner:
                return inner
    return None


def _listed(
    client: ScopedHttpClient,
    base_url: str,
    functions: Mapping[tuple[str, str], ApiFunction],
    collection: str,
    account: Account,
) -> list[dict[str, Any]] | None:
    """What the collection's list shows ``account``, read once a run. None
    where no approved function lists it, or it did not answer with a list."""
    lister = functions.get((_READS, collection))
    if lister is None or lister.placeholders:
        return None
    run = _run(client)
    key = (collection, account.label)
    if key not in run.lists:
        resp = _ask(client, _READS, lister.url(base_url), account)
        run.reads += 1
        run.lists[key] = _entries(api_attacks._json(resp)) if _ok(resp) else None
    return run.lists[key]


def _objects_of(
    client: ScopedHttpClient,
    base_url: str,
    functions: Mapping[tuple[str, str], ApiFunction],
    path: str,
    owner: Account,
    others: Sequence[Account],
) -> list[tuple[str, bool]]:
    """Objects of ``owner`` under the function at ``path``, each with whether
    something says it is theirs (a field that names them; the placeholder
    being their own name) or it is only in their list and not in another's."""
    split = _split(path)
    if split is None:
        return []
    collection, placeholder, _rest = split
    if _NAMES_A_USER.search(placeholder) and owner.name:
        return [(owner.name, True)]
    mine = _listed(client, base_url, functions, collection, owner)
    if not mine:
        return []
    said: list[tuple[str, bool]] = []
    unsaid: list[str] = []
    for entry in mine:
        ident = _id_in(entry, placeholder)
        if ident is None:
            continue
        whose = _owner_in(entry)
        if whose is not None and owner.name:
            if whose == owner.name:
                said.append((ident, True))
        else:
            unsaid.append(ident)
    if said:
        return said[:MAX_OWNERS]
    # Nothing says whose each is: theirs is what no other account is listed.
    theirs = set(unsaid)
    compared = False
    for other in others:
        if other.session is None and not other.own:
            continue
        shown = _listed(client, base_url, functions, collection, other)
        if shown is None:
            continue
        compared = True
        theirs -= {i for e in shown if (i := _id_in(e, placeholder)) is not None}
    if not compared:
        return []
    return [(ident, False) for ident in unsaid if ident in theirs][:MAX_OWNERS]


def _is_also(
    client: ScopedHttpClient,
    base_url: str,
    functions: Mapping[tuple[str, str], ApiFunction],
    path: str,
    ident: str,
    viewer: Account,
) -> bool:
    """Whether the object is the viewer's too: in what its list shows them,
    with nothing there saying it is another's."""
    split = _split(path)
    if split is None or (viewer.session is None and not viewer.own):
        return False
    collection, placeholder, _rest = split
    if _NAMES_A_USER.search(placeholder):
        return viewer.name == ident
    for entry in _listed(client, base_url, functions, collection, viewer) or ():
        if _id_in(entry, placeholder) == ident:
            whose = _owner_in(entry)
            return whose is None or (bool(viewer.name) and whose == viewer.name)
    return False


def _parties(accounts: Sequence[Account]) -> list[Account]:
    """The accounts that carry a session, each label once."""
    seen: set[str] = set()
    out = []
    for account in accounts:
        if (account.session is not None or account.own) and account.label not in seen:
            seen.add(account.label)
            out.append(account)
    return out


def _askers(owner: Account, parties: Sequence[Account]) -> list[Account]:
    """Who an object of ``owner`` is asked for as: nobody, then the accounts
    of the same rank and below, the lowest first."""
    below = sorted((a for a in parties if a is not owner and a.rank <= owner.rank), key=_rank)
    return [NOBODY, *below][:MAX_ASKERS]


def _rank(account: Account) -> int:
    return account.rank


def _by_place(functions: Sequence[ApiFunction]) -> dict[tuple[str, str], ApiFunction]:
    return {(f.method, f.path): f for f in functions}


# ── Reading ──────────────────────────────────────────────────────────────────


def check_reads(
    client: ScopedHttpClient,
    base_url: str,
    functions: Sequence[ApiFunction],
    accounts: Sequence[Account],
    *,
    limits: list[str] | None = None,
) -> Iterator[RawFinding]:
    """Each approved function that names an object, asked for an object of
    one account as the others and as nobody. GET only."""
    parties = _parties(accounts)
    places = _by_place(functions)
    named = [f for f in functions if f.method == _READS and f.placeholders and _split(f.path)]
    if not parties or not named:
        return
    found_any = False
    for fn in named[:MAX_READ_FUNCTIONS]:
        if api_attacks._left_alone(client, base_url, fn, _ACCESS):
            continue
        _collection, placeholder, _rest = _split(fn.path) or ("", "", "")
        settled = False
        for owner in sorted(parties, key=lambda a: -a.rank)[:MAX_OWNERS]:
            if settled:
                break
            others = [a for a in parties if a is not owner]
            for ident, said in _objects_of(client, base_url, places, fn.path, owner, others)[:1]:
                found_any = True
                finding = _read_as_others(
                    client, base_url, places, fn, placeholder, owner, ident, said, parties
                )
                if finding is not None:
                    settled = True
                    yield finding
    if len(named) > MAX_READ_FUNCTIONS and limits is not None:
        limits.append(
            f"{len(named) - MAX_READ_FUNCTIONS} function(s) that name an object were not asked "
            f"as another account: one run asks {MAX_READ_FUNCTIONS}"
        )
    if not found_any and limits is not None:
        limits.append(
            "no object of an account was found under the approved functions (no approved "
            "function lists them, or no list says whose each is): none was asked for as "
            "another account"
        )


def _read_as_others(
    client: ScopedHttpClient,
    base_url: str,
    places: Mapping[tuple[str, str], ApiFunction],
    fn: ApiFunction,
    placeholder: str,
    owner: Account,
    ident: str,
    said: bool,
    parties: Sequence[Account],
) -> RawFinding | None:
    run = _run(client)
    url = fn.url(base_url, {placeholder: ident})
    mine = _ask(client, _READS, url, owner)
    again = _ask(client, _READS, url, owner)
    run.reads += 2
    if mine is None or again is None or not api_attacks._holds_something(mine):
        return None
    doc = api_attacks._json(mine)
    if not isinstance(doc, dict) or not api_attacks._same_answer(mine, again):
        return None  # not an object, or not the same twice for its own owner
    fields = api_attacks._fields(doc)
    # The object says whose it is, where a field of it names its owner.
    names_owner = bool(owner.name) and _owner_in(doc) == owner.name
    for viewer in _askers(owner, parties):
        if _is_also(client, base_url, places, fn.path, ident, viewer):
            continue
        got = _ask(client, _READS, url, viewer)
        run.reads += 1
        if got is None or not api_attacks._same_answer(got, mine):
            continue
        if viewer.session is None and not (
            said
            or names_owner
            or api_attacks._names(fields, api_attacks._PERSONAL_FIELD)
            or fn.role.strip().lower() not in api_attacks._PUBLIC_ROLES
        ):
            continue  # served to everyone, and nothing says it is anyone's
        return _served(fn, placeholder, owner, viewer, mine, got, fields, said or names_owner)
    return None


def _served(
    fn: ApiFunction,
    placeholder: str,
    owner: Account,
    viewer: Account,
    mine: ScopedResponse,
    got: ScopedResponse,
    fields: Mapping[str, Any],
    sure: bool,
) -> RawFinding:
    confidence = Confidence.HIGH if sure else Confidence.MEDIUM
    whose = (
        "A field of the object names its owner."
        if sure
        else f"The object is in what the function's list shows '{owner.label}' and in no "
        "other account's; that it is not meant to be shared a person confirms."
    )
    evidence = (
        f"GET {fn.path} for an object of '{owner.label}', as '{owner.label}' -> HTTP "
        f"{mine.status}, twice the same\n"
        f"The same address as '{viewer.label}' -> HTTP {got.status}, the same object\n"
        f"Fields of the object: {api_attacks._names(fields)}"
    )
    common: dict[str, Any] = {
        "confidence": confidence,
        "owasp_category": "A01:2021",
        "endpoint": fn.path,
        "param": placeholder,
        "evidence": evidence,
        "test_class": TestClass.ACCESS_MATRIX.value,
        "proof": exchanges.proof(got, f"asked as '{viewer.label}'")
        + exchanges.compared(mine, f"the same object as '{owner.label}', whose it is"),
    }
    if viewer.session is None and not viewer.own:
        return RawFinding(
            title="Object of an account is served by the API without a session",
            description=(
                f"{fn.path} answers '{owner.label}' with an object of theirs, and answers a "
                "call that carries no session with the same object. The function does not "
                f"check who is asking: whoever knows or guesses a value of '{placeholder}' "
                f"reads the object. {whose}"
            ),
            severity=Severity.HIGH,
            cwe="CWE-306",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            **common,
            check="access_matrix.object_without_session",
        )
    if viewer.rank < owner.rank:
        return RawFinding(
            title="Object of a higher account is served to a lower one by the API",
            description=(
                f"{fn.path} answers '{owner.label}' with an object of theirs, and answers "
                f"'{viewer.label}', an account with fewer rights, with the same object. The "
                "function checks that the caller is signed in, not what they may read. "
                f"{whose}"
            ),
            severity=Severity.HIGH if sure else Severity.MEDIUM,
            cwe="CWE-862",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            **common,
            check="access_matrix.object_of_higher_account",
        )
    return RawFinding(
        title="Object of one account is served to another by the API",
        description=(
            f"{fn.path} answers '{owner.label}' with an object of theirs, and answers "
            f"'{viewer.label}', another account of the same kind, with the same object. The "
            "function checks that the caller is signed in, not that the object is theirs: "
            f"one account reads another's by changing '{placeholder}' in the address. {whose}"
        ),
        severity=Severity.HIGH if sure else Severity.MEDIUM,
        cwe="CWE-639",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        **common,
        check="access_matrix.object_of_another_account",
    )


# ── Writing ──────────────────────────────────────────────────────────────────


def _password_of(account: Account) -> str:
    """The password an account signs in with, where the scan signs it in
    itself (a form or a JSON login) — never a pasted session."""
    spec = getattr(account.session, "spec", None)
    if spec is None or not getattr(spec, "is_form", False):
        return ""
    fields = getattr(spec, "login_fields", None) or {}
    return str(fields.get(spec.password_field) or "") if spec.password_field else ""


def _signs_in(client: ScopedHttpClient, account: Account, base_url: str) -> bool | None:
    """Whether the account still signs in with the password it has on file:
    a session of its own is made for the question and nothing else uses it.
    None where that cannot be asked."""
    spec = getattr(account.session, "spec", None)
    if spec is None or not getattr(spec, "is_form", False):
        return None
    if getattr(spec, "code_from_person", False):
        # Signing in again would need a person to type a code: not asked.
        return None
    fresh = AuthSession(spec, base_url)
    try:
        client.sign_in(fresh, f"{account.label} (signing in again)")
    except AuthError:
        return False
    except (EgressDenied, RequestFailed):
        return None
    return True


def _value_at(doc: Any, name: str) -> Any:
    node = doc
    for part in name.split("."):
        if not isinstance(node, dict) or part not in node:
            return api_attacks._OMIT
        node = node[part]
    return node


def _held(doc: Any, fields: Sequence[BodyField]) -> dict[str, Any]:
    """What an object holds for the fields of a body, as far as it shows them."""
    out: dict[str, Any] = {}
    for f in fields:
        value = _value_at(doc, f.name)
        if value is not api_attacks._OMIT and value is not None and not isinstance(value, dict):
            out[f.name] = value
    return out


def _reader(places: Mapping[tuple[str, str], ApiFunction], fn: ApiFunction) -> ApiFunction | None:
    """The approved function that reads what ``fn`` writes: a GET of the same
    path, or of the object the path is under (``PUT /users/{name}/email`` is
    read at ``GET /users/{name}``)."""
    same = places.get((_READS, fn.path))
    if same is not None:
        return same
    split = _split(fn.path)
    if split is None:
        return None
    collection, placeholder, _rest = split
    return places.get((_READS, f"{collection.rstrip('/')}/{{{placeholder}}}"))


def _marked(held: Mapping[str, Any], fields: Sequence[BodyField]) -> dict[str, Any] | None:
    """``held`` with one field holding a value of this run's own that can be
    read back: an e-mail address of a made-up host, or a marker in a text.
    None where the body has no such field."""
    mark = secrets.token_hex(4)
    for f in fields:
        if f.secret or f.enum or f.name not in held or not isinstance(held[f.name], str):
            continue
        if f.format == "email" or re.search(r"e[-_]?mail", f.name, re.I):
            return {**held, f.name: f"riftscope-{mark}@example.invalid"}
        if _FREE_TEXT.search(f.name) and (f.max_length is None or f.max_length >= 24):
            return {**held, f.name: f"RiftScope test {mark}"}
    return None


def _differs(before: Mapping[str, Any], after: Mapping[str, Any]) -> list[str]:
    return sorted(k for k in before if k in after and after[k] != before[k])


def check_writes(
    client: ScopedHttpClient,
    base_url: str,
    functions: Sequence[ApiFunction],
    accounts: Sequence[Account],
) -> Iterator[RawFinding]:
    """Each approved function that writes to an object, sent as another
    account and as nobody; and each that removes one, for an object this run
    made. Refused without the destructive authorization by the transport."""
    parties = _parties(accounts)
    places = _by_place(functions)
    changing = [
        f
        for f in functions
        if f.method in _CHANGES and f.placeholders and f.body and _split(f.path)
    ]
    if len(parties) < 2:
        if changing:
            _say(
                client,
                "functions that write to an object were not sent as another account: the "
                "target has one account with a session (add another under Login)",
            )
        return
    for fn in changing[:MAX_WRITE_FUNCTIONS]:
        if api_attacks._left_alone(client, base_url, fn, _ACCESS):
            continue
        attacks.state_of(client).ran(_ACCESS, "object_writes")
        finding = _write_as_others(client, base_url, places, fn, parties)
        if finding is not None:
            yield finding
        seen_beside = _run(client).also
        yield from seen_beside
        seen_beside.clear()
    if len(changing) > MAX_WRITE_FUNCTIONS:
        _say(
            client,
            f"{len(changing) - MAX_WRITE_FUNCTIONS} function(s) that write to an object were "
            f"not sent as another account: one run sends {MAX_WRITE_FUNCTIONS}",
        )
    yield from _remove_as_others(client, base_url, places, functions, parties)


def _write_as_others(
    client: ScopedHttpClient,
    base_url: str,
    places: Mapping[tuple[str, str], ApiFunction],
    fn: ApiFunction,
    parties: Sequence[Account],
) -> RawFinding | None:
    run = _run(client)
    where = f"{fn.method} {fn.path}"
    _collection, placeholder, _rest = _split(fn.path) or ("", "", "")
    # The owner: the lowest account that has an object here — what is risked
    # is theirs. The other: an account of the same rank or below, with an
    # object of its own of the same kind where it has one.
    for owner in sorted(parties, key=_rank):
        others = [a for a in parties if a is not owner and a.rank <= owner.rank]
        if not others:
            continue
        found = _objects_of(client, base_url, places, fn.path, owner, others)
        if found:
            break
    else:
        _say(
            client, f"{where}: no object of an account was found to write to as another — not sent"
        )
        return None
    ident, _said = found[0]
    other = sorted(others, key=_rank)[0]
    url = fn.url(base_url, {placeholder: ident})
    if len(fn.body) == 1 and _PASSWORD.search(fn.body[0].name):
        return _password_as_other(client, base_url, fn, placeholder, owner, other, url)
    if any(f.secret for f in fn.body):
        _say(client, f"{where}: its body takes a secret beside other fields — not sent")
        return None
    reader = _reader(places, fn)
    if reader is None:
        _say(
            client,
            f"{where}: no approved function reads what it writes, so whether another's write "
            "changed the object could not be seen, nor the object put back — not sent",
        )
        return None
    read_at = reader.url(base_url, {placeholder: ident})
    before_resp = _ask(client, _READS, read_at, owner)
    before = _held(api_attacks._json(before_resp), fn.body)
    if not before:
        _say(client, f"{where}: the object does not show the fields the function writes")
        return None
    # What the other sends: its own object's values, where it has one of the
    # same kind — else the owner's with a marker of this run's in one field.
    theirs: dict[str, Any] = {}
    their_read = ""
    own_objects = _objects_of(client, base_url, places, fn.path, other, [owner])
    if own_objects:
        their_read = reader.url(base_url, {placeholder: own_objects[0][0]})
        theirs = _held(api_attacks._json(_ask(client, _READS, their_read, other)), fn.body)
    if theirs and not _differs(before, {**before, **theirs}):
        theirs = {}  # the two objects hold the same: nothing would show
    values = {**before, **theirs} if theirs else _marked(before, fn.body)
    if values is None:
        _say(
            client,
            f"{where}: nothing the other account could send would show in the object — not sent",
        )
        return None
    headers, body = api_attacks._encoded(fn, values)
    run.writes += 1
    for viewer in (other, NOBODY):
        sent = _ask(client, fn.method, url, viewer, headers, body)
        if not _ok(sent):
            continue  # refused: nothing has changed
        after_resp = _ask(client, _READS, read_at, owner)
        after = _held(api_attacks._json(after_resp), fn.body)
        changed = _differs(before, after)
        if not changed:
            # Taken, and the owner's object reads as it did: the function
            # wrote to the caller's own, or to nothing.
            if their_read and theirs:
                _caller_unchanged(client, fn, their_read, viewer, theirs)
            continue
        # Written by another account. Put back as its owner, and say so.
        back_headers, back_body = api_attacks._encoded(fn, before)
        restored = _ok(_ask(client, fn.method, url, owner, back_headers, back_body))
        final = _held(api_attacks._json(_ask(client, _READS, read_at, owner)), fn.body)
        put_back = restored and not _differs(before, final)
        _say(
            client,
            f"{where}: '{viewer.label}' changed an object of '{owner.label}' "
            + (
                "— it was sent back what it held, as its owner"
                if put_back
                else "— IT COULD NOT BE PUT BACK: the object now holds what the test wrote"
            ),
        )
        return _written(fn, placeholder, owner, viewer, changed, put_back, sent, after_resp)
    return None


def _caller_unchanged(
    client: ScopedHttpClient,
    fn: ApiFunction,
    read_at: str,
    viewer: Account,
    was: Mapping[str, Any],
) -> None:
    """A function that writes to the caller's own object was sent the
    caller's own values: nothing has changed — which is read, not assumed."""
    if viewer.session is None and not viewer.own:
        return
    now = _held(api_attacks._json(_ask(client, _READS, read_at, viewer)), fn.body)
    if _differs(was, now):
        _say(
            client,
            f"{fn.method} {fn.path}: the object of '{viewer.label}' reads differently after "
            "its own values were sent to another's address — a person looks at it",
        )


def _written(
    fn: ApiFunction,
    placeholder: str,
    owner: Account,
    viewer: Account,
    changed: Sequence[str],
    put_back: bool,
    sent: ScopedResponse | None,
    after: ScopedResponse | None,
) -> RawFinding:
    nobody = viewer.session is None and not viewer.own
    as_whom = "a call with no session" if nobody else f"'{viewer.label}'"
    return RawFinding(
        title="API function lets another account change an object that is not its own",
        description=(
            f"{fn.method} {fn.path}, sent for an object of '{owner.label}' by {as_whom}, was "
            f"taken, and the object then read differently for its owner (field"
            f"{'s' if len(changed) != 1 else ''}: {', '.join(changed)}). The function checks "
            + ("nothing about who is asking" if nobody else "that the caller is signed in")
            + f", not that the object named by '{placeholder}' is theirs: one account "
            "overwrites another's. "
            + (
                "The object was sent back what it held, as its owner."
                if put_back
                else "THE OBJECT COULD NOT BE PUT BACK and now holds what the test wrote."
            )
        ),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        cwe="CWE-306" if nobody else ("CWE-862" if viewer.rank < owner.rank else "CWE-639"),
        owasp_category="A01:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N"
        if nobody
        else "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
        endpoint=fn.path,
        # With the method: what is read, written and removed at one address
        # are three findings, and a finding is told by its place.
        param=f"{fn.method} {placeholder}",
        evidence=(
            f"{fn.method} {fn.path} for an object of '{owner.label}', sent by {as_whom} -> "
            f"HTTP {sent.status if sent is not None else '?'}\n"
            f"The object, read as '{owner.label}' before and after: "
            f"{', '.join(changed)} changed\n"
            + ("Put back as its owner." if put_back else "NOT put back.")
        ),
        test_class=_ACCESS.value,
        proof=exchanges.proof(sent, f"sent as {as_whom}")
        + exchanges.compared(after, f"the object as '{owner.label}' read it afterwards"),
        check="api_access_control.object_changed_by_another",
    )


def _password_as_other(
    client: ScopedHttpClient,
    base_url: str,
    fn: ApiFunction,
    placeholder: str,
    owner: Account,
    other: Account,
    url: str,
) -> RawFinding | None:
    """A function that sets a password, sent for one account by another with
    the other's own password. A function that checks refuses; one that sets
    the caller's password has set it to what it was. Only one that sets the
    password of the account named in the address has changed anything — and
    then that account no longer signs in with its own, which is asked, and
    its password is set back."""
    run = _run(client)
    where = f"{fn.method} {fn.path}"
    mine, theirs = _password_of(owner), _password_of(other)
    if not mine or not theirs or mine == theirs:
        _say(
            client,
            f"{where}: sets a password — sent as another account only where both accounts "
            "sign in with a form and their passwords differ; not sent",
        )
        return None
    if _signs_in(client, owner, base_url) is not True:
        _say(client, f"{where}: '{owner.label}' does not sign in afresh — not sent")
        return None
    name = fn.body[0].name
    headers, body = api_attacks._encoded(fn, {name: theirs})
    run.writes += 1
    sent = _ask(client, fn.method, url, other, headers, body)
    if not _ok(sent):
        return None  # refused: nothing has changed
    if _signs_in(client, owner, base_url) is not False:
        return None  # taken, and the owner still signs in: not their password
    # The owner's password is changed, and the session it opened before is
    # still held: is that session still signed in? Asked here, between the
    # change and the restore — the one place a run changes a password.
    from app.scanning import session_lifetime

    survived = session_lifetime.after_password_change(
        client, owner, where, f"by '{other.label}', through {where}"
    )
    if survived is not None:
        run.also.append(survived)
    # The owner's password is now the other's. Set it back with the session
    # the owner still holds, and see that it holds again.
    back_headers, back_body = api_attacks._encoded(fn, {name: mine})
    _ask(client, fn.method, url, owner, back_headers, back_body)
    put_back = _signs_in(client, owner, base_url) is True
    if not put_back:
        # The session it held may have ended with the password: the function
        # that took the other account's write takes it again.
        _ask(client, fn.method, url, other, back_headers, back_body)
        put_back = _signs_in(client, owner, base_url) is True
    _say(
        client,
        f"{where}: '{other.label}' set the password of '{owner.label}' "
        + (
            "— it was set back, and the account signs in again"
            if put_back
            else f"— IT COULD NOT BE SET BACK: '{owner.label}' now signs in with the password "
            f"of '{other.label}'"
        ),
    )
    return RawFinding(
        title="API function lets one account set another account's password",
        description=(
            f"{where}, sent for the account '{owner.label}' by '{other.label}', was taken, "
            f"and '{owner.label}' then no longer signed in with its own password. The "
            f"function checks that the caller is signed in, not that the account named by "
            f"'{placeholder}' is the caller's: any account takes over any other. "
            + (
                "The password was set back and the account signs in again."
                if put_back
                else f"THE PASSWORD COULD NOT BE SET BACK: '{owner.label}' now signs in with "
                f"the password of '{other.label}'."
            )
        ),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        cwe="CWE-639",
        owasp_category="A01:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        endpoint=fn.path,
        param=f"{fn.method} {placeholder}",
        evidence=(
            f"{where} for '{owner.label}', sent by '{other.label}' with a password of its "
            f"own -> HTTP {sent.status if sent is not None else '?'}\n"
            f"'{owner.label}' signed in before it, and did not after\n"
            + ("Set back; the account signs in again." if put_back else "NOT set back.")
        ),
        test_class=_ACCESS.value,
        proof=exchanges.proof(sent, f"sent as '{other.label}'"),
        check="api_access_control.password_set_by_another",
    )


# ── Removing ─────────────────────────────────────────────────────────────────


def _made_id(resp: ScopedResponse | None, placeholder: str) -> str | None:
    """What names an object a POST has just made: in its answer, or at the
    end of the address the answer points to."""
    if resp is None:
        return None
    doc = api_attacks._json(resp)
    for holder in (doc, *(doc.values() if isinstance(doc, dict) else ())):
        if isinstance(holder, dict):
            ident = _id_in(holder, placeholder)
            if ident is not None:
                return ident
    location = resp.headers.get("location", "")
    tail = location.rstrip("/").rsplit("/", 1)[-1]
    return tail or None


def _remove_as_others(
    client: ScopedHttpClient,
    base_url: str,
    places: Mapping[tuple[str, str], ApiFunction],
    functions: Sequence[ApiFunction],
    parties: Sequence[Account],
) -> Iterator[RawFinding]:
    """A DELETE of an object, sent as another account — for an object this
    run made as its owner, and for no other."""
    run = _run(client)
    removing = [f for f in functions if f.method == "DELETE" and f.placeholders and _split(f.path)]
    for fn in removing[:MAX_WRITE_FUNCTIONS]:
        where = f"DELETE {fn.path}"
        collection, placeholder, rest = _split(fn.path) or ("", "", "")
        maker = places.get(("POST", collection))
        if rest or _NAMES_A_USER.search(placeholder):
            _say(
                client,
                f"{where}: names an account, or what is under an object — an account is not "
                "made to be removed; not sent",
            )
            continue
        if maker is None or not maker.body or any(f.secret for f in maker.body):
            _say(
                client,
                f"{where}: no approved function makes such an object (a POST of {collection} "
                "whose body is stated), and one that was there before is never removed — not sent",
            )
            continue
        if api_attacks._left_alone(client, base_url, fn, _ACCESS):
            continue
        owner = sorted(parties, key=_rank)[-1]
        others = sorted((a for a in parties if a is not owner and a.rank <= owner.rank), key=_rank)
        if not others:
            continue
        headers, body = api_attacks._encoded(
            maker, {f.name: api_attacks._made(f) for f in maker.body}
        )
        made = _ask(client, "POST", maker.url(base_url), owner, headers, body)
        ident = _made_id(made, placeholder) if _ok(made) else None
        if ident is None:
            _say(client, f"{where}: an object could not be made to remove — not sent")
            continue
        url = fn.url(base_url, {placeholder: ident})
        run.writes += 1
        removed_by = None
        sent = None
        for viewer in (others[0], NOBODY):
            sent = _ask(client, "DELETE", url, viewer)
            if _ok(sent):
                removed_by = viewer
                break
        if removed_by is None:
            # Refused: what the run made is removed by the one who made it.
            cleaned = _ok(_ask(client, "DELETE", url, owner))
            if not cleaned:
                _say(client, f"{where}: the object the run made for the test stays")
            continue
        nobody = removed_by.session is None and not removed_by.own
        as_whom = "a call with no session" if nobody else f"'{removed_by.label}'"
        yield RawFinding(
            title="API function lets another account remove an object that is not its own",
            description=(
                f"{where}, sent by {as_whom} for an object '{owner.label}' had just made, was "
                "taken. The function does not check that the object is the caller's: one "
                "account removes another's. The object was one this run made for the test, "
                "and nothing that was there before was removed."
            ),
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            cwe="CWE-306" if nobody else ("CWE-862" if removed_by.rank < owner.rank else "CWE-639"),
            owasp_category="A01:2021",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N"
            if nobody
            else "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
            endpoint=fn.path,
            param=f"DELETE {placeholder}",
            evidence=(
                f"POST {collection} as '{owner.label}' -> an object\n"
                f"{where} for it, sent by {as_whom} -> HTTP "
                f"{sent.status if sent is not None else '?'}"
            ),
            test_class=_ACCESS.value,
            proof=exchanges.proof(sent, f"sent as {as_whom}"),
            check="api_access_control.object_removed_by_another",
        )
