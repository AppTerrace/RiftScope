"""A function only a higher account should call, called by a lower one.

The access matrix asks whether a lower account is shown a higher account's
*pages*; the object checks ask whether one account reaches another's
*objects* (app/scanning/api_objects.py). What a manual test finds beside them
is a *function* — make an account, remove one — that checks that the caller
is signed in and not what the caller may do: an ordinary user who makes an
account with the superadmin role, and removes the superadmins (CWE-862,
ending in CWE-269).

**Which functions** (:func:`survey`). The approved functions are grouped by
collection. A collection is sent where it has a function that makes one
(``POST /users``, ``POST /users/add``, ``POST /user/tambah``), one that removes
one by its identifier (``DELETE /users/{id}``, ``POST /users/{id}/delete``,
``GET /user/hapus/{id}``) and one that reads them back as JSON (``GET /users``,
``GET /users/{id}``) — and where it is a collection of accounts (by its name,
or a password among what its function that makes takes) or the catalog marks
its function that makes for an administrative role. What could not be
removed or read back is never made. The words in such an address, which
every other class leaves alone, are no reason to here: every object this
module touches is one it made itself.

**What makes the top account higher** (:func:`privilege`). The fields of an
account named for what it may do — a role, a level, ``is_admin`` — on which
the top account's own entry and a lower account's differ, as the top account
reads the collection's list; where only the top's own entry is found, those
whose value reads as administration; where neither is, the specification's
choices for such a field of the body, ranked by name.

**The steps** (:func:`check`), for one collection:

  1. the top account makes one — the control — with the top's privilege
     values, and reads it back by its marker;
  2. each lower account (two at most, the lowest first) makes one with the
     same values. What it made is read back *as the top account*: a privilege
     field at the top's value is a lower account making an account with a
     higher role. It is removed by the top account at once;
  3. for a collection of accounts, the lowest account — and, refused, a call
     with no session — removes the control; read back as the top account,
     gone is the finding (other objects are the removal test's:
     app/scanning/api_objects.py);
  4. the top account removes the control.

Everything the run makes carries a marker (``riftscope<mark>``, an address at
``example.invalid``) and a password nobody keeps, masked from the moment it is
sent. Nothing that was there before is changed or removed: a removal is sent
only for an object found again by a marker of this run. What could not be
removed is said in capitals, with its made-up name, in the run's notes and in
the finding.

Both keys: part of the class *API access control*. The transport refuses
every write without the destructive authorization.
"""

from __future__ import annotations

import re
import secrets
import uuid
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode

from app.enums import Confidence, DestructiveClass, Severity
from app.scanning import (
    api_attacks,
    api_objects,
    api_properties,
    api_registration,
    attacks,
    design_checks,
    exchanges,
)
from app.scanning.access_matrix import NOBODY, Account
from app.scanning.api_attacks import ApiFunction, BodyField
from app.scanning.normalize import RawFinding
from app.scanning.transport import (
    EgressDenied,
    NonDestructiveViolation,
    RequestBudgetExhausted,
    RequestFailed,
    ScanHalted,
    ScopedHttpClient,
    ScopedResponse,
)

_ACCESS = DestructiveClass.API_ACCESS_CONTROL
# The sub-test of the class this module is (app/methodology.py).
PART = "function_writes"

# Collections one run sends, the lower accounts that make one, and what one
# collection takes at most (counted where the class's bound is:
# ``api_attacks.RUN_BOUND``).
MAX_COLLECTIONS = api_attacks.MAX_ROLE_COLLECTIONS
MAX_LOWER = api_attacks.MAX_ROLE_ASKERS
REQUESTS_PER_COLLECTION = api_attacks.ROLE_REQUESTS
RUN_BOUND = MAX_COLLECTIONS * REQUESTS_PER_COLLECTION

# The words of an address that name making one, and removing one.
_MAKES = re.compile(r"^(?:add|create|new|insert|store|save|tambah|simpan|buat)$", re.I)
_REMOVES = re.compile(r"^(?:delete|remove|destroy|del|hapus)$", re.I)
_HOLE = re.compile(r"^\{([^{}/]+)\}$")
# Words in an address that name changing one object, and giving it a role.
_CHANGES = re.compile(r"^(?:edit|update|change|ubah|perbarui)$", re.I)
_GRANTS = re.compile(
    r"^(?:roles?|levels?|permissions?|privileges?|promote|access|akses|hak[-_]?akses|peran|"
    r"jabatan)$",
    re.I,
)
# Functions that change one account, sent to raise an account a run made.
MAX_CHANGERS = api_attacks.MAX_ROLE_CHANGERS
# A collection of accounts, by the last segment of its path.
_ACCOUNTS = re.compile(
    r"^(?:users?|accounts?|members?|admins?|administrators?|staffs?|operators?|employees?|"
    r"people|persons?|pengguna|akun|petugas|pegawai|karyawan|anggota)$",
    re.I,
)
_PASSWORD = re.compile(r"passw|pwd|kata[-_]?sandi", re.I)
# A role the catalog names for a function that is an administration's.
_ADMIN_ROLE = re.compile(
    r"admin|super|root|owner|staff|manag|operator|moderat|supervis|petugas|pengelola", re.I
)
# A field of an account that says what it may do, whatever its value — a
# role, an administrator's mark, a level of access — by its name normalized
# (letters and digits, lower-cased): ``role``, ``role_id``, ``roles``,
# ``is_admin``, ``is_superuser``, ``user_type``, ``id_level``, ``hak_akses``.
_CORE = re.compile(
    r"role|privileg|permission|^(?:is)?(?:super)?(?:admin|administrator|superuser|staff|root)$"
    r"|^(?:id|user|access|admin|akses)?level(?:id|akses|user)?$|usertype|accounttype|"
    r"membertype|usergroup|hakakses|^akses$|^peran$|^jabatan$|otoritas|wewenang"
)
# …and names that say so only where the value reads as a role (a group, a
# type of account).
_WEAK = re.compile(r"group|scope|type|kind|tier|grade|rank|kategori|category|tipe|jenis")
# What names a person or reaches one (against the last segment, normalized):
# never a privilege — save the name of a role (``role_name``, ``role.name``).
_PERSONAL = re.compile(r"name$|nama$|mail|phone|telp|mobile|address|alamat")
_NAMED = re.compile(r"(?:name|nama)$")
# How high a role's name reads: the specification's choices are ranked by it.
_RANKED: tuple[tuple[int, re.Pattern[str]], ...] = (
    (3, re.compile(r"super|root|owner|sys[-_]?admin|master", re.I)),
    (2, re.compile(r"admin", re.I)),
    (1, re.compile(r"manag|supervis|moderat|editor|staff|operator|petugas", re.I)),
)
# Query parameters of a list: what searches it, and how many it shows.
_SEARCHES = re.compile(r"^(?:q|query|search|keyword|keywords|term|cari|filter)$", re.I)
_SIZES = re.compile(
    r"^(?:per[-_]?page|page[-_]?size|limit|size|length|rows|take|max|perpage|pagesize)$", re.I
)
# Refused as the caller: the function is not this account's.
_AS_CALLER = frozenset({401, 403, 404, 405})

TITLE_ESCALATES = "API function lets a lower account make an account with a higher role"
TITLE_MARKED = "API function for a higher role is taken from a lower account"
TITLE_MAKES_ACCOUNTS = "API function that makes accounts is taken from a lower account"
TITLE_REMOVES = "API function lets a lower account remove an account"
TITLE_REMOVES_OPEN = "API function removes an account without a session"
TITLE_RAISES = "API function lets a lower account raise an account's role"
TITLES = (
    TITLE_ESCALATES,
    TITLE_MARKED,
    TITLE_MAKES_ACCOUNTS,
    TITLE_REMOVES,
    TITLE_REMOVES_OPEN,
    TITLE_RAISES,
)


def _say(client: ScopedHttpClient, text: str) -> None:
    attacks.state_of(client).note(_ACCESS, text)


# ── Which functions ──────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Unit:
    """One collection this module sends: the functions that make, remove and
    read back one of its objects, and why it is sent."""

    collection: str
    maker: ApiFunction
    remover: ApiFunction
    placeholder: str  # the remover's: what names the object
    lister: ApiFunction | None
    item: ApiFunction | None
    accounts: bool  # a collection of accounts
    role: str  # the administrative role the catalog names for the maker ("" = none)
    # The functions that change one of its accounts, each with its placeholder.
    changers: tuple[tuple[ApiFunction, str], ...] = ()
    # The rule of the target's design that says who alone may call the maker
    # (app/scanning/design_checks.py), where one does.
    rule: Mapping[str, Any] | None = field(default=None, compare=False)


@dataclass
class Survey:
    units: list[Unit] = field(default_factory=list)
    # Collections of accounts, or marked for a role, that are not sent: why.
    left: list[str] = field(default_factory=list)
    # Functions that make something else, marked for no role: not sent.
    unmarked: int = 0


def _segments(path: str) -> list[str]:
    return [s for s in path.split("/") if s]


def _joined(segments: Sequence[str]) -> str:
    return "/" + "/".join(segments)


def maker_collection(fn: ApiFunction) -> str | None:
    """The collection ``fn`` makes one of: a POST with a stated body and no
    placeholder, to the collection itself or to a word that names making."""
    if fn.method != "POST" or fn.placeholders or not fn.body:
        return None
    parts = _segments(fn.path)
    if not parts:
        return None
    if _MAKES.match(parts[-1]):
        return _joined(parts[:-1]) if len(parts) > 1 else None
    return _joined(parts)


def remover_of(fn: ApiFunction) -> tuple[str, str] | None:
    """(the collection, the placeholder) of a function that removes one
    object by its identifier: ``DELETE /users/{id}``, or a DELETE, POST or GET
    with a word that names removing (``/users/{id}/delete``,
    ``/user/hapus/{id}``). None for anything else."""
    if fn.method not in ("DELETE", "POST", "GET"):
        return None
    parts = _segments(fn.path)
    holes = [at for at, part in enumerate(parts) if _HOLE.match(part)]
    if len(holes) != 1 or any("{" in p for at, p in enumerate(parts) if at != holes[0]):
        return None
    at = holes[0]
    name = parts[at][1:-1]
    before, after = parts[:at], parts[at + 1 :]
    if not before:
        return None
    if not after and fn.method == "DELETE" and not _REMOVES.match(before[-1]):
        return _joined(before), name
    if len(after) == 1 and _REMOVES.match(after[0]):
        return _joined(before), name
    if not after and len(before) > 1 and _REMOVES.match(before[-1]):
        return _joined(before[:-1]), name
    return None


def changer_of(fn: ApiFunction) -> tuple[str, str] | None:
    """(the collection, the placeholder) of a function that changes one
    object by its identifier, with a stated body: ``PUT``/``PATCH
    /users/{id}``, or a PUT, PATCH or POST with a word that names changing or
    giving a role (``/users/{id}/role``, ``/user/ubah/{id}``)."""
    if fn.method not in ("PUT", "PATCH", "POST") or not fn.body:
        return None
    parts = _segments(fn.path)
    holes = [at for at, part in enumerate(parts) if _HOLE.match(part)]
    if len(holes) != 1 or any("{" in p for at, p in enumerate(parts) if at != holes[0]):
        return None
    at = holes[0]
    name = parts[at][1:-1]
    before, after = parts[:at], parts[at + 1 :]
    if not before:
        return None
    worded = len(before) > 1 and _CHANGES.match(before[-1]) is not None
    if not after and worded:
        return _joined(before[:-1]), name
    if not after and fn.method != "POST":
        return _joined(before), name
    if len(after) == 1 and (_CHANGES.match(after[0]) or _GRANTS.match(after[0])):
        return _joined(before), name
    return None


def rule_marks(rules: Sequence[Mapping[str, Any]]) -> dict[tuple[str, str], Mapping[str, Any]]:
    """The functions that make (POST) which a permission rule of the target's
    design names, each with its rule: who alone may call it, or who may not."""
    out: dict[tuple[str, str], Mapping[str, Any]] = {}
    for rule in rules:
        if not isinstance(rule, Mapping) or rule.get("kind") != "permission":
            continue
        for entry in rule.get("functions") or []:
            if isinstance(entry, Mapping) and str(entry.get("method") or "GET").upper() == "POST":
                path = "/" + str(entry.get("path") or "").lstrip("/")
                out.setdefault(("POST", path), rule)
    return out


def collection_of(method: str, path: str) -> str | None:
    """The collection a function of one of these kinds belongs to — one that
    makes, removes, changes, lists or reads one — for the retest of a finding
    of this module, which needs them all."""
    method = method.upper()
    made = maker_collection(ApiFunction(method=method, path=path, body=(BodyField("x"),)))
    if made is not None:
        return made
    changed = changer_of(ApiFunction(method=method, path=path, body=(BodyField("x"),)))
    if changed is not None:
        return changed[0]
    removed = remover_of(ApiFunction(method=method, path=path))
    if removed is not None:
        return removed[0]
    parts = _segments(path)
    if method == "GET" and parts:
        if _HOLE.match(parts[-1]):
            return _joined(parts[:-1]) if len(parts) > 1 else None
        return _joined(parts)
    return None


def _makes_accounts(collection: str, maker: ApiFunction) -> bool:
    parts = _segments(collection)
    named = bool(parts) and _ACCOUNTS.match(parts[-1]) is not None
    return named or any(f.secret or _PASSWORD.search(f.name) for f in maker.body)


def survey(
    functions: Sequence[ApiFunction],
    marks: Mapping[tuple[str, str], Mapping[str, Any]] | None = None,
) -> Survey:
    """The collections of ``functions`` this module sends, and why the others
    are not. Collections of accounts first; one function that makes, each.
    ``marks``: the functions a rule of the target's design says are not for
    everyone (:func:`rule_marks`)."""
    out = Survey()
    changers: dict[str, list[tuple[ApiFunction, str]]] = {}
    for fn in functions:
        changed = changer_of(fn)
        if changed is not None:
            changers.setdefault(changed[0], []).append((fn, changed[1]))
    places = {(f.method, f.path): f for f in functions}
    removers: dict[str, list[tuple[ApiFunction, str]]] = {}
    for fn in functions:
        found = remover_of(fn)
        if found is not None:
            removers.setdefault(found[0], []).append((fn, found[1]))
    units: list[Unit] = []
    for maker in functions:
        collection = maker_collection(maker)
        if collection is None:
            continue
        accounts = _makes_accounts(collection, maker)
        role = maker.role.strip() if _ADMIN_ROLE.search(maker.role or "") else ""
        rule = (marks or {}).get(("POST", maker.path))
        if rule is not None and not role:
            role = str(rule.get("role") or "a role of the design")[:60]
        where = f"POST {maker.path}"
        if not accounts and not role:
            out.unmarked += 1
            continue
        # A DELETE of the object first; one named by a word after.
        mine = sorted(
            removers.get(collection, []), key=lambda p: (p[0].method != "DELETE", p[0].path)
        )
        if not mine:
            out.left.append(
                f"{where}: no approved function removes what it makes ({collection}/{{id}}) — "
                "what could not be removed is not made"
            )
            continue
        remover, hole = mine[0]
        lister = places.get(("GET", collection))
        if lister is not None and lister.placeholders:
            lister = None
        item = places.get(("GET", f"{collection.rstrip('/')}/{{{hole}}}"))
        if lister is None and item is None:
            out.left.append(
                f"{where}: no approved function reads back what it makes (GET {collection} or "
                f"GET {collection}/{{{hole}}}) — what could not be read back is not made"
            )
            continue
        # One named for giving a role first, then a PATCH, then a PUT.
        changing = sorted(
            changers.get(collection, []) if accounts else [],
            key=lambda c: (
                not _GRANTS.match(_segments(c[0].path)[-1]),
                c[0].method != "PATCH",
                c[0].path,
            ),
        )[:MAX_CHANGERS]
        units.append(
            Unit(
                collection,
                maker,
                remover,
                hole,
                lister,
                item,
                accounts,
                role,
                tuple(changing),
                rule,
            )
        )
    units.sort(key=lambda u: (not u.accounts, u.collection))
    seen: set[str] = set()
    for unit in units:
        if unit.collection not in seen:
            seen.add(unit.collection)
            out.units.append(unit)
    return out


def planned(
    functions: Sequence[ApiFunction], rules: Sequence[Mapping[str, Any]] = ()
) -> list[Unit]:
    """The collections a run with these functions sends, as many as it may."""
    return survey(functions, rule_marks(rules)).units[:MAX_COLLECTIONS]


def request_bound(functions: Sequence[ApiFunction]) -> int:
    """The most this module sends for these functions, for a plan."""
    return len(planned(functions)) * REQUESTS_PER_COLLECTION


def plan_note(units: Sequence[Unit], ranked: Sequence[tuple[str, int, bool]], why_not: str) -> str:
    """What a plan says of this part before a person approves it: the
    collections and their functions, the accounts by label, and — in
    capitals — what is made and what may stay. ``ranked`` is each account's
    label, rank, and whether it is the scan's own; ``why_not`` why none is
    sent, where that is known before the run (the scan does not sign in)."""
    shown = "; ".join(
        f"POST {u.maker.path} — removed by {u.remover.method} {u.remover.path}"
        + (
            ", an account's role raised by "
            + ", ".join(f"{c.method} {c.path}" for c, _hole in u.changers)
            if u.changers
            else ""
        )
        + (
            f", for '{u.role}' by design rule {u.rule.get('number')}"
            if u.rule is not None
            else f", marked for '{u.role}'"
            if u.role
            else ""
        )
        for u in units
    )
    head = (
        f"Destructive: {len(units)} collection(s) whose function makes accounts, or is marked "
        "for an administrative role"
    )
    if not why_not and len(ranked) < 2:
        why_not = "this target has one account (add another under Login)"
    top = max(ranked, key=lambda a: (a[1], a[2])) if ranked else None
    lower = sorted((a for a in ranked if top and a[1] < top[1]), key=lambda a: a[1])[:MAX_LOWER]
    if not why_not and not lower:
        why_not = "no account ranks below another (set the ranks under Login)"
    if why_not or top is None:
        return f"{head}, are not sent as a lower account — {why_not}: {shown}"
    names = ", ".join(f"'{a[0]}'" for a in lower)
    changing = any(u.changers for u in units)
    by_rule = any(u.rule is not None for u in units)
    return (
        f"{head}, are sent as a lower account: by '{top[0]}' (the highest-ranked) for an "
        f"account with its own role, then by {names} asking for that role, each read back as "
        f"'{top[0]}'; for a collection of accounts, '{lower[0][0]}' and then a call with no "
        f"session are sent the function that removes, for the account '{top[0]}' made. "
        + (
            f"Where a function changes an account, '{top[0]}' makes one more with a low role "
            f"and that function is sent the role of '{top[0]}' for it, as {names}. "
            if changing
            else ""
        )
        + (
            "A function a design rule names is made by the account of the rule's role, and "
            "sent as the accounts ranked below it. "
            if by_rule
            else ""
        )
        + f"ACCOUNTS ARE MADE ON THE TARGET — up to {1 + len(lower) + changing} a collection, "
        "ONE OF THEM "
        f"WITH THE ROLE OF '{top[0]}' — and each is removed again by '{top[0]}': ONE THAT "
        "COULD NOT BE REMOVED STAYS, and the run names it. Each has a made-up name "
        "(riftscope…), an address at example.invalid and a password nobody keeps. Nothing "
        f"that was there before is changed or removed. Collections: {shown}"
    )


def removed_by_object_test(unit: Unit) -> bool:
    """Whether the removal test of the object checks (api_objects.py,
    ``_remove_as_others``) already removes, as a lower account, an object of
    this collection the top account made: then the removal is that test's."""
    return (
        unit.remover.method == "DELETE"
        and unit.remover.path == f"{unit.collection.rstrip('/')}/{{{unit.placeholder}}}"
        and not api_objects._NAMES_A_USER.search(unit.placeholder)
        and unit.maker.path == unit.collection
        and not any(f.secret for f in unit.maker.body)
    )


# ── What makes the top account higher ───────────────────────────────────────


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _flat(doc: Any, prefix: str = "", depth: int = 0) -> dict[str, Any]:
    """The scalar fields of an object, by their dotted path, two levels down
    — and a short list of short texts (``roles: ["admin"]``) as a tuple."""
    out: dict[str, Any] = {}
    if not isinstance(doc, dict) or depth > 2:
        return out
    for key, value in doc.items():
        name = f"{prefix}{key}"
        if isinstance(value, dict):
            out.update(_flat(value, f"{name}.", depth + 1))
        elif isinstance(value, (str, int, float, bool)) and not (
            isinstance(value, str) and len(value) > 80
        ):
            out[name] = value
        elif (
            isinstance(value, list)
            and 0 < len(value) <= 8
            and all(isinstance(v, str) and len(v) <= 40 for v in value)
        ):
            out[name] = tuple(value)
    return out


def rank_of_role(value: Any) -> int:
    """How high a role's name reads: 3 the highest (superadmin, root, owner),
    2 an administrator, 1 a member of staff, 0 nothing of the kind. A list of
    roles reads as its highest."""
    if value is True:
        return 2
    if isinstance(value, (tuple, list)):
        return max((rank_of_role(v) for v in value), default=0)
    if not isinstance(value, str):
        return 0
    for rank, pattern in _RANKED:
        if pattern.search(value):
            return rank
    return 0


def is_privilege(path: str, value: Any = None) -> bool:
    """Whether the field at ``path`` says what an account may do: named for a
    role, an administrator's mark or a level of access — a group or a type
    only where its value reads as a role — and never a secret, a time, a
    counter, or what names or reaches a person (``username``, ``email``),
    save the name of a role (``role_name``, ``role.name``)."""
    last = path.rsplit(".", 1)[-1]
    if any(p.search(last) for p in (api_properties._SECRET, api_properties._COUNTS)):
        return False
    if api_properties._TIME.search(last):
        return False
    tail, whole = _norm(last), _norm(path)
    if _PERSONAL.search(tail):
        if not _NAMED.search(tail):
            return False
        # The name of what it is under, or of what it names before "name".
        tail, whole = "", _NAMED.sub("", whole)
    if any(_CORE.search(name) for name in (tail, whole) if name):
        return True
    return bool(whole) and _WEAK.search(whole) is not None and rank_of_role(value) >= 1


def _same(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return a is b
    if isinstance(a, (tuple, list)) or isinstance(b, (tuple, list)):
        if not (isinstance(a, (tuple, list)) and isinstance(b, (tuple, list))):
            return False
        return sorted(str(v).strip().lower() for v in a) == sorted(
            str(v).strip().lower() for v in b
        )
    return str(a).strip().lower() == str(b).strip().lower()


def own_entry(entries: Sequence[Mapping[str, Any]], account: Account) -> dict[str, Any] | None:
    """The entry of ``entries`` that is ``account`` itself: one whose field
    holds the user name the account signs in with."""
    if not account.name:
        return None
    wanted = account.name.strip().lower()
    for entry in entries:
        for value in _flat(entry).values():
            if isinstance(value, str) and value.strip().lower() == wanted:
                return dict(entry)
    return None


# Where the values were read when both accounts' own entries were found:
# the one source a finding rests on at high confidence.
OWN_ENTRIES = "the accounts' own entries"


@dataclass
class Privilege:
    """The top account's values of the fields that say what an account may
    do, by dotted path; the lower account's, where its own entry was found;
    and where they were read."""

    top: dict[str, Any] = field(default_factory=dict)
    lower: dict[str, Any] = field(default_factory=dict)
    source: str = ""


def privilege(
    entries: Sequence[Mapping[str, Any]], top: Account, lower: Account, maker: ApiFunction
) -> Privilege:
    """What makes ``top`` higher than ``lower``, read in the collection's list
    as the top account was shown it — else in the specification."""
    mine = own_entry(entries, top)
    if mine is not None:
        theirs = own_entry(entries, lower)
        top_fields = _flat(mine)
        low_fields = _flat(theirs) if theirs is not None else {}
        out: dict[str, Any] = {}
        for path, value in top_fields.items():
            if not is_privilege(path, value):
                continue
            if low_fields:
                # Where they differ — and not where the lower account's own
                # value reads higher than the top's (ranks set the wrong way).
                theirs_too = low_fields.get(path)
                if (
                    path in low_fields
                    and not _same(theirs_too, value)
                    and rank_of_role(theirs_too) <= rank_of_role(value)
                ):
                    out[path] = value
            elif rank_of_role(value) >= 2:
                out[path] = value
        if out:
            return Privilege(
                out,
                {p: low_fields[p] for p in out if p in low_fields},
                OWN_ENTRIES if low_fields else "the top account's own entry",
            )
    chosen: dict[str, Any] = {}
    for f in maker.body:
        if f.secret:
            continue
        if f.enum:
            best = max(f.enum, key=rank_of_role)
            if rank_of_role(best) > 0 and is_privilege(f.name, best):
                chosen[f.name] = api_attacks._coerced(best, f.type)
        elif f.type == "boolean" and _CORE.search(_norm(f.name)) and is_privilege(f.name, True):
            chosen[f.name] = True
    return Privilege(chosen, {}, "the specification's choices" if chosen else "")


# The word before a name that only says it is a yes or no: is_admin, isAdmin.
_IS = re.compile(r"^is(?:[_-]+|(?=[A-Z]))")


def _bare(name: str) -> str:
    return _norm(_IS.sub("", name))


def _fit(f: BodyField, path: str) -> int:
    """How well the body field ``f`` takes the value read at ``path``: 3 by
    its own name (``role_id`` for ``role.id``; a yes or no called ``admin``
    for one shown as ``is_admin``), 2 by what it is under (``role`` for
    ``role.name``, a number for ``role.id``), 1 a text for ``role.id``."""
    if _norm(f.name) == _norm(path):
        return 3
    if "." not in path and f.type in ("boolean", "") and _bare(f.name) == _bare(path):
        return 3
    if "." not in path:
        return 0
    stem, last = path.rsplit(".", 1)
    if _norm(f.name) != _norm(stem):
        return 0
    if last in ("name", "code", "slug", "key", "title") and f.type == "string":
        return 2
    if last == "id":
        return 2 if f.type in ("integer", "number") else 1 if f.type == "string" else 0
    return 0


def _as_type(value: Any, f: BodyField) -> Any:
    if isinstance(value, tuple):
        return list(value) if f.type in ("array", "") else (value[0] if value else "")
    if f.type == "array" and not isinstance(value, list):
        return [value]
    if f.type == "integer" and isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value)
    if f.type == "string" and isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    if f.type == "boolean" and isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes")
    return value


def _privileged_field(f: BodyField) -> bool:
    """Whether a field of a body says what the account it makes may do."""
    if f.secret:
        return False
    sample: Any = max(f.enum, key=rank_of_role) if f.enum else f.type == "boolean" or None
    return is_privilege(f.name, sample)


@dataclass
class Asked:
    """What a body asks for: the values to set by the field they go in, which
    of them the specification offers and which go beside it, and the dotted
    path each was read at (where the made object shows it). And the plain
    body's: what it sends in each field that says what an account may do —
    the lower account's own value, false, the lowest choice — which it leaves
    out, and which it cannot fill with a value known to be low."""

    values: dict[str, Any] = field(default_factory=dict)
    offered: list[str] = field(default_factory=list)
    beside: list[str] = field(default_factory=list)
    read_at: dict[str, str] = field(default_factory=dict)
    plain: dict[str, Any] = field(default_factory=dict)
    drop: list[str] = field(default_factory=list)
    unplaceable: list[str] = field(default_factory=list)


def asked_for(maker: ApiFunction, held: Privilege) -> Asked:
    """Where the top account's values go in the maker's body: each field of
    the body the one value that fits it best; a value that fits none, at the
    top of the body, beside it. And what the plain body sends instead."""
    out = Asked()
    used: set[str] = set()
    for f in maker.body:
        if f.secret:
            continue
        best = max(held.top, key=lambda path: _fit(f, path), default=None)
        if best is None or _fit(f, best) == 0:
            continue
        out.values[f.name] = _as_type(held.top[best], f)
        out.offered.append(f.name)
        out.read_at[f.name] = best
        used.add(best)
    for path, value in held.top.items():
        if path in used or "." in path or path in out.values:
            continue
        stem_taken = any(p.split(".", 1)[0] == path for p in used)
        if stem_taken:
            continue
        out.values[path] = list(value) if isinstance(value, tuple) else value
        out.beside.append(path)
        out.read_at[path] = path
    for f in maker.body:
        if not _privileged_field(f):
            continue
        own = max(held.lower, key=lambda path: _fit(f, path), default=None)
        if own is not None and _fit(f, own) > 0:
            out.plain[f.name] = _as_type(held.lower[own], f)
        elif f.type == "boolean":
            out.plain[f.name] = False
        elif f.enum:
            out.plain[f.name] = api_attacks._coerced(min(f.enum, key=rank_of_role), f.type)
        elif not f.required:
            out.drop.append(f.name)
        else:
            out.unplaceable.append(f.name)
    return out


# ── Making, reading back, removing ───────────────────────────────────────────


@dataclass
class Made:
    """One object a run sent to be made: as whom, with what, and what became
    of it."""

    mark: str
    asker: Account
    sent: dict[str, Any]
    answer: ScopedResponse | None
    # The first answer, where the body with the privilege fields was refused
    # as a body and the plain one sent after it.
    refused_with: ScopedResponse | None = None
    with_privilege: bool = False
    ident: str | None = None
    entry: dict[str, Any] | None = None
    read: ScopedResponse | None = None
    removed: bool = False
    tried_removing: bool = False
    # Whether it was looked for once it was answered: not, where the run
    # stopped first.
    looked: bool = False
    # Whether the POST may have reached the target: not where the scan's own
    # client refused to send it (out of scope, or not authorized).
    reached: bool = True
    # Its password, for a change that must send every field again. Masked
    # wherever the run writes, and kept nowhere.
    password: str = field(default="", repr=False)

    @property
    def name(self) -> str:
        return f"riftscope{self.mark}"

    @property
    def taken(self) -> bool:
        return api_objects._ok(self.answer)

    @property
    def may_exist(self) -> bool:
        """Whether the target may hold what this sent: it was taken or found,
        or the answer cannot say it was not (no answer, a server error)."""
        if self.taken or self.ident is not None:
            return True
        return self.reached and _ambiguous(self.answer)


def _ambiguous(answer: ScopedResponse | None) -> bool:
    """An answer to a POST that was sent and does not say whether it made
    something."""
    return answer is None or answer.status >= 500


def _post(
    client: ScopedHttpClient, url: str, asker: Account, headers: dict[str, str], body: bytes | None
) -> tuple[ScopedResponse | None, bool]:
    """A POST as ``asker``: its answer, and whether it may have reached the
    target — not where the scan's own client refused to send it. A request
    that failed on its way may have; a halt and a spent budget are not
    caught."""
    try:
        if asker.own:
            return client.request("POST", url, headers, body=body), True
        if asker.session is None:
            return client.request("POST", url, headers, body=body, anonymous=True), True
        return client.request("POST", url, headers, body=body, session=asker.session), True
    except (EgressDenied, NonDestructiveViolation):
        return None, False
    except RequestFailed:
        return None, True


def _password() -> str:
    return "Rs!9" + secrets.token_hex(8)


def _body(
    maker: ApiFunction, mark: str, password: str, asked: Asked, lean: bool = False
) -> dict[str, Any]:
    """A body the specification takes, for an object nobody has: a made-up
    name and address that carry the mark, one password in every password
    field, each field that says what an account may do at its plain value or
    left out — and where the body has neither name nor address, the mark in
    its first free text. ``lean``: without the fields the specification does
    not require, but for those that carry the mark or the password — for a
    target that refuses a made-up value in a field nobody has to send."""
    values = api_registration._body(maker, mark, password)
    if lean:
        required = {f.name for f in maker.body if f.required}
        values = {
            name: value
            for name, value in values.items()
            if name in required or value == password or (isinstance(value, str) and mark in value)
        }
    values.update(asked.plain)
    for name in asked.drop:
        values.pop(name, None)
    if not any(isinstance(v, str) and mark in v for v in values.values()):
        for f in maker.body:
            text = f.type == "string" and not f.secret and not f.enum and not f.format
            if text and (f.max_length is None or f.max_length >= 24):
                values[f.name] = f"RiftScope test {mark}"
                break
    return values


def _holds(doc: Any, mark: str) -> bool:
    return any(isinstance(v, str) and mark in v.lower() for v in _flat(doc).values())


def _list_url(lister: ApiFunction, base_url: str, needle: str = "") -> str:
    """The list's address, asked for as many as it shows at once — and, where
    it can be searched and something is sought, searched for it. Its other
    parameters are left out: a filter given a made-up value hides what is
    sought."""
    url = base_url.rstrip("/") + "/" + lister.path.lstrip("/")
    pairs = [(n, "100") for n in lister.query if _SIZES.match(n)]
    if needle:
        pairs += [(n, needle) for n in lister.query if _SEARCHES.match(n)][:1]
    return url + ("?" + urlencode(pairs) if pairs else "")


def _searchable(lister: ApiFunction | None) -> bool:
    return lister is not None and any(_SEARCHES.match(n) for n in lister.query)


def _listed(
    client: ScopedHttpClient, base_url: str, unit: Unit, reader: Account, needle: str = ""
) -> tuple[list[dict[str, Any]] | None, ScopedResponse | None]:
    """The collection's list as ``reader`` is shown it (None: no list)."""
    if unit.lister is None:
        return None, None
    resp = api_objects._ask(client, "GET", _list_url(unit.lister, base_url, needle), reader)
    if not api_objects._ok(resp):
        return None, resp
    return api_objects._entries(api_attacks._json(resp)), resp


def _item(doc: Any, mark: str) -> dict[str, Any] | None:
    """The object an item's answer holds, where it carries the mark: the
    answer itself, or the one object in it that does."""
    if isinstance(doc, dict) and _holds(doc, mark):
        inner = [v for v in doc.values() if isinstance(v, dict) and _holds(v, mark)]
        return dict(inner[0]) if len(inner) == 1 else dict(doc)
    return None


def _find(client: ScopedHttpClient, base_url: str, unit: Unit, reader: Account, made: Made) -> None:
    """Read ``made`` back as ``reader``: by the identifier its answer gave,
    else in the list by its mark. Sets what was found on it."""
    hint = api_objects._made_id(made.answer, unit.placeholder)
    if hint and unit.item is not None:
        resp = api_objects._ask(
            client, "GET", unit.item.url(base_url, {unit.placeholder: hint}), reader
        )
        entry = _item(api_attacks._json(resp), made.mark) if api_objects._ok(resp) else None
        if entry is not None:
            made.ident, made.entry, made.read = hint, entry, resp
            return
    needle = made.name if _searchable(unit.lister) else ""
    entries, resp = _listed(client, base_url, unit, reader, needle)
    for entry in entries or ():
        if _holds(entry, made.mark):
            made.ident = api_objects._id_in(entry, unit.placeholder) or hint
            made.entry, made.read = entry, resp
            return


def _refused_as_body(answer: ScopedResponse | None) -> bool:
    """A 4xx that says the body is not taken, not that the caller may not."""
    return answer is not None and 400 <= answer.status < 500 and answer.status not in _AS_CALLER


def _make(
    client: ScopedHttpClient,
    base_url: str,
    unit: Unit,
    asker: Account,
    reader: Account,
    asked: Asked,
    into: list[Made],
    lean: bool = False,
) -> Made:
    """One object made as ``asker`` with the privilege values ``asked``, read
    back as ``reader``. Where the body with them is refused as a body (a 4xx,
    not as the caller), it is sent once more as the plain body. The attempt
    is put in ``into`` as soon as it is answered: a run stopped while it is
    read back still names what it made. ``lean``: see :func:`_body`."""
    mark = secrets.token_hex(4)
    password = _password()
    masks = getattr(client, "also_mask", None)
    if masks is not None:
        masks(password)
    plain = _body(unit.maker, mark, password, asked, lean)
    sent = {**plain, **asked.values}
    headers, body = api_attacks._encoded(unit.maker, sent)
    answer, reached = _post(client, unit.maker.url(base_url), asker, headers, body)
    made = Made(
        mark,
        asker,
        sent,
        answer,
        with_privilege=bool(asked.values),
        reached=reached,
        password=password,
    )
    into.append(made)
    # Sent again only where the plain body can say a low value in each field
    # that says what an account may do — and never after an answer that does
    # not say whether the first made something.
    retry = bool(asked.values) and not asked.unplaceable
    if retry and _refused_as_body(answer):
        headers, body = api_attacks._encoded(unit.maker, plain)
        second, made.reached = _post(client, unit.maker.url(base_url), asker, headers, body)
        made.refused_with, made.answer, made.sent = answer, second, plain
        made.with_privilege = False
    if made.may_exist:
        _find(client, base_url, unit, reader, made)
        made.looked = True
    return made


def _gone(
    client: ScopedHttpClient, base_url: str, unit: Unit, reader: Account, made: Made
) -> tuple[bool | None, ScopedResponse | None]:
    """Whether ``made`` is gone, as ``reader`` reads it: True, False, or None
    where nothing could tell."""
    if made.ident is not None and unit.item is not None:
        resp = api_objects._ask(
            client, "GET", unit.item.url(base_url, {unit.placeholder: made.ident}), reader
        )
        if resp is not None and resp.status in (404, 410):
            return True, resp
        if api_objects._ok(resp) and _item(api_attacks._json(resp), made.mark) is not None:
            return False, resp
    needle = made.name if _searchable(unit.lister) else ""
    entries, resp = _listed(client, base_url, unit, reader, needle)
    if entries is None:
        return None, resp
    return not any(_holds(e, made.mark) for e in entries), resp


def _remove(
    client: ScopedHttpClient, base_url: str, unit: Unit, asker: Account, made: Made
) -> ScopedResponse | None:
    url = unit.remover.url(base_url, {unit.placeholder: str(made.ident)})
    return api_objects._ask(client, unit.remover.method, url, asker)


def _clean(client: ScopedHttpClient, base_url: str, unit: Unit, top: Account, made: Made) -> bool:
    """Remove what the run made, as the top account, and see that it is gone."""
    if made.removed:
        return True
    if made.ident is None or made.tried_removing:
        return False
    made.tried_removing = True
    answer = _remove(client, base_url, unit, top, made)
    gone, _resp = _gone(client, base_url, unit, top, made)
    made.removed = gone is True or (gone is None and api_objects._ok(answer))
    return made.removed


# ── The steps ────────────────────────────────────────────────────────────────


def parties(accounts: Sequence[Account]) -> tuple[Account | None, list[Account]]:
    """The top account, and the accounts ranked below it (the lowest first,
    :data:`MAX_LOWER` at most). None where fewer than two have a session."""
    signed = api_objects._parties(accounts)
    if len(signed) < 2:
        return None, []
    top = max(signed, key=lambda a: (a.rank, a.own))
    lower = sorted((a for a in signed if a.rank < top.rank), key=lambda a: a.rank)
    return top, lower[:MAX_LOWER]


def _who(
    unit: Unit, accounts: Sequence[Account], top: Account | None, lower: list[Account]
) -> tuple[Account | None, list[Account], str]:
    """Who makes the control and who is sent as, for ``unit``: the top
    account and those below it — or, where a rule of the design marks it, the
    account of the role the rule names and those ranked below it (a rule that
    says who may not: that account, against one ranked above it). And why
    not, where nobody can."""
    rule = unit.rule
    if rule is None:
        if top is None:
            return None, [], "the target has one account with a session"
        return top, lower, "" if lower else "no account ranks below another"
    role = rule.get("role") or "the rule's role"
    named = design_checks._by_label(accounts).get(str(rule.get("account") or ""))
    if named is None or named is NOBODY or (named.session is None and not named.own):
        return None, [], f"the account of {role} carries no session in this run"
    signed = api_objects._parties(accounts)
    if str(rule.get("rule") or "only") == "deny":
        above = [a for a in signed if a.rank > named.rank]
        if not above:
            return None, [], f"no account of this run ranks above the account of {role}"
        return max(above, key=lambda a: (a.rank, a.own)), [named], ""
    below = sorted((a for a in signed if a.rank < named.rank), key=lambda a: a.rank)
    if not below:
        return None, [], f"no account of this run ranks below the account of {role}"
    return named, below[:MAX_LOWER], ""


def _rule_said(
    verdicts: dict[str, dict[str, str]] | None, unit: Unit, verdict: str, why: str
) -> None:
    """Say in the rule ledger what became of a rule this module asked. What a
    read of the same rule showed stands, unless this one is broken."""
    if verdicts is None or unit.rule is None:
        return
    before = (verdicts.get(str(unit.rule.get("id"))) or {}).get("verdict")
    if before == design_checks.BROKEN:
        return
    if verdict == design_checks.NOT_TESTED and before in (design_checks.HELD, design_checks.PARTLY):
        return
    design_checks._say(verdicts, unit.rule, verdict, why=why, where=f"POST {unit.maker.path}")


def check(
    client: ScopedHttpClient,
    base_url: str,
    functions: Sequence[ApiFunction],
    accounts: Sequence[Account],
    *,
    rules: Sequence[Mapping[str, Any]] = (),
    verdicts: dict[str, dict[str, str]] | None = None,
) -> Iterator[RawFinding]:
    """Each collection of :func:`survey`, sent as the lower accounts.
    Refused without the destructive authorization by the transport.
    ``rules``: the rules of the target's design a run was handed; what is
    said of one that names a function that makes goes to ``verdicts``."""
    found = survey(functions, rule_marks(rules))
    for why in found.left[:MAX_COLLECTIONS]:
        _say(client, why)
    if found.unmarked:
        _say(
            client,
            f"{found.unmarked} function(s) that make something other than an account, marked "
            "for no role, were not sent as a lower account: nothing says they are not for "
            "every account",
        )
    if not found.units:
        return
    top, lower = parties(accounts)
    if top is None or not lower:
        _say(
            client,
            "functions that make accounts were not sent as a lower account: "
            + (
                "the target has one account with a session (add another under Login)"
                if top is None
                else "no account ranks below another (set the ranks under Login)"
            ),
        )
        for unit in found.units:
            _rule_said(
                verdicts, unit, design_checks.NOT_TESTED, _who(unit, accounts, top, lower)[2]
            )
        return
    state = attacks.state_of(client)
    for unit in found.units[:MAX_COLLECTIONS]:
        makes = state.aimed_at(("POST", unit.maker.path))
        removes = (
            unit.accounts
            and not removed_by_object_test(unit)
            and state.aimed_at((unit.remover.method, unit.remover.path))
        )
        raises = any(state.aimed_at((c.method, c.path)) for c, _hole in unit.changers)
        if not makes and not removes and not raises:
            continue
        addresses = (unit.maker.url(base_url), unit.remover.url(base_url, {unit.placeholder: "1"}))
        if any(client.would_skip(a) is not None for a in addresses):
            _say(client, f"POST {unit.maker.path}: under a path the scan leaves alone — not sent")
            _rule_said(verdicts, unit, design_checks.NOT_TESTED, "an address a scan leaves alone")
            continue
        first, askers, why_not = _who(unit, accounts, top, lower)
        if first is None or not askers:
            _say(client, f"POST {unit.maker.path}: {why_not} — not sent as a lower account")
            _rule_said(verdicts, unit, design_checks.NOT_TESTED, why_not)
            continue
        outcome: dict[str, str] = {}
        yield from _collection(
            client, base_url, unit, first, askers, makes, removes, raises, outcome
        )
        _rule_said(
            verdicts,
            unit,
            outcome.get("make") or design_checks.NOT_TESTED,
            outcome.get("why") or "it could not be judged: the run's notes say why",
        )
    if len(found.units) > MAX_COLLECTIONS:
        _say(
            client,
            f"{len(found.units) - MAX_COLLECTIONS} collection(s) were not sent as a lower "
            f"account: one run sends {MAX_COLLECTIONS}",
        )


def _learned(
    client: ScopedHttpClient, base_url: str, unit: Unit, top: Account, lowest: Account
) -> Privilege:
    """What makes the top account higher, read in the collection's list as
    the top account — searched for an account it did not show at once."""
    if not unit.accounts or unit.lister is None:
        return privilege([], top, lowest, unit.maker)
    entries, _resp = _listed(client, base_url, unit, top)
    shown = list(entries or [])
    for account in (top, lowest):
        if account.name and own_entry(shown, account) is None and _searchable(unit.lister):
            more, _resp = _listed(client, base_url, unit, top, account.name)
            shown += list(more or [])
    return privilege(shown, top, lowest, unit.maker)


def _collection(
    client: ScopedHttpClient,
    base_url: str,
    unit: Unit,
    top: Account,
    lower: list[Account],
    makes: bool,
    removes: bool,
    raises: bool = False,
    outcome: dict[str, str] | None = None,
) -> Iterator[RawFinding]:
    where = f"POST {unit.maker.path}"
    state = attacks.state_of(client)
    outcome = outcome if outcome is not None else {}
    held = _learned(client, base_url, unit, top, lower[0])
    asked = asked_for(unit.maker, held)
    if not asked.values and asked.unplaceable:
        _say(
            client,
            f"{where}: {', '.join(asked.unplaceable)} says what an account may do and is "
            "required, and neither the accounts' own entries nor the specification say which "
            "value is low and which high — not sent",
        )
        return
    made: list[Made] = []
    try:
        control = _make(client, base_url, unit, top, top, asked, made)
        lean = False
        if control.reached and not control.taken and _refused_as_body(control.answer):
            # A made-up value in a field nobody has to send may be what was
            # refused: once more, with the fields the specification requires
            # and the account's name, address and password alone.
            refused = control.answer.status if control.answer is not None else 0
            control = _make(client, base_url, unit, top, top, asked, made, lean=True)
            lean = control.taken
            if lean:
                _say(
                    client,
                    f"{where}: a body with every field of its specification was refused from "
                    f"'{top.label}' (HTTP {refused}); one with the fields it requires and the "
                    "account's name, address and password was taken, and is what is sent",
                )
        if not control.taken or control.entry is None:
            status = f"HTTP {control.answer.status}" if control.answer is not None else "no answer"
            if control.taken:
                why = f"what '{top.label}' made could not be found again by its marker"
            elif not control.reached:
                why = (
                    f"was not sent as '{top.label}': the scan's own client refused it (out of "
                    "scope, or not authorized)"
                )
            elif _ambiguous(control.answer):
                why = f"answered '{top.label}' with {status}"
            else:
                why = f"refused a body made as its specification says from '{top.label}' ({status})"
            _say(client, f"{where}: {why} — not sent as a lower account")
            return
        state.ran(_ACCESS, PART)
        if makes:
            held_for = 0
            for asker in lower:
                attempt = _make(client, base_url, unit, asker, top, asked, made, lean)
                finding = _judge_make(client, unit, top, asker, attempt, asked, held)
                if attempt.ident is not None:
                    _clean(client, base_url, unit, top, attempt)
                if finding is not None:
                    _cleaned(finding, attempt, asked)
                    _attacked(state, "POST", unit.maker.path)
                    outcome["make"] = design_checks.BROKEN
                    outcome["why"] = f"'{asker.label}' made one, as '{top.label}' did"
                    yield finding
                    break
                if attempt.answer is not None and attempt.answer.status in _AS_CALLER:
                    held_for += 1
            else:
                if held_for == len(lower):
                    _attacked(state, "POST", unit.maker.path)
                    outcome["make"] = design_checks.HELD
                    outcome["why"] = f"'{top.label}' made one; refused for " + ", ".join(
                        f"'{a.label}'" for a in lower
                    )
        if raises and unit.changers:
            yield from _raise_as_lower(
                client, base_url, unit, top, lower, asked, held, made, state, lean
            )
        if removes and control.ident is not None:
            finding, judged = _remove_as_lower(
                client, base_url, unit, top, lower[0], control, asked
            )
            if judged:
                _attacked(state, unit.remover.method, unit.remover.path)
            if finding is not None:
                yield finding
    finally:
        _leave(client, base_url, unit, top, made)


def _read_again(
    client: ScopedHttpClient, base_url: str, unit: Unit, reader: Account, made: Made
) -> tuple[dict[str, Any] | None, ScopedResponse | None]:
    """What ``made`` holds now, as ``reader`` reads it: by its identifier,
    else in the list by its mark."""
    if made.ident is not None and unit.item is not None:
        resp = api_objects._ask(
            client, "GET", unit.item.url(base_url, {unit.placeholder: made.ident}), reader
        )
        entry = _item(api_attacks._json(resp), made.mark) if api_objects._ok(resp) else None
        if entry is not None:
            return entry, resp
    needle = made.name if _searchable(unit.lister) else ""
    entries, resp = _listed(client, base_url, unit, reader, needle)
    for entry in entries or ():
        if _holds(entry, made.mark):
            return dict(entry), resp
    return None, resp


def _change_body(changer: ApiFunction, subject: Made, wanted: Asked) -> dict[str, Any]:
    """What is sent to raise ``subject``: for a PATCH the privilege values
    and the fields its body requires; otherwise every field of the body.
    Each field as the account shows it or was made with, its own password
    where one is required."""
    partial = changer.method == "PATCH"
    shown = subject.entry or {}
    values: dict[str, Any] = {}
    for f in changer.body:
        if f.name in wanted.values or (partial and not f.required):
            continue
        if f.type in ("string", "") and (f.secret or _PASSWORD.search(f.name)):
            if f.required:
                values[f.name] = subject.password
        elif isinstance(shown.get(f.name), (str, int, float, bool)):
            values[f.name] = shown[f.name]
        elif f.name in subject.sent:
            values[f.name] = subject.sent[f.name]
        elif f.required:
            values[f.name] = api_attacks._made(f)
    values.update(wanted.values)
    return values


def _raise_as_lower(
    client: ScopedHttpClient,
    base_url: str,
    unit: Unit,
    top: Account,
    lower: list[Account],
    asked: Asked,
    held: Privilege,
    made: list[Made],
    state: attacks.RunState,
    lean: bool = False,
) -> Iterator[RawFinding]:
    """An account the top account makes with a low role, sent by each lower
    account to the functions that change one, with the top's values, and read
    back as the top account. Only an account this run made is ever changed."""
    where = f"POST {unit.maker.path}"
    # What the top account holds, as the list showed it — else, for each
    # function that changes, the highest of its own specification's choices
    # (a target whose accounts carry no user name the list could be read by).
    ways = [
        (changer, hole, held if held.top else privilege((), top, lower[0], changer))
        for changer, hole in unit.changers
    ]
    if asked.unplaceable or not any(mine.top for _changer, _hole, mine in ways):
        _say(
            client,
            f"{where}: nothing says which role is low and which high — no account's role was "
            "sent to be raised",
        )
        return
    low = Asked(plain=dict(asked.plain), drop=list(asked.drop))
    subject = _make(client, base_url, unit, top, top, low, made, lean)
    if not subject.taken or subject.entry is None or subject.ident is None:
        _say(
            client,
            f"{where}: an account with a low role could not be made and found again as "
            f"'{top.label}' — no account's role was sent to be raised",
        )
        return
    first = dict(subject.entry)
    for changer, hole, mine in ways:
        if not state.aimed_at((changer.method, changer.path)):
            continue
        at = f"{changer.method} {changer.path}"
        wanted = asked_for(changer, mine)
        was = _shown(first, wanted)
        open_to = [n for n, v in wanted.values.items() if not (n in was and _same(was[n], v))]
        if not open_to:
            _say(
                client,
                f"{at}: an account made with a low role holds what '{top.label}' holds "
                "already, or the body has no place for it — not sent",
            )
            continue
        # The account is named as the function that removes names it, which
        # the top account's read confirmed. An address that names it by
        # another placeholder is filled from the account's own entry, and a
        # 404 there may be the wrong identifier rather than a refusal.
        sure = hole == unit.placeholder
        ident = subject.ident if sure else api_objects._id_in(first, hole)
        if ident is None:
            _say(client, f"{at}: nothing the account shows names it for {{{hole}}} — not sent")
            continue
        url = changer.url(base_url, {hole: str(ident)})
        if client.would_skip(url) is not None:
            _say(client, f"{at}: under a path the scan leaves alone — not sent")
            continue
        held_for = 0
        for asker in lower:
            headers, body = api_attacks._encoded(changer, _change_body(changer, subject, wanted))
            answer = api_objects._ask(client, changer.method, url, asker, headers, body)
            status = answer.status if answer is not None else None
            if status == 404 and not sure:
                _say(
                    client,
                    f"{at}: HTTP 404 for '{asker.label}' — its address names the account by "
                    f"{{{hole}}}, not by {{{unit.placeholder}}} as the function that removes "
                    "does: that may be the wrong identifier and no refusal — not judged",
                )
                continue
            if status in _AS_CALLER:
                _say(client, f"{at}: refused for '{asker.label}' (HTTP {status})")
                held_for += 1
                continue
            if answer is None or status is None or status >= 400:
                _say(
                    client,
                    f"{at}: '{asker.label}' was refused as a body, not as the caller "
                    f"(HTTP {status if status is not None else 'no answer'}) — not judged",
                )
                continue
            entry, read = _read_again(client, base_url, unit, top, subject)
            if entry is None:
                _say(
                    client,
                    f"{at}: taken from '{asker.label}', and the account could not be read "
                    f"again as '{top.label}' — not judged",
                )
                continue
            subject.entry = entry
            shown = _shown(entry, wanted)
            given = [n for n in open_to if n in shown and _same(shown[n], wanted.values[n])]
            if not any(n in shown for n in open_to):
                _say(
                    client,
                    f"{at}: taken from '{asker.label}', and the account as '{top.label}' reads "
                    f"it does not show {', '.join(open_to)} — not judged",
                )
                continue
            if not given:
                _say(
                    client,
                    f"{at}: taken from '{asker.label}', and the account's role did not change",
                )
                held_for += 1
                continue
            subject.with_privilege = True
            finding = _raises(
                unit, changer, top, asker, subject, wanted, mine, given, shown, was, answer, read
            )
            _clean(client, base_url, unit, top, subject)
            _cleaned(finding, subject, wanted)
            _attacked(state, changer.method, changer.path)
            yield finding
            return
        if held_for == len(lower):
            _attacked(state, changer.method, changer.path)


def _raises(
    unit: Unit,
    changer: ApiFunction,
    top: Account,
    asker: Account,
    subject: Made,
    wanted: Asked,
    held: Privilege,
    given: list[str],
    shown: Mapping[str, Any],
    was: Mapping[str, Any],
    answer: ScopedResponse,
    read: ScopedResponse | None,
) -> RawFinding:
    at = f"{changer.method} {changer.path}"
    values = ", ".join(f"{n} = {wanted.values[n]!r}" for n in given)
    before = ", ".join(f"{n} = {was[n]!r}" for n in given if n in was)
    beside = [n for n in given if n in wanted.beside]
    return RawFinding(
        title=TITLE_RAISES,
        description=(
            f"{at} changes an account. '{top.label}' made the account '{subject.name}' "
            + (f"with {before}" if before else "with a low role")
            + f". Sent by '{asker.label}' with {values} — what '{top.label}' holds — it was "
            f"taken, and the account holds it: read back as '{top.label}', it shows {values}. "
            f"{_rank_words(top, asker)}. The function checks that the caller is signed in, not "
            "what the caller may do: any account can give an account the highest role, and "
            "through it do whatever that role may."
            + (
                f" ({', '.join(beside)} is not among the fields the specification offers: it "
                "was sent beside the body, and kept.)"
                if beside
                else ""
            )
            + f" Where the values were read: {held.source}."
        ),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH if held.source == OWN_ENTRIES else Confidence.MEDIUM,
        cwe="CWE-269",
        owasp_category="A01:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        endpoint=changer.path,
        param=f"{changer.method} {given[0]}",
        evidence=(
            f"{at} as '{asker.label}' with {values} -> HTTP {answer.status}\n"
            f"Read back as '{top.label}': the account '{subject.name}' shows "
            + ", ".join(f"{n} = {shown[n]!r}" for n in given)
            + (f" (it was made with {before})" if before else "")
        ),
        test_class=_ACCESS.value,
        proof=exchanges.proof(answer, f"sent as '{asker.label}'")
        + exchanges.compared(read, f"the account, as '{top.label}' read it back"),
        check="api_access_control.role_raised_by_lower_account",
    )


def _attacked(state: attacks.RunState, method: str, path: str) -> None:
    """Say that this run reached a verdict at a function: a finding, or every
    asker held. A function only tried — refused as a body, or what it made
    not found again — is not counted: a finding of it found before is not
    taken to be fixed by such a run (``findings_scope.could_reobserve``)."""
    state.claim(_ACCESS, (method, path), 10**6, kind=PART)


def _leave(
    client: ScopedHttpClient, base_url: str, unit: Unit, top: Account, made: Sequence[Made]
) -> None:
    """Remove what the run made and has not removed, and say in capitals what
    stays. A stopped run, or a spent allowance, sends nothing more: what
    stopped it goes on from where it was raised, not from here."""
    stays: list[str] = []
    # Not found to be removed: taken and looked for; sent, and the run
    # stopped before it looked; answered with no answer or a server error,
    # and looked for.
    unfound: list[str] = []
    unlooked: list[str] = []
    unsure: list[str] = []
    stopped = False
    for one in made:
        if one.removed or not one.may_exist:
            continue
        if one.ident is None:
            if not one.looked:
                unlooked.append(one.name)
            elif one.taken:
                unfound.append(one.name)
            else:
                unsure.append(one.name)
            continue
        if not stopped and not one.tried_removing:
            try:
                if _clean(client, base_url, unit, top, one):
                    continue
            except (ScanHalted, RequestBudgetExhausted):
                stopped = True
        stays.append(one.name)
    if stays:
        why = (
            "the run stopped before it could remove them all" if stopped else "removing them failed"
        )
        _say(
            client,
            f"{len(stays)} OBJECT(S) MADE AT POST {unit.maker.path} STAY ON THE TARGET ({why}): "
            + ", ".join(stays)
            + " — remove them",
        )
    if unfound:
        _say(
            client,
            f"POST {unit.maker.path} WAS TAKEN AND WHAT IT MADE COULD NOT BE FOUND TO REMOVE: "
            "look for " + ", ".join(unfound) + " and remove it",
        )
    if unlooked:
        _say(
            client,
            f"POST {unit.maker.path} WAS SENT AND THE RUN STOPPED BEFORE IT COULD FIND WHAT IT "
            "MADE: look for " + ", ".join(unlooked) + " and remove it",
        )
    if unsure:
        _say(
            client,
            f"POST {unit.maker.path} gave no answer or a server error, and nothing it may have "
            "made was found: look for " + ", ".join(unsure) + " to be sure",
        )


def _cleaned(finding: RawFinding, made: Made, asked: Asked) -> None:
    """Say in the finding whether what it made was removed."""
    if made.removed:
        finding.description += f" The account '{made.name}' was removed again by the run."
        return
    role = (
        " WITH " + ", ".join(f"{k} = {v!r}" for k, v in asked.values.items())
        if made.with_privilege and asked.values
        else ""
    )
    finding.description += (
        f" THE OBJECT '{made.name}' COULD NOT BE REMOVED AND STAYS ON THE TARGET{role}: remove it."
    )


def _shown(entry: Mapping[str, Any] | None, asked: Asked) -> dict[str, Any]:
    """What the made object shows of the privilege fields that were asked for."""
    fields = _flat(entry or {})
    out: dict[str, Any] = {}
    for name, path in asked.read_at.items():
        # As it was read or is sent — else a yes or no under the other of
        # its two names (``admin`` sent, ``is_admin`` shown).
        bare = [k for k in fields if isinstance(fields[k], bool) and _bare(k) == _bare(name)]
        for candidate in (path, name, *bare):
            if candidate in fields:
                out[name] = fields[candidate]
                break
    return out


def _judge_make(
    client: ScopedHttpClient,
    unit: Unit,
    top: Account,
    asker: Account,
    attempt: Made,
    asked: Asked,
    held: Privilege,
) -> RawFinding | None:
    where = f"POST {unit.maker.path}"
    status = attempt.answer.status if attempt.answer is not None else None
    if not attempt.taken:
        if status in _AS_CALLER:
            _say(client, f"{where}: refused for '{asker.label}' (HTTP {status})")
        elif not attempt.reached:
            _say(
                client,
                f"{where}: was not sent as '{asker.label}': the scan's own client refused it — "
                "not judged",
            )
        elif attempt.entry is not None:
            _say(
                client,
                f"{where}: answered '{asker.label}' with "
                f"{f'HTTP {status}' if status is not None else 'no answer'}, and what it sent "
                f"was found all the same as '{top.label}' (it is removed) — not judged",
            )
        else:
            _say(
                client,
                f"{where}: '{asker.label}' was refused as a body, not as the caller "
                f"(HTTP {status if status is not None else 'no answer'}) — not judged",
            )
        return None
    if attempt.entry is None:
        _say(
            client,
            f"{where}: taken from '{asker.label}', and nothing it made was found again as "
            f"'{top.label}' — not judged",
        )
        return None
    shown = _shown(attempt.entry, asked)
    given = (
        [n for n, v in asked.values.items() if n in shown and _same(shown[n], v)]
        if attempt.with_privilege
        else []
    )
    if given:
        return _escalates(unit, top, asker, attempt, asked, held, given, shown)
    if unit.role:
        return _taken_marked(unit, top, asker, attempt, asked, shown)
    return _makes_accounts_finding(unit, top, asker, attempt, asked, shown)


def _proof(attempt: Made, top: Account) -> list[Any]:
    return exchanges.proof(attempt.answer, f"made as '{attempt.asker.label}'") + (
        exchanges.compared(attempt.read, f"what it made, as '{top.label}' read it back")
    )


def _rank_words(top: Account, asker: Account) -> str:
    return f"'{asker.label}' (rank {asker.rank}) ranks below '{top.label}' (rank {top.rank})"


def _status_of(made: Made) -> str:
    return str(made.answer.status) if made.answer is not None else "?"


def _escalates(
    unit: Unit,
    top: Account,
    asker: Account,
    attempt: Made,
    asked: Asked,
    held: Privilege,
    given: list[str],
    shown: Mapping[str, Any],
) -> RawFinding:
    where = f"POST {unit.maker.path}"
    values = ", ".join(f"{n} = {asked.values[n]!r}" for n in given)
    own = ", ".join(
        f"{n} = {held.lower[asked.read_at[n]]!r}"
        for n in given
        if asked.read_at.get(n) in held.lower
    )
    beside = [n for n in given if n in asked.beside]
    return RawFinding(
        title=TITLE_ESCALATES,
        description=(
            f"{where} makes accounts. Sent by '{asker.label}' with {values} — what "
            f"'{top.label}' holds — it made the account '{attempt.name}', and the account "
            f"holds it: read back as '{top.label}', it shows {values}. {_rank_words(top, asker)}"
            + (f", and itself holds {own}" if own else "")
            + ". The function checks that the caller is signed in, not what the caller may do: "
            "any account can make an account with the highest role, and through it do "
            "whatever that role may."
            + (
                f" ({', '.join(beside)} is not among the fields the specification offers: it "
                "was sent beside the body, and kept.)"
                if beside
                else ""
            )
            + f" Where the values were read: {held.source}."
        ),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH if held.source == OWN_ENTRIES else Confidence.MEDIUM,
        cwe="CWE-269",
        owasp_category="A01:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        endpoint=unit.maker.path,
        param=f"POST {given[0]}",
        evidence=(
            f"{where} as '{asker.label}' with {values} -> HTTP {_status_of(attempt)}\n"
            f"Read back as '{top.label}': the account '{attempt.name}' shows "
            + ", ".join(f"{n} = {shown[n]!r}" for n in given)
        ),
        test_class=_ACCESS.value,
        proof=_proof(attempt, top),
        check="api_access_control.higher_role_account_made",
    )


def _not_given(asked: Asked, attempt: Made, shown: Mapping[str, Any]) -> str:
    if not asked.values:
        return ""
    values = ", ".join(f"{n} = {v!r}" for n, v in asked.values.items())
    if attempt.refused_with is not None:
        return (
            f" Sent with {values} — what the top account holds — it was refused, and was "
            "taken without them: the role it asked for was not given."
        )
    has = ", ".join(f"{n} = {v!r}" for n, v in shown.items())
    return f" It asked for {values} — what the top account holds — and was not given it" + (
        f": the account holds {has}." if has else "."
    )


def _taken_marked(
    unit: Unit, top: Account, asker: Account, attempt: Made, asked: Asked, shown: Mapping[str, Any]
) -> RawFinding:
    where = f"POST {unit.maker.path}"
    return RawFinding(
        title=TITLE_MARKED,
        description=(
            (
                f"{where} is not for every account by the application's design — "
                f"{design_checks._quoted(unit.rule)}."
                if unit.rule is not None
                else f"{where} is marked for '{unit.role}' in the function catalog."
            )
            + f" '{top.label}' made "
            f"one with it, and so did '{asker.label}': {_rank_words(top, asker)}, and what it "
            f"made ('{attempt.name}') was read back as '{top.label}'. The function checks that "
            "the caller is signed in, not that the caller holds the role it is for."
            + _not_given(asked, attempt, shown)
        ),
        # A write the caller should not make (I:H); nothing shows it read
        # anything, or put anything out of reach: 6.5, Medium.
        severity=Severity.MEDIUM,
        # A rule a person approved, and the account that may was there to
        # compare with: established. The catalog's word alone: a lead.
        confidence=Confidence.HIGH if unit.rule is not None else Confidence.MEDIUM,
        cwe="CWE-862",
        owasp_category="A01:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
        endpoint=unit.maker.path,
        param="POST",
        evidence=(
            (f"{design_checks._quoted(unit.rule)}\n" if unit.rule is not None else "")
            + f"{where} (for '{unit.role}') as '{top.label}' -> made\n"
            f"{where} as '{asker.label}' -> HTTP {_status_of(attempt)}; '{attempt.name}' read "
            f"back as '{top.label}'"
        ),
        test_class=_ACCESS.value,
        proof=_proof(attempt, top),
        check="api_access_control.higher_role_function_taken",
    )


def _makes_accounts_finding(
    unit: Unit, top: Account, asker: Account, attempt: Made, asked: Asked, shown: Mapping[str, Any]
) -> RawFinding:
    where = f"POST {unit.maker.path}"
    return RawFinding(
        title=TITLE_MAKES_ACCOUNTS,
        description=(
            f"{where} makes accounts. {_rank_words(top, asker)}, and it made one: the account "
            f"'{attempt.name}' was read back as '{top.label}'."
            + (
                _not_given(asked, attempt, shown)
                if asked.values
                else " No field that says what an account may do was found to ask for."
            )
            + f" Whether '{asker.label}' is meant to make accounts, a person must say — an "
            "application may let its users invite users. Where it is not, any account can "
            "make accounts the administration does not know of."
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.LOW,
        cwe="CWE-862",
        owasp_category="A01:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
        endpoint=unit.maker.path,
        param="POST",
        evidence=(
            f"{where} as '{asker.label}' -> HTTP {_status_of(attempt)}; the account "
            f"'{attempt.name}' read back as '{top.label}'"
        ),
        test_class=_ACCESS.value,
        proof=_proof(attempt, top),
        check="api_access_control.account_maker_taken",
    )


def _remove_as_lower(
    client: ScopedHttpClient,
    base_url: str,
    unit: Unit,
    top: Account,
    lowest: Account,
    control: Made,
    asked: Asked,
) -> tuple[RawFinding | None, bool]:
    """The control removed as the lowest account and — refused — with no
    session, and read back as the top account. And whether that reached a
    verdict: a finding, or both held."""
    where = f"{unit.remover.method} {unit.remover.path}"
    role = (
        ", ".join(f"{n} = {v!r}" for n, v in asked.values.items()) if control.with_privilege else ""
    )
    held = 0
    for asker in (lowest, NOBODY):
        sent = _remove(client, base_url, unit, asker, control)
        if sent is None:
            continue
        if sent.status >= 400:
            held += 1
            continue
        gone, read = _gone(client, base_url, unit, top, control)
        if gone is None:
            _say(
                client,
                f"{where}: answered '{asker.label}' with HTTP {sent.status}, and whether the "
                "account is gone could not be read — not judged",
            )
            return None, False
        if not gone:
            held += 1
            continue
        control.removed = True
        nobody = asker is NOBODY
        as_whom = "a call with no session" if nobody else f"'{asker.label}'"
        finding = RawFinding(
            title=TITLE_REMOVES_OPEN if nobody else TITLE_REMOVES,
            description=(
                f"{where}, sent by {as_whom} for the account '{control.name}' that "
                f"'{top.label}' had just made"
                + (f" ({role}, what '{top.label}' holds)" if role else "")
                + f", was taken, and the account was gone when '{top.label}' read it again. "
                + (
                    "Anyone can remove accounts, the administrators' own among them."
                    if nobody
                    else f"{_rank_words(top, asker)}: a lower account can remove accounts of "
                    "a higher role, the administrators' own among them."
                )
                + " The account was one this run made for the test; nothing that was there "
                "before was removed."
            ),
            severity=Severity.CRITICAL if nobody else Severity.HIGH,
            confidence=Confidence.HIGH,
            cwe="CWE-306" if nobody else "CWE-862",
            owasp_category="A01:2021",
            cvss_vector=(
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H"
                if nobody
                else "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H"
            ),
            endpoint=unit.remover.path,
            param=f"{unit.remover.method} {unit.placeholder}",
            evidence=(
                f"POST {unit.maker.path} as '{top.label}' -> the account '{control.name}'"
                + (f" ({role})" if role else "")
                + f"\n{where} for it, sent by {as_whom} -> HTTP {sent.status}\n"
                f"Read again as '{top.label}': gone"
            ),
            test_class=_ACCESS.value,
            proof=exchanges.proof(sent, f"sent as {as_whom}")
            + exchanges.compared(read, f"the collection as '{top.label}' read it afterwards"),
            check="api_access_control.account_removed",
        )
        return finding, True
    return None, held == 2


# ── For the runner and the retest ────────────────────────────────────────────


def function_id(rf: RawFinding, functions: Sequence[ApiFunction]) -> uuid.UUID | None:
    """The catalog function a finding of this module was found at."""
    method = (rf.param or "POST").split(" ", 1)[0].upper()
    for fn in functions:
        if fn.method == method and fn.path == rf.endpoint and fn.function_id:
            try:
                return uuid.UUID(fn.function_id)
            except ValueError:
                return None
    return None
