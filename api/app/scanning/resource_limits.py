"""Resource limits, measured and never loaded.

An application that serves as much as it is asked for can be asked for
everything at once. Whether it sets a limit is seen from one answer; nothing
has to be exhausted to see it, and nothing here tries.

``limit.page_size`` (a read-only tactic, by GET)
    A list that takes a page-size parameter — ``limit``, ``per_page``,
    ``size``, ``page_size``, ``count``, ``top``, ``first`` — is asked three
    times: as it is, with ten times the size it showed, and once with
    100,000. The number of items in each answer is counted. A list that
    serves far more than its usual page because it was asked to has no
    ceiling of its own. One answer is read, up to the client's usual limit
    for a body; a longer one is cut there by the client, not downloaded.

GraphQL (:func:`depth_query`, :func:`alias_query`; sent by
app/scanning/graphql_check.py under that check's rules — by GET where the
endpoint answers one, by POST only with both keys)
    Where the schema is known: one query nested :data:`DEPTH` deep along a
    field that leads back to its own type, and one that asks ``__typename``
    under :data:`ALIASES` aliases. Each answered in full where a shallow
    query is answered means the endpoint sets no limit on depth, or on
    aliases. The deep query costs the server one object a level: it goes
    through objects, and asks a list for one item (``first: 1``, ``limit:
    1``…). Along a list that cannot be asked for fewer items it would ask
    for that list's items to the power of the depth — a load, not a
    measure — so it is not sent there, and the run says so.

Nothing is repeated to look for a missing rate limit: how many requests a
target takes in a minute is found by sending them, and that is load.
"""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Any, NamedTuple

from app.enums import Confidence, Severity, TestClass
from app.scanning import exchanges, places
from app.scanning.normalize import RawFinding
from app.scanning.tactics import Outcome, Run, tactic

if TYPE_CHECKING:
    from app.scanning.places import Place

CWE = "CWE-770"
# What a parameter that sets a page's size is called, without its case and
# its separators: per_page, perPage and per-page are one name.
PAGE_SIZE_NAMES = frozenset({"limit", "perpage", "size", "pagesize", "count", "top", "first"})
# The size asked for last, and how many items make "no ceiling" sure.
MOST = 100_000
SURE_ITEMS = 1000
# How much more than its usual page a list must serve to be reported.
FAR_MORE = 10
LEAD_ITEMS = 100
_CVSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"
_CVSS_LOW = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L"
REMEDIATION_PAGE = (
    "Give every list a ceiling on the server: a default page size, and a largest one that a "
    "request cannot exceed — a larger value is refused, or cut to the ceiling. Page through "
    "the rest with a cursor. Set the same ceiling on what a query may cost in the database "
    "(a LIMIT in every list query) and on the size of an answer at the gateway."
)
REMEDIATION_GRAPHQL = (
    "Set limits where queries are validated, before any runs: a maximum depth, a maximum "
    "number of aliases and of fields in one query, and a cost for each field with a budget "
    "for a query (graphql-depth-limit, graphql-armor, Apollo's and Hasura's own settings). "
    "Refuse a query past a limit with an error, and count attempts — at a password, a code "
    "— by what a query asks, not by request."
)


def _name_key(name: str) -> str:
    return re.sub(r"[_\-.\[\]]", "", name).lower()


def sets_page_size(place: Place) -> bool:
    return (
        place.kind == places.QUERY
        and place.method == "GET"
        and _name_key(place.name) in PAGE_SIZE_NAMES
    )


def _list_at(document: Any) -> tuple[str, list] | None:
    """The list an answer is of: the document itself, or the longest list
    among the members of its object (one level further where an object wraps
    it: ``{"data": {"items": […]}}``). With the name it is found under."""
    if isinstance(document, list):
        return "", document
    if not isinstance(document, dict):
        return None
    best: tuple[str, list] | None = None
    for key, held in document.items():
        if isinstance(held, list):
            if best is None or len(held) > len(best[1]):
                best = (str(key), held)
        elif isinstance(held, dict):
            for inner, deeper in held.items():
                if isinstance(deeper, list) and (best is None or len(deeper) > len(best[1])):
                    best = (f"{key}.{inner}", deeper)
    return best


def items(resp: Any, under: str | None = None) -> tuple[str, int] | None:
    """(where the list is, how many items it has) of a JSON answer — the list
    found under ``under`` where that is given — or None: not JSON, or no
    list."""
    try:
        document = json.loads(getattr(resp, "text", "") or "")
    except ValueError:
        return None
    if under is None:
        found = _list_at(document)
        return (found[0], len(found[1])) if found is not None else None
    node: Any = document
    for part in [p for p in under.split(".") if p]:
        node = node.get(part) if isinstance(node, dict) else None
    return (under, len(node)) if isinstance(node, list) else None


def _cut(resp: Any) -> bool:
    """Whether an answer filled what the client reads of a body."""
    from app.scanning import checks
    from app.scanning.transport import MAX_BODY_BYTES

    return checks._filled(resp, MAX_BODY_BYTES)


@tactic(
    "limit.page_size",
    TestClass.INJECTION_PROBES,
    CWE,
    "a list's page-size parameter (limit, per_page, size, page_size, count, top, first) is "
    "asked as it is, with ten times the size it showed, and once with 100,000; the items "
    "in each answer are counted. A list that serves far more than its usual page sets no "
    "ceiling. One answer each: nothing is repeated, and a long answer is cut by the client",
    kinds={places.QUERY},
    requests=3,
    wants=sets_page_size,
)
def page_size(run: Run, place: Place) -> Outcome:
    out = Outcome()
    usual = place.send(run.client, place.sample)
    if usual is None or usual.status >= 400:
        return out
    shown = items(usual)
    if shown is None or shown[1] < 1 or _cut(usual):
        return out  # not a list, an empty one, or a page already longer than is read
    under, usually = shown
    asked = int(place.sample) if re.fullmatch(r"[1-9]\d{0,3}", place.sample) else usually
    tenfold = place.send(run.client, str(asked * FAR_MORE))
    most = place.send(run.client, str(MOST))
    if most is None or most.status >= 400:
        return out
    at_ten = items(tenfold, under) if tenfold is not None and tenfold.status < 400 else None
    counted = items(most, under)
    cut = (
        counted is None and _cut(most) and len(most.text or "") >= FAR_MORE * len(usual.text or "")
    )
    served = counted[1] if counted is not None else 0
    sure = cut or (served >= SURE_ITEMS and served >= FAR_MORE * usually)
    lead = (
        not sure
        and served >= max(FAR_MORE * usually, LEAD_ITEMS)
        and (at_ten is None or served > at_ten[1])
    )
    if not (sure or lead):
        return out
    where = f"GET {place.path}"
    how_many = (
        f"more than fits in the {len(most.text or ''):,} bytes that are read of an answer"
        if cut
        else f"{served:,} items"
    )
    out.findings.append(
        RawFinding(
            title=f"List at {place.path} serves as many items as '{place.name}' asks for",
            description=(
                f"{where} shows {usually} item(s) a page. Asked with {place.name}={MOST:,} it "
                f"served {how_many}: the size of a page is the asker's to choose, and the "
                "server sets no ceiling of its own"
                + (
                    "."
                    if sure
                    else f" up to what was seen. Fewer than {SURE_ITEMS:,} items came back — "
                    "everything the list has, or a ceiling that high: this is a lead, and a "
                    "person must say which."
                )
                + " One request can then make the application read, build and send its whole "
                "collection, as often as it is asked — slow answers for everyone, memory and "
                "bandwidth spent, and a bill where each row costs. Three requests were sent, "
                "one answer each; nothing was repeated."
            ),
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH if sure else Confidence.MEDIUM,
            cwe=CWE,
            owasp_category="A04:2021",
            cvss_vector=_CVSS,
            endpoint=place.path,
            param=place.name,
            evidence=(
                f"{where}?{place.name}={place.sample or '(as it is)'} -> HTTP {usual.status}, "
                f"{usually} item(s)"
                + (
                    f"; {place.name}={asked * FAR_MORE} -> HTTP {tenfold.status}, "
                    f"{at_ten[1]} item(s)"
                    if tenfold is not None and at_ten is not None
                    else ""
                )
                + f"; {place.name}={MOST} -> HTTP {most.status}, {how_many}."
            ),
            remediation=REMEDIATION_PAGE,
            proof=exchanges.proof(most, f"asked for {MOST:,}")
            + exchanges.compared(usual, "its usual page"),
            check="injection_probes.unbounded_page_size",
        )
    )
    return out


# ── GraphQL: depth and aliases ───────────────────────────────────────────────

DEPTH = 12
ALIASES = 100
# The shallow query the deep one is held against, the deep one, the aliases.
GRAPHQL_REQUESTS = 3
_NAME = re.compile(r"[_A-Za-z]\w{0,100}")


def _unwrapped(ref: Any) -> tuple[str, str]:
    """(kind, name) of a type reference, its list and non-null wrappers off."""
    for _ in range(8):
        if not isinstance(ref, dict):
            return "", ""
        if ref.get("kind") in ("NON_NULL", "LIST") and ref.get("ofType") is not None:
            ref = ref["ofType"]
            continue
        return str(ref.get("kind") or ""), str(ref.get("name") or "")
    return "", ""


def _no_required_argument(field: dict) -> bool:
    for arg in field.get("args") or []:
        kind = arg.get("type") if isinstance(arg, dict) else None
        if isinstance(kind, dict) and kind.get("kind") == "NON_NULL":
            return False
    return True


def _is_list(ref: Any) -> bool:
    """Whether a type reference is a list, under any non-null wrapper."""
    for _ in range(8):
        if not isinstance(ref, dict) or ref.get("kind") not in ("NON_NULL", "LIST"):
            return False
        if ref.get("kind") == "LIST":
            return True
        ref = ref.get("ofType")
    return False


def _bound_of(field: dict) -> str:
    """The argument by which a list field is asked for fewer items — an
    optional whole number named as a page's size is (``first``, ``limit``,
    ``take``…) — or "" where it takes none."""
    for arg in field.get("args") or []:
        if not isinstance(arg, dict):
            continue
        name = str(arg.get("name") or "")
        if (
            _NAME.fullmatch(name)
            and _name_key(name) in PAGE_SIZE_NAMES | {"last", "take"}
            and _unwrapped(arg.get("type")) == ("SCALAR", "Int")
        ):
            return name
    return ""


class _Field(NamedTuple):
    name: str
    returns: str  # the object type it returns
    many: bool  # a list of them
    bound: str  # the argument it is asked for one item by ("" = none)


def _object_fields(types: dict[str, dict], name: str) -> list[_Field]:
    """The fields of type ``name`` that can be asked without an argument and
    return an object, or a list of them."""
    out: list[_Field] = []
    for field in (types.get(name) or {}).get("fields") or []:
        if not isinstance(field, dict):
            continue
        fname = str(field.get("name") or "")
        kind, returned = _unwrapped(field.get("type"))
        if (
            _NAME.fullmatch(fname)
            and not fname.startswith("__")
            and kind == "OBJECT"
            and returned in types
            and _no_required_argument(field)
        ):
            many = _is_list(field.get("type"))
            out.append(_Field(fname, returned, many, _bound_of(field) if many else ""))
    return out


class Way(NamedTuple):
    """A way to nest a query without end: a field of the query type, and the
    fields that lead from the type it returns back to that type."""

    root: str
    cycle: tuple[str, ...]
    # For the root and for each field of the cycle, in that order: the
    # argument a list is asked for one item by ("" = an object, or a list
    # that takes no such argument).
    bounds: tuple[str, ...] = ()
    # A list of the cycle that takes no such argument: a query nested along
    # it asks for its items to the power of the depth, and is not sent.
    wide: str = ""


def _way(root: _Field, fields: tuple[_Field, ...]) -> Way:
    return Way(
        root.name,
        tuple(f.name for f in fields),
        tuple(f.bound for f in (root, *fields)),
        next((f.name for f in fields if f.many and not f.bound), ""),
    )


def nesting(schema: Any, acts: re.Pattern[str] | None = None) -> Way | None:
    """A way to nest a query without end — one field that returns its own
    type, or two that return each other's — that costs the server one object
    a level: through objects, and through lists asked for one item. Where
    every way runs through a list that cannot be asked for fewer items, the
    first such way, with that list named (``wide``). None where the schema
    has no way at all that can be asked without an argument."""
    if not isinstance(schema, dict):
        return None
    listed = schema.get("types")
    types = {
        str(t.get("name")): t
        for t in (listed if isinstance(listed, list) else [])
        if isinstance(t, dict) and t.get("kind") == "OBJECT"
    }
    query = str((schema.get("queryType") or {}).get("name") or "")
    ways: list[Way] = []
    for root in _object_fields(types, query):
        if acts is not None and acts.match(root.name):
            continue  # named for what asking for it does: never asked
        inner = _object_fields(types, root.returns)
        ways += [_way(root, (field,)) for field in inner if field.returns == root.returns]
        for field in inner:
            ways += [
                _way(root, (field, second))
                for second in _object_fields(types, field.returns)
                if second.returns == root.returns
            ]
    return next((way for way in ways if not way.wide), ways[0] if ways else None)


def _written(name: str, bound: str) -> str:
    return f"{name}({bound}: 1)" if bound else name


def depth_query(way: Way, depth: int = DEPTH) -> str:
    """The way's root with ``depth`` levels of its cycle below it, each list
    asked for one item where it takes an argument for that."""
    bounds = way.bounds or ("",) * (1 + len(way.cycle))
    levels = [
        _written(way.cycle[i % len(way.cycle)], bounds[1 + i % len(way.cycle)])
        for i in range(depth)
    ]
    return (
        f"{{ {_written(way.root, bounds[0])} "
        + "".join(f"{{ {level} " for level in levels)
        + "{ __typename } "
        + "} " * depth
        + "}"
    )


def shallow_query(way: Way) -> str:
    return f"{{ {_written(way.root, (way.bounds or ('',))[0])} {{ __typename }} }}"


def alias_query(aliases: int = ALIASES) -> str:
    return "{ " + " ".join(f"a{i}: __typename" for i in range(aliases)) + " }"


def _refused(data: Any) -> bool:
    return (
        not isinstance(data, dict)
        or bool(data.get("errors"))
        or not isinstance(data.get("data"), dict)
    )


def answered(data: Any, root: str) -> bool:
    """Whether a query for ``root`` was answered: no error, and the field
    there."""
    return not _refused(data) and data["data"].get(root) is not None


def depth_reached(data: Any, root: str, cycle: tuple[str, ...], depth: int = DEPTH) -> int:
    """How many levels below ``root`` an answer goes: ``depth`` where the
    innermost object is there, fewer where the data ended first (a null, an
    empty list)."""
    node = (data.get("data") or {}).get(root) if isinstance(data, dict) else None
    reached = 0
    for level in range(depth):
        while isinstance(node, list):
            node = node[0] if node else None
        if not isinstance(node, dict):
            return reached
        node = node.get(cycle[level % len(cycle)])
        if node is None:
            return reached
        reached += 1
    while isinstance(node, list):
        node = node[0] if node else None
    return reached if isinstance(node, dict) else max(0, reached - 1)


def depth_finding(
    path: str, how: str, root: str, cycle: tuple[str, ...], reached: int, status: int
) -> RawFinding:
    along = " → ".join(cycle)
    full = reached >= DEPTH
    return RawFinding(
        title="GraphQL endpoint sets no limit on how deep a query nests",
        description=(
            f"The endpoint at {path} was asked one query nested {DEPTH} levels deep along "
            f"{root} → {along}, fields that lead back to their own type, and answered it "
            "without an error, as it answers a shallow one. "
            + (
                "The answer holds all the levels. "
                if full
                else f"Its data ended after {reached} level(s) — an empty list or a null — "
                "so the whole depth was accepted and not seen served: a lead, to confirm on "
                "data that nests. "
            )
            + "Each level multiplies what the server fetches: a query a few dozen levels "
            "deep, which is as easy to write, can occupy it for minutes. One query was "
            "sent, once, and it asked for one object a level."
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH if full else Confidence.MEDIUM,
        cwe=CWE,
        owasp_category="A04:2021",
        cvss_vector=_CVSS,
        endpoint=path,
        param="depth",
        evidence=(
            f"{how} {path} with a query {DEPTH} levels deep ({root} → {along} …) -> HTTP "
            f"{status}, no error; the answer goes {reached} level(s) deep."
        ),
        remediation=REMEDIATION_GRAPHQL,
        check="graphql.no_depth_limit",
    )


def alias_finding(path: str, how: str, status: int) -> RawFinding:
    return RawFinding(
        title="GraphQL endpoint sets no limit on aliases in one query",
        description=(
            f"The endpoint at {path} was asked for one field — __typename, which costs it "
            f"nothing — under {ALIASES} aliases in one query, and answered all {ALIASES}. A "
            "field may then be asked for hundreds of times in one request: an expensive one "
            "multiplies the work of a request, and one that checks a password, a code or a "
            "coupon takes hundreds of attempts past a limit that counts requests. One query "
            "was sent, once."
        ),
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        cwe=CWE,
        owasp_category="A04:2021",
        cvss_vector=_CVSS_LOW,
        endpoint=path,
        param="aliases",
        evidence=(
            f"{how} {path} with __typename under {ALIASES} aliases -> HTTP {status}; "
            f"{ALIASES} answers came back, no error."
        ),
        remediation=REMEDIATION_GRAPHQL,
        check="graphql.no_alias_limit",
    )


def aliases_answered(data: Any, aliases: int = ALIASES) -> bool:
    if _refused(data):
        return False
    held = data.get("data")
    return isinstance(held, dict) and all(
        isinstance(held.get(f"a{i}"), str) for i in range(aliases)
    )
