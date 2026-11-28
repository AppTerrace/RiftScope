"""The read-only probes, at the places they did not reach.

The reflection check and the injection probes ask about query parameters: a
page's own, its forms', a crawl's. An application also reads its path
(``/orders/17``, ``/download/report.pdf``), a few request headers (where the
visitor came from, the address a proxy says they have, what they browse
with) and the cookies it set — and writes them into pages, into queries and
into file names exactly as it does a parameter. None of those was asked
about by a scan that may not change anything.

Here the same probes go to those places (app/scanning/places.py), under the
check they belong to, so that a plan that includes the check includes them:

``input_reflection``
    One benign value — a marker and the characters that end a context, no
    script — and two readings of the answer: where the value was written back
    and what of it survived; whether a database complained about the quote.

``injection_probes``
    A multiplication in the common template syntaxes (a product in the
    answer means the value was run); and, at a place that names a file, a
    path that climbs to ``/etc/passwd``, then to ``win.ini``.

GET only, like every built-in check. A place whose address is named for what
asking for it does (``/cart/add``) is left alone, as is one under an excluded
path. No line break is sent in a header: that would be a second header of the
scan's own, not a value in the first.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import replace
from typing import TYPE_CHECKING, Any

from app.enums import TestClass
from app.scanning import active_probes, places, ranking
from app.scanning.normalize import RawFinding

if TYPE_CHECKING:
    from app.scanning.checks import CheckContext
    from app.scanning.places import Place
    from app.scanning.transport import ScopedHttpClient

# How many places beyond the query one run asks about, per check; and how
# many query parameters the tactics that are new to them are tried at (a
# redirect behind an allow-list, a query operator). The planner's estimate
# is these multiplied by what a place costs (app/scanning/tactics.py).
MAX_PLACES_PER_RUN = 40
MAX_QUERY_PLACES_PER_RUN = 20
# Addresses whose request headers are asked about: the base URL and a few
# pages of other kinds. An application reads a header in one place for all.
MAX_HEADER_ADDRESSES = 4
# Cookies an address is taken to set, for the estimate.
_COOKIES_EXPECTED = 4

# The checks that have tactics for places (their families).
CHECKS = frozenset(
    {TestClass.INPUT_REFLECTION, TestClass.INJECTION_PROBES, TestClass.OPEN_REDIRECT}
)

# Stands where the helpers that word a finding put a parameter's name.
_FIELD = "rs-place-field"


def request_bound(checks: set[TestClass] | frozenset[TestClass], addresses: int) -> int:
    """The most requests the tactics add to a run of ``checks`` that visits
    ``addresses`` addresses: the planner's estimate."""
    from app.scanning import tactics

    beyond = query = 0
    for check in CHECKS & set(checks):
        for t in tactics.of_family(check.value, tactics.READ_ONLY):
            if t.kinds - {places.QUERY}:
                beyond += t.requests_per_place
            if places.QUERY in t.kinds:
                query += t.requests_per_place
    addresses = max(1, addresses)
    asked = min(
        MAX_PLACES_PER_RUN,
        len(places.PROBED_HEADERS) * min(addresses, MAX_HEADER_ADDRESSES)
        + places.MAX_PATH_PLACES_PER_URL * addresses
        + _COOKIES_EXPECTED,
    )
    return asked * beyond + min(MAX_QUERY_PLACES_PER_RUN, 2 * addresses) * query


def said_of(place: Place) -> str:
    """The place in a sentence: "the request header Referer"."""
    if place.kind == places.PATH:
        return f"segment {int(place.name[1:]) + 1} of the path"
    return f"the {places.LABEL[place.kind]} {place.name}"


def param_of(place: Place) -> str:
    """What a finding at this place is filed under."""
    if place.kind == places.PATH:
        return place.shown_name
    return f"{place.name} ({places.LABEL[place.kind]})"


def _reworded(rf: RawFinding, place: Place) -> RawFinding:
    """A finding worded for a parameter, said of this place."""
    said = said_of(place)

    def fix(text: str) -> str:
        return (
            text.replace(f"Parameter '{_FIELD}'", said[0].upper() + said[1:])
            .replace(f"parameter '{_FIELD}'", said)
            .replace(f"'{_FIELD}'", said)
            .replace(f"{_FIELD}=", f"{said} = ")
            .replace(_FIELD, said)
        )

    return replace(
        rf,
        title=fix(rf.title),
        description=fix(rf.description),
        evidence=fix(rf.evidence),
        endpoint=place.path,
        param=param_of(place),
    )


def chosen(
    found: places.Places,
    client: ScopedHttpClient,
    *,
    most: int = MAX_PLACES_PER_RUN,
    family: str = "",
    hints: ranking.Hints = ranking.DEFAULT,
) -> list[Place]:
    """The places a run asks about, for the tactics of one check.

    Those beyond the query that are read, not under an excluded path — the
    fields of a body a function takes that a person marked as only reading,
    then path segments (each kind of page once), then cookies, then headers —
    up to ``most``. Read by GET, all but the first: those are sent by POST,
    to an address the scan's client admits one to on that person's word
    (``ScopedHttpClient.reads_only``).

    And, where ``family`` has a tactic that is new to query parameters (a
    redirect behind an allow-list, a query operator), the query parameters
    of the run that hold a value, up to MAX_QUERY_PLACES_PER_RUN.

    Both bounds cut the same way: the places whose name or kind of value
    suggests the family come first, whatever kind of place they are
    (``hints``, app/scanning/ranking.py), so what a bound leaves out is what
    a tester would have tried last."""
    return considered(found, client, most=most, family=family, hints=hints)[0]


BEYOND_THE_BOUND = "beyond the number of places one check is tried at in a run"
EXCLUDED = "under a path the scan leaves alone"
NEEDS_BOTH_KEYS = "sending it changes something: it needs both keys"


def considered(
    found: places.Places,
    client: ScopedHttpClient,
    *,
    most: int = MAX_PLACES_PER_RUN,
    family: str = "",
    hints: ranking.Hints = ranking.DEFAULT,
) -> tuple[list[Place], list[tuple[Place, str]]]:
    """:func:`chosen`, and beside it the places a tactic of the family fits
    that were *not* chosen, each with why — what the coverage ledger says of
    them (app/scanning/ledger.py)."""
    from app.scanning import tactics

    fits = {kind for t in tactics.of_family(family, tactics.READ_ONLY) for kind in t.kinds}
    order = {places.JSON: 0, places.FORM: 0, places.PATH: 1, places.COOKIE: 2, places.HEADER: 3}
    left: list[tuple[Place, str]] = []
    wanted: list[Place] = []
    for p in found:
        if p.kind not in order or (family and p.kind not in fits):
            continue
        reads = (
            p.method == "GET"
            if p.kind not in (places.JSON, places.FORM)
            else p.method == "POST" and client.marked_reads_only(p.url)
        )
        if p.changes_state or not reads:
            left.append((p, NEEDS_BOTH_KEYS))
        else:
            wanted.append(p)
    wanted.sort(key=lambda p: order[p.kind])
    if family:
        wanted = ranking.ordered(family, wanted, hints)
    kept: list[Place] = []
    for place in wanted:
        if client.would_skip(place.url) is not None:
            left.append((place, EXCLUDED))
        elif len(kept) >= most:
            left.append((place, BEYOND_THE_BOUND))
        else:
            kept.append(place)
    if family and places.QUERY in fits:
        asked = 0
        # A tactic that is for some query parameters only (one that sets a
        # page's size) has few places: those come first, so that the bound
        # does not leave out the one place it was written for.
        narrow = [
            t
            for t in tactics.of_family(family, tactics.READ_ONLY)
            if t.wants is not None and places.QUERY in t.kinds
        ]
        in_order = ranking.ordered(family, found.of_kind(places.QUERY), hints)
        in_order.sort(key=lambda p: not any(t.fits(p) for t in narrow))
        for place in in_order:
            if place.method != "GET" or not place.sample:
                continue
            if client.would_skip(place.url) is not None:
                left.append((place, EXCLUDED))
            elif asked >= MAX_QUERY_PLACES_PER_RUN:
                left.append((place, BEYOND_THE_BOUND))
            else:
                kept.append(place)
                asked += 1
    return kept, left


def run(
    tc: TestClass,
    client: ScopedHttpClient,
    place: Place,
    ctx: CheckContext,
    *,
    of_run: Any = None,
) -> Iterator[RawFinding]:
    """The read-only tactics of check ``tc`` at one place
    (app/scanning/tactics.py). ``of_run``: the run's own ``tactics.Run`` —
    what it has learned is kept between places; without one, a run of this
    one place."""
    from app.scanning import checks, tactics

    if checks._action_link(client, place.url, ctx):
        return
    held = of_run if of_run is not None else tactics.Run(client, ctx)
    yield from tactics.run_family(held, tc.value, place, tier=tactics.READ_ONLY)


def _unattacked(client: ScopedHttpClient, place: Place, ctx: CheckContext) -> Any:
    """What the place's request is answered with when nothing is under test.
    For a segment of a path that is the page itself, as every check reads it
    (once a run). For every other place it is the place's own request with
    the value it is known to take: a page asked for without its cookie, or
    by GET where the place is sent by POST, is another request, and what it
    shows says nothing of this one."""
    from app.scanning import checks

    if place.kind == places.PATH and place.method == "GET":
        return checks._page(client, place.url, ctx)
    return place.send(client, place.sample)


def _names_a_file(place: Place) -> bool:
    if place.kind == places.PATH:
        return bool(places._FILE_SEGMENT.match(place.sample))
    if place.kind == places.COOKIE:
        return active_probes.names_a_file(place.name.lower(), place.sample)
    return False
