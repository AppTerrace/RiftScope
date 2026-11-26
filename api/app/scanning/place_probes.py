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

import secrets
from collections.abc import Iterator
from dataclasses import replace
from typing import TYPE_CHECKING, Any

from app.enums import Confidence, Severity, TestClass
from app.scanning import active_probes, places, reflection
from app.scanning.normalize import RawFinding

if TYPE_CHECKING:
    from app.scanning.checks import CheckContext
    from app.scanning.places import Place
    from app.scanning.transport import ScopedHttpClient

# How many places beyond the query one run asks about, per check, and the
# most one costs: the planner's estimate is these multiplied out.
MAX_PLACES_PER_RUN = 40
REFLECTION_REQUESTS_PER_PLACE = 1
INJECTION_REQUESTS_PER_PLACE = 3  # the template value, two paths where it names a file
# Addresses whose request headers are asked about: the base URL and a few
# pages of other kinds. An application reads a header in one place for all.
MAX_HEADER_ADDRESSES = 4

# Cookies an address is taken to set, for the estimate.
_COOKIES_EXPECTED = 4

CHECKS = frozenset({TestClass.INPUT_REFLECTION, TestClass.INJECTION_PROBES})


def request_bound(checks: set[TestClass] | frozenset[TestClass], addresses: int) -> int:
    """The most requests the probes here add to a run of ``checks`` that
    visits ``addresses`` addresses: the planner's estimate."""
    each = REFLECTION_REQUESTS_PER_PLACE * (TestClass.INPUT_REFLECTION in checks) + (
        INJECTION_REQUESTS_PER_PLACE * (TestClass.INJECTION_PROBES in checks)
    )
    if not each:
        return 0
    addresses = max(1, addresses)
    asked = min(
        MAX_PLACES_PER_RUN,
        len(places.PROBED_HEADERS) * min(addresses, MAX_HEADER_ADDRESSES)
        + places.MAX_PATH_PLACES_PER_URL * addresses
        + _COOKIES_EXPECTED,
    )
    return asked * each


# Stands where the helpers that word a finding put a parameter's name.
_FIELD = "rs-place-field"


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
    found: places.Places, client: ScopedHttpClient, *, most: int = MAX_PLACES_PER_RUN
) -> list[Place]:
    """The places beyond the query a run asks about: those that are read,
    not under an excluded path — the fields of a body a function takes that
    a person marked as only reading, then path segments (each kind of page
    once), then cookies, then headers — up to ``most``. Read by GET, all but
    the first: those are sent by POST, to an address the scan's client
    admits one to on that person's word (``ScopedHttpClient.reads_only``)."""
    order = {places.JSON: 0, places.FORM: 0, places.PATH: 1, places.COOKIE: 2, places.HEADER: 3}
    wanted = sorted(
        (
            p
            for p in found
            if p.kind in order
            and not p.changes_state
            and (
                p.method == "GET"
                if p.kind not in (places.JSON, places.FORM)
                else p.method == "POST" and client.marked_reads_only(p.url)
            )
        ),
        key=lambda p: order[p.kind],
    )
    kept: list[Place] = []
    for place in wanted:
        if len(kept) >= most:
            break
        if client.would_skip(place.url) is None:
            kept.append(place)
    return kept


def run(
    tc: TestClass, client: ScopedHttpClient, place: Place, ctx: CheckContext
) -> Iterator[RawFinding]:
    """The probes of check ``tc`` at one place."""
    from app.scanning import checks

    if checks._action_link(client, place.url, ctx):
        return
    found = (
        _reflection(client, place, ctx)
        if tc == TestClass.INPUT_REFLECTION
        else _injection(client, place, ctx)
        if tc == TestClass.INJECTION_PROBES
        else iter(())
    )
    for rf in found:
        rf.test_class = tc.value  # as a check stamps what it finds
        yield rf


def _reflection(client: ScopedHttpClient, place: Place, ctx: CheckContext) -> Iterator[RawFinding]:
    from app.scanning import checks

    marker = f"rsrefl{secrets.token_hex(3)}"
    probe = reflection.probe(marker)
    resp = place.send(client, probe)
    if resp is None:
        return
    body = resp.text or ""
    if marker in body.lower() and checks._is_markup(resp):
        hit = reflection.worst(reflection.find(body, marker))
        if hit is not None:
            yield _reworded(checks._reflection_finding(place.url, _FIELD, probe, hit), place)
    error = reflection.database_error(body)
    if error is None:
        return
    # Only where the page does not show it anyway.
    plain = _unattacked(client, place, ctx)
    if plain is None or reflection.database_error(plain.text or "") is not None:
        return
    dbms, line = error
    said = said_of(place)
    yield RawFinding(
        title=f"{said[0].upper()}{said[1:]} causes a database error (possible SQL injection)",
        description=(
            f"A quote character in {said} made the page show a syntax error from {dbms}, "
            "which it does not show otherwise. The value is then being placed into the text "
            "of a query rather than passed as a parameter — the condition SQL injection "
            "needs. Nothing was sent beyond the quote: a human must confirm what can be "
            "done with it."
        ),
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        cwe="CWE-89",
        owasp_category="A03:2021",
        # AC:H: seen, not exploited.
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        endpoint=place.path,
        param=param_of(place),
        evidence=(
            f"Sent {said} = {probe!r} ({place.where()}) -> HTTP {resp.status}; the response "
            f"carries a syntax error from {dbms} that the page does not show otherwise:\n{line}"
        ),
    )


def _injection(client: ScopedHttpClient, place: Place, ctx: CheckContext) -> Iterator[RawFinding]:

    value, products = active_probes._template_probe()
    resp = place.send(client, value)
    if resp is not None:
        body = resp.text or ""
        for product, said in products.items():
            if str(product) in body:
                yield _reworded(
                    active_probes._template_finding(place.path, _FIELD, value, said, resp.status),
                    place,
                )
                break
    if not _names_a_file(place):
        return
    plain = _unattacked(client, place, ctx)
    for path, name in active_probes._TRAVERSALS:
        resp = place.send(client, path)
        if resp is None:
            continue
        pattern = active_probes._PASSWD_LINE if name == "/etc/passwd" else active_probes._WIN_INI
        found = pattern.search(resp.text or "")
        if found is not None and not (plain is not None and pattern.search(plain.text or "")):
            yield _reworded(
                active_probes._traversal_finding(
                    place.path, _FIELD, path, name, found.group(0), resp.status
                ),
                place,
            )
            break


def _unattacked(client: ScopedHttpClient, place: Place, ctx: CheckContext) -> Any:
    """What the place's request is answered with when nothing is under test:
    the page as every check reads it (once a run) — or, for a place that is
    not read by GET, its own request with the value it is known to take."""
    from app.scanning import checks

    if place.method == "GET":
        return checks._page(client, place.url, ctx)
    return place.send(client, place.sample)


def _names_a_file(place: Place) -> bool:
    if place.kind == places.PATH:
        return bool(places._FILE_SEGMENT.match(place.sample))
    if place.kind == places.COOKIE:
        return active_probes.names_a_file(place.name.lower(), place.sample)
    return False
