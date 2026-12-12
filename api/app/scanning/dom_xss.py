"""Markup a page's own script writes: does a script placed in a parameter run
though the server never wrote it back?

The reflection check reads the server's answer. A page whose *script* takes a
value from its address and writes it into the document (``document.write``,
``innerHTML``) answers the same whatever the value is: nothing is reflected,
and only a browser sees what becomes of it. Where a scan renders pages it has
one (app/scanning/render.py), and asks it: the page is loaded with a value in
the parameter that, if the page's script writes it as markup, sets one
variable.

It is asked of the parameters the crawl saw a page take — those of its own
address, of its links and its forms — and not of a list of names; and not of
a parameter the reflection check already filed a finding for, which the
browser is asked about there (app/scanning/xss_confirm.py).

What that is, and is not:

  - as with a reflection's confirmation, the script runs in the scanner's own
    browser and nowhere else. The value is in the address of one GET, is
    stored by nothing, sets ``window.__rsx`` to a number and does nothing
    more. Each load fetches only the document and its own scripts, through
    the scan's client;
  - bounded: :data:`MAX_PAGES` pages a run, :data:`MAX_PARAMS` parameters a
    page, :func:`payloads` each;
  - a script that ran is a finding with high confidence. One that did not is
    nothing: no finding, and no claim that the page is safe — a sink that
    only fires on a click is not asked.

An application drawn in the browser keeps its views in the fragment
(``#/search?q=…``), and a view's parameters are read by its script alone: the
server never sees them. They are asked the same way (:func:`check_view`), of
the views the crawl's browser opened — and of the parameters each was seen
to hand on to the application's own API when it was drawn (a view that asks
``/rest/products/search?q=`` takes a ``q``). The load of such a view lets the
application read its API, since that is what it draws the view from.
"""

from __future__ import annotations

import secrets
from collections.abc import Iterator
from typing import TYPE_CHECKING
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit

from app.enums import Confidence, Severity, TestClass
from app.scanning.normalize import RawFinding

if TYPE_CHECKING:
    from app.scanning.render import Renderer

# Pages asked in one run, and the parameters of one page.
MAX_PAGES = 12
MAX_PARAMS = 2
VARIATIONS = 2
# Views kept in the fragment that are asked in one run, one parameter each.
MAX_VIEWS = 6


def payloads(token: int) -> list[tuple[str, str]]:
    """(the value, what it is made for), in the order they are tried."""
    run = f"window.__rsx={token}"
    return [
        # Written with document.write, a script element runs as it is parsed.
        (f"'\"></option></select></title></textarea><script>{run}</script>", "document.write"),
        # Set as innerHTML it does not; an element whose failed load runs a
        # handler does, in both.
        (f"'\"></option></select></title></textarea><img src=x onerror={run}>", "innerHTML"),
    ][:VARIATIONS]


def request_bound() -> int:
    """The most a run's loads send, for the plan's estimate."""
    from app.scanning.render import MAX_CONFIRM_REQUESTS, MAX_VIEW_CONFIRM_REQUESTS

    return VARIATIONS * (
        MAX_PAGES * MAX_PARAMS * MAX_CONFIRM_REQUESTS + MAX_VIEWS * MAX_VIEW_CONFIRM_REQUESTS
    )


def views_to_ask(
    views: list[tuple[str, str, tuple[str, ...], tuple[str, ...]]],
) -> list[tuple[str, str, str]]:
    """(the document, the view, the parameter) to ask about, of the views a
    crawl's browser opened: each parameter once. First those a view sent to a
    function named as the view is (``#/search`` asks ``…/search?q=``: the q
    is the view's own), at that view; then the rest, at the first view seen
    to pass each on, the parameters fewest views pass on first. One that
    every view sends (``?fields=`` of a call the application makes wherever
    it is) says little of any of them."""
    seen_in: dict[str, int] = {}
    for _page, _route, names, _own in views:
        for name in dict.fromkeys(names):
            seen_in[name] = seen_in.get(name, 0) + 1
    asks: dict[str, tuple[str, str, str]] = {}
    for page, route, _names, own in views:
        for name in own:
            asks.setdefault(name, (page, route, name))
    owned = list(asks.values())
    rest: dict[str, tuple[str, str, str]] = {}
    for page, route, names, _own in views:
        for name in names:
            if name not in asks:
                rest.setdefault(name, (page, route, name))
    ordered = [*owned, *sorted(rest.values(), key=lambda ask: seen_in[ask[2]])]
    return ordered[:MAX_VIEWS]


def parameters(page_url: str, found: tuple[str, ...], settled: set[str]) -> list[str]:
    """The parameters of one page to ask about: those of its own address
    first, then the others the crawl saw it take — without those a reflection
    was already found in, :data:`MAX_PARAMS` at most."""
    try:
        own = [n for n, _v in parse_qsl(urlsplit(page_url).query, keep_blank_values=True)]
    except ValueError:
        own = []
    names = list(dict.fromkeys([*own, *found]))
    return [n for n in names if n and n not in settled][:MAX_PARAMS]


# What a browser leaves as it is in a query. A script that reads its own
# address reads it as the browser wrote it, and one that decodes it with
# decodeURI leaves an encoded "=" or "/" encoded: a value encoded more than a
# browser would encode it is not the value a link to the page delivers.
_AS_A_BROWSER_SENDS = "/=:;,()!*@$"


def address(page_url: str, param: str, value: str) -> str:
    """``page_url`` with ``param`` set to ``value`` in its query, encoded as
    a browser encodes a link: the page's other parameters stay as they are."""
    parts = urlsplit(page_url)
    try:
        kept = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != param]
    except ValueError:
        kept = []
    pairs = [f"{quote(k, safe='')}={quote(v, safe=_AS_A_BROWSER_SENDS)}" for k, v in kept]
    pairs.append(f"{quote(param, safe='')}={quote(value, safe=_AS_A_BROWSER_SENDS)}")
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "&".join(pairs), ""))


def view_address(page_url: str, route: str, param: str, value: str) -> str:
    """The view ``route`` of the document at ``page_url`` with ``param`` set
    to ``value`` in the query a router reads from the fragment."""
    parts = urlsplit(page_url)
    asked = f"{quote(param, safe='')}={quote(value, safe=_AS_A_BROWSER_SENDS)}"
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path or "/", parts.query, f"{route[1:]}?{asked}")
    )


def check_view(renderer: Renderer, page_url: str, route: str, param: str) -> Iterator[RawFinding]:
    """Open the view ``route`` with a script in ``param`` and report it if
    it ran."""
    path = urlsplit(page_url).path or "/"
    token = 100_000 + secrets.randbelow(900_000)
    for value, sink in payloads(token):
        if not renderer.alive:
            return
        if not renderer.confirm(view_address(page_url, route, param, value), token, view=True):
            continue
        finding = RawFinding(
            title=f"Page's own script writes parameter '{param}' into the page as markup",
            description=(
                f"A browser that opened the view {route} of {path} with a script in its "
                f"parameter '{param}' ran it. The parameter is in the part of the address "
                "after the #, which is never sent to the server: the application's own "
                "script reads it there and writes it into the document as markup. This "
                "is DOM-based cross-site scripting — a link to the view runs the "
                "sender's script in the browser of whoever follows it, with their "
                "session."
            ),
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            cwe="CWE-79",
            owasp_category="A03:2021",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",
            endpoint=f"{path}{route}"[:500],
            param=param[:200],
            evidence=(
                f"The view {route} opened with {param}={value!r} (made for a value "
                f"written with {sink}): the page ran the script, which set one variable "
                "in the scanner's own browser and did nothing else."
            ),
            remediation=(
                "Write the value as text, not as markup: bind it as text in the view's "
                "template (not innerHTML, and not through a call that marks it as "
                "trusted markup); textContent in place of innerHTML in plain script. "
                "Where markup must be built, pass it through a sanitizer (DOMPurify), "
                "and add a content security policy that refuses inline script."
            ),
            test_class=TestClass.INPUT_REFLECTION.value,
            check="input_reflection.dom_xss",
        )
        finding.screenshot = getattr(renderer, "last_shot", None)
        yield finding
        return  # this parameter is answered


def check(renderer: Renderer, page_url: str, params: list[str]) -> Iterator[RawFinding]:
    """Load ``page_url`` with a script in each of ``params`` and report the
    ones in which it ran."""
    path = urlsplit(page_url).path or "/"
    for param in params:
        token = 100_000 + secrets.randbelow(900_000)
        for value, sink in payloads(token):
            if not renderer.alive:
                return
            ran = renderer.confirm(address(page_url, param, value), token)
            if not ran:
                continue
            finding = RawFinding(
                title=f"Page's own script writes parameter '{param}' into the page as markup",
                description=(
                    f"A browser that loaded {path} with a script in the parameter '{param}' "
                    "ran it. The server does not write the value back: the page's own "
                    "script reads it from the address and writes it into the document as "
                    "markup. This is DOM-based cross-site scripting — a link to the page "
                    "runs the sender's script in the browser of whoever follows it, with "
                    "their session."
                ),
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                cwe="CWE-79",
                owasp_category="A03:2021",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",
                endpoint=path,
                param=param[:200],
                evidence=(
                    f"GET {path} with {param}={value!r} (made for a value written with "
                    f"{sink}): the page ran the script, which set one variable in the "
                    "scanner's own browser and did nothing else."
                ),
                remediation=(
                    "Write the value as text, not as markup: textContent or "
                    "document.createTextNode in place of innerHTML and document.write; "
                    "setAttribute for an attribute's value. Where markup must be built, "
                    "pass it through a sanitizer (DOMPurify), and add a content security "
                    "policy that refuses inline script."
                ),
                test_class=TestClass.INPUT_REFLECTION.value,
                check="input_reflection.dom_xss",
            )
            finding.screenshot = getattr(renderer, "last_shot", None)
            yield finding
            break  # this parameter is answered
