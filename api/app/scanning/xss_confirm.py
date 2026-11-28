"""Reflected XSS, confirmed: does a script placed in the parameter run?

The reflection check reads where a value is written back and what of it
survived, and files "may be exploitable — a human must confirm". Where a scan
renders pages (app/scanning/render.py) it has a browser, and the browser can
answer the question: the page is loaded with a value in the parameter that,
if it is written back in a way a browser runs, sets one variable. A few
values are tried, each made for a context the reflection may be in, and the
first that runs is the confirmation.

What that is, and is not:

  - the script runs in the scanner's own browser and nowhere else: the value
    is in the address of one GET, as every probe of the reflection check is,
    and is stored by nothing. It sets ``window.__rsx`` to a number and does
    nothing more;
  - each load is asked of the scan's client like any request of a rendered
    page, fetches only the document and its own scripts, and is bounded
    (:data:`MAX_FINDINGS` findings a run, :func:`payloads` each);
  - "did not run" is not "safe". A content security policy stops an inline
    script that a browser without one would run; an attribute may only fire
    on a click. The finding stays as the reflection check filed it, and says
    what was tried.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import TYPE_CHECKING

from app.enums import Confidence, Severity
from app.scanning.normalize import RawFinding

if TYPE_CHECKING:
    from app.scanning.render import Renderer

# Findings confirmed in one run, and what each may cost.
MAX_FINDINGS = 6
VARIATIONS = 5
_UNCONFIRMED = "This may be exploitable as reflected XSS — a human must confirm."


def payloads(token: int) -> list[tuple[str, str]]:
    """(the value, the context it is made for), in the order they are tried."""
    run = f"window.__rsx={token}"
    return [
        # Where < and > survive: ends whatever element or attribute the value
        # is in, and adds an element whose failed load runs the script.
        (f"'\"></title></textarea></script><img src=x onerror={run}>", "markup"),
        # Inside a script's string, where a quote survives.
        (f"';{run};//", "a script's single-quoted string"),
        (f'";{run};//', "a script's double-quoted string"),
        # Inside an attribute, where a quote survives and brackets do not.
        (f'" autofocus onfocus={run} x="', "a double-quoted attribute"),
        (f"' autofocus onfocus={run} x='", "a single-quoted attribute"),
    ][:VARIATIONS]


def request_bound() -> int:
    """The most a run's confirmations send, for the plan's estimate."""
    from app.scanning.render import MAX_CONFIRM_REQUESTS

    return MAX_FINDINGS * VARIATIONS * MAX_CONFIRM_REQUESTS


@dataclass
class Confirmation:
    ran: bool = False
    value: str = ""  # the value that ran
    context: str = ""
    tried: int = 0  # loads the browser made
    # The page with the script having run, where the project keeps screenshots.
    shot: tuple[bytes, str] | None = None


def confirm(renderer: Renderer, page_url: str, param: str) -> Confirmation:
    """Load ``page_url`` with each value in ``param`` until a script runs."""
    from app.scanning import checks

    token = 100_000 + secrets.randbelow(900_000)
    out = Confirmation()
    for value, context in payloads(token):
        if not renderer.alive:
            break
        ran = renderer.confirm(checks._with_query(page_url, {param: value}), token)
        if ran is None:
            continue
        out.tried += 1
        if ran:
            out.ran, out.value, out.context = True, value, context
            out.shot = getattr(renderer, "last_shot", None)
            break
    return out


# The vector of a script that ran in a visitor's browser, the same the DOM
# check files (dom_xss.py): 8.2, High.
CONFIRMED_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N"


def apply(finding: RawFinding, result: Confirmation) -> None:
    """Write what the browser showed into the reflection check's finding."""
    if result.ran:
        finding.screenshot = result.shot
        finding.title = f"Reflected XSS in parameter '{finding.param}' (confirmed in a browser)"
        finding.description = finding.description.replace(
            _UNCONFIRMED,
            "A browser that loaded the page with a script in the parameter ran it: this is "
            "reflected XSS.",
        )
        finding.confidence = Confidence.HIGH
        # A script that ran is rated as the page's own script writing a
        # parameter into the page is (dom_xss.py): the same thing happens in
        # the visitor's browser whichever side wrote the markup. One weakness,
        # one severity — and a Quick scan, which keeps High and Critical
        # findings only, keeps a script injection a browser confirmed.
        finding.severity = Severity.HIGH
        finding.cvss_vector = CONFIRMED_VECTOR
        finding.evidence += (
            f"\nConfirmed in a browser: with {finding.param}={result.value!r} (made for "
            f"{result.context}) the page ran the script, which set one variable and did "
            "nothing else."
        )
    elif result.tried:
        finding.evidence += (
            f"\nNot confirmed in a browser: {result.tried} variation(s) of a script were "
            "loaded and none ran. A content security policy, or a context that only runs on "
            "a click, may be what stops them — that is not the same as safe."
        )
