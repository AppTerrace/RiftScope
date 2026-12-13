"""A page that forbids no framing: is it drawn in a frame of another site?

The security-headers check reads a page's answer and says that neither
``X-Frame-Options`` nor a ``frame-ancestors`` is there. That is a header that
is missing. Whether the page *can be framed* is something a browser does —
and where a scan renders pages it has one (app/scanning/render.py). This
asks it: the page is loaded inside a frame of a page of another origin, and
the browser says whether it drew.

The page around the frame is text the browser's driver writes into an empty
tab (render_page.cjs, ``framed``). Nothing is fetched for it and nothing is
sent anywhere for it; its origin is no site's, so to the framed page it is
another site, as an attacker's page would be. Only the framed document
itself is fetched, through the scan's client: one GET a page, a few pages a
run. A page that does forbid framing is refused by Chromium itself.

What a finding says, and does not:

  - the browser drew the page in a frame of another origin: seen, so the
    finding is sure of that;
  - whether a visitor's session rides along depends on the session cookie.
    One a browser does not send into a cross-site frame (``SameSite=Lax`` or
    ``Strict``, which is also what a browser assumes for a cookie that says
    nothing) leaves the framed page signed out. The finding says which it is
    as far as the scan knows, and is rated higher only where the framed page
    holds controls and the session is sent.

Not asked: a page whose answer does forbid framing (the browser would refuse
it, and nothing would be learned), and a scan without a browser — the
headers check's finding stands there by itself.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from app.enums import Confidence, Severity, TestClass
from app.scanning import markup
from app.scanning.normalize import RawFinding

if TYPE_CHECKING:
    from app.scanning.render import Renderer

# Pages loaded in a frame in one run. Each is one load: its document only.
MAX_PAGES = 3

_MEDIUM = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"
_LOW = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"


def request_bound() -> int:
    """The most the loads of a run send, for the plan's estimate."""
    from app.scanning.render import MAX_CONFIRM_REQUESTS

    return MAX_PAGES * MAX_CONFIRM_REQUESTS


def same_place(on_file: RawFinding, seen: RawFinding) -> bool:
    """Whether ``on_file`` is the headers check's finding of the header that
    is missing on the page the browser was asked about."""
    return (
        on_file.test_class == seen.test_class
        and on_file.endpoint == seen.endpoint
        and on_file.param == seen.param
    )


def apply(on_file: RawFinding, seen: RawFinding) -> None:
    """Write what the browser showed into the headers check's finding of the
    missing header, as a reflection the browser ran is written into the
    reflection check's: one weakness is one finding. What the check read is
    kept under what the browser saw; the finding is rated no lower than it
    was, and stays filed under the rule's own CWE."""
    order = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    if order.index(seen.severity) > order.index(on_file.severity):
        on_file.severity, on_file.cvss_vector = seen.severity, seen.cvss_vector
    on_file.title = seen.title
    on_file.description = seen.description
    on_file.confidence = Confidence.HIGH
    on_file.evidence = f"{seen.evidence}\n{on_file.evidence}".strip()


def forbids_no_framing(resp: Any) -> bool:
    """Whether ``resp`` is a page that says nothing of who may frame it: an
    HTML document, served, with neither ``X-Frame-Options`` nor a
    ``frame-ancestors`` of any kind. (One that names everybody —
    ``frame-ancestors *`` — is the headers check's to report: ``*`` names
    every site and not the page of no site this test frames with, so the
    browser would refuse here what it draws for an attacker.)"""
    if resp is None or getattr(resp, "status", 0) != 200:
        return False
    headers = getattr(resp, "headers", {}) or {}
    if not markup.looks_like_html(headers.get("content-type", ""), getattr(resp, "text", "") or ""):
        return False
    if (headers.get("x-frame-options") or "").strip():
        return False
    return "frame-ancestors" not in (headers.get("content-security-policy") or "").lower()


def candidates(urls: Sequence[str], pages: Mapping[str, Any]) -> list[str]:
    """The pages of ``urls`` to ask the browser about: those the run has read
    and whose answer forbids no framing, one for each path, a few a run."""
    out: list[str] = []
    seen: set[str] = set()
    for url in urls:
        path = urlsplit(url).path or "/"
        if path in seen or not forbids_no_framing(pages.get(url)):
            continue
        seen.add(path)
        out.append(url)
        if len(out) >= MAX_PAGES:
            break
    return out


def _session_rides(session: Any) -> bool | None:
    """Whether the scan's session is one a browser sends into a frame of
    another site: a cookie marked ``SameSite=None``. None where the scan has
    no session, or none of its cookies says."""
    if session is None:
        return None
    said = [str(v).lower() for v in (getattr(session, "same_site", None) or {}).values()]
    if not said:
        return None
    return "none" in said


def check(
    browser: Renderer,
    urls: Sequence[str],
    pages: Mapping[str, Any],
    session: Any = None,
) -> Iterator[RawFinding]:
    """Ask the run's browser about the pages that forbid no framing.
    ``pages`` is the run's page cache; ``session`` the scan's own, for what
    its cookies say of cross-site requests."""
    rides = _session_rides(session)
    for url in candidates(urls, pages):
        if not browser.alive:
            return
        seen = browser.framed(url)
        if seen is None or not seen["drew"]:
            continue  # refused by the browser, or not loaded: nothing to say
        path = urlsplit(url).path or "/"
        acts = seen["controls"] > 0 and rides is True
        if rides is True:
            cookie = (
                " The scan's session cookie is marked SameSite=None, which a browser sends "
                "into a frame of another site: the framed page is the signed-in one."
            )
        elif rides is False:
            cookie = (
                " The scan's session cookie is not marked SameSite=None, so a current browser "
                "does not send it into a frame of another site: there the framed page is the "
                "one a visitor who is not signed in sees. An older browser, or a cookie set "
                "differently elsewhere in the application, changes that."
            )
        else:
            cookie = ""
        yield RawFinding(
            title="Page is drawn inside a frame of another site (seen in the scan's browser)",
            description=(
                f"{path} is served with neither X-Frame-Options nor a Content-Security-Policy "
                "frame-ancestors, and the scan's browser — Chromium, with its own rules in "
                "force — drew it inside a frame of a page of another origin. A page that can "
                "be framed can be laid, invisible, under something else a visitor is made to "
                "click: the click lands on the framed page's button (clickjacking)."
                + (
                    f" The framed page holds {seen['controls']} form control(s) to click on."
                    if seen["controls"]
                    else " The framed page holds no form control: there is little on it to "
                    "be made to click."
                )
                + cookie
            ),
            severity=Severity.MEDIUM if acts else Severity.LOW,
            confidence=Confidence.HIGH,
            cwe="CWE-1021",
            owasp_category="A05:2021",
            cvss_vector=_MEDIUM if acts else _LOW,
            endpoint=path,
            # Filed where the headers check files the missing header: one
            # weakness, and a retest that reads the header again speaks for both.
            param="x-frame-options",
            evidence=(
                f"GET {path} -> no X-Frame-Options, no frame-ancestors\n"
                f"Loaded in the scan's browser inside a frame of a page of origin "
                f"'{seen['parent'] or 'null'}' (written into an empty tab, fetched from "
                f"nowhere): the frame drew {seen['at'] or path}, {seen['controls']} form "
                "control(s) in it"
            ),
            test_class=TestClass.SECURITY_HEADERS.value,
            check="security_headers.framed_in_browser",
        )
