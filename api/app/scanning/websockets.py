"""WebSockets (OWASP WSTG v4.2, WSTG-CLNT-10, "Testing WebSockets").

What the guide asks of a black-box test, in its own words: "Identify that
the application is using WebSockets. Inspect the client-side source code for
the ``ws://`` or ``wss://`` URI scheme"; "Origin. Using a WebSocket client
[…] attempt to connect to the remote WebSocket server. If a connection is
established the server may not be checking the origin header of the
WebSocket handshake"; and "Confidentiality and Integrity. Check that the
WebSocket connection is using SSL to transport sensitive information
``wss://``".

Three things are done here, and no more:

  - **The addresses are read** (:func:`named`) from text the run already
    holds: a page's inline scripts and the target's own script files. An
    address written whole (``wss://host/path``) is taken as written; one a
    script builds from the page's own address (``new WebSocket("/ws")``,
    ``… + location.host + "/ws"``) is the target's own. Nothing else is
    guessed: no list of usual paths is asked.
  - **A cleartext address** (``ws://``) named by a page served over HTTPS is
    reported from the text alone (:func:`cleartext`), as a lead.
  - **The origin** (:func:`check_origin`): the opening handshake, which is
    one HTTP GET with ``Upgrade: websocket``, is sent through the scan's own
    client — so scope, rate and the request log apply as to any request —
    once as the site's own page and once with the origin of a site that
    does not exist. A server that answers both with ``101 Switching
    Protocols`` and the accept key of the handshake did not check the
    origin. Where the scan is signed in, the handshake is sent once more
    without the session: a socket that needs the session and takes it from
    any origin is what a page of another site can open as its visitor.

No frame is ever sent or read: the connection is dropped as soon as the
handshake is answered. What the guide's other points ask (authentication,
authorization and input handling *inside* the socket's own messages) needs a
conversation in the application's own protocol and is a person's to test.
"""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from app.enums import Confidence, Severity
from app.scanning import exchanges, web_messaging
from app.scanning.normalize import RawFinding
from app.scanning.transport import (
    EgressDenied,
    NonDestructiveViolation,
    RequestFailed,
    ScopedHttpClient,
    ScopedResponse,
)

# Endpoints one run opens a handshake with, and the handshakes each takes:
# as the site's own page, as another site, and without the session.
MAX_ENDPOINTS = 3
REQUESTS_PER_ENDPOINT = 3
REQUEST_BOUND = MAX_ENDPOINTS * REQUESTS_PER_ENDPOINT
MAX_NAMED = 40
MAX_LISTED = 5

# RFC 6455, section 1.3: what a server appends to the key before hashing.
_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
# An origin nobody has: the name is reserved (RFC 2606).
FOREIGN_ORIGIN = "https://riftscope-origin-check.example"

_ADDRESS = re.compile(
    r"(?<![\w.+-])(wss?)://((?:[A-Za-z0-9-]{1,63}\.)*[A-Za-z0-9-]{1,63}|\[[0-9A-Fa-f:]{2,45}\])"
    r"(:\d{1,5})?(/[A-Za-z0-9_\-.~%/]{0,300})?"
)
_NEW = re.compile(r"\bnew\s+WebSocket\s*\(")
_PATH_LITERAL = re.compile(
    r"""(?:["'`]|\})((?:/[A-Za-z0-9_\-.~%]{1,80}){1,8}/?)(?:\?[^"'`]*)?["'`]"""
)
_ONLY_A_PATH = re.compile(r"""^(["'`])/[^"'`]*\1$""")
_PROTOCOL = re.compile(r"""^(["'`])([\w.+-]{1,60})\1$""")
# Names that are the reader's own machine: a development server's reload
# socket is named this way, and nobody else's traffic goes to it.
_LOCAL = re.compile(
    r"^(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[::1?\]|.*\.(?:local|localhost))$",
    re.I,
)

_LOW_CLEARTEXT = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"
_HIJACK = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N"
_LOW_ORIGIN = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"


@dataclass(frozen=True)
class Named:
    """One WebSocket address a script names: as a browser would open it
    (``ws://`` or ``wss://``), where it was read, whether the script built
    it from the page's own address, and the subprotocol it asks for."""

    url: str
    where: str
    own: bool = False
    protocol: str = ""

    @property
    def cleartext(self) -> bool:
        return self.url.startswith("ws://")

    @property
    def host(self) -> str:
        try:
            return (urlsplit(self.url).hostname or "").lower()
        except ValueError:
            return ""


def _of_page(page_url: str, path: str) -> str:
    page = urlsplit(page_url)
    scheme = "wss" if page.scheme.lower() == "https" else "ws"
    return f"{scheme}://{page.netloc}{path}"


def named(text: str, page_url: str, where: str) -> list[Named]:
    """The WebSocket addresses ``text`` names, each once: those written
    whole, and those a ``new WebSocket(…)`` builds from the page's own
    address — a path alone, or a path beside ``location``."""
    text = text[: web_messaging.MAX_TEXT]
    out: dict[str, Named] = {}
    for found in _ADDRESS.finditer(text):
        scheme, host, port, path = found.groups()
        url = f"{scheme.lower()}://{host.lower()}{port or ''}{path or '/'}"
        out.setdefault(url, Named(url, where))
        if len(out) >= MAX_NAMED:
            return list(out.values())
    for found in _NEW.finditer(text):
        called = web_messaging._arguments(text, found.end())
        if called is None or not called[0]:
            continue
        args = called[0]
        first = args[0]
        if _ADDRESS.search(first):
            continue  # written whole: taken above
        literal = _PATH_LITERAL.search(first)
        if literal is None or not (_ONLY_A_PATH.match(first) or "location" in first):
            continue
        protocol = _PROTOCOL.match(args[1]) if len(args) > 1 else None
        url = _of_page(page_url, literal.group(1))
        out.setdefault(url, Named(url, where, True, protocol.group(2) if protocol else ""))
        if len(out) >= MAX_NAMED:
            break
    return list(out.values())


def cleartext(page_url: str, found: list[Named], ctx: Any) -> Iterator[RawFinding]:
    """A lead for the cleartext addresses a page served over HTTPS names,
    each once a run, filed under where it is named. Left alone: an address
    on a developer's own machine or a reserved name, and one the same text
    also names with ``wss://`` (the script picks the scheme by the page's
    own)."""
    if urlsplit(page_url).scheme.lower() != "https":
        return  # the site itself is cleartext: the transport check says so
    secure = {n.url.split("://", 1)[1] for n in found if not n.cleartext}
    new: dict[str, list[Named]] = {}
    for n in found:
        if not n.cleartext or n.own or _LOCAL.match(n.host):
            continue
        if n.url.split("://", 1)[1] in secure or f"ws-cleartext:{n.url}" in ctx.once:
            continue
        ctx.once.add(f"ws-cleartext:{n.url}")
        new.setdefault(n.where, []).append(n)
    for where, held in new.items():
        yield RawFinding(
            title=f"Script names a cleartext WebSocket address (ws://): {where}",
            description=(
                f"A page served over HTTPS loads script that names {len(held)} WebSocket "
                "address(es) with the ws:// scheme: a socket with no encryption. Whatever is "
                "sent through it (messages, and the cookies and tokens of its handshake) can "
                "be read and changed by anyone on the network path. A browser refuses to open "
                "ws:// from an HTTPS page, so the page itself may never use it; a mobile app, "
                "a script or an older client of the same service would. This is a lead, read "
                "from the script's text: nothing was sent to the address, and whether a "
                "server still answers there in cleartext is for a person to confirm."
            ),
            severity=Severity.LOW,
            confidence=Confidence.MEDIUM,
            cwe="CWE-319",
            owasp_category="A02:2021",
            cvss_vector=_LOW_CLEARTEXT,
            endpoint=where,
            param="websocket-cleartext",
            evidence="\n".join(n.url for n in held[:MAX_LISTED])
            + (f"\n… and {len(held) - MAX_LISTED} more" if len(held) > MAX_LISTED else ""),
            remediation=(
                "Serve the socket over TLS only and name it with wss:// everywhere. Close the "
                "cleartext listener, or redirect it, and remove the ws:// address from the "
                "scripts."
            ),
            check="client_scripts.websocket_cleartext_address",
        )


# ── the handshake ────────────────────────────────────────────────────────────


def _accept(key: str) -> str:
    return base64.b64encode(hashlib.sha1((key + _GUID).encode()).digest()).decode()  # noqa: S324


def _shake(
    client: ScopedHttpClient, one: Named, origin: str, *, anonymous: bool = False
) -> tuple[bool, ScopedResponse | None]:
    """One opening handshake at ``one``, as ``origin``: (whether the server
    switched protocols with the key's own accept value, its answer). The
    answer is None where the request was refused or went unanswered."""
    key = base64.b64encode(secrets.token_bytes(16)).decode()
    headers = {
        "Connection": "Upgrade",
        "Upgrade": "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": key,
        "Origin": origin,
    }
    if one.protocol:
        headers["Sec-WebSocket-Protocol"] = one.protocol
    url = ("https://" if one.url.startswith("wss://") else "http://") + one.url.split("://", 1)[1]
    try:
        resp = client.request("GET", url, headers, anonymous=anonymous)
    except (EgressDenied, RequestFailed, NonDestructiveViolation):
        return False, None
    taken = resp.status == 101 and resp.headers.get("sec-websocket-accept", "") == _accept(key)
    return taken, resp


def _rides_a_cookie(client: ScopedHttpClient, url: str) -> bool:
    """Whether the scan's session reaches ``url`` as a cookie: what a
    browser sends by itself, from whatever page opened the socket."""
    auth = getattr(client, "auth", None)
    if auth is None:
        return False
    try:
        _url, sent = auth.decorate(url, {})
    except Exception:  # noqa: BLE001 — a session that cannot say is not a cookie
        return False
    return any(name.lower() == "cookie" for name in sent)


def _read_by_run(base_url: str, ctx: Any) -> list[Named]:
    """The addresses named by what this run already read: the inline scripts
    of its pages and the target's own script files."""
    out: dict[str, Named] = {}
    for url, page in list(getattr(ctx, "pages", {}).items()):
        if page is None or "<script" not in (page.text or "").lower():
            continue
        where = urlsplit(url).path or "/"
        for script in web_messaging.inline_scripts(page.text or ""):
            for n in named(script, url, where):
                out.setdefault(n.url, n)
    for url, script in list(getattr(ctx, "scripts", {}).items()):
        if script is None:
            continue
        for n in named(script.text or "", base_url, urlsplit(url).path or "/"):
            out.setdefault(n.url, n)
    return list(out.values())


def check_origin(client: ScopedHttpClient, base_url: str, ctx: Any) -> Iterator[RawFinding]:
    """Whether the WebSocket endpoints this run's pages and scripts name
    check the origin of a handshake. Only an endpoint on the target's own
    host is asked, :data:`MAX_ENDPOINTS` at most."""
    base = urlsplit(base_url)
    own_host = (base.hostname or "").lower()
    own_origin = f"{base.scheme}://{base.netloc}"
    asked = 0
    for one in _read_by_run(base_url, ctx):
        if one.host != own_host or f"ws-origin:{one.url}" in ctx.once:
            continue
        if asked >= MAX_ENDPOINTS:
            ctx.gaps.append(
                f"more than {MAX_ENDPOINTS} WebSocket addresses are named by the site's "
                "scripts: the origin check of the rest was not asked about"
            )
            break
        asked += 1
        ctx.once.add(f"ws-origin:{one.url}")
        path = urlsplit(one.url).path or "/"
        as_own, first = _shake(client, one, own_origin)
        if not as_own:
            if first is not None and first.status in (400, 401, 403, 426):
                ctx.gaps.append(
                    f"the WebSocket address {path} (named in {one.where}) did not take a "
                    f"handshake sent as the site's own page (HTTP {first.status}): whether it "
                    "checks the origin was not tested"
                )
            continue
        as_other, second = _shake(client, one, FOREIGN_ORIGIN)
        if not as_other or second is None:
            continue
        needs_session: bool | None = None
        third: ScopedResponse | None = None
        if getattr(client, "auth", None) is not None:
            without, third = _shake(client, one, own_origin, anonymous=True)
            needs_session = None if third is None else not without
        yield _origin_finding(
            one, path, second, third, needs_session, _rides_a_cookie(client, second.url)
        )


def _origin_finding(
    one: Named,
    path: str,
    other: ScopedResponse,
    without: ScopedResponse | None,
    needs_session: bool | None,
    cookie: bool,
) -> RawFinding:
    hijack = bool(needs_session) and cookie
    if hijack:
        consequence = (
            "The same handshake without the scan's session was refused "
            f"(HTTP {without.status if without is not None else '?'}), and the session is "
            "carried by a cookie, which a browser sends with a handshake whatever page "
            "started it. A page of another site that a signed-in user visits can therefore "
            "open this socket as that user, and read and send what the user could "
            "(cross-site WebSocket hijacking). This is a lead in one respect: a session "
            "cookie marked SameSite=Lax or Strict is not sent from another site, and the "
            "scan did not open the socket from one. A person should confirm with a page of "
            "another origin."
        )
    elif needs_session:
        consequence = (
            "The same handshake without the scan's session was refused "
            f"(HTTP {without.status if without is not None else '?'}), so the socket is for "
            "signed-in users; the scan's session is not carried by a cookie, and a page of "
            "another site cannot add a header to a handshake. As tested this is a lead: it "
            "matters where a browser's own session (a cookie) is also taken."
        )
    elif needs_session is False:
        consequence = (
            "The handshake is also taken without any session, so what the socket serves is "
            "open to whoever connects, from any site. This is a lead: whether that is meant "
            "is for a person to say, by what the socket sends."
        )
    else:
        consequence = (
            "The scan carried no session, so whether a signed-in user's socket can be opened "
            "from another site was not tested. This is a lead: it matters where the socket "
            "identifies its user by a cookie."
        )
    finding = RawFinding(
        title=f"WebSocket handshake is taken from any origin: {path}",
        description=(
            f"The WebSocket endpoint {path} (named in {one.where}) answered an opening "
            f"handshake that carried the origin of another site ({FOREIGN_ORIGIN}) exactly as "
            "it answers the site's own page: 101 Switching Protocols with the accept key of "
            "the handshake. The server does not check the Origin header. " + consequence
        ),
        severity=Severity.HIGH if hijack else Severity.LOW,
        confidence=Confidence.MEDIUM,
        cwe="CWE-1385",
        owasp_category="A01:2021",
        cvss_vector=_HIJACK if hijack else _LOW_ORIGIN,
        endpoint=path,
        param="websocket-origin",
        evidence=(
            f"GET {path} with Upgrade: websocket and Origin: {FOREIGN_ORIGIN} -> HTTP "
            f"{other.status}, Sec-WebSocket-Accept matches the key sent"
            + (
                f"\nthe same handshake without the session -> HTTP {without.status}"
                if without is not None
                else ""
            )
            + "\nNo frame was sent or read: the connection was dropped after the handshake."
        ),
        remediation=(
            "Check the Origin header of every opening handshake against the exact origins "
            "the application is served from, and refuse any other with 403 before switching "
            "protocols. Do not identify the user of a socket by a cookie alone: ask for a "
            "token the page sends in its first message, or mark the session cookie "
            "SameSite=Lax or Strict."
        ),
        check="api_exposure.websocket_origin_not_checked",
    )
    finding.proof = exchanges.proof(other, "the handshake sent with another site's origin")
    return finding
