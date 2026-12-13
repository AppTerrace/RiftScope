"""WebSockets (app/scanning/websockets.py, WSTG-CLNT-10): the addresses a
page's scripts name are read; a cleartext one named by an HTTPS page is
reported; and the opening handshake of the target's own sockets is sent with
another site's origin. Each is found in a lab target and left alone at its
hardened twin. The lab targets are a handler in this process and a socket on
127.0.0.1 that the test itself opens: nothing else is connected to, and no
frame is ever sent."""

from __future__ import annotations

import base64
import hashlib
import socket
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import pytest

from app.enums import Confidence, Severity, TargetAuthKind, TestClass
from app.scanning import check_registry, checks, planner, websockets, wordlists
from app.scanning.auth import AuthSession, AuthSpec
from app.scanning.checks import CheckContext, run_check
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import ScopedHttpClient

from .test_scan_checks import NOW
from .test_storage_names import BASE, HOST
from .test_storage_names import _run as _read_scripts

CLEARTEXT = "client_scripts.websocket_cleartext_address"
ORIGIN = "api_exposure.websocket_origin_not_checked"
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

PAGE = """<!doctype html><html><head><script src="/static/live.js"></script></head>
<body><div id="feed"></div></body></html>"""
WEAK_SCRIPT = """
const prices = new WebSocket("ws://prices.example.test/feed");
const chat = new WebSocket("wss://" + location.host + "/ws/chat", "v1.chat");
const reload = new WebSocket("ws://localhost:35729/livereload");
"""
HARD_SCRIPT = """
const prices = new WebSocket("wss://prices.example.test/feed");
const chat = new WebSocket("wss://" + location.host + "/ws/chat", "v1.chat");
"""


def _accept(key: str) -> str:
    return base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()  # noqa: S324


# ── the addresses, and a cleartext one ───────────────────────────────────────


def test_the_addresses_a_script_names_are_read() -> None:
    script = """
    const a = new WebSocket("ws://chat.shop.test/live");
    const b = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://")
        + location.host + "/ws/orders", "v1.orders");
    const c = new WebSocket(`${proto}//${location.host}/ws/tpl`);
    const d = new WebSocket("/relative/socket");
    const e = new WebSocket(cfg.url + "/x");
    """
    found = {n.url: n for n in websockets.named(script, "https://shop.test/app", "/app.js")}
    assert set(found) == {
        "ws://chat.shop.test/live",
        "wss://shop.test/ws/orders",
        "wss://shop.test/ws/tpl",
        "wss://shop.test/relative/socket",
    }
    # What a script builds from the page's own address is the target's own,
    # and carries the subprotocol the script asks for.
    assert found["wss://shop.test/ws/orders"].own
    assert found["wss://shop.test/ws/orders"].protocol == "v1.orders"
    assert not found["ws://chat.shop.test/live"].own
    # An address built from something the text does not hold is not guessed.
    assert not any(url.endswith("/x") for url in found)


def test_a_cleartext_address_in_an_https_page_is_found_and_its_twin_is_silent() -> None:
    weak = {
        f"{BASE}/": ("text/html", PAGE),
        f"{BASE}/static/live.js": ("text/javascript", WEAK_SCRIPT),
    }
    found, asked, _looked_up = _read_scripts(weak)
    (f,) = [f for f in found if f.check == CLEARTEXT]
    assert f.endpoint == "/static/live.js" and f.param == "websocket-cleartext"
    # The one address that is somebody's server: not the developer's own
    # machine, and not the socket the script opens at the page's own origin.
    assert f.evidence == "ws://prices.example.test/feed"
    assert (f.severity, f.confidence, f.cwe) == (Severity.LOW, Confidence.MEDIUM, "CWE-319")
    assert "lead" in f.description.lower() and checks._in_band(f.severity, f.cvss_vector)
    entry = check_registry.get(CLEARTEXT)
    assert entry is not None and f.cvss_vector in entry.cvss and entry.wstg == ("WSTG-CLNT-10",)
    # Read from the text: nothing was sent to the address named.
    assert all(HOST in url for _method, url in asked)

    hard = {**weak, f"{BASE}/static/live.js": ("text/javascript", HARD_SCRIPT)}
    found, _asked, _looked_up = _read_scripts(hard)
    assert [f for f in found if f.check == CLEARTEXT] == []


def test_a_cleartext_site_and_a_script_that_names_both_schemes_are_left_alone() -> None:
    ctx = CheckContext()
    named = websockets.named('x = ["ws://a.shop.test/s", "wss://a.shop.test/s"]', BASE, "/a.js")
    assert list(websockets.cleartext(f"{BASE}/", named, ctx)) == []
    only = websockets.named('x = "ws://a.shop.test/s"', BASE, "/a.js")
    # The site itself is cleartext: the transport check says so, once.
    assert list(websockets.cleartext("http://shop.test/", only, ctx)) == []
    assert len(list(websockets.cleartext(f"{BASE}/", only, ctx))) == 1
    assert list(websockets.cleartext(f"{BASE}/", only, ctx)) == []  # once a run


# ── the handshake, against a handler in this process ─────────────────────────


class Socket:
    """A lab target that serves a page naming its socket, and answers the
    socket's opening handshake as it is set to."""

    def __init__(self, *, checks_origin: bool, needs_session: bool = False) -> None:
        self.checks_origin = checks_origin
        self.needs_session = needs_session
        self.handshakes: list[dict[str, str]] = []
        self.asked: list[tuple[str, str]] = []

    def __call__(self, method, url, timeout, headers=None, body=None):
        headers = {k.lower(): v for k, v in (headers or {}).items()}
        self.asked.append((method, url))
        if url == f"{BASE}/":
            return 200, {"Content-Type": "text/html"}, PAGE
        if url == f"{BASE}/static/live.js":
            return 200, {"Content-Type": "text/javascript"}, HARD_SCRIPT
        if url == f"{BASE}/ws/chat" and headers.get("upgrade", "").lower() == "websocket":
            self.handshakes.append(headers)
            signed_in = "session=s3ss" in headers.get("cookie", "") or (
                headers.get("authorization") == "Bearer t0k3n"
            )
            if self.needs_session and not signed_in:
                return 401, {}, ""
            if self.checks_origin and headers.get("origin") != BASE:
                return 403, {}, ""
            return (
                101,
                {
                    "Upgrade": "websocket",
                    "Connection": "Upgrade",
                    "Sec-WebSocket-Accept": _accept(headers["sec-websocket-key"]),
                },
                "",
            )
        return 404, {"Content-Type": "text/html"}, "<h1>Not found</h1>"


def _client(target: Socket, auth: AuthSpec | None = None) -> ScopedHttpClient:
    return ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({HOST}),
            window_start=NOW - timedelta(hours=1),
            window_end=NOW + timedelta(hours=1),
        ),
        rate_limiter=RateLimiter(1000, sleep=lambda s: None),
        resolver=lambda h: ["93.184.216.34"],
        sender=target,
        now=lambda: NOW,
        auth=AuthSession(auth, BASE) if auth is not None else None,
    )


def _scan(target: Socket, auth: AuthSpec | None = None):
    """The scripts are read first, as a run reads them, then the API check."""
    client = _client(target, auth)
    ctx = CheckContext()
    run_check(TestClass.CLIENT_SCRIPTS, client, f"{BASE}/", ctx)
    before = client.request_count
    found = run_check(TestClass.API_EXPOSURE, client, f"{BASE}/", ctx)
    return [f for f in found if f.check == ORIGIN], client, ctx, before


COOKIE = AuthSpec(kind=TargetAuthKind.COOKIE, static_cookie="session=s3ss")
HEADER = AuthSpec(kind=TargetAuthKind.HEADER, static_headers={"Authorization": "Bearer t0k3n"})


def test_a_socket_that_takes_any_origin_is_found() -> None:
    target = Socket(checks_origin=False)
    (f,), client, ctx, _before = _scan(target)
    assert f.title == "WebSocket handshake is taken from any origin: /ws/chat"
    assert (f.severity, f.confidence, f.cwe) == (Severity.LOW, Confidence.MEDIUM, "CWE-1385")
    assert f.endpoint == "/ws/chat" and f.param == "websocket-origin"
    assert websockets.FOREIGN_ORIGIN in f.evidence and "No frame was sent" in f.evidence
    assert "lead" in f.description.lower() and checks._in_band(f.severity, f.cvss_vector)
    assert f.test_class == TestClass.API_EXPOSURE.value and f.proof
    # Two handshakes, both GET: as the site's own page, then as another site,
    # each asking for the subprotocol the script names.
    assert [h["origin"] for h in target.handshakes] == [BASE, websockets.FOREIGN_ORIGIN]
    assert {h.get("sec-websocket-protocol") for h in target.handshakes} == {"v1.chat"}
    assert {m for m, _u in target.asked} == {"GET"}
    # Only the target's own host was asked: the other host the script names
    # (prices.example.test) is not the target, and gets no handshake.
    assert all(f"//{HOST}/" in url for _m, url in target.asked)
    assert ctx.gaps == []


def test_the_hardened_twin_is_silent() -> None:
    target = Socket(checks_origin=True)
    found, _client_, ctx, _before = _scan(target)
    assert found == []
    assert [h["origin"] for h in target.handshakes] == [BASE, websockets.FOREIGN_ORIGIN]
    assert ctx.gaps == []


def test_a_session_socket_open_to_any_origin_is_a_hijack_where_a_cookie_signs_in() -> None:
    target = Socket(checks_origin=False, needs_session=True)
    (f,), _client_, _ctx, _before = _scan(target, COOKIE)
    assert f.severity == Severity.HIGH and "hijacking" in f.description
    assert checks._in_band(f.severity, f.cvss_vector)
    assert "without the session -> HTTP 401" in f.evidence
    # The third handshake carried no session.
    assert ["cookie" in h for h in target.handshakes] == [True, True, False]
    # A header is not something another site's page can send for the user.
    target = Socket(checks_origin=False, needs_session=True)
    (f,), _client_, _ctx, _before = _scan(target, HEADER)
    assert f.severity == Severity.LOW and "hijacking" not in f.description
    # The same socket, checking the origin: nothing, signed in or not.
    for auth in (COOKIE, HEADER):
        found, _c, _x, _b = _scan(Socket(checks_origin=True, needs_session=True), auth)
        assert found == []


def test_a_socket_that_refuses_the_scan_is_said_not_tested() -> None:
    target = Socket(checks_origin=False, needs_session=True)
    found, _client_, ctx, _before = _scan(target)  # no session to offer
    assert found == []
    assert len(target.handshakes) == 1  # refused as the site's own page: no more is sent
    (gap,) = ctx.gaps
    assert "/ws/chat" in gap and "HTTP 401" in gap and "not tested" in gap


def test_the_requests_stay_within_what_the_plan_counts() -> None:
    target = Socket(checks_origin=False, needs_session=True)
    _found, client, _ctx, before = _scan(target, COOKIE)
    sent = len(target.handshakes)
    assert sent == websockets.REQUESTS_PER_ENDPOINT <= websockets.REQUEST_BOUND
    # The plan's count for the stage holds the handshakes.
    with_it = planner.estimate_requests([TestClass.API_EXPOSURE], wordlists.DEFAULTS, urls=1)
    assert with_it >= client.request_count - before
    # More sockets than the bound: the rest are named as not asked about.
    many = "".join(f'new WebSocket("/ws/s{n}");' for n in range(websockets.MAX_ENDPOINTS + 2))
    ctx = CheckContext()
    ctx.scripts[f"{BASE}/static/many.js"] = _Text(many)
    asked: list[str] = []

    def sender(method, url, timeout, headers=None, body=None):
        asked.append(url)
        return 404, {}, ""

    found = list(websockets.check_origin(_client(sender), f"{BASE}/", ctx))  # type: ignore[arg-type]
    assert found == [] and len(asked) == websockets.MAX_ENDPOINTS
    assert any("was not asked about" in gap for gap in ctx.gaps)


class _Text:
    def __init__(self, text: str) -> None:
        self.text = text


# ── the handshake, through the scan's real client, at a socket on loopback ───


@contextmanager
def _listening(*, checks_origin: bool) -> Iterator[tuple[int, list[bytes]]]:
    """A server on 127.0.0.1 that answers the opening handshake and then
    waits for whatever the client sends next: ``after`` holds what came (an
    empty value is the connection closed with nothing sent)."""
    after: list[bytes] = []
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(8)
    port = server.getsockname()[1]

    def one(conn: socket.socket) -> None:
        conn.settimeout(3)
        data = b""
        try:
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            head = data.decode("latin-1").split("\r\n")
            headers = {
                k.strip().lower(): v.strip() for k, _, v in (ln.partition(":") for ln in head[1:])
            }
            page = (
                "<script>new WebSocket('ws://' + location.host + '/live')</script>"
                if head[0].startswith("GET / ")
                else ""
            )
            if headers.get("upgrade", "").lower() != "websocket":
                status = "200 OK" if page else "404 Not Found"
                conn.sendall(
                    f"HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {len(page)}"
                    f"\r\nConnection: close\r\n\r\n{page}".encode()
                )
                return
            if checks_origin and headers.get("origin") != f"http://127.0.0.1:{port}":
                conn.sendall(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                return
            conn.sendall(
                (
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                    "Connection: Upgrade\r\nSec-WebSocket-Accept: "
                    f"{_accept(headers['sec-websocket-key'])}\r\n\r\n"
                ).encode()
                + b"\x81\x05hello"  # a server that greets at once
            )
            try:
                after.append(conn.recv(100))
            except OSError:
                after.append(b"<nothing in 3 s>")
        finally:
            conn.close()

    def serve() -> None:
        while True:
            try:
                conn, _addr = server.accept()
            except OSError:
                return
            threading.Thread(target=one, args=(conn,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    try:
        yield port, after
    finally:
        server.close()


def _real_client() -> ScopedHttpClient:
    now = datetime.now(UTC)
    return ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"127.0.0.1"}),
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
            allow_private_ips=True,
        ),
        rate_limiter=RateLimiter(1000.0),
        timeout=5.0,
    )


@pytest.mark.parametrize("checks_origin", [False, True])
def test_the_real_client_shakes_hands_with_a_socket_on_loopback(checks_origin: bool) -> None:
    with _listening(checks_origin=checks_origin) as (port, after):
        base = f"http://127.0.0.1:{port}/"
        client = _real_client()
        ctx = CheckContext()
        ctx.pages[base] = client.get(base)
        found = list(websockets.check_origin(client, base, ctx))
        # The client is still usable for the requests that follow.
        assert client.get(base).status == 200
        handshakes = [r for r in client.records if r.url.endswith("/live")]
    if checks_origin:
        assert found == [] and [r.status for r in handshakes] == [101, 403]
    else:
        (f,) = found
        assert f.endpoint == "/live" and f.cwe == "CWE-1385"
        assert [r.status for r in handshakes] == [101, 101]
    assert {r.method for r in handshakes} == {"GET"}
    # After each handshake the server saw the connection closed, and no frame.
    assert after and set(after) == {b""}
