"""How a scan reaches its target: the edge of the scope (excluded paths, the
address policy, what the scope proxy relays on plain HTTP and what it leaves
open), the session an authenticated scan carries and what it reports about it,
what a hostile target can do to the client, and what the crawl follows."""

import contextlib
import gc
import http.server
import socket
import threading
import time
import warnings
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from app.scanning import egress_proxy
from app.scanning.policy import EgressContext, evaluate, ip_category
from app.scanning.proxy_thread import ProxyThread
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import (
    ScopedHttpClient,
    path_is_excluded,
)

NOW = datetime(2026, 11, 1, 12, 0, tzinfo=UTC)
PUBLIC = ["93.184.216.34"]
BASE = "https://app.example.test"


def _ctx(**kw) -> EgressContext:
    base = dict(
        allowed_hosts=frozenset({"app.example.test"}),
        window_start=NOW - timedelta(hours=1),
        window_end=NOW + timedelta(hours=1),
    )
    base.update(kw)
    return EgressContext(**base)


def _client(sender, **kw) -> ScopedHttpClient:
    kw.setdefault("resolver", lambda host: PUBLIC)
    kw.setdefault("now", lambda: NOW)
    return ScopedHttpClient(kw.pop("ctx", _ctx()), rate_limiter=RateLimiter(0), sender=sender, **kw)


def _live_ctx(port: int, **kw) -> EgressContext:
    now = datetime.now(UTC)
    return EgressContext(
        allowed_hosts=frozenset({"localhost"}),
        allowed_ports=frozenset({port, 80, 443}),
        window_start=now - timedelta(hours=1),
        window_end=now + timedelta(hours=1),
        allow_private_ips=True,
        **kw,
    )


# ── Excluded paths ───────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "path",
    [
        "/admin/x",
        "//admin/x",
        "///admin/x",
        "/Admin/x",
        "/ADMIN",
        "/x/..//admin/x",
        "/;x/admin/",
        "/admin;a=b/x",
        "/..;/admin/x",
        "/%2fadmin/x",
        "/%2Fadmin/x",
        "/\\admin/x",
        "/%5cadmin/x",
        "/./admin",
        "/adm%69n/",
        "/x/%2e%2e/admin",
        "/%41dmin/users",
    ],
)
def test_a_path_a_server_would_read_as_excluded_is_excluded(path: str) -> None:
    """Most servers merge slashes, many ignore case, some drop ``;parameters``
    or take a backslash for a slash: each of these reached ``/admin``."""
    assert path_is_excluded(BASE + path, ("/admin",)) == "/admin"


@pytest.mark.parametrize("path", ["/", "/public/admin", "/ad/min", "/a;dmin/x", "/x/admin"])
def test_a_path_elsewhere_is_not_excluded(path: str) -> None:
    assert path_is_excluded(BASE + path, ("/admin",)) is None


def test_an_excluded_prefix_is_matched_whatever_its_own_case() -> None:
    assert path_is_excluded(BASE + "/api/internal/x", ("/API/Internal",)) == "/API/Internal"


def test_the_client_refuses_and_the_crawl_skips_the_respelled_paths() -> None:
    sent: list[str] = []

    def sender(method, url, timeout, headers, body):
        sent.append(url)
        return 200, {}, "ok"

    client = _client(sender, excluded_paths=("/admin",))
    for path in ("//admin/delete?id=1", "/Admin/users", "/;x/admin/", "/%2fadmin/x"):
        assert client.would_skip(BASE + path) == "excluded path"
        with pytest.raises(Exception, match="excluded from scans"):
            client.get(BASE + path)
    assert sent == []


# ── Address policy ───────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "ip",
    ["168.63.129.16", "169.254.170.2", "169.254.170.23", "fd00:ec2::23", "::ffff:168.63.129.16"],
)
def test_platform_addresses_need_the_metadata_grant(ip: str) -> None:
    """Azure's platform address and the endpoints that hand a container its
    credentials answer for the cloud, not for the customer: allowing private
    addresses does not reach them."""
    assert ip_category(ip) == "metadata"
    private_only = _ctx(allow_private_ips=True)
    refused = evaluate(private_only, "app.example.test", [ip], NOW)
    assert not refused.allowed and "metadata" in refused.reasons[0]
    granted = _ctx(allow_private_ips=True, allow_metadata_ip=True)
    assert evaluate(granted, "app.example.test", [ip], NOW).allowed


def test_site_local_ipv6_is_not_public() -> None:
    assert ip_category("fec0::1") == "private"
    assert ip_category("feff::1") == "private"
    assert not evaluate(_ctx(), "app.example.test", ["fec0::1"], NOW).allowed
    assert evaluate(_ctx(allow_private_ips=True), "app.example.test", ["fec0::1"], NOW).allowed
    # A public address stays one.
    assert ip_category("2001:4860:4860::8888") is None


# ── The scope proxy on plain HTTP ────────────────────────────────────────────


class _Recorder(http.server.BaseHTTPRequestHandler):
    """Answers every request and remembers what it was asked."""

    protocol_version = "HTTP/1.1"
    seen: list[tuple[str, str, dict[str, str], bytes]] = []

    def log_message(self, *args):
        pass

    def _answer(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        type(self).seen.append(
            (self.command, self.path, {k.lower(): v for k, v in self.headers.items()}, body)
        )
        out = b"answered"
        self.send_response(200)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_HEAD = do_OPTIONS = do_POST = do_PUT = do_DELETE = do_PATCH = _answer


@pytest.fixture
def recorder():
    _Recorder.seen = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Recorder)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def _raw(proxy_port: int, data: bytes, wait: float = 3.0) -> bytes:
    """Send ``data`` to the proxy and read until it closes."""
    out = b""
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=wait) as s:
        s.sendall(data)
        with contextlib.suppress(TimeoutError, ConnectionError):
            while True:
                piece = s.recv(65536)
                if not piece:
                    break
                out += piece
    return out


def test_the_proxy_refuses_state_changing_methods_without_the_authorization(recorder) -> None:
    """An engine's POST, PUT or DELETE on plain HTTP was relayed, session
    cookie and all, on a scan that is allowed GET, HEAD and OPTIONS."""
    port = recorder
    with ProxyThread(_live_ctx(port)) as proxy:
        with httpx.Client(proxy=proxy.proxy_url, trust_env=False, timeout=5) as c:
            for method in ("POST", "PUT", "DELETE", "PATCH"):
                refused = c.request(
                    method,
                    f"http://localhost:{port}/api/users/1",
                    content=b"x" * 100_000,
                    headers={"Cookie": "sid=SESSION-0001"},
                )
                assert refused.status_code == 403, method
                assert "Method blocked" in refused.text
            for method in ("GET", "HEAD", "OPTIONS"):
                assert c.request(method, f"http://localhost:{port}/page").status_code == 200
            # Not a method a scan sends at all, with or without the authorization.
            assert c.request("TRACE", f"http://localhost:{port}/page").status_code == 403
        assert proxy.allowed == 3 and proxy.denied == 5
        assert proxy.denials[0].startswith(f"POST localhost:{port} — the method is not allowed")
    assert [m for m, *_ in _Recorder.seen] == ["GET", "HEAD", "OPTIONS"]


def test_the_proxy_relays_state_changing_methods_for_an_authorized_destructive_scan(
    recorder,
) -> None:
    port = recorder
    with ProxyThread(_live_ctx(port, allow_destructive=True)) as proxy:
        with httpx.Client(proxy=proxy.proxy_url, trust_env=False, timeout=5) as c:
            assert c.post(f"http://localhost:{port}/login", content=b"a=b").status_code == 200
            assert c.request("TRACE", f"http://localhost:{port}/x").status_code == 403
        assert proxy.allowed == 1 and proxy.denied == 1
    assert [(m, p, b) for m, p, _h, b in _Recorder.seen] == [("POST", "/login", b"a=b")]


def test_the_proxy_refuses_the_targets_excluded_paths(recorder) -> None:
    port = recorder
    with ProxyThread(_live_ctx(port), excluded_paths=("/admin",)) as proxy:
        with httpx.Client(proxy=proxy.proxy_url, trust_env=False, timeout=5) as c:
            for path in ("/admin/users", "//admin/users", "/Admin", "/x/..;/admin/"):
                # Sent as written: httpx would tidy the path before it left.
                line = f"GET http://localhost:{port}{path} HTTP/1.1\r\nHost: localhost\r\n\r\n"
                raw = _raw(proxy.port, line.encode())
                assert raw.startswith(b"HTTP/1.1 403 "), path
            assert c.get(f"http://localhost:{port}/shop").status_code == 200
        assert proxy.allowed == 1 and proxy.denied == 4
        assert "paths under /admin are excluded from scans" in proxy.denials[0]
    assert [p for _m, p, *_ in _Recorder.seen] == ["/shop"]


@pytest.mark.parametrize(
    "extra",
    [
        b"Host : other.vhost.test\r\n",
        b"Host\t: other.vhost.test\r\n",
        b"X-A: 1\r\n Host: other.vhost.test\r\n",
        b"X-A: 1\r\n\tfolded\r\n",
        b"no colon here\r\n",
        b": no name\r\n",
        b"Content-Length: 0\r\nContent-Length: 49\r\n",
        b"Content-Length : 49\r\n",
        b"Content-Length: 4\r\nTransfer-Encoding: chunked\r\n",
        b"Content-Length: +4\r\n",
    ],
)
def test_the_proxy_does_not_relay_a_header_two_servers_would_read_differently(
    recorder, extra: bytes
) -> None:
    """``Host :`` and a folded `` Host:`` passed the proxy's own Host; a second
    Content-Length left it to the target which body length to believe."""
    port = recorder
    with ProxyThread(_live_ctx(port, allow_destructive=True)) as proxy:
        answer = _raw(
            proxy.port,
            f"POST http://localhost:{port}/x HTTP/1.1\r\nHost: localhost:{port}\r\n".encode()
            + extra
            + b"\r\nGET /smuggled HTTP/1.1\r\nHost: other.vhost.test\r\n\r\n",
        )
        assert answer.startswith(b"HTTP/1.1 400 "), answer[:80]
        assert proxy.allowed == 0 and proxy.denied == 1
        assert "could not be relayed as sent" in proxy.denials[0]
    assert _Recorder.seen == []


def test_the_proxy_still_relays_an_ordinary_request_with_its_headers(recorder) -> None:
    port = recorder
    with ProxyThread(_live_ctx(port, allow_destructive=True)) as proxy:
        answer = _raw(
            proxy.port,
            f"POST http://localhost:{port}/x?a=1 HTTP/1.1\r\nHost: elsewhere.test\r\n"
            "X-Probe:  spaced value \r\nContent-Length: 5\r\nConnection: keep-alive\r\n"
            "\r\nhello".encode(),
        )
        assert answer.startswith(b"HTTP/1.1 200 ") and answer.endswith(b"answered")
    ((method, path, headers, body),) = _Recorder.seen
    assert (method, path, body) == ("POST", "/x?a=1", b"hello")
    assert headers["host"] == f"localhost:{port}"
    assert headers["x-probe"].strip() == "spaced value" and headers["connection"] == "close"


def test_an_overlong_line_is_answered_not_raised(recorder) -> None:
    """A header line (or a request line) past the stream's 64 KiB limit raised
    out of the handler, with the connection to the target left open."""
    port = recorder
    caught: list[dict] = []
    with ProxyThread(_live_ctx(port)) as proxy:
        _collect_unhandled(proxy, caught)
        head = f"GET http://localhost:{port}/x HTTP/1.1\r\n".encode()
        long_header = _raw(proxy.port, head + b"X-Long: " + b"a" * 70_000 + b"\r\n\r\n")
        assert long_header.startswith(b"HTTP/1.1 431 ")
        long_line = _raw(
            proxy.port, b"GET http://localhost:%d/" % port + b"a" * 70_000 + b" HTTP/1.1\r\n\r\n"
        )
        assert long_line.startswith(b"HTTP/1.1 431 ")
        many = _raw(proxy.port, head + b"X-A: 1\r\n" * 500 + b"\r\n")
        assert many.startswith(b"HTTP/1.1 431 ")
        # The proxy is still serving.
        ok = _raw(proxy.port, head + b"\r\n")
        assert ok.startswith(b"HTTP/1.1 200 ")
    assert caught == []
    assert [p for _m, p, *_ in _Recorder.seen] == ["/x"]


def _collect_unhandled(proxy, caught: list[dict]) -> None:
    """Collect what the proxy's event loop would otherwise only log: an
    exception nobody handled."""
    loop = proxy._server.get_loop()
    loop.call_soon_threadsafe(
        loop.set_exception_handler, lambda _loop, context: caught.append(context)
    )


class _Tarpit:
    """A target that accepts, reads, and never answers. Counts the connections
    it was given and the ones that were closed again."""

    def __init__(self) -> None:
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(128)
        self.port = self.sock.getsockname()[1]
        self.accepted = 0
        self.closed = 0
        self._lock = threading.Lock()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with self._lock:
                self.accepted += 1
            threading.Thread(target=self._hold, args=(conn,), daemon=True).start()

    def _hold(self, conn: socket.socket) -> None:
        with contextlib.suppress(OSError):
            while conn.recv(65536):
                pass
        conn.close()
        with self._lock:
            self.closed += 1

    def wait_closed(self, n: int, seconds: float = 5.0) -> int:
        until = time.monotonic() + seconds
        while self.closed < n and time.monotonic() < until:
            time.sleep(0.02)
        return self.closed

    def wait_accepted(self, n: int, seconds: float = 5.0) -> int:
        until = time.monotonic() + seconds
        while self.accepted < n and time.monotonic() < until:
            time.sleep(0.02)
        return self.accepted

    def close(self) -> None:
        self.sock.close()


@pytest.fixture
def tarpit():
    pit = _Tarpit()
    try:
        yield pit
    finally:
        pit.close()


def test_a_request_the_engine_gave_up_on_does_not_keep_its_upstream_socket(tarpit) -> None:
    """Each plain-HTTP request to a target that never answers left a socket to
    it open after the engine had hung up — one per request, for the life of
    the process."""
    with ProxyThread(_live_ctx(tarpit.port)) as proxy:
        for n in range(20):
            s = socket.create_connection(("127.0.0.1", proxy.port))
            s.sendall(f"GET http://localhost:{tarpit.port}/x{n} HTTP/1.1\r\n\r\n".encode())
            assert tarpit.wait_accepted(n + 1) == n + 1
            s.close()  # the engine's own timeout: it hangs up
        assert tarpit.wait_closed(20) == 20
        assert proxy._writers == set()


def test_a_silent_target_is_given_up_on_after_the_idle_time(tarpit, monkeypatch) -> None:
    monkeypatch.setattr(egress_proxy, "IDLE_TIMEOUT", 0.3)
    with ProxyThread(_live_ctx(tarpit.port)) as proxy:
        started = time.monotonic()
        answer = _raw(
            proxy.port, f"GET http://localhost:{tarpit.port}/x HTTP/1.1\r\n\r\n".encode(), wait=5
        )
        assert answer == b"" and time.monotonic() - started < 3  # closed, not held
        assert tarpit.wait_closed(1) == 1


def test_stopping_the_proxy_closes_what_it_still_holds(tarpit) -> None:
    """``stop()`` was scheduled and the loop ended in the same breath: it never
    ran (Python warned the coroutine was never awaited), and the connections
    outlived the run."""
    held: list[socket.socket] = []
    with warnings.catch_warnings(record=True) as warned:
        warnings.simplefilter("always")
        thread = ProxyThread(_live_ctx(tarpit.port))
        proxy = thread.__enter__()
        try:
            for n in range(5):
                s = socket.create_connection(("127.0.0.1", proxy.port))
                s.sendall(f"GET http://localhost:{tarpit.port}/x{n} HTTP/1.1\r\n\r\n".encode())
                held.append(s)
            # And a tunnel, which nothing but its two ends would ever close.
            tunnel = socket.create_connection(("127.0.0.1", proxy.port), timeout=5)
            tunnel.sendall(f"CONNECT localhost:{tarpit.port} HTTP/1.1\r\n\r\n".encode())
            assert tunnel.recv(200).startswith(b"HTTP/1.1 200")
            held.append(tunnel)
            assert tarpit.wait_accepted(6) == 6 and tarpit.closed == 0
        finally:
            thread.__exit__(None, None, None)
        gc.collect()
    assert not [w for w in warned if "never awaited" in str(w.message)]
    assert tarpit.wait_closed(6) == 6
    assert thread._loop is not None and thread._loop.is_closed()
    assert thread._thread is not None and not thread._thread.is_alive()
    # The engine's side was closed too: nothing is left to read.
    for s in held:
        s.settimeout(2)
        with contextlib.suppress(ConnectionError):
            assert s.recv(10) == b""
        s.close()
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", proxy.port), timeout=1)


def test_a_halt_closes_the_tunnels_that_are_open(tarpit, monkeypatch) -> None:
    """A tunnel is checked when it is opened; a halt after that used to leave
    it carrying whatever the engine went on sending."""
    monkeypatch.setattr(egress_proxy, "HALT_POLL", 0.05)
    halted = threading.Event()
    with ProxyThread(_live_ctx(tarpit.port), halt_check=halted.is_set) as proxy:
        tunnel = socket.create_connection(("127.0.0.1", proxy.port), timeout=5)
        tunnel.sendall(f"CONNECT localhost:{tarpit.port} HTTP/1.1\r\n\r\n".encode())
        assert tunnel.recv(200).startswith(b"HTTP/1.1 200")
        plain = socket.create_connection(("127.0.0.1", proxy.port), timeout=5)
        plain.sendall(f"GET http://localhost:{tarpit.port}/x HTTP/1.1\r\n\r\n".encode())
        assert tarpit.wait_accepted(2) == 2
        time.sleep(0.2)
        assert tarpit.closed == 0  # not halted: both stay open
        halted.set()
        assert tarpit.wait_closed(2) == 2
        for s in (tunnel, plain):
            with contextlib.suppress(ConnectionError):
                assert s.recv(10) == b""
            s.close()
        # And nothing new is opened.
        assert b"403" in _raw(proxy.port, b"CONNECT localhost:%d HTTP/1.1\r\n\r\n" % tarpit.port)
