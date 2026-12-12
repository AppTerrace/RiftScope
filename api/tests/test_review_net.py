"""How a scan reaches its target: the edge of the scope (excluded paths, the
address policy, what the scope proxy relays on plain HTTP and what it leaves
open), the session an authenticated scan carries and what it reports about it,
what a hostile target can do to the client, and what the crawl follows."""

import contextlib
import gc
import gzip
import http.server
import itertools
import json
import socket
import threading
import time
import warnings
import zlib
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from app.enums import (
    ProjectStatus,
    TargetAuthKind,
    TargetStatus,
    VerificationMethod,
    VerificationStatus,
)
from app.models import Target, User
from app.rbac import Role
from app.scanning import egress_proxy
from app.scanning.auth import (
    AuthError,
    AuthSession,
    build_auth_spec,
    extract_hidden_fields,
    find_bearer_token,
    login_form_action,
)
from app.scanning.crawl import SEED_REQUESTS, Crawler, path_template
from app.scanning.policy import EgressContext, evaluate, ip_category
from app.scanning.proxy_thread import ProxyThread
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import (
    ACTION_LINK_SKIPPED,
    MAX_RELOGINS,
    EgressDenied,
    RequestBudgetExhausted,
    ScanHalted,
    ScopedHttpClient,
    SessionGone,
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


def test_a_target_that_cannot_be_reached_is_counted_as_such() -> None:
    """Permitted, but nothing accepts the connection: neither relayed nor
    refused. Counted apart, an engine run that reached nothing can be told
    from one that found nothing."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        closed_port = probe.getsockname()[1]
    with ProxyThread(_live_ctx(closed_port)) as proxy:
        plain = _raw(proxy.port, f"GET http://localhost:{closed_port}/ HTTP/1.1\r\n\r\n".encode())
        tunnel = _raw(proxy.port, f"CONNECT localhost:{closed_port} HTTP/1.1\r\n\r\n".encode())
        assert plain.startswith(b"HTTP/1.1 502 ") and tunnel.startswith(b"HTTP/1.1 502 ")
        assert (proxy.allowed, proxy.denied, proxy.unreachable) == (0, 0, 2)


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


# ── The session: what counts as logged in ────────────────────────────────────

_LOGIN_PAGE = (
    '<html><form action="/login" method="post"><input name="username">'
    '<input type="password" name="password"></form></html>'
)


def _form_spec(**config):
    secret = {"password": config.pop("password", "pw-SECRET")}
    return build_auth_spec(
        kind=TargetAuthKind.FORM,
        config={"login_url": f"{BASE}/login", "username": "u", **config},
        secret=secret,
    )


def _rotating_balancer_cookie():
    n = itertools.count()

    def send(method, url, headers, body):
        cookie = f"AWSALB=lbcookie{next(n):06d}; Path=/"
        if method == "GET":
            return 200, {"set-cookie": cookie + "\nPHPSESSID=anon-session-1; Path=/"}, _LOGIN_PAGE
        return 200, {"set-cookie": cookie}, _LOGIN_PAGE.replace("<form", "<p>Invalid</p><form")

    return send, _form_spec()


def _error_page_without_form():
    def send(method, url, headers, body):
        if method == "GET":
            return 200, {"set-cookie": "PHPSESSID=anon-session-1; Path=/"}, _LOGIN_PAGE
        return 200, {}, "<html><p>Invalid username or password.</p><a href='/login'>Again</a>"

    return send, _form_spec()


def _json_refusal_with_a_cookie():
    def send(method, url, headers, body):
        answer = '{"success": false, "message": "bad credentials"}'
        headers = {"content-type": "application/json", "set-cookie": "AWSALB=lbcookie000001"}
        return 200, headers, answer

    return send, _form_spec(login_format="json")


def _json_error_with_a_csrf_token():
    def send(method, url, headers, body):
        answer = '{"error": "bad credentials", "csrf": {"token": "f3a9c1d2e4b5a6978877"}}'
        return 200, {"content-type": "application/json"}, answer

    return send, _form_spec(login_format="json")


def _only_a_deleted_cookie():
    def send(method, url, headers, body):
        if method == "GET":
            return 200, {}, _LOGIN_PAGE
        gone = "rememberMe=deleteMe; Path=/; Max-Age=0; Expires=Thu, 01-Jan-1970 00:00:00 GMT"
        return 200, {"set-cookie": gone}, "<html>Wrong password</html>"

    return send, _form_spec()


@pytest.mark.parametrize(
    "case",
    [
        _rotating_balancer_cookie,
        _error_page_without_form,
        _json_refusal_with_a_cookie,
        _json_error_with_a_csrf_token,
        _only_a_deleted_cookie,
    ],
)
def test_a_refused_login_answered_200_is_a_refusal(case) -> None:
    """Without a logged-in check each of these was "logged in": the form again
    beside a load balancer's cookie, an error page, a JSON body that says no
    (with a cookie, or with an anti-forgery token then sent as Bearer), and a
    cookie the server was taking away."""
    send, spec = case()
    session = AuthSession(spec, BASE)
    with pytest.raises(AuthError, match="not accepted|no session"):
        session.login(send)
    assert not session.verified
    assert "Authorization" not in session.decorate(BASE + "/x", {})[1]
    assert "deleteMe" not in session.cookie_header()


def test_a_deleted_cookie_is_removed_not_stored() -> None:
    answers = iter(
        [
            {"set-cookie": "sid=SESSION-AAAA-1; Path=/\nremember=yes-please-1; Max-Age=3600"},
            {"set-cookie": "remember=no; Max-Age=0\nold=x; Expires=Thu, 01 Jan 1970 00:00:00 GMT"},
            {"set-cookie": "sid=; Path=/\nkept=still-here; Expires=Wed, 01 Jan 2099 00:00:00 GMT"},
        ]
    )
    session = AuthSession(_form_spec(prefetch_login=False), BASE)
    session.login(lambda m, u, h, b: (200, next(answers), "ok"))
    assert session.cookie_header() == "sid=SESSION-AAAA-1; remember=yes-please-1"
    session._store_cookies(next(answers))
    assert session.cookie_header() == "sid=SESSION-AAAA-1"
    session._store_cookies(next(answers))
    assert session.cookie_header() == "kept=still-here"


def test_a_token_is_taken_from_where_a_session_is_and_nowhere_else() -> None:
    json_type = {"content-type": "application/json"}
    token = "abcdefgh12345678"
    for body in (
        f'{{"token": "{token}"}}',
        f'{{"data": {{"access_token": "{token}"}}}}',
        f'{{"user": {{"token": "{token}"}}}}',
        f'{{"success": true, "error": null, "result": {{"session": {{"jwt": "{token}"}}}}}}',
    ):
        assert find_bearer_token(json_type, body) == token, body
    for body in (
        f'{{"csrf": {{"token": "{token}"}}}}',
        f'{{"device": {{"push": {{"token": "{token}"}}}}}}',
        f'{{"success": false, "token": "{token}"}}',
        f'{{"ok": false, "data": {{"token": "{token}"}}}}',
        f'{{"error": "bad credentials", "token": "{token}"}}',
        f'{{"errors": ["no"], "token": "{token}"}}',
        f'{{"status": "error", "token": "{token}"}}',
    ):
        assert find_bearer_token(json_type, body) == "", body


def test_a_login_with_nothing_to_show_for_it_stands_unverified() -> None:
    """A redirect away from the login and no new cookie (the session the login
    page began is the one that was signed in): nothing says no, nothing says
    yes. The scan goes on, and says that it does not know."""

    def send(method, url, headers, body):
        if method == "GET" and url.endswith("/login"):
            return 200, {"set-cookie": "PHPSESSID=began-at-the-form"}, _LOGIN_PAGE
        if method == "POST":
            return 302, {"location": "/index.php"}, ""
        return 200, {}, "<html>Welcome</html>"

    session = AuthSession(_form_spec(), BASE)
    client = _client(lambda m, u, t, h, b: send(m, u, h, b), auth=session)
    client.prepare()
    assert client.session_state == "unverified"
    assert "nothing shows that the credentials were accepted" in client.session_note
    # With the check configured the same login is verified.
    checked = AuthSession(_form_spec(logged_in_url=f"{BASE}/index.php"), BASE)
    client = _client(lambda m, u, t, h, b: send(m, u, h, b), auth=checked)
    client.prepare()
    assert client.session_state == "verified" and client.session_note == ""


def test_a_login_redirected_to_a_page_with_the_form_is_a_refusal() -> None:
    """The form posts to /session; a wrong password is sent back to /signin."""

    def send(method, url, headers, body):
        if method == "POST":
            return 302, {"location": "/signin?error=1", "set-cookie": "flash=bad-credentials-1"}, ""
        return 200, {}, _LOGIN_PAGE.replace("/login", "/session")

    spec = build_auth_spec(
        kind=TargetAuthKind.FORM,
        config={"login_url": f"{BASE}/session", "username": "u", "prefetch_login": False},
        secret={"password": "pw-SECRET"},
    )
    with pytest.raises(AuthError, match="shows the login form again"):
        AuthSession(spec, BASE).login(send)


# ── The session: credentials that are sent as they are ───────────────────────


def _behind_a_login(valid: str):
    """A site whose home page is public and whose /account needs the cookie."""

    def sender(method, url, timeout, headers, body):
        if url.rstrip("/") == BASE:
            return 200, {}, "public home page"
        if valid in (headers or {}).get("Cookie", ""):
            return 200, {}, "Signed in as operator"
        return 401, {}, "session expired"

    return sender


def _cookie_spec(cookie: str, **config):
    return build_auth_spec(kind=TargetAuthKind.COOKIE, config=config, secret={"cookie": cookie})


def test_static_credentials_are_checked_when_a_check_is_configured() -> None:
    """An expired pasted cookie: twenty of twenty requests answered 401 and
    nothing said so."""
    check = {"logged_in_url": f"{BASE}/account", "logged_in_contains": "Signed in"}
    expired = _client(
        _behind_a_login("sid=LIVE-1"),
        auth=AuthSession(_cookie_spec("sid=EXPIRED-YESTERDAY", **check), BASE),
    )
    with pytest.raises(AuthError, match="still unauthenticated"):
        expired.prepare()
    live = _client(
        _behind_a_login("sid=LIVE-1"), auth=AuthSession(_cookie_spec("sid=LIVE-1", **check), BASE)
    )
    live.prepare()
    assert live.session_state == "verified" and live.session_note == ""
    assert [r.url for r in live.records] == [f"{BASE}/account"]
    # The marker decides when the page answers 200 to everyone.
    wrong_marker = dict(check, logged_in_contains="Administrator console")
    marked = _client(
        _behind_a_login("sid=LIVE-1"),
        auth=AuthSession(_cookie_spec("sid=LIVE-1", **wrong_marker), BASE),
    )
    with pytest.raises(AuthError, match="expected marker"):
        marked.prepare()


@pytest.mark.parametrize(
    ("kind", "config", "secret"),
    [
        (TargetAuthKind.COOKIE, {}, {"cookie": "sid=EXPIRED-YESTERDAY"}),
        (TargetAuthKind.HEADER, {}, {"header_value": "Bearer EXPIRED-YESTERDAY"}),
        (TargetAuthKind.API_KEY, {"name": "X-Api-Key"}, {"key": "EXPIRED-YESTERDAY"}),
        (TargetAuthKind.API_KEY, {"name": "key", "location": "query"}, {"key": "EXPIRED-1"}),
    ],
)
def test_static_credentials_without_a_check_stand_unverified(kind, config, secret) -> None:
    spec = build_auth_spec(kind=kind, config=config, secret=secret)
    client = _client(_behind_a_login("sid=LIVE-1"), auth=AuthSession(spec, BASE))
    client.prepare()
    assert client.records == []  # nothing is asked: as before
    assert client.session_state == "unverified"
    assert "no logged-in check is configured" in client.session_note
    # The same kinds, with the check: it is asked, and it fails.
    checked = build_auth_spec(
        kind=kind, config={**config, "logged_in_url": f"{BASE}/account"}, secret=secret
    )
    client = _client(_behind_a_login("sid=LIVE-1"), auth=AuthSession(checked, BASE))
    with pytest.raises(AuthError):
        client.prepare()


def test_a_static_session_that_stops_passing_its_check_is_lost() -> None:
    state = {"valid": "sid=LIVE-1"}

    def sender(method, url, timeout, headers, body):
        if state["valid"] in (headers or {}).get("Cookie", ""):
            return 200, {}, "Signed in as operator"
        return 401, {}, "session expired"

    spec = _cookie_spec("sid=LIVE-1", logged_in_url=f"{BASE}/account")
    client = _client(sender, auth=AuthSession(spec, BASE))
    client.prepare()
    assert client.get(f"{BASE}/orders").status == 200
    state["valid"] = "sid=REVOKED"
    assert client.get(f"{BASE}/orders/1").status == 401
    assert client.session_state == "lost"
    assert client.session_note.startswith("session lost at request 3: re-login failed")


def test_no_credentials_is_its_own_state() -> None:
    client = _client(lambda m, u, t, h, b: (200, {}, "ok"))
    assert client.session_state == "none" and client.session_note == ""
    assert not client.session_was_lost


# ── The session: losing it ───────────────────────────────────────────────────


def test_a_failed_relogin_is_reported_and_tried_again() -> None:
    """One re-login that met a 503 switched session handling off: thirty-nine
    further 401s, no login tried, nothing reported."""
    state = {"alive": False, "login_posts": 0, "fail": {2}}

    def sender(method, url, timeout, headers, body):
        if url.endswith("/login"):
            state["login_posts"] += 1
            if state["login_posts"] in state["fail"]:
                return 503, {}, "busy"
            state["alive"] = True
            return 200, {"set-cookie": f"sid=SESSION-{state['login_posts']:04d}"}, "ok"
        return (200, {}, "private") if state["alive"] else (401, {}, "login required")

    client = _client(sender, auth=AuthSession(_form_spec(prefetch_login=False), BASE))
    client.prepare()
    assert client.get(f"{BASE}/p0").status == 200
    assert client.session_state == "verified"
    state["alive"] = False  # the session is dropped
    assert client.get(f"{BASE}/p1").status == 401  # the re-login met the 503
    assert client.session_state == "lost"
    assert client.session_note == (
        "session lost at request 3: re-login failed: login answered HTTP 503 at /login — "
        "the server failed while handling the login request."
    )
    # The next logged-out answer tries again, and this time the login works.
    assert client.get(f"{BASE}/p2").status == 200
    assert state["login_posts"] == 3
    assert client.session_state == "verified" and client.session_was_lost
    assert "was lost at request 3" in client.session_note
    assert "established again at request" in client.session_note


def test_a_session_that_cannot_be_brought_back_stays_lost_and_stops_trying() -> None:
    state = {"alive": True, "login_posts": 0}

    def sender(method, url, timeout, headers, body):
        if url.endswith("/login"):
            state["login_posts"] += 1
            if state["login_posts"] > 1:
                return 503, {}, "busy"
            return 200, {"set-cookie": "sid=SESSION-0001"}, "ok"
        return (200, {}, "private") if state["alive"] else (401, {}, "login required")

    client = _client(sender, auth=AuthSession(_form_spec(prefetch_login=False), BASE))
    client.prepare()
    state["alive"] = False
    statuses: set[int] = set()
    # It is tried again, and not without end — and then nothing more is asked:
    # what a scan asks after that it asks as nobody (SessionGone).
    with pytest.raises(SessionGone) as gone:
        for i in range(40):
            statuses.add(client.get(f"{BASE}/p{i}").status)
    assert statuses == {401}
    assert state["login_posts"] == 1 + MAX_RELOGINS
    assert client.session_state == "lost" and client.session_unstable
    assert client.session_note.startswith("session lost at request 2: re-login failed")
    assert "nothing more was asked without it" in gone.value.reached


def test_a_request_with_a_body_is_not_sent_again_after_a_fresh_login() -> None:
    """A session that dropped under a two-key scan: the scan signs in again,
    and a GET is asked again. A POST is not — a login page for an answer does
    not say the first one did nothing, and it was sent twice."""
    state = {"alive": True, "logins": 0}
    orders: list[bytes] = []

    def sender(method, url, timeout, headers, body):
        if url.endswith("/login") and method == "POST":
            state["alive"] = True
            state["logins"] += 1
            return 200, {"set-cookie": f"sid=SESSION-{state['logins']:04d}"}, "ok"
        if url.endswith("/orders") and method == "POST":
            orders.append(body)
            # It took the order, and then answered as to nobody.
            return (200, {}, "ordered") if state["alive"] else (200, {}, _LOGIN_PAGE)
        if url.endswith("/login") or not state["alive"]:
            return 200, {}, _LOGIN_PAGE
        return 200, {}, "private page"

    auth = AuthSession(_form_spec(prefetch_login=False), BASE)
    client = _client(sender, auth=auth, ctx=_ctx(allow_destructive=True))
    client.prepare()
    state["alive"] = False
    answer = client.request("POST", f"{BASE}/orders", body=b"qty=1")
    # Sent once; the caller is told what it was told. The session is back for
    # what is asked next.
    assert orders == [b"qty=1"] and answer.text == _LOGIN_PAGE
    assert state["logins"] == 2 and client.relogins == 1 and client.not_sent_again == 1
    assert client.get(f"{BASE}/account").text == "private page"
    assert client.request("POST", f"{BASE}/orders", body=b"qty=2").text == "ordered"
    assert orders == [b"qty=1", b"qty=2"] and state["logins"] == 2


def test_a_refusal_of_what_a_request_itself_carried_is_not_a_lost_session() -> None:
    """Seen on OWASP crAPI (the benchmark, 12 Dec 2026): the page verifies its
    token by POST, a test changed the token in that body, the target answered
    401 — and the scan signed in again each time, five times, then gave the
    session up for the rest of the round. The session had never been lost:
    the target's logged-in check says so, and it is asked before a login."""
    state = {"alive": True, "logins": 0, "checks": 0}
    verified: list[bytes] = []

    def sender(method, url, timeout, headers, body):
        signed_in = state["alive"] and "sid=SESSION-" in (headers or {}).get("Cookie", "")
        if url.endswith("/login") and method == "POST":
            state["alive"] = True
            state["logins"] += 1
            return 200, {"set-cookie": f"sid=SESSION-{state['logins']:04d}"}, "ok"
        if url.endswith("/account"):
            state["checks"] += 1
            return (200, {}, "Signed in as operator") if signed_in else (401, {}, "sign in")
        if url.endswith("/token/verify") and method == "POST":
            verified.append(body)
            # It answers by the token in the body, whoever asks.
            return (200, {}, "valid") if body == b"token=GOOD" else (401, {}, "invalid token")
        if url.endswith("/orders") and method == "POST":
            return (200, {}, "ordered") if signed_in else (401, {}, "sign in")
        return (200, {}, "private page") if signed_in else (401, {}, "sign in")

    spec = _form_spec(
        prefetch_login=False, logged_in_url=f"{BASE}/account", logged_in_contains="Signed in"
    )
    client = _client(sender, auth=AuthSession(spec, BASE), ctx=_ctx(allow_destructive=True))
    client.prepare()
    checks = state["checks"]
    # A test changes the token the request carries, a dozen times over.
    for n in range(12):
        answer = client.request("POST", f"{BASE}/token/verify", body=b"token=GOOD'--%d" % n)
        assert answer.status == 401
    assert len(verified) == 12  # each was sent once
    # Nobody was signed in again, nothing is counted against the session, and
    # the check was asked once: the path is known to answer so by then.
    assert state["logins"] == 1 and client.relogins == 0 and client.not_sent_again == 0
    assert state["checks"] == checks + 1
    assert client.session_state == "verified" and not client.session_was_lost
    assert client.get(f"{BASE}/p1").text == "private page"

    # A session that really is dropped is still seen on a request with a body:
    # the check fails, the scan signs in again, and the request is not repeated.
    state["alive"] = False
    answer = client.request("POST", f"{BASE}/orders", body=b"qty=1")
    assert answer.status == 401
    assert state["logins"] == 2 and client.relogins == 1 and client.not_sent_again == 1
    assert client.request("POST", f"{BASE}/orders", body=b"qty=2").text == "ordered"
    assert client.session_state == "verified"


def test_without_a_logged_in_check_a_refused_body_is_followed_up_as_before() -> None:
    """No check to ask: the scan cannot tell, signs in again, and does not
    repeat the request — and gives up after MAX_RELOGINS, as it did."""
    state = {"logins": 0}

    def sender(method, url, timeout, headers, body):
        if url.endswith("/login") and method == "POST":
            state["logins"] += 1
            return 200, {"set-cookie": f"sid=SESSION-{state['logins']:04d}"}, "ok"
        if url.endswith("/token/verify"):
            return 401, {}, "invalid token"
        return 200, {}, "private page"

    auth = AuthSession(_form_spec(prefetch_login=False), BASE)
    client = _client(sender, auth=auth, ctx=_ctx(allow_destructive=True))
    client.prepare()
    with pytest.raises(SessionGone):
        for n in range(12):
            client.request("POST", f"{BASE}/token/verify", body=b"token=%d" % n)
    assert client.relogins == MAX_RELOGINS and state["logins"] == 1 + MAX_RELOGINS


def test_the_login_form_served_in_place_of_a_page_is_a_lost_session() -> None:
    """An expired session answered 200, with the login page: not noticed."""
    state = {"alive": True, "logins": 0}

    def sender(method, url, timeout, headers, body):
        if url.endswith("/login") and method == "POST":
            state["alive"] = True
            state["logins"] += 1
            return 200, {"set-cookie": f"sid=SESSION-{state['logins']:04d}"}, "ok"
        if url.endswith("/login") or not state["alive"]:
            return 200, {}, _LOGIN_PAGE
        if url.endswith("/account/password"):
            # Asks for passwords, but is no login form.
            return (
                200,
                {},
                (
                    '<form action="/account/password" method="post">'
                    '<input type="password" name="old"><input type="password" name="new"></form>'
                ),
            )
        return 200, {}, "private page"

    client = _client(sender, auth=AuthSession(_form_spec(prefetch_login=False), BASE))
    client.prepare()
    assert client.get(f"{BASE}/account").text == "private page"
    state["alive"] = False
    assert client.get(f"{BASE}/account/1").text == "private page"  # logged in again, asked again
    assert state["logins"] == 2 and client.relogins == 1
    # The login page itself, and a form that is not the login, cost nothing.
    assert client.get(f"{BASE}/login").text == _LOGIN_PAGE
    assert 'name="old"' in client.get(f"{BASE}/account/password").text
    assert state["logins"] == 2


def test_a_redirect_to_a_page_with_a_login_form_is_a_lost_session() -> None:
    """A JSON login's URL is an API, not the page a visitor without a session
    is sent to: the redirect to /signin was not read as "logged out"."""
    state = {"alive": True, "logins": 0}

    def sender(method, url, timeout, headers, body):
        if url.endswith("/api/login"):
            state["alive"] = True
            state["logins"] += 1
            answer = json.dumps({"token": f"token-number-{state['logins']:04d}"})
            return 200, {"content-type": "application/json"}, answer
        if url.endswith("/signin"):
            return 200, {}, '<form><input name="email"><input type="password" name="pw"></form>'
        if url.endswith("/help"):
            return 200, {}, "<html>help</html>"
        if url.endswith("/old-help"):
            return 302, {"location": "/help"}, ""
        if not state["alive"]:
            return 302, {"location": "/signin"}, ""
        return 200, {}, "private page"

    spec = build_auth_spec(
        kind=TargetAuthKind.FORM,
        config={"login_url": f"{BASE}/api/login", "login_format": "json", "username": "u"},
        secret={"password": "pw-SECRET"},
    )
    client = _client(sender, auth=AuthSession(spec, BASE))
    client.prepare()
    assert client.get(f"{BASE}/old-help").status == 302  # leads to no login form
    assert state["logins"] == 1
    state["alive"] = False
    assert client.get(f"{BASE}/orders").text == "private page"
    assert state["logins"] == 2
    # Each page a redirect led to was looked at once.
    looked = [r.url for r in client.records if r.url.endswith(("/signin", "/help"))]
    assert looked == [f"{BASE}/help", f"{BASE}/signin"]
    state["alive"] = False
    assert client.get(f"{BASE}/orders/2").text == "private page"
    assert [r.url for r in client.records if r.url.endswith("/signin")] == [f"{BASE}/signin"]


def test_a_session_cookie_renewed_by_an_ordinary_answer_is_taken() -> None:
    """A sliding session hands out a new cookie with every answer; the old one
    stops working. Ignored, each request cost a login until none were left."""
    state = {"n": 0}

    def sender(method, url, timeout, headers, body):
        if url.endswith("/login"):
            state["n"] += 1
            return 200, {"set-cookie": f"sid=SESSION-{state['n']:04d}"}, "ok"
        if f"sid=SESSION-{state['n']:04d}" not in (headers or {}).get("Cookie", ""):
            return 401, {}, "expired"
        state["n"] += 1
        renewed = f"sid=SESSION-{state['n']:04d}; Path=/\ntracker=not-held-before-1"
        return 200, {"set-cookie": renewed}, "page"

    session = AuthSession(_form_spec(prefetch_login=False), BASE)
    client = _client(sender, auth=session)
    client.prepare()
    assert [client.get(f"{BASE}/p{i}").status for i in range(12)] == [200] * 12
    assert client.relogins == 0 and client.session_state == "verified"
    # Only cookies already held are renewed, and the new value is masked.
    assert session.cookie_header() == "sid=SESSION-0013"
    assert client._scrub("sid=SESSION-0013") == "sid=[REDACTED:credential]"
    # Not from somewhere the credentials do not go.
    client.ctx = _ctx(allowed_hosts=frozenset({"app.example.test", "other.example.test"}))
    other = "https://other.example.test/x"
    assert not session.carries_to(other)
    client.sender = lambda m, u, t, h, b: (200, {"set-cookie": "sid=PLANTED-VALUE-1"}, "x")
    client.get(other)
    assert session.cookie_header() == "sid=SESSION-0013"


def test_a_pasted_cookie_the_target_renews_replaces_the_pasted_value() -> None:
    session = AuthSession(_cookie_spec("sid=PASTED-VALUE-1; theme=dark"), BASE)
    sent: list[str] = []

    def sender(method, url, timeout, headers, body):
        sent.append(headers["Cookie"])
        return 200, {"set-cookie": "sid=RENEWED-VALUE-2; Path=/"}, "ok"

    client = _client(sender, auth=session)
    client.get(f"{BASE}/a")
    client.get(f"{BASE}/b")
    assert sent == ["sid=PASTED-VALUE-1; theme=dark", "theme=dark; sid=RENEWED-VALUE-2"]
    assert "RENEWED" not in client._scrub("Cookie: sid=RENEWED-VALUE-2")


def test_a_malformed_location_is_not_a_logout_and_does_not_raise() -> None:
    def sender(method, url, timeout, headers, body):
        if url.endswith("/login"):
            return 200, {"set-cookie": "sid=SESSION-0001"}, "ok"
        return 302, {"location": "http://[oops"}, ""

    client = _client(sender, auth=AuthSession(_form_spec(prefetch_login=False), BASE))
    client.prepare()
    assert client.get(f"{BASE}/x").status == 302
    assert client.relogins == 0 and client.session_state == "verified"


# ── The session: the login itself ────────────────────────────────────────────


def test_the_set_cookie_headers_of_the_login_are_kept_as_sent() -> None:
    logins = itertools.count(1)

    def send(method, url, headers, body):
        if method == "GET":
            return 200, {"set-cookie": "seed=anon-0000001; Path=/; HttpOnly"}, _LOGIN_PAGE
        sid = f"sid=SESSION-000{next(logins)}; Path=/; Secure; HttpOnly; SameSite=Lax"
        return 200, {"set-cookie": sid + "\nlang=en; Path=/"}, "welcome"

    session = AuthSession(_form_spec(), BASE)
    session.login(send)
    assert session.login_set_cookies == [
        "seed=anon-0000001; Path=/; HttpOnly",
        "sid=SESSION-0001; Path=/; Secure; HttpOnly; SameSite=Lax",
        "lang=en; Path=/",
    ]
    session.invalidate()
    session.login(send)
    assert len(session.login_set_cookies) == 3  # of the last login, not of all


_TWO_FORMS = (
    '<form action="/register" method="post"><input name="username">'
    '<input type="password" name="password"><input type="password" name="password2">'
    "<input type=hidden name=csrf value=R1><input type=submit name=signup value=1></form>"
    '<form action="/session" method="post"><input name="username">'
    '<input type="password" name="password"><input type=hidden name=csrf value=L1></form>'
)


def test_the_credentials_go_to_the_login_form_not_to_the_first_form() -> None:
    """A sign-up form above the sign-in form received the username and the
    password: a state-changing request to an address nobody named."""
    posts: list[tuple[str, bytes]] = []

    def send(method, url, headers, body):
        if method == "GET" and url.endswith("/welcome"):
            return 200, {}, "<html>Welcome, alice</html>"
        if method == "GET":
            return 200, {"set-cookie": "sid=anon-0000001"}, _TWO_FORMS
        posts.append((url, body))
        return 302, {"location": "/welcome", "set-cookie": "sid=NEW-0000002"}, ""

    spec = build_auth_spec(
        kind=TargetAuthKind.FORM,
        config={"login_url": f"{BASE}/account", "username": "alice"},
        secret={"password": "pw-SECRET"},
    )
    AuthSession(spec, BASE).login(send)
    assert posts == [(f"{BASE}/session", b"csrf=L1&username=alice&password=pw-SECRET")]


def test_forms_that_cannot_be_told_apart_leave_the_login_where_it_was_configured() -> None:
    page = BASE + "/account"
    twins = (
        '<form action="/register" method="post"><input name="email">'
        '<input type="password" name="password"><input type=hidden name=csrf value=R1></form>'
        '<form action="/session" method="post"><input name="email">'
        '<input type="password" name="password"><input type=hidden name=csrf value=L1></form>'
    )
    # Neither carries the configured username field: no action is taken up,
    # and neither form's hidden fields are sent.
    assert login_form_action(twins, page, page, "username", "password") == ""
    assert extract_hidden_fields(twins, page, page, "username", "password") == {}
    # Named, the login form is the one with both fields ...
    assert login_form_action(twins, page, page, "email", "password") == ""
    named = twins.replace('name="email">', 'name="login">', 1)
    assert login_form_action(named, page, page, "email", "password") == BASE + "/session"
    assert extract_hidden_fields(named, page, page, "email", "password") == {"csrf": "L1"}
    # ... and between equals, the one that posts to the configured URL.
    assert login_form_action(twins, page, BASE + "/session", "email", "password") == (
        BASE + "/session"
    )
    # A form that asks for two passwords is not a login form.
    signup = '<form action="/register"><input type=password name=a><input type=password name=b>'
    assert login_form_action(signup, page, page) == ""


def test_reading_a_login_page_takes_no_longer_for_a_page_built_to_make_it() -> None:
    """64 kB of ``<form>`` took the patterns more than two seconds a pass."""
    size = 64 * 1024
    for page in ("<form>" * (size // 6), "<form><input type=password>" * (size // 27)):
        started = time.monotonic()
        login_form_action(page, BASE + "/login", BASE + "/login")
        extract_hidden_fields(page, BASE + "/login")
        AuthSession(_form_spec(), BASE).is_login_page(page, BASE + "/x")
        assert time.monotonic() - started < 1.0


def test_a_halt_or_a_spent_budget_during_login_is_not_a_failed_login() -> None:
    halted = {"on": False}

    def sender(method, url, timeout, headers, body):
        halted["on"] = True  # pressed while the login page is being fetched
        return 200, {"set-cookie": "sid=SESSION-AAAA"}, _LOGIN_PAGE

    client = _client(sender, auth=AuthSession(_form_spec(), BASE), halt_check=lambda: halted["on"])
    with pytest.raises(ScanHalted):
        client.prepare()
    client = _client(
        lambda *a: (200, {"set-cookie": "sid=SESSION-AAAA"}, _LOGIN_PAGE),
        auth=AuthSession(_form_spec(), BASE),
        max_requests=1,
    )
    with pytest.raises(RequestBudgetExhausted):
        client.prepare()
    # Anything else that stops the login request is still a failed login.
    client = _client(
        lambda *a: (200, {}, "x"), auth=AuthSession(_form_spec(), BASE), resolver=lambda host: []
    )
    with pytest.raises(AuthError, match="login request failed"):
        client.prepare()


def test_a_get_login_sends_its_fields_in_the_query_and_the_log_masks_the_password() -> None:
    seen: list[tuple[str, str, bytes | None, dict]] = []

    def sender(method, url, timeout, headers, body):
        seen.append((method, url, body, headers or {}))
        return 200, {"set-cookie": "sid=SESSION-AAAA"}, "ok"

    spec = _form_spec(login_method="GET", prefetch_login=False, password="pw SECRET&1")
    client = _client(sender, auth=AuthSession(spec, BASE))
    client.prepare()
    method, url, body, headers = seen[0]
    assert (method, body) == ("GET", None) and "Content-Type" not in headers
    assert url == f"{BASE}/login?username=u&password=pw+SECRET%261"
    assert client.records[0].url == f"{BASE}/login?username=u&password=[REDACTED:credential]"


def test_a_cookie_that_cannot_be_sent_back_is_not_kept() -> None:
    """``display=José`` from the login made every later request fail before it
    left: the Cookie header could not be encoded."""
    session = AuthSession(_form_spec(prefetch_login=False), BASE)
    session.login(
        lambda m, u, h, b: (200, {"set-cookie": "sid=SESSION-AAAA\ndisplay=José García"}, "ok")
    )
    assert session.decorate(BASE + "/x", {})[1] == {"Cookie": "sid=SESSION-AAAA"}
    assert "not kept: cookie(s) display" in session.login_detail
    assert session.absorb({"set-cookie": "sid=SESSION-BBBB-é"}) is False


@pytest.mark.parametrize(
    ("kind", "config", "secret"),
    [
        (TargetAuthKind.HEADER, {}, {"header_value": "Bearer tökén"}),
        (TargetAuthKind.HEADER, {}, {"header_value": "Bearer a\tb"}),
        (TargetAuthKind.COOKIE, {}, {"cookie": "sid=José"}),
        (TargetAuthKind.COOKIE, {}, {"cookie": "sid=a\r\nX-Evil: 1"}),
        (TargetAuthKind.API_KEY, {"name": "X-Api-Key"}, {"key": "kéy"}),
    ],
)
def test_a_credential_that_cannot_go_in_a_header_is_refused_when_saved(
    kind, config, secret
) -> None:
    with pytest.raises(ValueError, match="printable ASCII"):
        build_auth_spec(kind=kind, config=config, secret=secret)


def test_a_key_sent_in_the_query_may_hold_anything() -> None:
    spec = build_auth_spec(
        kind=TargetAuthKind.API_KEY,
        config={"name": "k", "location": "query"},
        secret={"key": "ké y"},
    )
    assert AuthSession(spec, BASE).decorate(BASE + "/x", {})[0] == BASE + "/x?k=k%C3%A9+y"


def test_the_username_is_not_masked_as_a_secret() -> None:
    """With the username ``admin``, /wp-admin read /wp-[REDACTED:credential]."""
    spec = _form_spec(username="admin", prefetch_login=False)
    client = _client(
        lambda *a: (200, {"set-cookie": "sid=SESSION-AAAA"}, "ok"), auth=AuthSession(spec, BASE)
    )
    client.prepare()
    client.get(BASE + "/admin/users?role=administrator")
    client.get(BASE + "/wp-admin/admin-ajax.php?pw=pw-SECRET")
    assert [r.url for r in client.records[1:]] == [
        BASE + "/admin/users?role=administrator",
        BASE + "/wp-admin/admin-ajax.php?pw=[REDACTED:credential]",
    ]
    scrub = client.auth.scrubber()
    assert scrub("path=/wp-admin; sid=SESSION-AAAA; pw-SECRET") == (
        "path=/wp-admin; sid=[REDACTED:credential]; [REDACTED:credential]"
    )


def test_the_engines_are_told_when_they_run_without_the_credentials() -> None:
    query_key = build_auth_spec(
        kind=TargetAuthKind.API_KEY,
        config={"name": "api_key", "location": "query"},
        secret={"key": "KEY-SECRET-123"},
    )
    session = AuthSession(query_key, BASE)
    assert session.engine_headers() == {}
    note = session.engine_credentials_note()
    assert "run without credentials" in note and "query parameter (api_key)" in note
    assert "KEY-SECRET-123" not in note
    header_key = build_auth_spec(
        kind=TargetAuthKind.API_KEY, config={"name": "X-Api-Key"}, secret={"key": "KEY-SECRET-123"}
    )
    assert AuthSession(header_key, BASE).engine_credentials_note() == ""
    assert AuthSession(build_auth_spec(kind=TargetAuthKind.NONE, config={}, secret={}), BASE)
    none = AuthSession(build_auth_spec(kind=TargetAuthKind.NONE, config={}, secret={}), BASE)
    assert none.engine_credentials_note() == ""
    # A form login that holds nothing to give them says so too.
    assert "run without credentials" in AuthSession(_form_spec(), BASE).engine_credentials_note()


# ── The session, as a scan and the Test login report it ──────────────────────


class _Site(http.server.BaseHTTPRequestHandler):
    """A site with a public home page and everything else behind a session.
    ``drop_after`` authenticated answers the session is dropped, and the login
    then answers 503; ``on_login_page`` is called when the login page is asked
    for."""

    protocol_version = "HTTP/1.0"
    live = "sid=LIVE-SESSION-1"
    drop_after: int | None = None
    answered = 0
    on_login_page = None

    def log_message(self, *args):
        pass

    def _send(self, code: int, body: str, headers: dict[str, str] | None = None) -> None:
        raw = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        cls = type(self)
        path = self.path.split("?", 1)[0]
        if path == "/":
            self._send(200, "<html><body>public home page</body></html>")
        elif path == "/login":
            if cls.on_login_page is not None:
                cls.on_login_page()
            self._send(200, _LOGIN_PAGE)
        elif cls.live and cls.live in (self.headers.get("Cookie") or ""):
            cls.answered += 1
            if cls.drop_after is not None and cls.answered >= cls.drop_after:
                cls.live = ""
            self._send(200, "<html><body>Signed in as operator</body></html>")
        else:
            self._send(401, "please sign in")

    do_HEAD = do_OPTIONS = do_GET

    def do_POST(self):
        cls = type(self)
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path == "/login" and cls.live:
            self._send(302, "", {"Location": "/account", "Set-Cookie": f"{cls.live}; Path=/"})
        else:
            self._send(503, "busy")


@pytest.fixture
def site():
    _Site.live, _Site.drop_after, _Site.answered = "sid=LIVE-SESSION-1", None, 0
    _Site.on_login_page = None
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_address[1]
    finally:
        _Site.on_login_page = None
        server.shutdown()
        server.server_close()


def _ready_target(db, make_project, port: int) -> Target:
    project = make_project(status=ProjectStatus.ACTIVE)
    project.allow_private_ips = True  # the RoE authorizes the loopback host
    db.commit()
    creator = db.query(User).first()
    target = Target(
        project_id=project.id,
        type="web_app",
        label="Local app",
        base_url=f"http://localhost:{port}",
        hostname="localhost",
        verification_token="x",
        created_by=creator.id,
        verification_status=VerificationStatus.VERIFIED,
        verification_method=VerificationMethod.SIGNED_LETTER,
        verified_at=datetime.now(UTC),
        verified_by=creator.id,
        status=TargetStatus.READY,
    )
    db.add(target)
    db.commit()
    return target


def _run_to_the_end(client, target_id, seconds: float = 40.0) -> dict:
    planned = client.post(
        f"/api/targets/{target_id}/scans", json={"profile": "full", "intensity": "active"}
    )
    assert planned.status_code == 201, planned.text
    scan_id = planned.json()["id"]
    client.post(f"/api/scans/{scan_id}/approve", json={})
    until = time.time() + seconds
    while time.time() < until:
        scan = client.get(f"/api/scans/{scan_id}").json()
        if scan["status"] not in ("approved", "queued", "running"):
            return scan
        time.sleep(0.2)
    raise AssertionError(f"the scan did not end: {scan}")


def test_test_login_asks_the_logged_in_check_of_a_pasted_cookie(
    client, db, make_user, login, make_project, site
) -> None:
    """*Test login* reported an expired cookie as working: the public home page
    answered 200."""
    login(make_user(Role.ADMIN, email="admin@example.test"))
    target = _ready_target(db, make_project, site)
    check = {"logged_in_url": f"http://localhost:{site}/account", "logged_in_contains": "Signed in"}

    def tried(**body) -> dict:
        saved = client.put(f"/api/targets/{target.id}/auth", json=body)
        assert saved.status_code == 200, saved.text
        result = client.post(f"/api/targets/{target.id}/auth/test")
        assert result.status_code == 200, result.text
        return result.json()

    expired = tried(kind="cookie", secret="sid=EXPIRED-YESTERDAY", **check)
    assert expired["ok"] is False and "still unauthenticated (HTTP 401)" in expired["detail"]
    # The check is stored with the cookie, as it is with a form login.
    stored = client.get(f"/api/targets/{target.id}/auth").json()["config"]
    assert stored["logged_in_url"] == check["logged_in_url"]
    live = tried(kind="cookie", secret="sid=LIVE-SESSION-1", **check)
    assert live["ok"] is True and "the logged-in check passed" in live["detail"]
    assert "LIVE-SESSION" not in live["detail"]
    # A header and a key are asked the same way.
    assert tried(kind="header", secret="Bearer nope-nope-nope", **check)["ok"] is False
    assert tried(kind="api_key", name="X-Api-Key", secret="nope-nope", **check)["ok"] is False
    # Without a check it is as before — and says what that is worth.
    unchecked = tried(kind="cookie", secret="sid=EXPIRED-YESTERDAY")
    assert unchecked["ok"] is True
    assert "not verified: no logged-in check is configured" in unchecked["detail"]


def test_a_scan_says_when_its_session_was_never_verified(
    client, db, make_user, login, make_project, site
) -> None:
    login(make_user(Role.ADMIN, email="admin@example.test"))
    target = _ready_target(db, make_project, site)
    client.put(
        f"/api/targets/{target.id}/auth", json={"kind": "cookie", "secret": "sid=LIVE-SESSION-1"}
    )
    scan = _run_to_the_end(client, target.id)
    assert scan["status"] == "completed", scan
    login_stage = next(s for s in scan["timeline"] if s["key"] == "auth.login")
    assert login_stage["state"] == "done"
    assert "not verified: no logged-in check is configured" in login_stage["detail"]
    assert "session" not in scan["partial_reason"]
    # With the check, the stage has nothing to add.
    client.put(
        f"/api/targets/{target.id}/auth",
        json={
            "kind": "cookie",
            "secret": "sid=LIVE-SESSION-1",
            "logged_in_url": f"http://localhost:{site}/account",
        },
    )
    scan = _run_to_the_end(client, target.id)
    login_stage = next(s for s in scan["timeline"] if s["key"] == "auth.login")
    assert scan["status"] == "completed" and login_stage["detail"] == ""


def test_a_scan_that_lost_its_session_is_partial_and_says_where(
    client, db, make_user, login, make_project, site
) -> None:
    """The session was dropped, the one re-login failed, and the scan
    completed with no partial reason."""
    login(make_user(Role.ADMIN, email="admin@example.test"))
    target = _ready_target(db, make_project, site)
    _Site.drop_after = 3
    client.put(
        f"/api/targets/{target.id}/auth",
        json={
            "kind": "form",
            "login_url": f"http://localhost:{site}/login",
            "username": "operator",
            "secret": "pw-SECRET",
        },
    )
    scan = _run_to_the_end(client, target.id)
    assert scan["status"] == "completed", scan
    assert "session lost at request" in scan["partial_reason"], scan["partial_reason"]
    assert "re-login failed: login answered HTTP 503" in scan["partial_reason"]
    assert "pw-SECRET" not in scan["partial_reason"]


def test_a_stop_during_the_login_ends_the_scan_as_stopped_not_as_a_failed_login(
    client, db, make_user, login, make_project, site
) -> None:
    from app.scanning import runner

    login(make_user(Role.ADMIN, email="admin@example.test"))
    target = _ready_target(db, make_project, site)
    client.put(
        f"/api/targets/{target.id}/auth",
        json={
            "kind": "form",
            "login_url": f"http://localhost:{site}/login",
            "username": "operator",
            "secret": "pw-SECRET",
        },
    )

    def stop_whatever_runs() -> None:
        # Stop is pressed while the login page is being fetched.
        runner._STOP_REQUESTED.update(runner._ACTIVE)

    _Site.on_login_page = stop_whatever_runs
    scan = _run_to_the_end(client, target.id)
    assert scan["status"] == "cancelled", scan
    assert "authentication failed" not in (scan["error"] or "")
    assert scan["partial_reason"] == "stopped by a user"


# ── What a target can do to the client ───────────────────────────────────────


class _RawTarget:
    """A target that answers each request with the bytes ``answer(request
    line)`` returns, on connections it keeps open. Counts its connections."""

    def __init__(self, answer) -> None:
        self.answer = answer
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.connections = 0
        self.requests: list[str] = []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        buf = b""
        with contextlib.suppress(OSError), conn:
            while True:
                while b"\r\n\r\n" not in buf:
                    piece = conn.recv(65536)
                    if not piece:
                        return
                    buf += piece
                head, _, buf = buf.partition(b"\r\n\r\n")
                line = head.decode("latin-1").split("\r\n")[0]
                self.requests.append(line)
                conn.sendall(self.answer(line))

    def url(self, path: str = "/") -> str:
        return f"http://localhost:{self.port}{path}"

    def close(self) -> None:
        self.sock.close()


def _http(body: bytes | str = b"ok", *headers: str, status: str = "200 OK") -> bytes:
    body = body.encode() if isinstance(body, str) else body
    head = [f"HTTP/1.1 {status}", f"Content-Length: {len(body)}", *headers]
    return ("\r\n".join(head) + "\r\n\r\n").encode("latin-1") + body


def _live_client(target: _RawTarget, **kw) -> ScopedHttpClient:
    return ScopedHttpClient(
        _live_ctx(target.port),
        rate_limiter=RateLimiter(0),
        resolver=lambda host: ["127.0.0.1"],
        keep_connections=True,
        **kw,
    )


@pytest.fixture
def no_outbound_proxy(monkeypatch):
    for name in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ):
        monkeypatch.delenv(name, raising=False)


def test_an_answer_sent_in_advance_is_not_read_as_the_next_response(no_outbound_proxy) -> None:
    """Two responses in one write: the second was kept and handed to whichever
    request came next, so one path's evidence landed under another's name."""

    def answer(line: str) -> bytes:
        if "/first" in line:
            planted = _http("<title>Index of /</title>", "Server: Apache/2.2.3")
            return _http("answer to first") + planted
        return _http("real answer to " + line.split()[1])

    target = _RawTarget(answer)
    try:
        with _live_client(target) as client:
            assert client.get(target.url("/first")).text == "answer to first"
            second = client.get(target.url("/.git/config"))
            assert second.text == "real answer to /.git/config"
            assert "server" not in second.headers
            # An ordinary answer leaves the connection in use, as before.
            assert client.get(target.url("/third")).text == "real answer to /third"
            assert client._connections is not None and client._connections.discarded == 1
            assert target.connections == 2 and client.connections_reused == 1
            assert len(target.requests) == 3  # nothing was sent twice
    finally:
        target.close()


def test_bytes_after_a_response_or_a_body_on_a_head_drop_the_connection(
    no_outbound_proxy,
) -> None:
    def answer(line: str) -> bytes:
        if line.startswith("HEAD"):
            # A body where there can be none: it is the next "response".
            return b"HTTP/1.1 200 OK\r\nContent-Length: 38\r\n\r\n" + _http("BAD")
        if "/short" in line:
            return b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloEXTRA-BYTES"
        return _http("real answer to " + line.split()[1])

    target = _RawTarget(answer)
    try:
        with _live_client(target) as client:
            assert client.request("HEAD", target.url("/h")).status == 200
            assert client.get(target.url("/after-head")).text == "real answer to /after-head"
            assert client.get(target.url("/short")).text == "hello"
            assert client.get(target.url("/after-short")).text == "real answer to /after-short"
            assert client._connections is not None and client._connections.discarded == 2
            assert len(target.requests) == 4 and target.connections == 3
            assert all(r.status == 200 for r in client.records)
    finally:
        target.close()


@pytest.mark.parametrize("charset", ["punycode", "idna", "undefined", "rot13", "unicode_escape"])
def test_a_charset_that_is_not_a_text_encoding_is_read_as_utf8(
    no_outbound_proxy, charset: str
) -> None:
    """``charset=punycode`` took half a minute for a megabyte (the decoder is
    quadratic and cannot be interrupted); ``idna`` and ``undefined`` turned an
    answered request into a failed one."""
    body = b"<html>" + b"a" * 300_000 + b"</html>"
    target = _RawTarget(lambda line: _http(body, f"Content-Type: text/html; charset={charset}"))
    try:
        with _live_client(target) as client:
            started = time.monotonic()
            resp = client.get(target.url("/"), max_body=2 * 1024 * 1024)
            assert time.monotonic() - started < 2.0
            assert resp.status == 200 and resp.text == body.decode()
    finally:
        target.close()


def test_a_declared_text_encoding_is_still_honoured(no_outbound_proxy) -> None:
    cases = {
        "iso-8859-1": "café".encode("latin-1"),
        "windows-1251": "привет".encode("cp1251"),
        "Shift_JIS": "こんにちは".encode("shift_jis"),
        "UTF-16": "héllo".encode("utf-16"),
        "no-such-charset": "héllo".encode(),
        '"; drop': "héllo".encode(),
    }
    wanted = ["café", "привет", "こんにちは", "héllo", "héllo", "héllo"]
    answers = iter(cases.items())

    def answer(line: str) -> bytes:
        charset, body = next(answers)
        return _http(body, f"Content-Type: text/plain; charset={charset}")

    target = _RawTarget(answer)
    try:
        with _live_client(target) as client:
            assert [client.get(target.url(f"/{n}")).text for n in range(len(cases))] == wanted
    finally:
        target.close()


def test_compressed_bodies_are_read_as_servers_really_send_them(no_outbound_proxy) -> None:
    """A bare-deflate body came back as 200 with empty text; only the first
    member of a gzip body was read; a plain body under a gzip header was lost."""
    page = b"<html><title>hello</title>" + b"A" * 500 + b"</html>"
    bare = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    bodies = {
        "/zlib": ("deflate", zlib.compress(page)),
        "/bare": ("deflate", bare.compress(page) + bare.flush()),
        "/members": ("gzip", gzip.compress(page[:200]) + gzip.compress(page[200:])),
        "/plain-as-gzip": ("gzip", page),
        "/plain-as-deflate": ("deflate", page),
        "/gzip": ("gzip", gzip.compress(page)),
        "/gzip-then-padding": ("gzip", gzip.compress(page) + b"\0" * 64),
        "/tiny": ("gzip", b"k"),
    }

    def answer(line: str) -> bytes:
        encoding, body = bodies[line.split()[1]]
        return _http(body, f"Content-Encoding: {encoding}", "Content-Type: text/html")

    target = _RawTarget(answer)
    try:
        with _live_client(target) as client:
            for path in list(bodies)[:-1]:
                assert client.get(target.url(path)).text == page.decode(), path
            assert client.get(target.url("/tiny")).text == "k"
    finally:
        target.close()


def test_a_compressed_stream_that_breaks_part_way_keeps_what_was_read() -> None:
    from app.scanning.transport import _BodyDecoder

    page = bytes(range(256)) * 400
    whole = gzip.compress(page)
    decoder = _BodyDecoder("gzip")
    first = decoder.feed(whole[:2000], 10**6)
    assert first and page.startswith(first) and not decoder.ended
    assert decoder.feed(b"\xff" * 500, 10**6) == b"" and decoder.ended
    # Broken from its first piece on, it is still not handed over as text.
    broken = _BodyDecoder("gzip")
    assert broken.feed(whole[:10] + b"\xff" * 500, 10**6) == b"" and broken.ended


def test_many_gzip_members_are_still_held_to_the_cap(no_outbound_proxy) -> None:
    member = gzip.compress(b"\0" * 1_000_000)  # about a kilobyte each
    target = _RawTarget(lambda line: _http(member * 200, "Content-Encoding: gzip"))
    try:
        with _live_client(target) as client:
            assert len(client.get(target.url("/")).text) == 64 * 1024
            from app.scanning.transport import MAX_LARGE_BODY_BYTES

            asked = client.get(target.url("/"), max_body=10**9).text
            assert len(asked) == MAX_LARGE_BODY_BYTES == 4 * 1024 * 1024
    finally:
        target.close()


# ── The crawl ────────────────────────────────────────────────────────────────

_HTML = {"content-type": "text/html"}
_XML = {"content-type": "application/xml"}


def _crawl(site: dict, *, max_pages: int = 30, max_depth: int = 2, **client_kw):
    """Crawl ``site`` (path-and-query -> (status, headers, body)) through a
    scoped client; returns the crawler and what was requested, in order."""
    requested: list[str] = []

    def sender(method, url, timeout, headers, body):
        key = url.removeprefix(BASE) or "/"
        requested.append(key)
        return site.get(key, (404, _HTML, "not found"))

    client = _client(sender, **client_kw)

    def fetch(url: str):
        try:
            return client.get(url)
        except Exception:  # noqa: BLE001 — a refusal is "no answer" to the crawl
            return None

    crawler = Crawler(
        BASE + "/", fetch, max_pages=max_pages, max_depth=max_depth, skip=client.would_skip
    )
    crawler.run()
    return crawler, requested, client


def _links(*hrefs: str) -> tuple[int, dict[str, str], str]:
    return 200, _HTML, "<html>" + "".join(f'<a href="{h}">x</a>' for h in hrefs) + "</html>"


def test_a_page_that_redirects_to_itself_with_a_query_is_still_read() -> None:
    """``/`` answered with a redirect to ``/?lang=en``: the path was already
    known, so nothing more was fetched than ``/``, robots.txt and the sitemap."""
    site = {
        "/": (302, {"location": "/?lang=en"}, ""),
        "/?lang=en": _links("/products", "/shop"),
        "/shop": (301, {"location": "/shop?session=new"}, ""),
        "/shop?session=new": _links("/shop/item"),
        "/products": _links(),
        "/shop/item": _links(),
    }
    crawler, requested, _client_ = _crawl(site)
    assert requested[:2] == ["/", "/?lang=en"]
    assert {"/products", "/shop", "/shop?session=new", "/shop/item"} <= set(requested)
    # The address it was redirected to is the page's from then on.
    assert crawler.pages["/shop"].url == BASE + "/shop?session=new"
    assert crawler.pages["/shop"].params == ["session"] and crawler.pages["/shop"].answered_ok
    assert [p.path for p in crawler.checkable()] == ["/products", "/shop", "/shop/item"]


def test_a_page_that_keeps_redirecting_to_itself_is_followed_once() -> None:
    hops = itertools.count()

    def sender(method, url, timeout, headers, body):
        if "robots" in url or "sitemap" in url:
            return 404, _HTML, ""
        return 302, {"location": f"/?hop={next(hops)}"}, ""

    client = _client(sender)
    crawler = Crawler(BASE + "/", client.get, max_pages=30, max_depth=2, skip=client.would_skip)
    crawler.run()
    # Two requests, and no page among them: a redirect is counted beside the
    # page cap, with everything else that is no page.
    assert (crawler.fetched, crawler.others) == (0, 2) and crawler.finished
    # A caller whose bound is the page cap alone has both counted against it…
    strict = Crawler(BASE + "/", _client(sender).get, max_pages=30, max_depth=2, max_others=0)
    strict.run()
    assert (strict.fetched, strict.others) == (2, 0)
    # …and there the follow-up is a fetch like any other: the cap holds.
    capped = Crawler(BASE + "/", _client(sender).get, max_pages=1, max_depth=2, max_others=0)
    capped.run()
    assert capped.fetched == 1


def test_a_sitemap_index_is_read_as_sitemaps_not_as_pages() -> None:
    index = "".join(
        f"<sitemap><loc>{BASE}/sitemap-{n}.xml</loc></sitemap>" for n in ("posts", "pages", "tags")
    )
    site = {
        "/": _links(),
        "/robots.txt": (200, {"content-type": "text/plain"}, "Sitemap: /sitemap_index.xml\n"),
        "/sitemap_index.xml": (
            200,
            _XML,
            f"<sitemapindex>{index}<sitemap><loc>https://cdn.example.net/s.xml</loc></sitemap>"
            "</sitemapindex>",
        ),
        "/sitemap-posts.xml": (
            200,
            _XML,
            f"<urlset><url><loc>{BASE}/post/first</loc></url></urlset>",
        ),
        "/sitemap-pages.xml": (200, _XML, f"<urlset><url><loc>{BASE}/about</loc></url></urlset>"),
        "/sitemap-tags.xml": (200, _XML, f"<urlset><url><loc>{BASE}/tag/x</loc></url></urlset>"),
        "/post/first": _links(),
        "/about": _links(),
    }
    crawler, requested, _client_ = _crawl(site)
    assert [p.path for p in crawler.checkable()] == ["/post/first", "/about"]
    assert not any(path.endswith(".xml") for path in crawler.pages)
    # Bounded: robots.txt and four sitemap documents, the index among them.
    assert crawler.seed_requests == SEED_REQUESTS == 5
    assert "/sitemap-tags.xml" not in requested and "/tag/x" not in crawler.pages
    assert not any("cdn.example.net" in url for url in requested)


def test_links_named_for_what_they_do_are_not_followed_or_probed() -> None:
    """``/cart/add?item=5`` and ``/users/5/delete`` change something each time
    they are asked for; a crawl asked once and the probes forty times more."""
    home = (
        200,
        _HTML,
        '<a href="/cart/add?item=5">add</a><a href="/users/5/delete">delete</a>'
        '<a href="/news?unsubscribe=1">u</a><a href="/items?action=remove&id=3">r</a>'
        '<a href="/address">address</a><a href="/docs/delete-account.html">doc</a>'
        '<a href="/items?page=2">items</a>'
        '<form action="/items"><input name="q"><input name="delete"></form>',
    )
    site = {"/": home, "/address": _links(), "/items?page=2": _links(), "/news": _links()}
    crawler, requested, client = _crawl(site)
    assert sorted(crawler.pages) == ["/", "/address", "/docs/delete-account.html", "/items"]
    acting = ("/cart/add?item=5", "/users/5/delete", "/news?unsubscribe=1")
    assert not any(r in acting or "action=remove" in r for r in requested)
    # Neither queued nor logged as a refusal ...
    assert all(r.allowed for r in client.records)
    assert crawler.skipped == {
        "state-changing link (add)": 1,
        "state-changing link (delete)": 1,
        "state-changing link (unsubscribe)": 1,
        "state-changing link (remove)": 1,
    }
    # ... and a parameter whose name is the action is not handed to the probes.
    assert crawler.params_for("/items") == ("page", "q")
    # A check that asks for such a link all the same is refused, and the
    # refusal is recorded as one made by design.
    with pytest.raises(EgressDenied, match=r"state-changing link \(delete\)"):
        client.get(BASE + "/users/5/delete")
    assert client.records[-1].reasons == [ACTION_LINK_SKIPPED] == ["state-changing link skipped"]
    assert not client.records[-1].allowed and len(requested) == len(client.records) - 1


def test_a_scan_with_the_destructive_authorization_follows_them() -> None:
    site = {"/": _links("/cart/add?item=5"), "/cart/add?item=5": _links()}
    crawler, requested, client = _crawl(site, ctx=_ctx(allow_destructive=True))
    assert "/cart/add?item=5" in requested and crawler.skipped == {}
    assert client.would_skip(BASE + "/users/5/delete") is None


def test_a_listing_does_not_take_the_whole_page_cap() -> None:
    """Two hundred ``/product/N`` links took all thirty pages; ``/search``,
    ``/account/settings`` and ``/admin/login`` were never fetched."""
    listing = [f"/product/{n}" for n in range(200)]
    listing += [f"/order/{n:08x}-aaaa-4bbb-8ccc-0123456789ab/items" for n in range(50)]
    home = (
        200,
        _HTML,
        "".join(f'<a href="{href}">x</a>' for href in listing)
        + '<a href="/account/settings">s</a><a href="/admin/login">a</a>'
        '<form action="/search"><input name="q"></form>',
    )
    crawler, requested, _client_ = _crawl({"/": home}, max_pages=30)
    pages = [r for r in requested if r not in ("/", "/robots.txt", "/sitemap.xml")]
    # The page that takes input first; then a few of each kind, and the rest.
    assert pages[0] == "/search"
    assert sorted(pages[1:]) == sorted(
        ["/product/0", "/product/1", "/product/2", "/account/settings", "/admin/login"]
        + listing[200:203]
    )
    assert crawler.skipped == {"more of the same kind of page": 197 + 47}
    assert crawler.finished and not crawler.truncated
    assert path_template("/product/17/reviews/3") == "/product/{n}/reviews/{n}"
    assert path_template("/v2/about") == "/v2/about"


# ── The run's budget and rate at the proxy; what it keeps for the request log ─


def test_the_proxy_lets_through_what_is_left_of_the_budget_and_no_more(recorder) -> None:
    port = recorder
    with ProxyThread(_live_ctx(port), max_requests=2) as proxy:
        with httpx.Client(proxy=proxy.proxy_url, trust_env=False, timeout=5) as c:
            statuses = [c.get(f"http://localhost:{port}/p{n}").status_code for n in range(4)]
            refused = c.get(f"http://localhost:{port}/p9")
        assert statuses == [200, 200, 403, 403]
        assert "Request budget reached" in refused.text
        assert proxy.allowed == 2 and proxy.over_budget == 3
        assert proxy.denials[0].endswith("the scan's request budget is used up")
        asked = proxy.drain()
        assert [(a.method, a.url, a.allowed) for a in asked] == [
            ("GET", f"http://localhost:{port}/p0", True),
            ("GET", f"http://localhost:{port}/p1", True),
            ("GET", f"http://localhost:{port}/p2", False),
            ("GET", f"http://localhost:{port}/p3", False),
            ("GET", f"http://localhost:{port}/p9", False),
        ]
        assert asked[2].reasons == ("the scan's request budget is used up",)
        assert proxy.drain() == []  # handed over once
    # Nothing past the budget reached the target.
    assert [p for _m, p, *_ in _Recorder.seen] == ["/p0", "/p1"]


def test_the_proxy_keeps_what_it_refused_with_why_and_a_tunnel_by_its_host(recorder) -> None:
    port = recorder
    with ProxyThread(_live_ctx(port), excluded_paths=("/admin",)) as proxy:
        with httpx.Client(proxy=proxy.proxy_url, trust_env=False, timeout=5) as c:
            assert c.post(f"http://localhost:{port}/x", content=b"a").status_code == 403
            assert c.get(f"http://localhost:{port}/admin/users").status_code == 403
            assert c.get("http://elsewhere.example/").status_code == 403
        # Over HTTPS the proxy sees a tunnel to a host and a port, and no more.
        opened = _raw(proxy.port, f"CONNECT localhost:{port} HTTP/1.1\r\n\r\n".encode(), 0.5)
        assert opened.startswith(b"HTTP/1.1 200")
        asked = proxy.drain()
    kept = [(a.method, a.url, a.allowed) for a in asked]
    assert kept == [
        ("POST", f"http://localhost:{port}/x", False),
        ("GET", f"http://localhost:{port}/admin/users", False),
        ("GET", "http://elsewhere.example/", False),
        ("CONNECT", f"localhost:{port}", True),
    ]
    assert "the method is not allowed" in asked[0].reasons[0]
    assert "excluded from scans" in asked[1].reasons[0]
    assert asked[2].reasons  # the egress policy's own words


def test_the_proxy_holds_an_engine_to_the_rate_it_was_told(recorder) -> None:
    """An engine that does not keep to the rate it was given is paced here:
    five requests at ten a second cannot take less than four tenths."""
    port = recorder
    with (
        ProxyThread(_live_ctx(port), rate=10) as proxy,
        httpx.Client(proxy=proxy.proxy_url, trust_env=False, timeout=5) as c,
    ):
        began = time.monotonic()
        for n in range(5):
            assert c.get(f"http://localhost:{port}/p{n}").status_code == 200
        took = time.monotonic() - began
    assert took >= 0.38, took
    # (That an unpaced proxy is quicker is not measured here: how quick depends
    # on what else the host is doing, and a test that fails on a busy host
    # says nothing of the proxy.)
    with ProxyThread(_live_ctx(port)) as proxy:
        assert proxy.rate is None
