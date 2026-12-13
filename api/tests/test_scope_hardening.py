"""Scope hardening: the port is part of the scope (in the policy, the scoped
client and the forward proxy), host names compare without their trailing dot,
and Nuclei is held to templates whose traffic the HTTP scope proxy can see."""

import asyncio
import dataclasses
import http.server
import socket
import threading
import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import httpx
import pytest

from app.scanning.egress_proxy import EgressProxy, _split_authority
from app.scanning.policy import EgressContext, evaluate
from app.scanning.proxy_thread import ProxyThread
from app.scanning.ratelimit import RateLimiter
from app.scanning.runner import build_context
from app.scanning.transport import EgressDenied, ScopedHttpClient, url_port

NOW = datetime(2026, 11, 1, 12, 0, tzinfo=UTC)
PUBLIC = ["93.184.216.34"]


def ctx(**kw) -> EgressContext:
    base = dict(
        allowed_hosts=frozenset({"api.example.test"}),
        window_start=NOW - timedelta(hours=1),
        window_end=NOW + timedelta(hours=1),
    )
    base.update(kw)
    return EgressContext(**base)


def _target(base_url: str, hostname: str):
    project = SimpleNamespace(
        window_start=NOW - timedelta(hours=1),
        window_end=NOW + timedelta(hours=1),
        allow_private_ips=False,
        allow_metadata_ip=False,
    )
    return SimpleNamespace(base_url=base_url, hostname=hostname), project


# ── Ports in the policy ──────────────────────────────────────────────────────


def test_port_outside_the_scope_is_denied() -> None:
    scoped = ctx(allowed_ports=frozenset({8443, 80, 443}))
    assert evaluate(scoped, "api.example.test", PUBLIC, NOW, 8443).allowed
    assert evaluate(scoped, "api.example.test", PUBLIC, NOW, 443).allowed
    d = evaluate(scoped, "api.example.test", PUBLIC, NOW, 22)
    assert not d.allowed and d.reasons == [
        "port 22 on api.example.test is not in the project scope"
    ]
    # A context that names no ports (built by hand) does not restrict them.
    assert evaluate(ctx(), "api.example.test", PUBLIC, NOW, 22).allowed


@pytest.mark.parametrize(
    ("base_url", "ports"),
    [
        ("https://api.example.test", {443, 80}),
        ("http://api.example.test", {80, 443}),
        ("https://api.example.test:8443/app", {8443, 80, 443}),
        ("http://api.example.test:8080", {8080, 80, 443}),
    ],
)
def test_build_context_scopes_the_targets_port_plus_80_and_443(base_url, ports) -> None:
    target, project = _target(base_url, "api.example.test")
    assert build_context(target, project).allowed_ports == frozenset(ports)


def test_url_port() -> None:
    assert url_port("https://h/") == 443 and url_port("http://h/x") == 80
    assert url_port("https://h:8443/") == 8443 and url_port("http://[::1]:81/") == 81


def test_client_refuses_another_port_on_the_scoped_host() -> None:
    sent: list[str] = []

    def sender(method, url, timeout, headers=None, body=None):
        sent.append(url)
        return 200, {}, ""

    target, project = _target("https://api.example.test:8443", "api.example.test")
    client = ScopedHttpClient(
        build_context(target, project),
        rate_limiter=RateLimiter(1000, sleep=lambda s: None),
        resolver=lambda h: PUBLIC,
        sender=sender,
        now=lambda: NOW,
    )
    client.get("https://api.example.test:8443/")
    client.get("http://api.example.test/")  # the transport check's other-scheme probe
    with pytest.raises(EgressDenied) as denied:
        client.get("https://api.example.test:9200/_cat/indices")
    assert "port 9200" in denied.value.reasons[0]
    assert len(sent) == 2
    assert client.records[-1].allowed is False and "port 9200" in client.records[-1].reasons[0]


# ── Trailing dot ─────────────────────────────────────────────────────────────


def test_a_trailing_dot_names_the_same_host_on_both_sides() -> None:
    # The target was registered with the root dot; requests may come with or without.
    target, project = _target("https://Example.com.", "Example.com.")
    scoped = build_context(target, project)
    assert scoped.allowed_hosts == frozenset({"example.com"})
    for host in ("example.com", "example.com.", "EXAMPLE.COM."):
        assert evaluate(scoped, host, PUBLIC, NOW, 443).allowed, host
    assert not evaluate(scoped, "example.com.evil.test", PUBLIC, NOW, 443).allowed
    # A hand-built context is normalised the same way.
    assert evaluate(
        ctx(allowed_hosts=frozenset({"API.example.test."})), "api.example.test", PUBLIC, NOW
    ).allowed


# ── The forward proxy ────────────────────────────────────────────────────────


class _Hello(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"hello from the target"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def two_services():
    """Two services on the same host: the target, and something else."""
    servers = [http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Hello) for _ in range(2)]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        yield tuple(s.server_address[1] for s in servers)
    finally:
        for s in servers:
            s.shutdown()
            s.server_close()


def _live_ctx(port: int) -> EgressContext:
    now = datetime.now(UTC)
    return EgressContext(
        allowed_hosts=frozenset({"localhost"}),
        allowed_ports=frozenset({port, 80, 443}),
        window_start=now - timedelta(hours=1),
        window_end=now + timedelta(hours=1),
        allow_private_ips=True,
    )


def test_proxy_forwards_the_target_port_and_refuses_the_rest(two_services) -> None:
    target_port, other_port = two_services
    with ProxyThread(_live_ctx(target_port)) as proxy:
        # trust_env=False: talk to our proxy, not the sandbox's own.
        with httpx.Client(proxy=proxy.proxy_url, trust_env=False, timeout=5) as c:
            ok = c.get(f"http://localhost:{target_port}/")
            assert ok.status_code == 200 and ok.text == "hello from the target"
            refused = c.get(f"http://localhost:{other_port}/")
            assert refused.status_code == 403
            assert "egress policy" in refused.text
        assert proxy.allowed == 1 and proxy.denied == 1
        assert f"localhost:{other_port}" in proxy.denials[0]
        assert f"port {other_port}" in proxy.denials[0]


class _KeepAlive(http.server.BaseHTTPRequestHandler):
    """A target that keeps connections open unless asked to close, as nginx does."""

    protocol_version = "HTTP/1.1"
    seen: list[dict[str, str]] = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        type(self).seen.append({k.lower(): v for k, v in self.headers.items()})
        body = self.path.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_each_plain_http_request_is_a_connection_and_a_decision_of_its_own() -> None:
    """A client that keeps its proxy connection alive (ZAP does) must not send
    its second request into a relay that no longer reads: the target is asked
    to close, so every request comes in anew and is checked."""
    _KeepAlive.seen = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _KeepAlive)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    try:
        with ProxyThread(_live_ctx(port)) as proxy:
            started = time.monotonic()
            with httpx.Client(proxy=proxy.proxy_url, trust_env=False, timeout=5) as c:
                answers = [c.get(f"http://localhost:{port}/page/{n}") for n in range(3)]
            assert [a.text for a in answers] == ["/page/0", "/page/1", "/page/2"]
            # The target did not say it would close; the client is told anyway.
            assert [a.headers["connection"] for a in answers] == ["close"] * 3
            assert time.monotonic() - started < 4  # none waited for a timeout
            assert proxy.allowed == 3 and proxy.denied == 0
    finally:
        server.shutdown()
        server.server_close()
    assert [h["connection"] for h in _KeepAlive.seen] == ["close"] * 3
    assert not any("proxy-connection" in h or "keep-alive" in h for h in _KeepAlive.seen)


class _Echo(http.server.BaseHTTPRequestHandler):
    """Answers with what it was sent: the Host it saw and the body it read."""

    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _answer(self) -> None:
        if "chunked" in (self.headers.get("Transfer-Encoding") or ""):
            body = b""
            while True:
                size = int(self.rfile.readline().split(b";")[0], 16)
                if size == 0:
                    self.rfile.readline()
                    break
                body += self.rfile.read(size)
                self.rfile.readline()
        else:
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        out = f"host={self.headers.get('Host')} body={body.decode()}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_POST = do_PUT = _answer


class _EchoServer(http.server.ThreadingHTTPServer):
    # The default backlog is 5. A test that opens twenty connections at once
    # overflowed it on a busy machine: the kernel dropped a connection the
    # proxy had been allowed to make, and the test failed on its own server
    # (the full gate of 12 December 2026, on a machine running four shards).
    request_queue_size = 128


@pytest.fixture
def echo_server():
    server = _EchoServer(("127.0.0.1", 0), _Echo)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def test_a_plain_http_request_keeps_its_body_and_the_vetted_host(echo_server) -> None:
    """An engine's POST used to arrive as headers promising a body that never
    came, so both ends waited; and a template that set its own Host reached
    whatever other site the in-scope address also serves. (A POST is relayed
    only for a scan that carries the destructive authorization.)"""
    port = echo_server
    with ProxyThread(dataclasses.replace(_live_ctx(port), allow_destructive=True)) as proxy:
        with httpx.Client(proxy=proxy.proxy_url, trust_env=False, timeout=5) as c:
            started = time.monotonic()
            posted = c.post(
                f"http://localhost:{port}/login",
                content=b"user=a&password=b",
                headers={"Host": "other-tenant.example"},
            )
            assert posted.status_code == 200, posted.text
            assert posted.text == f"host=localhost:{port} body=user=a&password=b"
            assert time.monotonic() - started < 3

            def pieces():
                yield b"first,"
                yield b"second"

            streamed = c.post(f"http://localhost:{port}/upload", content=pieces())
            assert streamed.text == f"host=localhost:{port} body=first,second"
            plain = c.get(f"http://localhost:{port}/")
            assert plain.text == f"host=localhost:{port} body="
        assert proxy.allowed == 3 and proxy.denied == 0


def test_the_proxy_tries_each_vetted_address_in_turn(echo_server) -> None:
    """A name with an address this machine cannot reach (an AAAA record and no
    IPv6 route) must not turn every request into a 502 — and so an engine's
    whole run into "0 findings"."""
    port = echo_server
    unreachable = "127.0.0.2"  # nothing listens there
    for scheme in ("http", "connect"):
        with ProxyThread(
            _live_ctx(port), resolver=lambda host: [unreachable, "127.0.0.1"]
        ) as proxy:
            if scheme == "http":
                with httpx.Client(proxy=proxy.proxy_url, trust_env=False, timeout=5) as c:
                    assert c.get(f"http://localhost:{port}/").status_code == 200
            else:
                with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as sock:
                    sock.sendall(f"CONNECT localhost:{port} HTTP/1.1\r\n\r\n".encode())
                    assert b" 200 " in sock.recv(200)
            assert proxy.allowed == 1


def test_a_slow_lookup_does_not_hold_up_the_proxy(echo_server) -> None:
    """The lookup ran on the proxy's event loop: every connection waited for
    every other one's, so a 200 ms resolver held an engine to 5 requests a
    second whatever its rate. A host's answer is now looked up off the loop,
    once, and reused for a while."""
    from concurrent.futures import ThreadPoolExecutor

    port = echo_server
    lookups: list[str] = []

    def slow(host: str) -> list[str]:
        lookups.append(host)
        time.sleep(0.2)
        return ["127.0.0.1"]

    with ProxyThread(_live_ctx(port), resolver=slow) as proxy:

        def one(_: int) -> int:
            with httpx.Client(proxy=proxy.proxy_url, trust_env=False, timeout=5) as c:
                return c.get(f"http://localhost:{port}/").status_code

        started = time.monotonic()
        with ThreadPoolExecutor(20) as pool:
            codes = list(pool.map(one, range(40)))
        elapsed = time.monotonic() - started
    assert codes == [200] * 40
    # One lookup for the burst, not one per connection (40 x 0.2 s = 8 s).
    assert lookups == ["localhost"]
    assert elapsed < 3, elapsed


def test_a_failed_lookup_is_tried_again() -> None:
    answers = [[], ["93.184.216.34"]]
    proxy = EgressProxy(ctx(), resolver=lambda host: answers.pop(0), now=lambda: NOW)

    async def run() -> tuple[list[str], list[str]]:
        first = (await proxy._check("api.example.test", 443))[1]
        second = (await proxy._check("api.example.test", 443))[1]
        return first, second

    assert asyncio.run(run()) == ([], ["93.184.216.34"])


def test_resolved_addresses_keep_the_resolvers_order(monkeypatch) -> None:
    from app.scanning import egress_proxy

    answers = [(0, 0, 0, "", (ip, 0)) for ip in ("192.0.2.9", "192.0.2.1", "192.0.2.9")]
    monkeypatch.setattr(egress_proxy.socket, "getaddrinfo", lambda *a, **k: answers)
    assert egress_proxy._resolve("x.test") == ["192.0.2.9", "192.0.2.1"]


def test_proxy_refuses_connect_to_another_port(two_services) -> None:
    target_port, other_port = two_services

    async def connect(proxy_port: int, authority: str) -> str:
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
        writer.write(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
        await writer.drain()
        line = (await reader.readline()).decode()
        writer.close()
        return line

    async def run() -> tuple[str, str, str, list[str]]:
        proxy = EgressProxy(_live_ctx(target_port))
        port = await proxy.start()
        try:
            allowed = await connect(port, f"localhost:{target_port}")
            other = await connect(port, f"localhost:{other_port}")
            ssh = await connect(port, "localhost:22")
            return allowed, other, ssh, list(proxy.denials)
        finally:
            await proxy.stop()

    allowed, other, ssh, denials = asyncio.run(run())
    assert " 200 " in allowed
    assert " 403 " in other and " 403 " in ssh
    assert denials[0].startswith(f"CONNECT localhost:{other_port}")
    assert "port 22 on localhost is not in the project scope" in denials[1]


def test_connect_authority_parsing() -> None:
    assert _split_authority("app.example:8443") == ("app.example", 8443)
    assert _split_authority("[2001:db8::1]:443") == ("2001:db8::1", 443)
    assert _split_authority("app.example") == ("app.example", 443)
    assert _split_authority("app.example:http")[1] is None
    assert _split_authority("app.example:99999")[1] is None


# ── Nuclei ───────────────────────────────────────────────────────────────────


def test_nuclei_is_held_to_http_templates() -> None:
    from app.scanning.engines import NucleiEngine

    cmd = NucleiEngine().command("https://t.example/", "http://127.0.0.1:9", "/tpl")
    assert cmd[cmd.index("-pt") + 1] == "http"
    # …alongside the proxy it must go through.
    assert cmd[cmd.index("-proxy") + 1] == "http://127.0.0.1:9"
