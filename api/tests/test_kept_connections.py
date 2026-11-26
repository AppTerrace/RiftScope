"""A scan keeps its connection to the target open between requests, and looks
the target's address up once in a while rather than before every request.

Neither may widen what a request can reach, nor loosen what holds it: every
request is still decided on its own, goes only to an address vetted for it,
is held to its wall-clock limit and gives way to a halt.
"""

from __future__ import annotations

import http.server
import secrets
import socket
import threading
import time
from datetime import UTC, datetime, timedelta
from typing import ClassVar
from urllib.parse import parse_qs

import httpx
import pytest

from app.enums import ScanIntensity, ScanProfile, ScanStatus, TargetAuthKind
from app.scanning import settings as scan_settings
from app.scanning import transport
from app.scanning.auth import AuthSession, build_auth_spec
from app.scanning.planner import build_plan
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import (
    EgressDenied,
    KeptConnections,
    RequestFailed,
    ScopedHttpClient,
    pinned_send,
)

from .test_scan_engine import _approved_scan
from .test_scans import _ready_scannable_target

NOW = datetime(2026, 6, 1, tzinfo=UTC)


@pytest.fixture(autouse=True)
def _no_outbound_proxy(monkeypatch) -> None:
    monkeypatch.setattr(transport, "_outbound_proxy_applies", lambda url: False)


class _Target:
    """A small HTTP/1.1 server that keeps connections open, counts them, and
    can be told to misbehave.

    Each answer's body is ``<connection number>:<path>``. A request for a path
    in ``swallow`` is read and the connection closed without an answer — once
    per path — as a target does that closed a connection in the moment the
    request left. ``/drip`` sends a body one byte at a time, without end.
    """

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.connections = 0
        self.closed = 0
        self.requests: list[tuple[int, str, str]] = []  # (connection, method, path)
        self.swallow: set[str] = set()
        self._stop = threading.Event()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self._serve, args=(conn, self.connections), daemon=True).start()

    def _serve(self, conn: socket.socket, number: int) -> None:
        reader = conn.makefile("rb")
        try:
            while True:
                line = reader.readline()
                if not line:
                    return
                method, path = line.decode().split()[:2]
                length = 0
                while True:
                    header = reader.readline()
                    if header in (b"\r\n", b"\n", b""):
                        break
                    if header.lower().startswith(b"content-length:"):
                        length = int(header.split(b":")[1])
                if length:
                    reader.read(length)
                self.requests.append((number, method, path))
                if path in self.swallow:
                    self.swallow.discard(path)
                    return
                if path == "/drip":
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")
                    while not self._stop.is_set():
                        conn.sendall(b"x")
                        time.sleep(0.05)
                    return
                body = f"{number}:{path}".encode()
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n"
                )
                if method != "HEAD":
                    conn.sendall(body)
        except OSError:
            pass
        finally:
            self.closed += 1
            reader.close()
            conn.close()

    def stop(self) -> None:
        self._stop.set()
        self.sock.close()


@pytest.fixture
def target():
    server = _Target()
    try:
        yield server
    finally:
        server.stop()


def _ctx(**kw) -> EgressContext:
    return EgressContext(
        allowed_hosts=frozenset({"app.example.test"}),
        window_start=NOW - timedelta(days=1),
        window_end=NOW + timedelta(days=1),
        allow_private_ips=True,
        **kw,
    )


def _client(resolver=lambda host: ["127.0.0.1"], **kw) -> ScopedHttpClient:
    kw.setdefault("now", lambda: NOW)
    return ScopedHttpClient(
        _ctx(), rate_limiter=RateLimiter(1000, sleep=lambda s: None), resolver=resolver, **kw
    )


def _get(kept: KeptConnections | None, port: int, path: str, **kw):
    kw.setdefault("ips", ["127.0.0.1"])
    return pinned_send("GET", f"http://app.example.test:{port}{path}", 5.0, connections=kept, **kw)


# ── One connection, many requests ────────────────────────────────────────────


def test_a_scans_requests_share_one_connection(target) -> None:
    url = f"http://app.example.test:{target.port}"
    with _client(keep_connections=True) as client:
        bodies = [client.get(f"{url}/page/{n}").text for n in range(5)]
        client.request("HEAD", f"{url}/head")
        client.request("OPTIONS", f"{url}/options")
        assert bodies == [f"1:/page/{n}" for n in range(5)]
        assert target.connections == 1
        assert client.connections_reused == 6
        # Each of them was vetted, counted and logged like any request.
        assert client.request_count == 7 and client.sent == 7
    # Closing the client closes what it held open.
    _wait_for(lambda: target.closed == 1)


def test_without_asking_every_request_opens_its_own_connection(target) -> None:
    """A retest, a test login, a webhook: callers that never close a client
    keep nothing open."""
    client = _client()
    for n in range(3):
        client.get(f"http://app.example.test:{target.port}/page/{n}")
    assert target.connections == 3 and client.connections_reused == 0
    for n in range(2):
        pinned_send("GET", f"http://app.example.test:{target.port}/x{n}", 5.0, ips=["127.0.0.1"])
    assert target.connections == 5
    _wait_for(lambda: target.closed == 5)


def test_a_request_that_changes_something_gets_its_own_connection(target) -> None:
    """A login or a destructive probe is not sent down a connection that may
    turn out to be closed: finding that out would mean sending it twice."""
    kept = KeptConnections()
    try:
        assert _get(kept, target.port, "/a")[2] == "1:/a"
        url = f"http://app.example.test:{target.port}/login"
        for _ in range(2):
            pinned_send("POST", url, 5.0, None, b"user=a", ips=["127.0.0.1"], connections=kept)
        pinned_send("DELETE", url, 5.0, ips=["127.0.0.1"], connections=kept)
        assert [c for c, _m, _p in target.requests] == [1, 2, 3, 4]
        # And the kept connection is still there for the next read.
        assert _get(kept, target.port, "/b")[2] == "1:/b"
        assert kept.reused == 1
    finally:
        kept.close()


# ── A kept connection the target closed ──────────────────────────────────────


def test_a_connection_the_target_closed_is_replaced_and_the_request_sent_once_more(
    target,
) -> None:
    kept = KeptConnections()
    try:
        assert _get(kept, target.port, "/first")[2] == "1:/first"
        target.swallow.add("/second")  # closed as the request arrives
        assert _get(kept, target.port, "/second")[2] == "2:/second"
        assert target.requests == [
            (1, "GET", "/first"),
            (1, "GET", "/second"),
            (2, "GET", "/second"),
        ]
        # The new connection is kept in its turn.
        assert _get(kept, target.port, "/third")[2] == "2:/third"
    finally:
        kept.close()


def test_a_request_is_sent_again_once_not_twice(target) -> None:
    """A target that drops the request on a new connection too is not asked a
    third time: that is its answer, and the check is told there was none."""
    kept = KeptConnections()
    try:
        _get(kept, target.port, "/first")
        target.swallow.add("/gone")
        real_serve = target._serve

        def also_swallow(conn, number):  # the retry's connection drops it too
            target.swallow.add("/gone")
            real_serve(conn, number)

        target._serve = also_swallow
        with pytest.raises((httpx.RemoteProtocolError, httpx.ReadError)):
            _get(kept, target.port, "/gone")
        assert [p for _c, _m, p in target.requests].count("/gone") == 2
    finally:
        kept.close()


def test_a_request_dropped_on_its_own_new_connection_is_not_sent_again(target) -> None:
    """Sending once more is for a connection found closed, not for a target
    that hangs up on the request: no kept connection was involved."""
    kept = KeptConnections()
    try:
        target.swallow.add("/dropped")
        with pytest.raises((httpx.RemoteProtocolError, httpx.ReadError)):
            _get(kept, target.port, "/dropped")
        assert target.requests == [(1, "GET", "/dropped")]
    finally:
        kept.close()


def test_the_client_reports_an_unanswered_request_as_before(target) -> None:
    with _client(keep_connections=True) as client:
        target.swallow.add("/dropped")
        with pytest.raises(RequestFailed):
            client.get(f"http://app.example.test:{target.port}/dropped")
        rec = client.records[-1]
        assert rec.allowed and rec.status is None and not rec.got_answer
        # The run goes on, on a new connection.
        assert client.get(f"http://app.example.test:{target.port}/next").text == "2:/next"


# ── What a kept connection may carry ─────────────────────────────────────────


def test_a_kept_connection_is_used_only_for_the_address_vetted_now() -> None:
    """The host moved: the next request is vetted against its new address and
    connects there, whatever is still open to the old one."""
    old = _Target("127.0.0.1")
    try:
        new = _Target("127.0.0.2", old.port)
    except OSError:
        old.stop()
        pytest.skip("no second loopback address on this machine")
    kept = KeptConnections()
    try:
        assert _get(kept, old.port, "/a", ips=["127.0.0.1"])[2] == "1:/a"
        assert _get(kept, old.port, "/b", ips=["127.0.0.2"])[2] == "1:/b"
        assert [p for _c, _m, p in old.requests] == ["/a"]
        assert [p for _c, _m, p in new.requests] == ["/b"]
    finally:
        kept.close()
        old.stop()
        new.stop()


def test_a_kept_connection_is_not_shared_between_names(target) -> None:
    """Two names at one address are two sites: a connection opened for one
    (and, over HTTPS, verified for it) never carries a request for the other."""
    kept = KeptConnections()
    try:
        for name in ("app.example.test", "other.example.test", "app.example.test"):
            pinned_send(
                "GET", f"http://{name}:{target.port}/", 5.0, ips=["127.0.0.1"], connections=kept
            )
        assert [c for c, _m, _p in target.requests] == [1, 2, 1]
    finally:
        kept.close()


def test_every_request_on_a_kept_connection_is_still_decided(target) -> None:
    """Scope, port and window are asked before each request; an open
    connection is not a standing permission."""
    clock = {"now": NOW}
    url = f"http://app.example.test:{target.port}"
    with _client(keep_connections=True, now=lambda: clock["now"]) as client:
        client.get(f"{url}/a")
        clock["now"] = NOW + timedelta(days=2)  # the window closed
        with pytest.raises(EgressDenied) as denied:
            client.get(f"{url}/b")
        assert "outside the authorization window" in denied.value.reasons
        assert [p for _c, _m, p in target.requests] == ["/a"]


# ── Limits that hold on a kept connection ────────────────────────────────────


def test_a_dripped_response_on_a_kept_connection_is_cut_off_at_the_limit(
    target, monkeypatch
) -> None:
    """The limit is the request's own: a connection that outlived an earlier
    request is not still held to (or excused by) that one's."""
    monkeypatch.setattr(transport, "MIN_TOTAL_TIMEOUT", 1.0)
    kept = KeptConnections()
    try:
        _get(kept, target.port, "/a")
        time.sleep(1.2)  # longer than the limit the first request had
        started = time.monotonic()
        try:
            # Each byte arrives inside the socket timeout; the response never ends.
            status, _h, text = pinned_send(
                "GET",
                f"http://app.example.test:{target.port}/drip",
                0.25,
                ips=["127.0.0.1"],
                connections=kept,
            )
        except httpx.TimeoutException:  # cut off inside a read: also bounded
            status, text = None, ""
        took = time.monotonic() - started
        assert 0.5 < took < 4, f"held for {took:.1f}s"
        if status is not None:
            assert status == 200 and 0 < len(text) < 100000
        # It went down the kept connection, once; what is left of that
        # connection is not used again.
        assert target.requests == [(1, "GET", "/a"), (1, "GET", "/drip")]
        assert _get(kept, target.port, "/b")[2] == "2:/b"
    finally:
        kept.close()


def test_a_halt_ends_a_request_on_a_kept_connection(target) -> None:
    halted = threading.Event()
    kept = KeptConnections()
    try:
        _get(kept, target.port, "/a")
        threading.Timer(0.3, halted.set).start()
        started = time.monotonic()
        with pytest.raises(httpx.ReadError, match="halted"):
            pinned_send(
                "GET",
                f"http://app.example.test:{target.port}/drip",
                5.0,
                ips=["127.0.0.1"],
                should_abort=halted.is_set,
                connections=kept,
            )
        assert time.monotonic() - started < 3
        # Halted means nothing more leaves: the request is not sent again.
        assert target.requests == [(1, "GET", "/a"), (1, "GET", "/drip")]
    finally:
        kept.close()


# ── Looking the host up ──────────────────────────────────────────────────────


def _counting_resolver(answers: list[list[str]]):
    calls: list[str] = []

    def resolver(host: str) -> list[str]:
        calls.append(host)
        return answers[min(len(calls), len(answers)) - 1]

    return resolver, calls


def _sender(method, url, timeout, headers=None, body=None):
    return 200, {}, ""


def test_a_host_is_looked_up_once_for_many_requests() -> None:
    resolver, calls = _counting_resolver([["93.184.216.34"]])
    client = ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"app.example.test"}),
            window_start=NOW - timedelta(days=1),
            window_end=NOW + timedelta(days=1),
        ),
        rate_limiter=RateLimiter(1000, sleep=lambda s: None),
        resolver=resolver,
        sender=_sender,
        now=lambda: NOW,
    )
    for n in range(20):
        assert client.get(f"http://app.example.test/{n}").resolved_ips == ["93.184.216.34"]
    assert calls == ["app.example.test"]


def test_a_lookup_goes_stale(monkeypatch) -> None:
    resolver, calls = _counting_resolver([["93.184.216.34"], ["10.0.0.5"]])
    client = _client(resolver=resolver, sender=_sender)
    client.ctx = EgressContext(
        allowed_hosts=frozenset({"app.example.test"}),
        window_start=NOW - timedelta(days=1),
        window_end=NOW + timedelta(days=1),
    )
    client.get("http://app.example.test/a")
    client.get("http://app.example.test/b")
    assert len(calls) == 1
    # RESOLVE_TTL later the host is asked for again — and its new, private
    # address is refused like any other.
    clock = time.monotonic()
    monkeypatch.setattr(transport.time, "monotonic", lambda: clock + transport.RESOLVE_TTL + 1)
    with pytest.raises(EgressDenied) as denied:
        client.get("http://app.example.test/c")
    assert "private address 10.0.0.5" in denied.value.reasons[0]
    assert len(calls) == 2


def test_an_unanswered_request_makes_the_next_one_look_the_host_up_again() -> None:
    resolver, calls = _counting_resolver([["93.184.216.34"]])
    outcomes = iter([OSError("connection refused"), (200, {}, "")])

    def sender(method, url, timeout, headers=None, body=None):
        outcome = next(outcomes)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    client = _client(resolver=resolver, sender=sender)
    with pytest.raises(RequestFailed):
        client.get("http://app.example.test/a")
    client.get("http://app.example.test/b")
    assert len(calls) == 2


def test_a_host_that_does_not_resolve_is_asked_for_again() -> None:
    resolver, calls = _counting_resolver([[], ["127.0.0.1"]])
    client = _client(resolver=resolver, sender=_sender)
    with pytest.raises(EgressDenied):
        client.get("http://app.example.test/a")
    client.get("http://app.example.test/b")
    assert len(calls) == 2


# ── A whole run ──────────────────────────────────────────────────────────────


class _Site(http.server.BaseHTTPRequestHandler):
    """A plain site that keeps connections open, as a web server does."""

    protocol_version = "HTTP/1.1"
    opened = 0
    closed = 0

    def setup(self) -> None:
        type(self).opened += 1
        super().setup()

    def finish(self) -> None:
        super().finish()
        type(self).closed += 1

    def log_message(self, *args) -> None:
        pass

    def _answer(self) -> None:
        found = self.path.split("?")[0] == "/"
        body = b"<html><head><title>Site</title></head><body>hello</body></html>" if found else b""
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_HEAD = do_OPTIONS = _answer


def test_a_run_sends_its_requests_down_a_connection_it_keeps_and_closes(db, make_project) -> None:
    from app.scanning.runner import execute

    _Site.opened = _Site.closed = 0
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        scan_target = _ready_scannable_target(db, make_project, server.server_address[1])
        cfg = scan_settings.ScanSettings(rate_thorough=50)
        plan = build_plan(ScanProfile.FULL, ScanIntensity.THOROUGH, scan_target, settings=cfg)
        scan = _approved_scan(db, scan_target, plan)
        execute(db, scan)
        db.commit()

        assert scan.status == ScanStatus.COMPLETED, scan.error
        assert scan.requests_made > 50
        # Not one connection per request — a handful for the whole run.
        assert 0 < _Site.opened <= 5, _Site.opened
        # And none is left open on the target once the run has ended.
        _wait_for(lambda: _Site.closed == _Site.opened)
    finally:
        server.shutdown()
        server.server_close()


class _WatchingEngine:
    """Stands in for Nuclei: notes how many of the run's connections are
    still open on the target while the engine is at work."""

    engine = None  # set in the test (the enum lives in app.enums)
    open_meanwhile: int | None = None

    def is_available(self) -> bool:
        return True

    def run(self, base_url, proxy_url, **kw):
        from app.scanning.engines import EngineResult

        _wait_for(lambda: _Site.closed == _Site.opened)
        self.open_meanwhile = _Site.opened - _Site.closed
        return EngineResult(self.engine, True, [], "", 0, False)


def test_nothing_is_left_open_on_the_target_while_an_engine_runs(
    db, make_project, monkeypatch
) -> None:
    """An engine sends through the scope proxy and can take an hour: the
    built-in client's connection does not sit on the target all that time."""
    from app.enums import ScanEngine
    from app.scanning import runner

    engine = _WatchingEngine()
    engine.engine = ScanEngine.NUCLEI
    monkeypatch.setitem(runner.ENGINES, ScanEngine.NUCLEI, engine)
    _Site.opened = _Site.closed = 0
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        scan_target = _ready_scannable_target(db, make_project, server.server_address[1])
        plan = build_plan(
            ScanProfile.FULL,
            ScanIntensity.PASSIVE,
            scan_target,
            use_nuclei=True,
            nuclei_available=True,
            settings=scan_settings.ScanSettings(rate_passive=50),
        )
        scan = _approved_scan(db, scan_target, plan)
        runner.execute(db, scan)
        db.commit()
        assert scan.status == ScanStatus.COMPLETED, scan.error
        assert _Site.opened > 0 and engine.open_meanwhile == 0
    finally:
        server.shutdown()
        server.server_close()


class _AskingEngine:
    """Stands in for an engine that sends: ``wants`` GETs to the target,
    through the scope proxy it is handed, noting how each was answered."""

    engine = None  # set in the test

    def __init__(self, port: int, wants: int) -> None:
        self.port, self.wants = port, wants
        self.statuses: list[int] = []

    def is_available(self) -> bool:
        return True

    def run(self, base_url, proxy_url, **kw):
        from app.scanning.engines import EngineResult

        self.rate_told = kw.get("rate_limit")
        with httpx.Client(proxy=proxy_url, trust_env=False, timeout=5) as c:
            self.statuses = [
                c.get(f"http://localhost:{self.port}/?engine={n}&key=ENGINEKEY").status_code
                for n in range(self.wants)
            ]
        return EngineResult(self.engine, True, [], "")


def test_what_an_engine_sends_is_logged_and_counted_against_the_runs_budget(
    db, make_project, monkeypatch
) -> None:
    """An engine's traffic is the run's traffic: each request it asked the
    scope proxy for is in the request log under the engine's name, and the
    run's request budget stops it where it stops the built-in checks."""
    from sqlalchemy import select

    from app.enums import ScanEngine
    from app.models import ScanRequest
    from app.scanning import runner

    _Site.opened = _Site.closed = 0
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]

    def run_with(engine, **settings):
        engine.engine = ScanEngine.NUCLEI
        monkeypatch.setitem(runner.ENGINES, ScanEngine.NUCLEI, engine)
        plan = build_plan(
            ScanProfile.FULL,
            ScanIntensity.PASSIVE,
            scan_target,
            use_nuclei=True,
            nuclei_available=True,
            settings=scan_settings.ScanSettings(rate_passive=50, **settings),
        )
        scan = _approved_scan(db, scan_target, plan)
        runner.execute(db, scan)
        db.commit()
        assert scan.status == ScanStatus.COMPLETED, scan.error
        rows = db.scalars(
            select(ScanRequest)
            .where(ScanRequest.scan_id == scan.id, ScanRequest.check == "nuclei")
            .order_by(ScanRequest.seq)
        ).all()
        return scan, rows

    try:
        scan_target = _ready_scannable_target(db, make_project, port)
        # A run with room: everything the engine asked for went out, is logged
        # as it was asked, and the engine was told the plan's own rate.
        engine = _AskingEngine(port, wants=4)
        scan, rows = run_with(engine, nuclei_rate_limit=500)
        assert engine.statuses == [200] * 4 and engine.rate_told == 50
        assert [(r.method, r.allowed) for r in rows] == [("GET", True)] * 4
        assert rows[0].url.startswith(f"http://localhost:{port}/?engine=0&key=")
        assert "over_budget" not in scan.engines["nuclei"]
        sent_by_the_checks = scan.requests_made - scan.requests_blocked
        assert sent_by_the_checks > 0

        # The same run with three requests left when the engine starts: three
        # go out, the rest are refused, and the coverage says so.
        engine = _AskingEngine(port, wants=6)
        scan, rows = run_with(
            engine, nuclei_rate_limit=500, max_requests_per_scan=sent_by_the_checks + 3
        )
        assert engine.statuses == [200, 200, 200, 403, 403, 403]
        assert [r.allowed for r in rows] == [True, True, True, False, False, False]
        assert rows[3].reasons == ["the scan's request budget is used up"]
        entry = scan.engines["nuclei"]
        assert entry["over_budget"] == 3
        assert (
            "the scan's request budget was used up: 3 of its requests were not sent"
            in (entry["incomplete"])
        )
        assert scan.partial_reason and "nuclei" in scan.partial_reason.lower()

        # A run whose checks used all of it: the engine is not started.
        engine = _AskingEngine(port, wants=2)
        scan, rows = run_with(
            engine, nuclei_rate_limit=500, max_requests_per_scan=sent_by_the_checks
        )
        assert engine.statuses == [] and rows == []
        assert "not run — the request budget was reached" in scan.engines["nuclei"]["detail"]
    finally:
        server.shutdown()
        server.server_close()


def _wait_for(condition, seconds: float = 3.0) -> None:
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, "condition not met in time"
        time.sleep(0.02)


# ── Whose cookies ────────────────────────────────────────────────────────────


class _SessionSite:
    """A site that hands a visitor a session with its login page, keeps that
    session at sign-in (as many do), and takes a sign-in only with the token
    the page of *that* session carried. ``/whoami`` says who a request is."""

    USERS: ClassVar[dict[str, str]] = {"admin": "admin-pass-1", "guest": "guest-pass-22"}

    def __init__(self) -> None:
        site = self
        self.sessions: dict[str, dict[str, str]] = {}

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: object) -> None:
                pass

            def _sid(self) -> str:
                cookie = self.headers.get("Cookie") or ""
                return dict(p.strip().split("=", 1) for p in cookie.split(";") if "=" in p).get(
                    "sid", ""
                )

            def _say(self, status: int, text: str, headers: dict[str, str] | None = None) -> None:
                body = text.encode()
                self.send_response(status)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                sid = self._sid()
                session = site.sessions.get(sid)
                if self.path == "/whoami":
                    return self._say(200, f"You are {(session or {}).get('user') or 'nobody'}.")
                headers = {}
                if session is None:
                    sid = secrets.token_hex(8)
                    session = site.sessions[sid] = {}
                    headers["Set-Cookie"] = f"sid={sid}; Path=/; HttpOnly"
                session["token"] = secrets.token_hex(8)
                self._say(
                    200,
                    '<form action="/login" method="post">'
                    f'<input type="hidden" name="token" value="{session["token"]}">'
                    '<input name="username"><input type="password" name="password">'
                    "</form>",
                    headers,
                )

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
                session = site.sessions.get(self._sid())
                ok = (
                    session is not None
                    and form.get("token") == session.get("token")
                    and site.USERS.get(form.get("username", "")) == form.get("password")
                )
                if ok and session is not None:
                    session["user"] = form["username"]
                self._say(302, "", {"Location": "/whoami" if ok else "/login"})

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def session(self, user: str) -> AuthSession:
        spec = build_auth_spec(
            kind=TargetAuthKind.FORM,
            config={
                "login_url": f"{self.url}/login",
                "login_method": "POST",
                "login_format": "form",
                "username_field": "username",
                "password_field": "password",
                "username": user,
                "prefetch_login": True,
                "extra_fields": {},
                "logged_in_url": f"{self.url}/whoami",
                "logged_in_contains": f"You are {user}",
            },
            secret={"password": self.USERS[user]},
        )
        return AuthSession(spec, self.url)


@pytest.fixture
def session_site():
    site = _SessionSite()
    try:
        yield site
    finally:
        site.server.shutdown()
        site.server.server_close()


@pytest.mark.parametrize("kept", [True, False])
def test_a_kept_connection_remembers_nobodys_cookies(session_site, kept: bool) -> None:
    """The client that keeps a run's connections open serves every asker of
    the run. A cookie one answer set must not ride with the next request:
    asked as nobody, the site must see nobody — and a further account must
    be able to sign in with the session its own login page gave it."""
    ctx = EgressContext(
        allowed_hosts=frozenset({"127.0.0.1"}),
        window_start=datetime.now(UTC) - timedelta(hours=1),
        window_end=datetime.now(UTC) + timedelta(hours=1),
        allow_private_ips=True,
    )
    with ScopedHttpClient(
        ctx,
        rate_limiter=RateLimiter(1000.0),
        auth=session_site.session("admin"),
        keep_connections=kept,
    ) as client:
        client.prepare()
        url = session_site.url
        assert "You are admin" in client.get(f"{url}/whoami").text
        # Asked as nobody, after answers that set and carried the session.
        assert "You are nobody" in client.request("GET", f"{url}/whoami", anonymous=True).text
        # A further account signs in with its own session, and is itself.
        guest = session_site.session("guest")
        client.sign_in(guest, "guest")
        assert "You are guest" in client.request("GET", f"{url}/whoami", session=guest).text
        assert "You are nobody" in client.request("GET", f"{url}/whoami", anonymous=True).text
        assert "You are admin" in client.get(f"{url}/whoami").text
