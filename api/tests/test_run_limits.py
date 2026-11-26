"""What ends a run's asking besides its request budget: the time a scan may
take, a target that stops answering, and a target that asks to be asked more
slowly.

Each is a kind of spent budget (``RequestBudgetExhausted``): what was found
is kept, the run says what it did not get to, and nothing more is sent than
it takes to know.
"""

from __future__ import annotations

import contextlib
import http.server
import socket
import threading
import time
from datetime import UTC, datetime, timedelta

import pytest

from app.enums import ScanIntensity, ScanProfile, ScanStatus
from app.scanning import runner, transport
from app.scanning import settings as scan_settings
from app.scanning.planner import build_plan
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import (
    RequestBudgetExhausted,
    RequestFailed,
    RequestRecord,
    ScopedHttpClient,
    TargetNotAnswering,
    TimeLimitReached,
    retry_after,
)

from .test_scan_engine import _approved_scan
from .test_scans import _ready_scannable_target

NOW = datetime(2026, 6, 1, tzinfo=UTC)
A = "http://app.example.test"


@pytest.fixture(autouse=True)
def _no_outbound_proxy(monkeypatch) -> None:
    monkeypatch.setattr(transport, "_outbound_proxy_applies", lambda url: False)


class _Clock:
    """A clock a test moves, and a sleep that moves it."""

    def __init__(self) -> None:
        self.t = 1000.0
        self.slept: list[float] = []

    def __call__(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.t += seconds


def _client(sender, clock: _Clock | None = None, *, destructive: bool = False, **kw):
    clock = clock or _Clock()
    ctx = EgressContext(
        allowed_hosts=frozenset({"app.example.test"}),
        window_start=NOW - timedelta(days=1),
        window_end=NOW + timedelta(days=1),
        allow_private_ips=True,
        allow_destructive=destructive,
    )
    return ScopedHttpClient(
        ctx,
        rate_limiter=RateLimiter(10, clock=clock, sleep=clock.sleep),
        resolver=lambda host: ["127.0.0.1"],
        sender=sender,
        now=lambda: NOW,
        clock=clock,
        **kw,
    )


def _ok(method, url, timeout, headers, body):
    return 200, {}, "ok"


def _refuses(method, url, timeout, headers, body):
    raise ConnectionRefusedError("[Errno 111] Connection refused")


# ── How long a scan may run ──────────────────────────────────────────────────


def test_a_run_past_its_time_limit_sends_nothing_more() -> None:
    clock = _Clock()
    client = _client(_ok, clock, max_seconds=600)
    assert client.get(f"{A}/").status == 200
    assert client.seconds_left == pytest.approx(600, abs=1)
    clock.t += 601
    with pytest.raises(TimeLimitReached) as e:
        client.get(f"{A}/next")
    # A kind of spent budget: whatever ends its asking on one does on this.
    assert isinstance(e.value, RequestBudgetExhausted) and e.value.final
    assert e.value.reached == "the scan's time limit of 10 min was reached"
    assert client.seconds_left == 0 and client.sent == 1
    # No limit, no end.
    free = _client(_ok, clock)
    clock.t += 10**6
    assert free.get(f"{A}/").status == 200 and free.seconds_left is None


def test_a_time_limit_is_said_in_a_persons_units() -> None:
    assert TimeLimitReached(45).reached == "the scan's time limit of 45 s was reached"
    assert TimeLimitReached(5400).reached == "the scan's time limit of 90 min was reached"
    assert TimeLimitReached(14400).reached == "the scan's time limit of 4 h was reached"


# ── A target that stops answering ────────────────────────────────────────────


def test_asking_stops_after_ten_requests_in_a_row_went_unanswered() -> None:
    client = _client(_refuses)
    for n in range(10):
        with pytest.raises(RequestFailed):
            client.get(f"{A}/p{n}")
    with pytest.raises(TargetNotAnswering) as e:
        client.get(f"{A}/p10")
    # It ends what was being asked, not the run: the next stage asks again.
    assert isinstance(e.value, RequestBudgetExhausted) and not e.value.final
    assert e.value.reached == "the target left 10 requests in a row unanswered"
    assert client.sent == 10 and len(client.records) == 10  # the eleventh never left
    assert client.not_answering(f"{A}/anything")
    # Another origin of the same host is judged by its own answers: the TLS
    # port being closed says nothing of the site.
    assert not client.not_answering("https://app.example.test/")


def test_an_answer_in_between_starts_the_count_again() -> None:
    answers = iter([False] * 9 + [True] + [False] * 9 + [True])

    def sender(method, url, timeout, headers, body):
        if next(answers):
            return 500, {}, "an error page is an answer"
        raise TimeoutError("timed out")

    client = _client(sender)
    for n in range(20):
        with contextlib.suppress(RequestFailed):
            client.get(f"{A}/p{n}")
    assert client.sent == 20 and not client.not_answering(f"{A}/")


def test_a_target_that_stopped_answering_is_asked_once_whether_it_does_again() -> None:
    state = {"up": False}

    def sender(method, url, timeout, headers, body):
        if not state["up"]:
            raise ConnectionRefusedError("refused")
        return 200, {}, "ok"

    client = _client(sender)
    assert client.answering(f"{A}/")  # nothing against it yet: not asked
    assert client.sent == 0
    for n in range(10):
        with pytest.raises(RequestFailed):
            client.get(f"{A}/p{n}")
    # Still down: one request to know, logged and counted like any.
    assert not client.answering(f"{A}/")
    assert client.sent == 11 and client.records[-1].method == "GET"
    assert client.not_answering(f"{A}/")
    # Back: the one request that finds out opens it again.
    state["up"] = True
    assert client.answering(f"{A}/")
    assert client.sent == 12 and not client.not_answering(f"{A}/")
    assert client.get(f"{A}/page").status == 200


def test_the_count_can_be_switched_off() -> None:
    client = _client(_refuses, unanswered_in_a_row=0)
    for n in range(25):
        with pytest.raises(RequestFailed):
            client.get(f"{A}/p{n}")
    assert client.sent == 25


# ── A target that asks to be asked more slowly ───────────────────────────────


def test_retry_after_is_read_in_both_its_forms() -> None:
    assert retry_after({"retry-after": "7"}) == 7.0
    assert retry_after({"retry-after": " 120 "}) == 120.0
    assert retry_after({}) is None and retry_after({"retry-after": "soon"}) is None
    at = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
    assert retry_after({"retry-after": "Mon, 01 Jun 2026 12:00:20 GMT"}, at) == 20.0
    assert retry_after({"retry-after": "Mon, 01 Jun 2026 11:00:00 GMT"}, at) == 0.0  # past


def test_the_wait_a_target_asks_for_is_kept_and_the_request_sent_once_more() -> None:
    clock = _Clock()
    answers = iter([(429, {"retry-after": "7"}, "slow down"), (200, {}, "the page")])
    client = _client(lambda *a: next(answers), clock)
    resp = client.get(f"{A}/search?q=1")
    assert resp.status == 200 and resp.text == "the page"
    # Two requests went out, seven seconds apart: both logged, both counted.
    assert [r.status for r in client.records] == [429, 200]
    assert client.records[0].asked_again and not client.records[1].asked_again
    assert client.sent == 2 and sum(clock.slept) == pytest.approx(7, abs=0.2)
    assert client.throttled == 1 and client.waited_on_target == 7


def test_a_wait_is_capped_and_one_without_a_number_is_short() -> None:
    clock = _Clock()
    answers = iter(
        [(503, {"retry-after": "3600"}, ""), (200, {}, ""), (429, {}, ""), (200, {}, "")]
    )
    client = _client(lambda *a: next(answers), clock)
    assert client.get(f"{A}/a").status == 200
    assert sum(clock.slept) == pytest.approx(transport.MAX_RETRY_AFTER, abs=0.2)
    clock.slept.clear()
    assert client.get(f"{A}/b").status == 200
    assert sum(clock.slept) == pytest.approx(transport.DEFAULT_RETRY_AFTER, abs=0.2)


def test_an_error_page_is_not_a_request_to_wait() -> None:
    """503 with no wait named is the application's own answer — some checks
    report exactly that — and is neither waited on nor asked again."""
    clock = _Clock()
    sent: list[str] = []

    def sender(method, url, timeout, headers, body):
        sent.append(url)
        return 503, {}, "Service Unavailable"

    client = _client(sender, clock)
    assert client.get(f"{A}/broken").status == 503
    assert len(sent) == 1 and client.throttled == 0 and not client.records[0].asked_again
    assert sum(clock.slept) == 0


def test_a_request_with_a_body_is_not_sent_again() -> None:
    clock = _Clock()
    sent: list[str] = []

    def sender(method, url, timeout, headers, body):
        sent.append(method)
        return 429, {"retry-after": "5"}, ""

    client = _client(sender, clock, destructive=True)
    assert client.request("POST", f"{A}/orders", body=b"qty=1").status == 429
    # What it did, it may have done: once. The wait still holds the next request.
    assert sent == ["POST"] and not client.records[0].asked_again
    assert client.get(f"{A}/after").status == 429  # GET: asked, waited, asked again
    assert sent == ["POST", "GET", "GET"]
    assert sum(clock.slept) >= 5


def test_a_target_that_keeps_saying_so_halves_the_rate_and_calm_gives_it_back() -> None:
    clock = _Clock()
    status = {"now": 429}
    client = _client(lambda *a: (status["now"], {"retry-after": "1"}, ""), clock, destructive=True)
    limiter = client.rate_limiter
    assert limiter.interval == pytest.approx(0.1)
    for _ in range(3):  # POSTs: one answer each, no second asking
        client.request("POST", f"{A}/x", body=b"a")
    assert limiter.factor == 2 and limiter.interval == pytest.approx(0.2) and client.slowed == 1
    for _ in range(30):
        client.request("POST", f"{A}/x", body=b"a")
    # …down to an eighth of the plan's rate, and no further.
    assert limiter.factor == transport.SLOWEST and limiter.interval == pytest.approx(0.8)
    status["now"] = 200
    for _ in range(transport.EASE_AFTER):
        client.request("POST", f"{A}/x", body=b"a")
    assert limiter.factor == transport.SLOWEST / 2
    for _ in range(transport.EASE_AFTER * 5):
        client.request("POST", f"{A}/x", body=b"a")
    # Never faster than planned.
    assert limiter.factor == 1 and limiter.interval == pytest.approx(0.1)


def test_a_target_that_answers_everything_so_is_refusing_and_is_not_waited_on() -> None:
    """A wait that does not help is not kept for ever. Every request "later":
    three waits, and then each request is asked once, at the slower rate."""
    clock = _Clock()
    sent: list[str] = []

    def sender(method, url, timeout, headers, body):
        sent.append(url)
        return 429, {"retry-after": "30"}, ""

    client = _client(sender, clock)
    for n in range(40):
        assert client.get(f"{A}/p{n}").status == 429
    assert client.waited_on_target == 3 * 30
    assert len(sent) == 40 + 3  # three were asked again; the rest once
    assert client.rate_limiter.factor == transport.SLOWEST
    # One answer that is not "later", and a wait is worth keeping again.
    answers = iter([(200, {}, ""), (429, {"retry-after": "5"}, ""), (200, {}, "")])
    client.sender = lambda *a: next(answers)
    assert client.get(f"{A}/back").status == 200
    assert client.get(f"{A}/again").status == 200
    assert client.waited_on_target == 3 * 30 + 5


def test_a_run_waits_on_a_target_only_so_long_in_all() -> None:
    """A target that paces the run — "later", then an answer — is waited on
    each time, up to ten minutes a run."""
    clock = _Clock()
    turn = {"n": 0}

    def sender(method, url, timeout, headers, body):
        turn["n"] += 1
        return (429, {"retry-after": "30"}, "") if turn["n"] % 2 else (200, {}, "")

    client = _client(sender, clock)
    for n in range(20):
        assert client.get(f"{A}/p{n}").status == 200
    assert client.waited_on_target == transport.MAX_WAITED_ON_TARGET
    # Past that it is taken at its word no more: the request is asked once.
    assert client.get(f"{A}/last").status == 429
    assert client.waited_on_target == transport.MAX_WAITED_ON_TARGET


def test_a_limiter_holds_and_never_goes_faster_than_it_was_made_to() -> None:
    clock = _Clock()
    limiter = RateLimiter(4, clock=clock, sleep=clock.sleep)
    limiter.acquire("h")
    limiter.hold("h", 9)
    assert limiter.acquire("h") == pytest.approx(9)
    assert limiter.acquire("h") == pytest.approx(0.25)
    assert limiter.ease() == 1 and limiter.interval == 0.25
    assert limiter.slow_down(8) == 2 and limiter.slow_down(8) == 4 and limiter.slow_down(8) == 8
    assert limiter.slow_down(8) == 8 and limiter.interval == 2.0
    # A hold shorter than what is already being waited for changes nothing.
    limiter.hold("h", 0.01)
    assert limiter.acquire("h") == pytest.approx(2.0)


def test_a_request_asked_again_is_judged_by_its_second_answer() -> None:
    first = RequestRecord(f"{A}/a", "GET", True, 429, asked_again=True)
    second = RequestRecord(f"{A}/a", "GET", True, 200)
    assert runner._turned_away([first, second]) == []
    # Refused both times: the second is a request that did not look.
    again = RequestRecord(f"{A}/a", "GET", True, 429)
    assert runner._turned_away([first, again]) == ["1 of 2 request(s) were rate-limited (429)"]


# ── Whole runs ───────────────────────────────────────────────────────────────


class _SlowSite(http.server.BaseHTTPRequestHandler):
    """A site whose every answer takes a moment."""

    protocol_version = "HTTP/1.1"
    delay = 0.25

    def log_message(self, *args) -> None:
        pass

    def _answer(self) -> None:
        time.sleep(self.delay)
        body = b"<html><head><title>Site</title></head><body>hello</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_HEAD = do_OPTIONS = _answer


def _serve(handler):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _plan(target, **settings):
    return build_plan(
        ScanProfile.FULL,
        ScanIntensity.ACTIVE,
        target,
        settings=scan_settings.ScanSettings(rate_active=50, **settings),
    )


def test_the_plan_carries_the_scans_time_limit(make_target) -> None:
    t = make_target(ready=True)
    assert _plan(t).as_dict()["max_duration_seconds"] == 240 * 60  # the default: four hours
    assert _plan(t, max_scan_minutes=30).as_dict()["max_duration_seconds"] == 1800
    assert _plan(t, max_scan_minutes=0).as_dict()["max_duration_seconds"] == 0
    with pytest.raises(ValueError):
        scan_settings.ScanSettings(max_scan_minutes=-1)
    # An engine whose own limit is longer is told the scan's applies.
    long_nuclei = build_plan(
        ScanProfile.FULL,
        ScanIntensity.ACTIVE,
        t,
        settings=scan_settings.ScanSettings(max_scan_minutes=30, nuclei_timeout_seconds=3600),
        use_nuclei=True,
        nuclei_available=True,
    )
    assert any(
        "Nuclei's own time limit (60 min) is longer than a scan's (30 min)" in n
        for n in long_nuclei.notes
    )


def test_a_scan_ends_at_its_time_limit_with_what_it_found(db, make_project) -> None:
    server = _serve(_SlowSite)
    try:
        target = _ready_scannable_target(db, make_project, server.server_address[1])
        scan = _approved_scan(db, target, _plan(target))
        # One second of a site that takes a quarter of one to answer.
        scan.plan = {**scan.plan, "max_duration_seconds": 1}
        db.commit()
        began = time.monotonic()
        runner.execute(db, scan)
        db.commit()
        took = time.monotonic() - began
    finally:
        server.shutdown()
        server.server_close()
    assert scan.status == ScanStatus.COMPLETED, scan.error
    assert "the scan's time limit of 1 s was reached" in scan.partial_reason
    assert took < 6, took
    details = [str(e.get("detail") or "") for e in scan.engines.values() if isinstance(e, dict)]
    assert any(d == "stopped — the scan's time limit of 1 s was reached" for d in details)
    assert any(d == "not run — the scan's time limit of 1 s was reached" for d in details)
    # It asked while it had time, and what it sent is on the scan.
    assert 1 <= scan.requests_made <= 12


class _GoesAway(http.server.BaseHTTPRequestHandler):
    """A site that answers its first requests and is then gone."""

    protocol_version = "HTTP/1.1"
    answered = 0
    answers_first = 25
    gone = threading.Event()

    def log_message(self, *args) -> None:
        pass

    def _answer(self) -> None:
        cls = type(self)
        cls.answered += 1
        body = b"<html><head><title>Site</title></head><body>hello</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        if cls.answered >= cls.answers_first:
            cls.gone.set()

    do_GET = do_HEAD = do_OPTIONS = _answer


def test_a_target_that_goes_away_costs_a_few_requests_not_the_rest_of_the_run(
    db, make_project
) -> None:
    _GoesAway.answered = 0
    _GoesAway.gone.clear()
    server = _serve(_GoesAway)
    port = server.server_address[1]

    def close_when_gone() -> None:
        _GoesAway.gone.wait(30)
        server.shutdown()
        server.server_close()

    threading.Thread(target=close_when_gone, daemon=True).start()
    try:
        target = _ready_scannable_target(db, make_project, port)
        scan = _approved_scan(db, target, _plan(target))
        runner.execute(db, scan)
        db.commit()
    finally:
        _GoesAway.gone.set()
    assert scan.status == ScanStatus.COMPLETED, scan.error
    assert "the target left 10 requests in a row unanswered" in scan.partial_reason
    assert runner.NOT_ANSWERING in scan.partial_reason
    details = {
        k: str(e.get("detail") or "") for k, e in scan.engines.items() if isinstance(e, dict)
    }
    assert "stopped — the target left 10 requests in a row unanswered" in details.values()
    # The checks after it asked once each, three times, and then no more.
    not_run = [k for k, d in details.items() if d == f"not run — {runner.NOT_ANSWERING}"]
    assert len(not_run) >= 4
    from sqlalchemy import func, select

    from app.models import ScanRequest

    unanswered = db.scalar(
        select(func.count())
        .select_from(ScanRequest)
        .where(
            ScanRequest.scan_id == scan.id,
            ScanRequest.allowed.is_(True),
            ScanRequest.status.is_(None),
            # (The base address is asked for as it is written, without a
            # path, by the probes of its request headers.)
            ScanRequest.url.like(f"http://localhost:{port}%"),
        )
    )
    assert 10 <= unanswered <= 10 + runner.SILENT_STAGES_END_THE_RUN, unanswered


def test_a_target_that_is_down_from_the_start_is_given_up_on_early(db, make_project) -> None:
    """Planned and approved with nothing listening: the run fails as it did —
    nothing was tested — after a dozen requests, not after every check had
    tried all of its own."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        closed_port = probe.getsockname()[1]
    target = _ready_scannable_target(db, make_project, closed_port)
    scan = _approved_scan(db, target, _plan(target))
    runner.execute(db, scan)
    db.commit()
    assert scan.status == ScanStatus.FAILED
    assert "did not answer any request" in scan.error and "Nothing was tested" in scan.error
    assert scan.requests_made <= 10 + runner.SILENT_STAGES_END_THE_RUN + 4, scan.requests_made
