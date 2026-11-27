"""A scan does not go through an outbound proxy it was not told to use.

A scan holds each connection to the address its egress policy vetted. Behind
a proxy named in the environment (HTTP_PROXY, HTTPS_PROXY) it could not: the
proxy looks the name up for itself. That used to switch the hold off without
a word — the review's own host had such a proxy set.
"""

from __future__ import annotations

import http.server
import threading
from datetime import UTC, datetime, timedelta

import pytest

from app import system_check
from app.config import get_settings
from app.enums import ScanIntensity, ScanProfile, ScanStatus
from app.scanning import runner, transport
from app.scanning import settings as scan_settings
from app.scanning.planner import build_plan
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import ENV_PROXY, EgressDenied, RequestFailed, ScopedHttpClient

from .test_scan_engine import _approved_scan
from .test_scans import _ready_scannable_target

NOWHERE_PROXY = "http://127.0.0.1:9"  # the discard port: nothing answers there


@pytest.fixture
def proxied(monkeypatch):
    """This process as one started with an outbound proxy for everything."""
    for name in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
        monkeypatch.setenv(name, NOWHERE_PROXY)
    for name in ("no_proxy", "NO_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)


def _client(**kw) -> ScopedHttpClient:
    now = datetime.now(UTC)
    return ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"app.example.test", "localhost"}),
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
            allow_private_ips=True,
        ),
        rate_limiter=RateLimiter(1000, sleep=lambda s: None),
        resolver=lambda host: ["127.0.0.1"],
        timeout=2.0,
        **kw,
    )


def test_a_request_a_proxy_would_carry_is_refused_and_says_why(proxied) -> None:
    assert transport.env_proxies() == ["http", "https"]
    client = _client(allow_env_proxy=False)
    for url in ("https://app.example.test/", "http://app.example.test/x?key=1"):
        with pytest.raises(EgressDenied) as e:
            client.get(url)
        assert e.value.reasons == [ENV_PROXY]
    # Nothing left this process, and the request log says what was refused.
    assert client.sent == 0
    assert [(r.allowed, r.reasons) for r in client.records] == [(False, [ENV_PROXY])] * 2
    assert "RS_SCAN_ALLOW_ENV_PROXY" in ENV_PROXY and "NO_PROXY" in ENV_PROXY


def test_the_refusal_is_the_default_and_can_be_switched_off_knowingly(proxied) -> None:
    assert get_settings().scan_allow_env_proxy is False
    assert _client().allow_env_proxy is False  # as the installation is configured
    told = _client(allow_env_proxy=True)
    # Past the refusal: it is sent — to a proxy that is not there.
    with pytest.raises(RequestFailed):
        told.get("http://app.example.test/")
    assert told.sent == 1


def test_a_target_the_proxy_does_not_carry_is_scanned_as_ever(proxied, monkeypatch) -> None:
    class Page(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Page)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        monkeypatch.setenv("no_proxy", "localhost")
        client = _client()
        assert client.get(f"http://localhost:{server.server_address[1]}/").text == "ok"
    finally:
        server.shutdown()
        server.server_close()


def test_a_stand_in_sender_dials_nothing_and_meets_no_proxy(proxied) -> None:
    client = _client(sender=lambda m, u, t, h=None, b=None: (200, {}, "ok"))
    assert client.get("https://app.example.test/").status == 200


def test_no_proxy_in_the_environment_refuses_nothing(monkeypatch) -> None:
    for name in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    assert transport.env_proxies() == []
    with pytest.raises(RequestFailed):  # sent, and refused by port 9 itself
        _client().get("http://app.example.test:9/")


def test_a_scan_of_a_target_the_proxy_would_carry_fails_and_says_why(
    db, make_project, proxied
) -> None:
    """The whole run: every request is refused, nothing was tested, and the
    scan's error says what to change."""
    target = _ready_scannable_target(db, make_project, 9)
    plan = build_plan(
        ScanProfile.FULL,
        ScanIntensity.PASSIVE,
        target,
        settings=scan_settings.ScanSettings(rate_passive=50),
    )
    scan = _approved_scan(db, target, plan)
    runner.execute(db, scan)
    db.commit()
    assert scan.status == ScanStatus.FAILED
    assert scan.error.startswith("Every request was refused by the egress policy (an outbound")
    assert "RS_SCAN_ALLOW_ENV_PROXY=true" in scan.error and "Nothing was tested" in scan.error
    assert scan.requests_blocked == scan.requests_made > 0


# ── The system check ─────────────────────────────────────────────────────────


def test_the_system_check_says_whether_the_process_that_scans_has_a_proxy(proxied) -> None:
    here = system_check._proxy(
        {"schemes": transport.env_proxies(), "allowed": False}, "worker w1", "proxy:w1"
    )
    assert here.state == system_check.PROBLEM and here.where == "worker w1"
    assert "HTTP_PROXY, HTTPS_PROXY" in here.says and "refused" in here.says
    assert "NO_PROXY" in here.fix and "RS_SCAN_ALLOW_ENV_PROXY=true" in here.fix
    knowingly = system_check._proxy({"schemes": ["https"], "allowed": True}, "", "proxy")
    assert knowingly.state == system_check.WARNING
    assert "not held to the address that was vetted" in knowingly.says
    assert system_check._proxy({"schemes": [], "allowed": False}, "", "proxy").state == (
        system_check.OK
    )
    assert system_check._proxy(None, "", "proxy").state == system_check.OK
