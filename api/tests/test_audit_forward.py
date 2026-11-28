"""The audit log pushed to the operator's collector (R4, app/audit_forward.py).

Every entry reaches the collector once it answers 2xx, in order, as the
export's lines; a collector that fails is asked again after a wait and
nothing is skipped; the key goes in its header and nowhere else; a redirect
is not followed; one process pushes at a time.
"""

from __future__ import annotations

import http.server
import json
import threading
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import func, select

from app import audit, audit_forward, sweeps, system_check
from app.config import get_settings
from app.db import get_sessionmaker
from app.models import AuditForwardState, AuditLog
from app.rbac import Role

URL = "https://collector.example.test/ingest/raw?channel=a1b2c3"
KEY = "Splunk 0b5e1c2d-not-a-real-key-7f3a"


def _settings(**over):
    values = {
        "audit_forward_url": URL,
        "audit_forward_header": "Authorization",
        "audit_forward_authorization": KEY,
        "audit_forward_batch": 500,
        "audit_forward_allow_http": False,
        "audit_forward_ca_file": "",
        "audit_forward_start": "beginning",
        **over,
    }
    return get_settings().model_copy(update=values)


class Collector:
    """A stand-in collector, answered by ``status`` (a list is used up in
    order, its last value kept)."""

    def __init__(self, status: int | list[int] = 200) -> None:
        self.status = status if isinstance(status, list) else [status]
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        code = self.status.pop(0) if len(self.status) > 1 else self.status[0]
        headers = {"Location": "https://elsewhere.example.test/"} if 300 <= code < 400 else {}
        return httpx.Response(code, headers=headers)

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self), follow_redirects=False)

    def lines(self) -> list[dict]:
        return [
            json.loads(line)
            for request in self.requests
            for line in request.content.decode().splitlines()
            if line
        ]


def _events(db, n: int, admin) -> list[int]:
    ids = []
    for i in range(n):
        ids.append(
            audit.record(
                db, actor=admin, action="test.forward", entity_type="x", entity_id=str(i)
            ).id
        )
    db.commit()
    return ids


def _state(db) -> AuditForwardState:
    db.expire_all()
    state = db.get(AuditForwardState, 1)
    assert state is not None
    return state


def test_nothing_is_pushed_where_no_collector_is_named(db) -> None:
    assert audit_forward.forward(db, settings=_settings(audit_forward_url="")) == {
        "skipped": "not configured"
    }
    assert db.get(AuditForwardState, 1) is None


@pytest.mark.parametrize(
    ("over", "said"),
    [
        ({"audit_forward_url": "http://collector.example.test/in"}, "plain HTTP"),
        ({"audit_forward_url": "ftp://collector.example.test/in"}, "not an http"),
        ({"audit_forward_url": "https://u:p@collector.example.test/in"}, "user name"),
        ({"audit_forward_header": "Bad Header:"}, "not a header name"),
        ({"audit_forward_authorization": "Bearer a\r\nX-Evil: 1"}, "line break"),
        ({"audit_forward_start": "yesterday"}, "RS_AUDIT_FORWARD_START"),
        ({"audit_forward_ca_file": "/nowhere/ca.pem"}, "names no file"),
    ],
)
def test_settings_that_cannot_be_used_are_said_and_nothing_is_sent(db, over, said) -> None:
    s = _settings(**over)
    assert said in audit_forward.problem(s)
    collector = Collector()
    result = audit_forward.forward(db, settings=s, http=collector.client())
    assert said in result["skipped"] and collector.requests == []
    # Neither the address's path nor the key is in what is said.
    assert "a1b2c3" not in audit_forward.problem(s) and "0b5e1c2d" not in audit_forward.problem(s)


def test_plain_http_is_allowed_when_the_operator_says_so() -> None:
    s = _settings(audit_forward_url="http://vector:8080/in", audit_forward_allow_http=True)
    assert audit_forward.problem(s) == ""


def test_every_entry_reaches_the_collector_once_in_order_with_its_hashes(db, make_user) -> None:
    admin = make_user(Role.ADMIN)
    ids = _events(db, 5, admin)
    collector = Collector()
    s = _settings(audit_forward_batch=2)
    result = audit_forward.forward(db, settings=s, http=collector.client())
    total = db.scalar(select(func.count()).select_from(AuditLog))
    assert result == {"sent": total, "behind": 0}
    lines = collector.lines()
    assert [line["id"] for line in lines] == sorted(line["id"] for line in lines)
    assert set(ids) <= {line["id"] for line in lines}
    # Lots of two, each a body of lines of JSON, each with the key's header.
    assert all(len(r.content.decode().splitlines()) <= 2 for r in collector.requests)
    assert len(collector.requests) == -(-total // 2)
    for request in collector.requests:
        assert request.headers["authorization"] == KEY
        assert request.headers["content-type"] == "application/x-ndjson"
    # The chain, as it is stored: each line names the hash of the one before.
    for before, after in zip(lines, lines[1:], strict=False):
        assert after["prev_hash"] == before["hash"]
    state = _state(db)
    assert state.last_id == lines[-1]["id"] and state.sent == total and state.failures == 0
    # The key and the address are not kept: a hash of the address is.
    stored = " ".join(str(v) for v in vars(state).values())
    assert "0b5e1c2d" not in stored and "a1b2c3" not in stored and "collector" not in stored

    # The next run sends what is new, and only that.
    later = _events(db, 2, admin)
    collector.requests.clear()
    assert audit_forward.forward(db, settings=s, http=collector.client())["sent"] == 2
    assert [line["id"] for line in collector.lines()] == later


def test_a_collector_that_fails_is_asked_again_after_a_wait_and_nothing_is_skipped(
    db, make_user
) -> None:
    admin = make_user(Role.ADMIN)
    _events(db, 3, admin)
    now = datetime.now(UTC)
    s = _settings()
    failing = Collector(503)
    result = audit_forward.forward(db, settings=s, http=failing.client(), now=now)
    assert result == {"sent": 0, "failed": "the collector answered HTTP 503"}
    state = _state(db)
    assert state.last_id == 0 and state.failures == 1 and state.failing_since is not None
    assert state.next_try_at == now + timedelta(minutes=1)
    # Before the wait is over, nothing is asked.
    asked = Collector()
    waited = audit_forward.forward(
        db, settings=s, http=asked.client(), now=now + timedelta(seconds=30)
    )
    assert "waiting" in waited and asked.requests == []
    # A second failure doubles the wait.
    audit_forward.forward(db, settings=s, http=failing.client(), now=now + timedelta(minutes=2))
    state = _state(db)
    assert state.failures == 2
    assert state.next_try_at == now + timedelta(minutes=2) + timedelta(minutes=2)
    # Then it answers, and the whole log goes, from the first entry.
    later = now + timedelta(minutes=5)
    sent = audit_forward.forward(db, settings=s, http=asked.client(), now=later)
    assert sent["behind"] == 0 and asked.lines()[0]["prev_hash"] == "genesis"
    state = _state(db)
    assert state.failures == 0 and state.last_error == "" and state.failing_since is None
    assert state.last_ok_at == later


def test_a_redirect_is_not_followed_and_a_refusal_is_named(db, make_user) -> None:
    _events(db, 1, make_user(Role.ADMIN))
    moved = Collector(302)
    result = audit_forward.forward(db, settings=_settings(), http=moved.client())
    assert "redirect, which is not followed" in result["failed"]
    assert len(moved.requests) == 1
    # A key the collector refuses: said, and the key is not in what is said.
    refused = Collector(401)
    later = datetime.now(UTC) + timedelta(hours=2)
    result = audit_forward.forward(db, settings=_settings(), http=refused.client(), now=later)
    assert result["failed"] == "the collector answered HTTP 401"
    assert "0b5e1c2d" not in _state(db).last_error


def test_a_collector_named_for_the_first_time_can_start_now(db, make_user) -> None:
    admin = make_user(Role.ADMIN)
    _events(db, 3, admin)
    collector = Collector()
    s = _settings(audit_forward_start="now")
    assert audit_forward.forward(db, settings=s, http=collector.client())["sent"] == 0
    fresh = _events(db, 1, admin)
    audit_forward.forward(db, settings=s, http=collector.client())
    assert [line["id"] for line in collector.lines()] == fresh


def test_another_collector_starts_again(db, make_user) -> None:
    _events(db, 2, make_user(Role.ADMIN))
    first = Collector()
    audit_forward.forward(db, settings=_settings(), http=first.client())
    taken = _state(db).sent
    assert taken >= 2
    other = Collector()
    s = _settings(audit_forward_url="https://archive.example.test/in")
    assert audit_forward.forward(db, settings=s, http=other.client())["sent"] == taken
    assert other.lines()[0]["prev_hash"] == "genesis"


def test_one_process_pushes_at_a_time(db, make_user) -> None:
    _events(db, 1, make_user(Role.ADMIN))
    with get_sessionmaker()() as other:
        conn = other.connection()
        assert conn.execute(select(func.pg_try_advisory_lock(audit_forward.LOCK_KEY))).scalar()
        try:
            collector = Collector()
            result = audit_forward.forward(db, settings=_settings(), http=collector.client())
            assert result == {"skipped": "another process is pushing"}
            assert collector.requests == []
        finally:
            conn.execute(select(func.pg_advisory_unlock(audit_forward.LOCK_KEY)))
            other.commit()


class _Ingest(http.server.BaseHTTPRequestHandler):
    bodies: list[bytes] = []
    keys: list[str] = []

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        type(self).bodies.append(self.rfile.read(length))
        type(self).keys.append(self.headers.get("X-Api-Key") or "")
        self.send_response(204)
        self.end_headers()

    def log_message(self, *_args) -> None:
        return


@contextmanager
def _ingest():
    _Ingest.bodies, _Ingest.keys = [], []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Ingest)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def test_the_sweep_pushes_to_a_real_collector(db, make_user, monkeypatch) -> None:
    """The minute job, as the sweep thread runs it, with the client it builds
    itself, to a collector listening on a socket."""
    _events(db, 2, make_user(Role.ADMIN))
    with _ingest() as port:
        for name, value in {
            "audit_forward_url": f"http://127.0.0.1:{port}/in",
            "audit_forward_allow_http": True,
            "audit_forward_header": "X-Api-Key",
            "audit_forward_authorization": "k-123",
        }.items():
            monkeypatch.setattr(get_settings(), name, value)
        results = sweeps.run_once(get_sessionmaker(), {"audit_forward": sweeps._audit_forward})
        assert results["audit_forward"]["behind"] == 0, results
        assert results["audit_forward"]["sent"] >= 2
        lines = [json.loads(x) for body in _Ingest.bodies for x in body.splitlines() if x]
        assert {line["action"] for line in lines} >= {"test.forward"}
        assert set(_Ingest.keys) == {"k-123"}


def test_the_system_check_says_how_forwarding_stands(db, make_user, monkeypatch) -> None:
    check = system_check._audit_forward
    monkeypatch.setattr(get_settings(), "audit_forward_url", "")
    assert check(db).state == system_check.OFF
    monkeypatch.setattr(get_settings(), "audit_forward_url", URL)
    monkeypatch.setattr(get_settings(), "audit_forward_authorization", KEY)
    waiting = check(db)
    assert waiting.state == system_check.WARNING and "nothing has been pushed" in waiting.says
    _events(db, 1, make_user(Role.ADMIN))
    audit_forward.forward(db, http=Collector(500).client())
    failing = check(db)
    assert failing.state == system_check.PROBLEM
    assert "HTTP 500" in failing.says and "https://collector.example.test" in failing.says
    # What is shown of the address is its host: not the path, not the key.
    assert "a1b2c3" not in failing.says and "0b5e1c2d" not in failing.says
    later = datetime.now(UTC) + timedelta(hours=2)
    audit_forward.forward(db, http=Collector().client(), now=later)
    assert check(db).state == system_check.OK
