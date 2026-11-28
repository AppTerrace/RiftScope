"""API input validation where the path names an object
(app/scanning/api_object_validation.py): a function that writes to an object
is sent for an object of the scan's own account — as it was read, then with
one stated rule broken, then as it was read again — and is left alone where
the run cannot read such an object, where it would have to make a value up,
and without both keys."""

from __future__ import annotations

import copy
import http.server
import json
import re
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

import pytest

from app.enums import DestructiveClass, Severity
from app.scanning import api_attacks, api_object_validation, attacks, destructive
from app.scanning.access_matrix import Account
from app.scanning.api_attacks import functions_of
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import ScopedHttpClient

# What each collection holds when the server starts. ``tickets`` takes any
# priority; ``bookings`` checks what its specification states; ``drafts``
# requires a field its objects do not show; ``shared`` says of no object
# whose it is; ``vaults`` takes a password.
START: dict[str, list[dict[str, Any]]] = {
    "tickets": [
        {"id": 7, "owner": "mira", "title": "Printer", "priority": 2, "seen": True},
        {"id": 8, "owner": "omar", "title": "Door", "priority": 1, "seen": False},
    ],
    "bookings": [{"id": 3, "owner": "mira", "title": "Room A", "priority": 3}],
    "drafts": [{"id": 5, "owner": "mira", "title": "Plan"}],
    "shared": [{"id": 1, "title": "Everyone's", "priority": 1}],
    "vaults": [{"id": 2, "owner": "mira", "title": "Keys"}],
}

TITLE = {"name": "title", "in": "body", "type": "string", "required": True, "max_length": 40}
PRIORITY = {
    "name": "priority", "in": "body", "type": "integer", "required": True, "min": 1, "max": 5,
}  # fmt: skip
BODIES = {
    "tickets": [TITLE, PRIORITY],
    "bookings": [TITLE, PRIORITY],
    "drafts": [TITLE, {"name": "summary", "in": "body", "type": "string", "required": True}],
    "shared": [TITLE, PRIORITY],
    "vaults": [TITLE, {"name": "password", "in": "body", "type": "string", "secret": True}],
}


def scoped(*kinds: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for kind in kinds:
        out.append({"path": f"/{kind}", "methods": ["GET"]})
        out.append(
            {
                "path": f"/{kind}/{{id}}",
                "methods": ["GET", "PUT", "DELETE"],
                "bodies": {"PUT": BODIES[kind]},
            }
        )
    return out


@dataclass
class Api:
    port: int = 0
    held: dict[str, list[dict[str, Any]]] = field(default_factory=lambda: copy.deepcopy(START))
    received: list[tuple[str, str, Any]] = field(default_factory=list)
    # A server that keeps what a test wrote whatever is sent afterwards.
    sticky: bool = False

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def writes(self) -> list[tuple[str, str, Any]]:
        return [r for r in self.received if r[0] != "GET"]


def _handler(api: Api) -> type[http.server.BaseHTTPRequestHandler]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:  # silence
            pass

        def _json(self, status: int, body: Any) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _route(self) -> None:
            path = urlsplit(self.path).path
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            try:
                sent = json.loads(raw) if raw else None
            except ValueError:
                return self._json(400, {"error": "not JSON"})
            api.received.append((self.command, path, sent))
            listed = re.fullmatch(r"/(\w+)", path)
            one = re.fullmatch(r"/(\w+)/(\d+)", path)
            if listed and listed.group(1) in api.held and self.command == "GET":
                return self._json(200, api.held[listed.group(1)])
            if not one or one.group(1) not in api.held:
                return self._json(404, {"error": "nothing here"})
            kind = one.group(1)
            found = next((o for o in api.held[kind] if o["id"] == int(one.group(2))), None)
            if found is None:
                return self._json(404, {"error": "no such object"})
            if self.command == "GET":
                return self._json(200, found)
            if self.command != "PUT" or not isinstance(sent, dict):
                return self._json(405, {"error": "not allowed"})
            title, priority = sent.get("title"), sent.get("priority")
            if not isinstance(title, str) or not title or len(title) > 40:
                return self._json(422, {"error": "a title of 1 to 40 characters"})
            if kind == "bookings" and (
                not isinstance(priority, int)
                or isinstance(priority, bool)
                or not 1 <= priority <= 5
            ):
                return self._json(422, {"error": "a priority of 1 to 5"})
            if api.sticky and found.get("priority") not in (1, 2, 3, 4, 5):
                return self._json(200, found)  # answers, and keeps what it has
            found["title"] = title
            if "priority" in sent:
                found["priority"] = priority
            return self._json(200, found)

        do_GET = do_PUT = do_POST = do_PATCH = do_DELETE = _route

    return Handler


@contextmanager
def serving(**kw) -> Iterator[Api]:
    api = Api(**kw)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _handler(api))
    api.port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield api
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def api():
    with serving() as served:
        yield served


def _client(*, destructive: bool = True) -> ScopedHttpClient:
    now = datetime.now(UTC)
    return ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"127.0.0.1"}),
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
            allow_private_ips=True,
            allow_destructive=destructive,
        ),
        rate_limiter=RateLimiter(1000.0),
        timeout=8.0,
    )


MIRA = Account("primary", 50, None, own=True, name="mira")
VALIDATION = DestructiveClass.API_INPUT_VALIDATION


def _check(api: Api, *kinds: str, client: ScopedHttpClient | None = None, accounts=(MIRA,)):
    client = client or _client()
    found = list(
        api_object_validation.check(client, api.url, functions_of(scoped(*kinds)), accounts)
    )
    notes = attacks.state_of(client).notes.get(DestructiveClass.API_INPUT_VALIDATION.value, [])
    return found, list(notes), client


def test_a_write_to_the_scans_own_object_is_tested_and_the_object_put_back(api) -> None:
    found, notes, client = _check(api, "tickets")
    assert [(f.endpoint, f.param, f.cwe) for f in found] == [
        ("/tickets/{id}", "priority", "CWE-1284")
    ]
    finding = found[0]
    assert finding.severity == Severity.MEDIUM
    assert "below_min" in finding.evidence and "above_max" in finding.evidence
    # No value of the object is in it.
    assert "Printer" not in finding.evidence + finding.description
    writes = api.writes()
    # Only the scan's own object, only by PUT, never a DELETE.
    assert {(m, p) for m, p, _ in writes} == {("PUT", "/tickets/7")}
    # First as it was read, which changes nothing; last as it was read again.
    as_read = {"title": "Printer", "priority": 2}
    assert writes[0][2] == as_read and writes[-1][2] == as_read
    # In between, one stated rule broken at a time, the rest as read.
    broken = [body for _m, _p, body in writes[1:-1]]
    assert {"title": "Printer", "priority": 0} in broken
    assert {"title": "Printer", "priority": 6} in broken
    assert {"priority": 2} in broken  # the required title left out
    assert all(len(set(body) ^ set(as_read)) <= 1 for body in broken)
    # The object is what it was — and so is the one of another account.
    assert api.held["tickets"] == START["tickets"]
    assert any("sent back as it was read" in n for n in notes)
    assert len(writes) <= api_attacks.OBJECT_VALIDATION_REQUESTS
    # …and everything it asked, the reads included, is within the class's bound.
    assert len(client.records) <= api_attacks.OBJECT_VALIDATION_REQUESTS


def test_a_function_that_checks_its_body_has_no_finding(api) -> None:
    found, notes, _client_ = _check(api, "bookings")
    assert found == []
    writes = api.writes()
    assert {(m, p) for m, p, _ in writes} == {("PUT", "/bookings/3")}
    assert len(writes) > 2  # it was asked, and refused each time
    assert api.held["bookings"] == START["bookings"]
    assert not any("COULD NOT" in n for n in notes)


def test_nothing_is_made_up_for_an_object(api) -> None:
    # A field the specification requires and the object does not show.
    found, notes, _ = _check(api, "drafts")
    assert found == [] and api.writes() == []
    assert any("a value would have to be made up" in n for n in notes)
    # An object nothing says is the scan's own — and no other account to tell by.
    found, notes, _ = _check(api, "shared")
    assert found == [] and api.writes() == []
    assert any("no object of the scan's own account" in n for n in notes)
    # A password is never part of it.
    found, notes, _ = _check(api, "vaults")
    assert found == [] and api.writes() == []
    assert any("takes a password" in n for n in notes)
    # Without an account of the scan's own, none of them is sent.
    found, notes, _ = _check(api, "tickets", accounts=())
    assert found == [] and api.writes() == []
    assert any("no account of its own" in n for n in notes)


def test_without_both_keys_nothing_is_written(api) -> None:
    found, notes, client = _check(api, "tickets", client=_client(destructive=False))
    assert found == [] and api.writes() == []
    assert {r.method for r in client.records if r.allowed} == {"GET"}
    assert api.held == START


def test_an_object_that_cannot_be_put_back_is_said(api) -> None:
    with serving(sticky=True) as stuck:
        found, notes, _ = _check(stuck, "tickets")
        assert [f.param for f in found] == ["priority"]
        assert any("COULD NOT BE PUT BACK" in n for n in notes)


def test_the_class_counts_it_and_leaves_the_rest_as_it_was(api) -> None:
    functions = functions_of(scoped("tickets", "bookings", "drafts"))
    assert [f.path for f in api_object_validation.candidates(functions)] == [
        "/tickets/{id}",
        "/bookings/{id}",
        "/drafts/{id}",
    ]
    assert api_attacks.RUN_BOUND[DestructiveClass.API_INPUT_VALIDATION] == (
        api_attacks.MAX_WRITE_FUNCTIONS * api_attacks.WRITE_REQUESTS_PER_FUNCTION
        + api_attacks.MAX_OBJECT_VALIDATIONS * api_attacks.OBJECT_VALIDATION_REQUESTS
    )
    assert "PUT /orders/{id}" in api_attacks.EFFECTS[DestructiveClass.API_INPUT_VALIDATION]
    # The class's own check still sends no function whose path names an
    # object, and no longer says that such a function was simply left.
    client = _client()
    fn = next(f for f in functions if (f.method, f.path) == ("PUT", "/tickets/{id}"))
    assert (
        list(destructive.run_api_check(DestructiveClass.API_INPUT_VALIDATION, client, api.url, fn))
        == []
    )
    assert api.writes() == []
    assert attacks.state_of(client).notes.get(DestructiveClass.API_INPUT_VALIDATION.value, []) == []


def test_what_neither_sends_is_still_said(api) -> None:
    """A function whose path names an object in the middle of a segment, or
    that signs in, is not this module's: the class says it left it, as it
    says of every function that writes and is not sent."""
    functions = functions_of(
        [
            {"path": "/exports/{id}.json", "methods": ["PUT"], "bodies": {"PUT": [TITLE]}},
            {"path": "/tenants/{id}/login", "methods": ["POST"], "bodies": {"POST": [TITLE]}},
        ]
    )
    # The first names no object a segment of its own; the second is a
    # sign-in, which this module leaves to the class.
    assert [f.path for f in api_object_validation.candidates(functions)] == ["/tenants/{id}/login"]
    for fn in functions:
        client = _client()
        assert list(destructive.run_api_check(VALIDATION, client, api.url, fn)) == []
        said = attacks.state_of(client).notes.get(VALIDATION.value, [])
        assert said and said[-1].endswith(api_attacks._WRITES_NOTE), (fn.path, said)
        assert list(api_object_validation.check(client, api.url, [fn], (MIRA,))) == []
    assert api.writes() == []


def test_whose_an_object_is_is_told_by_three_other_accounts_at_most(api, monkeypatch) -> None:
    from app.scanning import api_objects

    handed: list[int] = []

    def objects_of(client, base_url, places, path, owner, others):
        handed.append(len(others))
        return []

    monkeypatch.setattr(api_objects, "_objects_of", objects_of)
    five = [Account(f"customer-{n}", 50, object(), name=f"customer-{n}") for n in range(5)]
    found, notes, _client_ = _check(api, "tickets", accounts=(MIRA, *five))
    assert found == [] and api.writes() == []
    assert handed == [api_attacks.OBJECT_VALIDATION_LISTS - 1] == [3]
