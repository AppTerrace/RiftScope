"""A small API that registers accounts, for the test of a property a
registration does not offer (app/scanning/api_registration.py).

``POST /users/register`` takes a name, a password and an address; ``POST
/login`` answers a name and a password with a token; ``GET /me`` says who a
token is. How the registration treats what it was not asked for is set per
instance: ``takes`` are the properties it copies from the body into the
account (none: it takes the three it states), ``strict`` refuses a body that
holds anything else, ``echoes`` hands the body back in its answer. A
password shorter than ``min_password`` is refused — with 400, or with 200
and a message where ``soft`` — and ``confirms`` keeps an account it made
from signing in (it waits for an address to be confirmed that never is).
"""

from __future__ import annotations

import http.server
import json
import secrets
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

ALICE = ("alice", "alice-pass-1")


@dataclass
class Api:
    takes: frozenset[str] = frozenset()
    strict: bool = False
    echoes: bool = False
    min_password: int = 8
    soft: bool = False
    confirms: bool = False
    port: int = 0
    users: dict[str, dict[str, Any]] = field(default_factory=dict)
    tokens: dict[str, str] = field(default_factory=dict)
    received: list[tuple[str, str]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.users[ALICE[0]] = {
            "username": ALICE[0],
            "password": ALICE[1],
            "email": "alice@example.test",
            "admin": False,
            "role": "customer",
        }

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def registered(self) -> list[dict[str, Any]]:
        return [u for name, u in self.users.items() if name != ALICE[0]]


def _handler(api: Api) -> type[http.server.BaseHTTPRequestHandler]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def _send(self, status: int, doc: Any) -> None:
            data = json.dumps(doc).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _body(self) -> dict[str, Any]:
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            try:
                doc = json.loads(raw or b"{}")
            except ValueError:
                return {}
            return doc if isinstance(doc, dict) else {}

        def do_GET(self) -> None:
            api.received.append(("GET", self.path))
            token = (self.headers.get("Authorization") or "").removeprefix("Bearer ").strip()
            name = api.tokens.get(token)
            if self.path != "/me" or name is None:
                return self._send(401 if self.path == "/me" else 404, {"message": "no"})
            user = api.users[name]
            shown = {k: v for k, v in user.items() if k != "password"}
            return self._send(200, {"status": "success", "data": shown})

        def do_POST(self) -> None:
            api.received.append(("POST", self.path))
            body = self._body()
            if self.path == "/login":
                user = api.users.get(str(body.get("username")))
                if user is None or user["password"] != body.get("password"):
                    return self._send(401, {"message": "Wrong user name or password"})
                if api.confirms and user["username"] != ALICE[0]:
                    return self._send(403, {"message": "Confirm your address first"})
                token = secrets.token_urlsafe(24)
                api.tokens[token] = user["username"]
                return self._send(200, {"token": token})
            if self.path == "/users/register":
                stated = {"username", "password", "email"}
                if not {"username", "password"} <= set(body):
                    return self._send(400, {"message": "username and password are required"})
                if api.strict and set(body) - stated:
                    return self._send(400, {"message": "unknown property"})
                if body["username"] in api.users:
                    return self._send(409, {"message": "taken"})
                if len(str(body["password"])) < api.min_password:
                    refusal = {"message": f"At least {api.min_password} characters, please"}
                    return self._send(200 if api.soft else 400, refusal)
                user = {
                    "username": body["username"],
                    "password": body["password"],
                    "email": body.get("email", ""),
                    "admin": False,
                    "role": "customer",
                }
                # The weakness: what the body holds beside what was asked for.
                for name in api.takes & set(body):
                    user[name] = body[name]
                api.users[user["username"]] = user
                answer: dict[str, Any] = {"message": "registered"}
                if api.echoes:
                    answer.update({k: v for k, v in body.items() if k != "password"})
                return self._send(200, answer)
            return self._send(404, {"message": "no"})

    return Handler


@contextmanager
def serving(api: Api | None = None) -> Iterator[Api]:
    api = api or Api()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _handler(api))
    api.port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield api
    finally:
        server.shutdown()
        server.server_close()
