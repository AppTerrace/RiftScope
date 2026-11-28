"""An API with objects that belong to accounts, for the tests of
``app/scanning/api_objects.py``: each function with the weakness, and beside
it one that is sound.

Three accounts sign in with a JSON login and are given a bearer token:
``alice`` and ``bob`` (ordinary users) and ``root`` (an administrator).

Weak, and beside each the twin that is sound:

- ``GET /notes/{id}`` serves any note to anyone signed in;
  ``GET /orders/{id}`` serves an order to its owner only.
- ``GET /files/{id}`` serves a file with no session at all.
- ``PUT /notes/{id}`` writes to the note named;
  ``PUT /orders/{id}`` writes for its owner only.
- ``PUT /users/{username}/password`` sets the named user's password;
  ``PUT /accounts/{username}/password`` sets the caller's own, whoever is named.
- ``PUT /users/{username}/email`` sets the named user's e-mail;
  ``PUT /accounts/{username}/email`` sets the caller's own.
- ``DELETE /notes/{id}`` removes any note;
  ``DELETE /orders/{id}`` removes for its owner only.

- ``PUT /profiles/{id}`` fills a profile from whatever the body holds, though
  its specification offers two properties; ``PUT /cards/{id}`` takes those two.

Beside them: ``GET /teams/{id}``, an object two accounts share, and
``GET /products/{id}``, a catalogue that is nobody's.

The server keeps what it received and what it holds, for a test to read.
"""

from __future__ import annotations

import copy
import http.server
import json
import secrets
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote, urlsplit

PASSWORDS = {"alice": "alice-pass-1", "bob": "bob-pass-22", "root": "root-pass-333"}


def _profile(number: int, owner: str) -> dict[str, Any]:
    """What an account says of itself, and what the application keeps beside
    it: what it may do, what it is owed, what the staff wrote."""
    return {
        "id": number,
        "owner": owner,
        "display": f"{owner.title()} of the shop",
        "about": f"All about {owner}",
        "is_admin": owner == "root",
        "credit": 5,
        "plan": "free",
        "active": True,
        "staff_note": "checked by hand",
        "revision": 1,
        "created_at": "2026-01-05T08:00:00Z",
    }


def _fresh() -> dict[str, Any]:
    return {
        "passwords": dict(PASSWORDS),
        "emails": {
            "alice": "alice@example.test",
            "bob": "bob@example.test",
            "root": "root@example.test",
        },
        "notes": {
            1: {"id": 1, "owner": "alice", "title": "Alice's note", "text": "for alice"},
            2: {"id": 2, "owner": "bob", "title": "Bob's note", "text": "for bob"},
            3: {"id": 3, "owner": "root", "title": "Root's note", "text": "for root"},
        },
        "orders": {
            11: {"id": 11, "owner": "alice", "title": "Alice's order", "text": "one"},
            12: {"id": 12, "owner": "bob", "title": "Bob's order", "text": "two"},
        },
        "files": {
            21: {"id": 21, "owner": "alice", "name": "alice.pdf", "phone": "5550101"},
            22: {"id": 22, "owner": "bob", "name": "bob.pdf", "phone": "5550102"},
        },
        "profiles": {n: _profile(n, who) for n, who in ((51, "alice"), (52, "bob"), (53, "root"))},
        "cards": {n: _profile(n, who) for n, who in ((61, "alice"), (62, "bob"), (63, "root"))},
        "teams": {31: {"id": 31, "name": "Shared team", "members": ["alice", "bob"]}},
        "products": {41: {"id": 41, "name": "Lamp", "price": 10}, 42: {"id": 42, "name": "Desk"}},
    }


@dataclass
class Api:
    port: int = 0
    state: dict[str, Any] = field(default_factory=_fresh)
    # (method, path, who asked) of everything that arrived.
    received: list[tuple[str, str, str]] = field(default_factory=list)
    tokens: dict[str, str] = field(default_factory=dict)
    # Whether setting a password ends the sessions the account had open.
    password_ends_sessions: bool = False
    lock: threading.Lock = field(default_factory=threading.Lock)
    # Whether the order twin refuses a write by another with 403 (else 404).
    next_id: int = 100

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            return copy.deepcopy(self.state)

    def sent(self, method: str, prefix: str = "") -> list[tuple[str, str, str]]:
        return [r for r in self.received if r[0] == method and r[1].startswith(prefix)]


def _handler(api: Api) -> type[http.server.BaseHTTPRequestHandler]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
            pass

        def _who(self) -> str:
            token = (self.headers.get("Authorization") or "").removeprefix("Bearer ").strip()
            return api.tokens.get(token, "")

        def _say(self, status: int, doc: Any = None) -> None:
            body = b"" if doc is None else json.dumps(doc).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or 0)
            try:
                doc = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                return {}
            return doc if isinstance(doc, dict) else {}

        def _route(self) -> None:
            method = self.command
            path = unquote(urlsplit(self.path).path).rstrip("/") or "/"
            who = self._who()
            body = self._body() if method in ("POST", "PUT", "PATCH") else {}
            with api.lock:
                api.received.append((method, path, who or "nobody"))
                self._answer(method, path.split("/")[1:], who, body)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _route

        def _answer(self, method: str, parts: list[str], who: str, body: dict[str, Any]) -> None:
            s = api.state
            if method == "POST" and parts == ["login"]:
                name = str(body.get("username") or "")
                if s["passwords"].get(name) != body.get("password") or not name:
                    return self._say(401, {"error": "wrong user name or password"})
                token = secrets.token_hex(16)
                api.tokens[token] = name
                return self._say(200, {"token": token})
            if parts == ["me"]:
                return self._say(200, {"username": who}) if who else self._say(401, {"error": "x"})

            kind = parts[0]
            # ── a catalogue, and an object two accounts share ───────────────
            if kind == "products" and method == "GET":
                if len(parts) == 1:
                    return self._say(200, list(s["products"].values()))
                item = s["products"].get(_number(parts[1]))
                return self._say(200, item) if item else self._say(404, {"error": "no"})
            if kind == "teams" and method == "GET":
                if not who:
                    return self._say(401, {"error": "sign in"})
                mine = [t for t in s["teams"].values() if who in t["members"]]
                if len(parts) == 1:
                    return self._say(200, mine)
                team = s["teams"].get(_number(parts[1]))
                ok = team is not None and who in team["members"]
                return self._say(200, team) if ok else self._say(404, {"error": "no"})

            # ── files: served with no session at all ────────────────────────
            if kind == "files" and method == "GET":
                if len(parts) == 1:
                    if not who:
                        return self._say(401, {"error": "sign in"})
                    return self._say(200, [f for f in s["files"].values() if f["owner"] == who])
                found = s["files"].get(_number(parts[1]))
                return self._say(200, found) if found else self._say(404, {"error": "no"})

            # ── notes (weak) and orders (sound) ─────────────────────────────
            if kind in ("notes", "orders"):
                if not who:
                    return self._say(401, {"error": "sign in"})
                weak = kind == "notes"
                held = s[kind]
                if len(parts) == 1:
                    if method == "GET":
                        # Notes list everyone's and say whose each is; orders
                        # list the caller's own.
                        shown = [o for o in held.values() if weak or o["owner"] == who]
                        return self._say(200, {"items": shown})
                    if method == "POST":
                        api.next_id += 1
                        made = {
                            "id": api.next_id,
                            "owner": who,
                            "title": str(body.get("title") or ""),
                            "text": str(body.get("text") or ""),
                        }
                        held[api.next_id] = made
                        return self._say(201, made)
                    return self._say(405, {"error": "no"})
                found = held.get(_number(parts[1]))
                if found is None or (not weak and found["owner"] != who):
                    return self._say(404, {"error": "not found"})
                if method == "GET":
                    return self._say(200, found)
                if method in ("PUT", "PATCH"):
                    for key in ("title", "text"):
                        if key in body:
                            found[key] = str(body[key])
                    return self._say(200, found)
                if method == "DELETE":
                    del held[found["id"]]
                    return self._say(204)

            # ── profiles (filled from whatever the body holds) and cards
            #    (two properties, by name) ──────────────────────────────────
            if kind in ("profiles", "cards"):
                if not who:
                    return self._say(401, {"error": "sign in"})
                held = s[kind]
                if len(parts) == 1:
                    if method != "GET":
                        return self._say(405, {"error": "no"})
                    return self._say(200, [o for o in held.values() if o["owner"] == who])
                found = held.get(_number(parts[1]))
                if found is None or found["owner"] != who:
                    return self._say(404, {"error": "not found"})
                if method == "GET":
                    return self._say(200, found)
                if method == "PUT":
                    taken = (
                        body
                        if kind == "profiles"
                        else {k: v for k, v in body.items() if k in ("display", "about")}
                    )
                    for key, value in taken.items():
                        if key not in ("id", "owner", "revision", "created_at"):
                            found[key] = value
                    found["revision"] += 1
                    return self._say(200, found)

            # ── a user's own: /users writes to the one named, /accounts and
            #    /profiles to the caller ───────────────────────────────────
            if kind in ("users", "accounts") and len(parts) >= 2:
                if not who:
                    return self._say(401, {"error": "sign in"})
                named = parts[1]
                if named not in s["passwords"]:
                    return self._say(404, {"error": "no such user"})
                target = named if kind == "users" else who
                if len(parts) == 2 and method == "GET":
                    if kind == "accounts" and named != who:
                        return self._say(403, {"error": "not yours"})
                    return self._say(200, {"username": named, "email": s["emails"][named]})
                if len(parts) == 3 and method == "PUT":
                    if parts[2] == "password" and body.get("password"):
                        changed = s["passwords"][target] != str(body["password"])
                        s["passwords"][target] = str(body["password"])
                        if changed and api.password_ends_sessions:
                            for token in [t for t, n in api.tokens.items() if n == target]:
                                del api.tokens[token]
                        return self._say(204)
                    if parts[2] == "email" and body.get("email"):
                        s["emails"][target] = str(body["email"])
                        return self._say(200, {"username": target, "email": s["emails"][target]})
                    return self._say(400, {"error": "malformed"})
            return self._say(404, {"error": "no such function"})

    return Handler


def _number(text: str) -> int:
    return int(text) if text.isdigit() else -1


@contextmanager
def serving(api: Api | None = None) -> Iterator[Api]:
    api = api or Api()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _handler(api))
    api.port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield api
    finally:
        server.shutdown()
        server.server_close()


# The functions of this API as a Focus plan carries them.
_TEXT = [
    {"name": "title", "in": "body", "type": "string", "required": True, "max_length": 80},
    {"name": "text", "in": "body", "type": "string"},
]
_SAID = [
    {"name": "display", "in": "body", "type": "string", "required": True, "max_length": 80},
    {"name": "about", "in": "body", "type": "string"},
]
_PASSWORD = [{"name": "password", "in": "body", "type": "string", "required": True}]
_EMAIL = [{"name": "email", "in": "body", "type": "string", "required": True, "format": "email"}]


def _object(kind: str) -> list[dict[str, Any]]:
    return [
        {
            "path": f"/{kind}",
            "method": "GET",
            "methods": ["GET", "POST"],
            "role": "authenticated",
            "bodies": {"POST": _TEXT},
        },
        {
            "path": f"/{kind}/{{id}}",
            "method": "GET",
            "methods": ["GET", "PUT", "DELETE"],
            "role": "authenticated",
            "bodies": {"PUT": _TEXT},
        },
    ]


def _said_of(kind: str) -> list[dict[str, Any]]:
    return [
        {"path": f"/{kind}", "method": "GET", "role": "authenticated"},
        {
            "path": f"/{kind}/{{id}}",
            "method": "GET",
            "methods": ["GET", "PUT"],
            "role": "authenticated",
            "bodies": {"PUT": _SAID},
        },
    ]


def _own(kind: str) -> list[dict[str, Any]]:
    return [
        {"path": f"/{kind}/{{username}}", "method": "GET", "role": "authenticated"},
        {
            "path": f"/{kind}/{{username}}/password",
            "method": "PUT",
            "role": "authenticated",
            "bodies": {"PUT": _PASSWORD},
        },
        {
            "path": f"/{kind}/{{username}}/email",
            "method": "PUT",
            "role": "authenticated",
            "bodies": {"PUT": _EMAIL},
        },
    ]


def _read_only(kind: str, role: str = "authenticated") -> list[dict[str, Any]]:
    return [
        {"path": f"/{kind}", "method": "GET", "role": role},
        {"path": f"/{kind}/{{id}}", "method": "GET", "role": role},
    ]


SCOPED: dict[str, list[dict[str, Any]]] = {
    "notes": _object("notes"),
    "orders": _object("orders"),
    "files": _read_only("files"),
    "teams": _read_only("teams"),
    "products": _read_only("products", "public"),
    "profiles": _said_of("profiles"),
    "cards": _said_of("cards"),
    "users": _own("users"),
    "accounts": _own("accounts"),
}


def scoped(*kinds: str) -> list[dict[str, Any]]:
    return [entry for kind in kinds for entry in SCOPED[kind]]


def openapi_document(*, profiles: bool = False) -> str:
    """This API as it would describe itself: what a person uploads to the
    Function Catalog. ``profiles`` = the profile and card functions alone."""
    text = {
        "type": "object",
        "required": ["title"],
        "properties": {
            "title": {"type": "string", "maxLength": 80},
            "text": {"type": "string"},
        },
    }
    password = {
        "type": "object",
        "required": ["password"],
        "properties": {"password": {"type": "string"}},
    }
    email = {
        "type": "object",
        "required": ["email"],
        "properties": {"email": {"type": "string", "format": "email"}},
    }

    def body(schema: dict[str, Any]) -> dict[str, Any]:
        return {"required": True, "content": {"application/json": {"schema": schema}}}

    def op(summary: str, **extra: Any) -> dict[str, Any]:
        return {"summary": summary, "security": [{"bearer": []}], "responses": {"200": {}}, **extra}

    ident = [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}]
    named = [{"name": "username", "in": "path", "required": True, "schema": {"type": "string"}}]
    paths: dict[str, Any] = {}
    for kind in ("notes", "orders"):
        paths[f"/{kind}"] = {
            "get": op(f"List {kind}"),
            "post": op(f"Make one of the {kind}", requestBody=body(text)),
        }
        paths[f"/{kind}/{{id}}"] = {
            "parameters": ident,
            "get": op(f"Read one of the {kind}"),
            "put": op(f"Change one of the {kind}", requestBody=body(text)),
            "delete": op(f"Remove one of the {kind}"),
        }
    for kind in ("files", "teams"):
        paths[f"/{kind}"] = {"get": op(f"List {kind}")}
        paths[f"/{kind}/{{id}}"] = {"parameters": ident, "get": op(f"Read one of the {kind}")}
    for kind in ("users", "accounts"):
        paths[f"/{kind}/{{username}}"] = {"parameters": named, "get": op("Read a user")}
        paths[f"/{kind}/{{username}}/password"] = {
            "parameters": named,
            "put": op("Set a password", requestBody=body(password)),
        }
        paths[f"/{kind}/{{username}}/email"] = {
            "parameters": named,
            "put": op("Set an e-mail address", requestBody=body(email)),
        }
    if profiles:
        said = {
            "type": "object",
            "required": ["display"],
            "properties": {
                "display": {"type": "string", "maxLength": 80},
                "about": {"type": "string"},
            },
        }
        paths = {}
        for kind in ("profiles", "cards"):
            paths[f"/{kind}"] = {"get": op(f"List {kind}")}
            paths[f"/{kind}/{{id}}"] = {
                "parameters": ident,
                "get": op(f"Read one of the {kind}"),
                "put": op(f"Change one of the {kind}", requestBody=body(said)),
            }
    return json.dumps(
        {
            "openapi": "3.0.3",
            "info": {"title": "Objects", "version": "1"},
            "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
            "paths": paths,
        }
    )
