"""An API with accounts of three roles, for the tests of
``app/scanning/function_writes.py``: functions only a higher account should
call, with the weakness, and beside them the twin that is sound.

Three accounts sign in with a JSON login and are given a bearer token:
``sam`` (superadmin), ``ada`` (admin) and ``uli`` (an ordinary user).

- ``/users`` — the weakness a client's pentest found on 3 December 2026: any
  account that is signed in makes an account with whatever role it is sent
  (``POST /users``), and removes any account (``DELETE /users/{id}``).
- ``/staff`` — the same accounts, and the twin that is sound: only an
  administrator makes one, with no role above its own, and removes one.
- ``/members`` — any account makes one and the server sets its role; only an
  administrator removes one.
- ``/pengguna`` — an Indonesian application's words: ``POST /pengguna/tambah``
  takes ``level_id`` from anyone, and ``GET /pengguna/hapus/{id}`` removes for
  anyone. Its list says each account's level as ``{"id", "nama"}``, under
  ``data``, and is searched with ``cari``.
- ``/articles`` — marked for ``admin`` in the catalog; made and removed by
  anyone.
- ``/notes`` — anyone's to make, and marked for nobody.

The server keeps what it received and the accounts it holds, for a test to
read. ``removal_broken`` makes every removal answer 500 and remove nothing;
``fixed`` makes ``/users`` the twin that is sound, as ``/staff`` is;
``fails_after_making`` names the accounts whose ``POST /users`` makes the
account and then answers 500. ``PATCH /users/{id}`` and ``PUT
/users/{id}/role`` give an account a role for anyone; ``/staff``'s twins for
an administrator, and not above the caller's own.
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
from urllib.parse import parse_qs, unquote, urlsplit

PASSWORDS = {"sam": "sam-pass-1", "ada": "ada-pass-22", "uli": "uli-pass-333"}
RANK = {"sam": 100, "ada": 50, "uli": 10}
ROLES = {"superadmin": 3, "admin": 2, "user": 1}
LEVELS = {1: "Super Admin", 2: "Admin", 3: "User"}
LEVEL_OF = {"superadmin": 1, "admin": 2, "user": 3}
ROLE_OF = {number: role for role, number in LEVEL_OF.items()}


def _account(number: int, name: str, role: str) -> dict[str, Any]:
    return {
        "id": number,
        "username": name,
        "email": f"{name}@example.test",
        "role": role,
        "created_at": "2026-01-05T08:00:00Z",
    }


def _fresh() -> dict[str, Any]:
    return {
        "passwords": dict(PASSWORDS),
        "accounts": {
            1: _account(1, "sam", "superadmin"),
            2: _account(2, "ada", "admin"),
            3: _account(3, "uli", "user"),
        },
        "articles": {7: {"id": 7, "title": "Welcome", "text": "hello", "author": "sam"}},
        "notes": {},
    }


@dataclass
class Api:
    port: int = 0
    state: dict[str, Any] = field(default_factory=_fresh)
    # (method, path, who asked) of everything that arrived.
    received: list[tuple[str, str, str]] = field(default_factory=list)
    # The bodies of what made an account or an article, as they arrived.
    bodies: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    tokens: dict[str, str] = field(default_factory=dict)
    removal_broken: bool = False
    fixed: bool = False
    fails_after_making: set[str] = field(default_factory=set)
    # (kind, method, who asked, body) of what was sent to change an account.
    changes: list[tuple[str, str, str, dict[str, Any]]] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)
    next_id: int = 100

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            return copy.deepcopy(self.state)

    def sent(self, method: str, prefix: str = "") -> list[tuple[str, str, str]]:
        return [r for r in self.received if r[0] == method and r[1].startswith(prefix)]

    def names(self) -> list[str]:
        """The user names of the accounts the API holds now."""
        with self.lock:
            return [a["username"] for a in self.state["accounts"].values()]


def _role_of(who: str, s: dict[str, Any]) -> str:
    for account in s["accounts"].values():
        if account["username"] == who:
            return str(account["role"])
    return ""


def _pengguna(account: dict[str, Any]) -> dict[str, Any]:
    level = LEVEL_OF.get(account["role"], 3)
    return {
        "id": account["id"],
        "nama": account["username"].title(),
        "username": account["username"],
        "email": account["email"],
        "level": {"id": level, "nama": LEVELS[level]},
    }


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
            split = urlsplit(self.path)
            path = unquote(split.path).rstrip("/") or "/"
            query = {k: v[0] for k, v in parse_qs(split.query).items()}
            who = self._who()
            body = self._body() if method in ("POST", "PUT", "PATCH") else {}
            with api.lock:
                api.received.append((method, path, who or "nobody"))
                self._answer(method, path.split("/")[1:], who, body, query)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _route

        def _make_account(self, body: dict[str, Any], role: str) -> dict[str, Any] | None:
            s = api.state
            name = str(body.get("username") or "")
            if not name or not body.get("password") or not body.get("email"):
                return None
            if any(a["username"] == name for a in s["accounts"].values()):
                return None
            api.next_id += 1
            made = _account(api.next_id, name, role)
            made["email"] = str(body["email"])
            s["accounts"][api.next_id] = made
            s["passwords"][name] = str(body["password"])
            return made

        def _remove_account(self, number: int) -> bool:
            s = api.state
            found = s["accounts"].pop(number, None)
            if found is not None:
                s["passwords"].pop(found["username"], None)
            return found is not None

        def _answer(
            self,
            method: str,
            parts: list[str],
            who: str,
            body: dict[str, Any],
            query: dict[str, str],
        ) -> None:
            s = api.state
            if method == "POST" and parts == ["login"]:
                name = str(body.get("username") or "")
                if not name or s["passwords"].get(name) != body.get("password"):
                    return self._say(401, {"error": "wrong user name or password"})
                token = secrets.token_hex(16)
                api.tokens[token] = name
                return self._say(200, {"token": token})
            if not who:
                return self._say(401, {"error": "sign in"})
            if parts == ["me"]:
                return self._say(200, {"username": who})
            mine = ROLES.get(_role_of(who, s), 0)
            is_admin = mine >= ROLES["admin"]
            kind = parts[0]

            # ── accounts: /users (weak), /staff (sound), /members (role set
            #    by the server) ────────────────────────────────────────────
            if kind in ("users", "staff", "members"):
                sound = kind == "staff" or (kind == "users" and api.fixed)
                held = s["accounts"]
                if len(parts) == 1 and method == "GET":
                    shown = list(held.values())
                    sought = query.get("search", "")
                    if sought:
                        shown = [a for a in shown if sought.lower() in a["username"].lower()]
                    # Two a page unless more are asked for: what a list shows
                    # at first is not all there is.
                    size = int(query.get("per_page") or 2)
                    return self._say(200, shown[:size])
                if len(parts) == 1 and method == "POST":
                    api.bodies.append((kind, dict(body)))
                    if sound and not is_admin:
                        return self._say(403, {"error": "administrators only"})
                    # A field nobody has to send, and a made-up value is refused.
                    if body.get("visibility", "public") not in ("public", "private"):
                        return self._say(422, {"error": "no such visibility"})
                    asked = str(body.get("role") or "user")
                    if kind == "members":
                        asked = "user"
                    if asked not in ROLES:
                        return self._say(422, {"error": "no such role"})
                    if sound and ROLES[asked] > mine:
                        return self._say(403, {"error": "not above your own role"})
                    made = self._make_account(body, asked)
                    if made is None:
                        return self._say(422, {"error": "malformed"})
                    if kind == "users" and who in api.fails_after_making:
                        return self._say(500, {"error": "the welcome mail could not be sent"})
                    return self._say(201, made if kind != "members" else {"id": made["id"]})
                # A role given through the function of its own, or with the
                # other fields of an account: /users takes it from anyone,
                # /staff from an administrator and not above the caller's own.
                changes = len(parts) == 2 and method in ("PATCH", "PUT")
                grants = len(parts) == 3 and parts[2] == "role" and method == "PUT"
                if kind in ("users", "staff") and (changes or grants):
                    api.changes.append((kind, method, who, dict(body)))
                    found = held.get(_number(parts[1]))
                    if sound and not is_admin:
                        return self._say(403, {"error": "administrators only"})
                    if found is None:
                        return self._say(404, {"error": "no"})
                    asked = body.get("role")
                    if asked is not None:
                        if asked not in ROLES:
                            return self._say(422, {"error": "no such role"})
                        if sound and ROLES[asked] > mine:
                            return self._say(403, {"error": "not above your own role"})
                        found["role"] = asked
                    if changes and body.get("email"):
                        found["email"] = str(body["email"])
                    return self._say(200, found)
                if len(parts) == 2:
                    number = _number(parts[1])
                    found = held.get(number)
                    if method == "GET" and kind in ("users", "staff"):
                        return self._say(200, found) if found else self._say(404, {"error": "no"})
                    if method == "DELETE":
                        if (kind != "users" or api.fixed) and not is_admin:
                            return self._say(403, {"error": "administrators only"})
                        if found is None:
                            return self._say(404, {"error": "no"})
                        if sound and ROLES.get(found["role"], 0) > mine:
                            return self._say(403, {"error": "not above your own role"})
                        if api.removal_broken:
                            return self._say(500, {"error": "could not remove"})
                        self._remove_account(number)
                        return self._say(204)
                return self._say(405, {"error": "no"})

            # ── pengguna: the words of an Indonesian application ───────────
            if kind == "pengguna":
                if parts == ["pengguna"] and method == "GET":
                    shown = [_pengguna(a) for a in s["accounts"].values()]
                    sought = query.get("cari", "")
                    if sought:
                        shown = [p for p in shown if sought.lower() in p["username"].lower()]
                    return self._say(200, {"data": shown[:2] if not sought else shown})
                if parts == ["pengguna", "tambah"] and method == "POST":
                    api.bodies.append((kind, dict(body)))
                    level = body.get("level_id", 3)
                    if level not in ROLE_OF:
                        return self._say(422, {"status": "error", "message": "level"})
                    made = self._make_account(body, ROLE_OF[level])
                    if made is None:
                        return self._say(422, {"status": "error", "message": "data"})
                    return self._say(200, {"status": "success", "data": _pengguna(made)})
                if len(parts) == 3 and parts[1] == "hapus" and method == "GET":
                    if api.removal_broken:
                        return self._say(500, {"status": "error"})
                    gone = self._remove_account(_number(parts[2]))
                    return self._say(200 if gone else 404, {"status": "success" if gone else "x"})
                return self._say(404, {"error": "no such function"})

            # ── articles (marked for admin, taken from anyone) and notes ───
            if kind in ("articles", "notes"):
                held = s[kind]
                if len(parts) == 1 and method == "GET":
                    return self._say(200, list(held.values()))
                if len(parts) == 1 and method == "POST":
                    api.bodies.append((kind, dict(body)))
                    api.next_id += 1
                    made = {
                        "id": api.next_id,
                        "title": str(body.get("title") or ""),
                        "text": str(body.get("text") or ""),
                        "author": who,
                    }
                    held[api.next_id] = made
                    return self._say(201, made)
                if len(parts) == 2:
                    number = _number(parts[1])
                    found = held.get(number)
                    if found is None:
                        return self._say(404, {"error": "no"})
                    if method == "GET":
                        return self._say(200, found)
                    if method == "DELETE":
                        if api.removal_broken:
                            return self._say(500, {"error": "could not remove"})
                        del held[number]
                        return self._say(204)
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
ACCOUNT_BODY = [
    {"name": "username", "in": "body", "type": "string", "required": True, "max_length": 40},
    {"name": "email", "in": "body", "type": "string", "required": True, "format": "email"},
    {"name": "password", "in": "body", "type": "string", "required": True},
    {"name": "role", "in": "body", "type": "string", "enum": ["superadmin", "admin", "user"]},
]
PENGGUNA_BODY = [
    {"name": "nama", "in": "body", "type": "string", "required": True, "max_length": 60},
    {"name": "username", "in": "body", "type": "string", "required": True},
    {"name": "email", "in": "body", "type": "string", "required": True, "format": "email"},
    {"name": "password", "in": "body", "type": "string", "required": True},
    {"name": "level_id", "in": "body", "type": "integer", "required": True},
]
# What a specification may also offer, and nobody has to send: /users and
# /staff refuse a value of it they do not know.
VISIBILITY = {"name": "visibility", "in": "body", "type": "string"}
TEXT_BODY = [
    {"name": "title", "in": "body", "type": "string", "required": True, "max_length": 80},
    {"name": "text", "in": "body", "type": "string"},
]
_LISTED = [
    {"name": "search", "in": "query"},
    {"name": "per_page", "in": "query"},
]


def _accounts(kind: str, role: str = "authenticated", item: bool = True) -> list[dict[str, Any]]:
    return [
        {
            "path": f"/{kind}",
            "method": "GET",
            "methods": ["GET", "POST"],
            "role": role,
            "params": _LISTED,
            "bodies": {"POST": ACCOUNT_BODY},
        },
        {
            "path": f"/{kind}/{{id}}",
            "method": "GET" if item else "DELETE",
            "methods": ["GET", "DELETE"] if item else ["DELETE"],
            "role": role,
        },
    ]


def _things(kind: str, role: str) -> list[dict[str, Any]]:
    return [
        {"path": f"/{kind}", "method": "GET", "role": "authenticated"},
        {"path": f"/{kind}", "method": "POST", "role": role, "bodies": {"POST": TEXT_BODY}},
        {
            "path": f"/{kind}/{{id}}",
            "method": "GET",
            "methods": ["GET", "DELETE"],
            "role": "authenticated",
        },
    ]


ROLE_FIELD = {
    "name": "role",
    "in": "body",
    "type": "string",
    "enum": ["superadmin", "admin", "user"],
}


def _changes(kind: str) -> list[dict[str, Any]]:
    """The functions that change one account: its fields by PATCH (the role
    is not among those the specification offers), its role by a function of
    its own."""
    return [
        {
            "path": f"/{kind}/{{id}}",
            "method": "PATCH",
            "role": "authenticated",
            "bodies": {"PATCH": [{"name": "email", "in": "body", "type": "string"}]},
        },
        {
            "path": f"/{kind}/{{id}}/role",
            "method": "PUT",
            "role": "authenticated",
            "bodies": {"PUT": [{**ROLE_FIELD, "required": True}]},
        },
    ]


SCOPED: dict[str, list[dict[str, Any]]] = {
    "users": _accounts("users"),
    "staff": _accounts("staff"),
    "users_change": _changes("users"),
    "staff_change": _changes("staff"),
    "members": _accounts("members", item=False),
    "pengguna": [
        {
            "path": "/pengguna",
            "method": "GET",
            "role": "authenticated",
            "params": [{"name": "cari", "in": "query"}],
        },
        {
            "path": "/pengguna/tambah",
            "method": "POST",
            "role": "authenticated",
            "bodies": {"POST": PENGGUNA_BODY},
        },
        {"path": "/pengguna/hapus/{id}", "method": "GET", "role": "authenticated"},
    ],
    "articles": _things("articles", "admin"),
    "notes": _things("notes", "authenticated"),
}


def scoped(*kinds: str) -> list[dict[str, Any]]:
    return [entry for kind in kinds for entry in SCOPED[kind]]


def openapi_document() -> str:
    """This API as it would describe itself, for the Function Catalog:
    ``/users`` and ``/staff`` with the function that gives one a role, and
    ``/articles`` (whose function that makes one asks for the scope
    ``admin``)."""
    account = {
        "type": "object",
        "required": ["username", "email", "password"],
        "properties": {
            "username": {"type": "string", "maxLength": 40},
            "email": {"type": "string", "format": "email"},
            "password": {"type": "string"},
            "role": {"type": "string", "enum": ["superadmin", "admin", "user"]},
        },
    }
    role = {
        "type": "object",
        "required": ["role"],
        "properties": {"role": account["properties"]["role"]},
    }
    text = {
        "type": "object",
        "required": ["title"],
        "properties": {
            "title": {"type": "string", "maxLength": 80},
            "text": {"type": "string"},
        },
    }

    def body(schema: dict[str, Any]) -> dict[str, Any]:
        return {"required": True, "content": {"application/json": {"schema": schema}}}

    def op(summary: str, scopes: tuple[str, ...] = (), **extra: Any) -> dict[str, Any]:
        return {
            "summary": summary,
            "security": [{"bearer": list(scopes)}],
            "responses": {"200": {}},
            **extra,
        }

    ident = [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}]
    listed = [
        {"name": "search", "in": "query", "schema": {"type": "string"}},
        {"name": "per_page", "in": "query", "schema": {"type": "integer"}},
    ]
    paths: dict[str, Any] = {}
    for kind in ("users", "staff"):
        paths[f"/{kind}"] = {
            "get": op(f"List {kind}", parameters=listed),
            "post": op(f"Make one of the {kind}", requestBody=body(account)),
        }
        paths[f"/{kind}/{{id}}"] = {
            "parameters": ident,
            "get": op(f"Read one of the {kind}"),
            "delete": op(f"Remove one of the {kind}"),
        }
        paths[f"/{kind}/{{id}}/role"] = {
            "parameters": ident,
            "put": op(f"Give one of the {kind} a role", requestBody=body(role)),
        }
    paths["/articles"] = {
        "get": op("List articles"),
        "post": op("Publish an article", ("admin",), requestBody=body(text)),
    }
    paths["/articles/{id}"] = {
        "parameters": ident,
        "get": op("Read an article"),
        "delete": op("Remove an article"),
    }
    return json.dumps(
        {
            "openapi": "3.0.3",
            "info": {"title": "Roles", "version": "1"},
            "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
            "paths": paths,
        }
    )
