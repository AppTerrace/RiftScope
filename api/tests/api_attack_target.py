"""The backend of a mobile app with the weaknesses the destructive classes look
for on an API's functions, and beside each one a function that is sound, for
the tests of ``app/scanning/api_attacks.py``.

It listens on 127.0.0.1 for as long as a test runs and answers JSON. The
weaknesses are real: a path segment pasted into SQL (SQLite, in memory) or
handed to a shell, a sign-in with a default password, objects handed to any
account that asks by number, a function that never looks at the session, and
— when a test asks for it — a token whose signature nobody checks.

And functions that write, whose bodies the specification states:
``POST /api/bookings`` checks the guest's name and the size chosen, takes
any number of seats and a note of any length, and pastes the note into SQL;
``POST /api/safe-bookings`` keeps every rule; ``PUT /api/settings`` — which
can be read as well — keeps the length of the display name and takes any
age; ``POST /api/accounts`` takes a password.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.server
import json
import sqlite3
import subprocess
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from urllib.parse import parse_qs, unquote, urlsplit

SECRET = b"the-backend's-signing-key"

USERS = {
    1: {"id": 1, "user_id": 1, "name": "Ada", "email": "ada@example.test", "phone": "5550101"},
    2: {"id": 2, "user_id": 2, "name": "Ben", "email": "ben@example.test", "phone": "5550102"},
    3: {"id": 3, "user_id": 3, "name": "Cy", "email": "cy@example.test", "phone": "5550103"},
}
PRODUCTS = {
    1: {"id": 1, "title": "Kettle", "price": 30},
    2: {"id": 2, "title": "Toaster", "price": 25},
    3: {"id": 3, "title": "Blender", "price": 60},
}


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def token_for(user_id: int) -> str:
    """A token as the backend issues it: HS256 over its own key."""
    head = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = _b64(json.dumps({"sub": user_id}).encode())
    sig = hmac.new(SECRET, f"{head}.{body}".encode(), hashlib.sha256).digest()
    return f"{head}.{body}.{_b64(sig)}"


@dataclass
class Api:
    """How this instance of the backend behaves, and what it was sent."""

    user: str = "admin"
    password: str = "admin123"
    # Wrong sign-ins before the sign-in refuses everyone (0 = never).
    lock_after: int = 0
    # Whether a token's signature is checked, and whether one that says it is
    # not signed is taken.
    checks_signature: bool = True
    takes_unsigned: bool = False
    # The fixed twin: /api/users/{id} hands an account its own object only,
    # and /api/items/{id} passes its value as a parameter. A test turns it on
    # between a scan and a retest.
    fixed: bool = False
    # ── what happened ──
    requests: list[tuple[str, str]] = field(default_factory=list)
    logins: list[tuple[str, str]] = field(default_factory=list)
    failed_logins: int = 0
    commands: list[str] = field(default_factory=list)
    written: int = 0
    cancelled: int = 0
    # Bodies the functions with a stated body were sent, by path.
    bodies: dict[str, list[dict]] = field(default_factory=dict)
    settings: dict = field(default_factory=lambda: {"display": "Ada", "age": 33})
    tokens_seen: list[str] = field(default_factory=list)
    # Objects anyone may read, at two addresses that both say they take a
    # PUT: /api/catalog/{id} takes it from anyone, /api/safe-catalog/{id}
    # from a signed-in caller only. What was written to each, in order.
    catalog: dict[int, dict] = field(
        default_factory=lambda: {
            1: {
                "id": 1,
                "title": "Kettle",
                "description": "Boils water",
                "price": 30,
                "createdAt": "2026-01-01T00:00:00Z",
            }
        }
    )
    catalog_writes: list[tuple[str, bool, dict]] = field(default_factory=list)
    port: int = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"


def _database() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.executescript(
        "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT);"
        "CREATE TABLE notes (id INTEGER PRIMARY KEY, text TEXT);"
        "INSERT INTO items VALUES (1, 'apple'), (2, 'application form'), (3, 'pear');"
    )
    return db


def _handler(api: Api) -> type[http.server.BaseHTTPRequestHandler]:
    db = _database()
    lock = threading.Lock()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:  # silence
            pass

        def _answer(self, status: int, doc: object) -> None:
            data = json.dumps(doc).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _caller(self) -> int | None:
            """Whose token this call carries, or None: no token, or one the
            backend does not take."""
            scheme, _, token = self.headers.get("Authorization", "").partition(" ")
            if scheme.lower() != "bearer" or not token:
                return None
            api.tokens_seen.append(token)
            try:
                head, body, sig = token.split(".")
                alg = json.loads(_unb64(head)).get("alg")
                claims = json.loads(_unb64(body))
            except ValueError:
                return None
            if str(alg).lower() == "none":
                return int(claims["sub"]) if api.takes_unsigned else None
            good = hmac.new(SECRET, f"{head}.{body}".encode(), hashlib.sha256).digest()
            if api.checks_signature and not hmac.compare_digest(_b64(good), sig):
                return None
            return int(claims["sub"])

        def _rows(self, sql: str, args: tuple = ()) -> list[dict] | None:
            try:
                with lock:
                    rows = db.execute(sql, args).fetchall()
            except sqlite3.Error:
                return None
            return [{"id": r[0], "name": r[1]} for r in rows]

        def do_GET(self) -> None:
            parts = urlsplit(self.path)
            api.requests.append(("GET", self.path))
            segments = [unquote(s) for s in parts.path.strip("/").split("/")]
            query = parse_qs(parts.query, keep_blank_values=True)
            match segments:
                # ── a value pasted into SQL, and the same passed as a parameter ──
                case ["api", "items", value] if api.fixed:
                    self._one(self._rows("SELECT id, name FROM items WHERE id = ?", (value,)))
                case ["api", "items", value]:
                    rows = self._rows(f"SELECT id, name FROM items WHERE id = {value}")  # noqa: S608
                    self._one(rows)
                case ["api", "safe-items", value]:
                    self._one(self._rows("SELECT id, name FROM items WHERE id = ?", (value,)))
                case ["api", "search"]:
                    q = query.get("q", [""])[0]
                    rows = self._rows(
                        f"SELECT id, name FROM items WHERE name LIKE '%{q}%'"  # noqa: S608
                    )
                    self._many(rows)
                case ["api", "safe-search"]:
                    q = query.get("q", [""])[0]
                    self._many(
                        self._rows("SELECT id, name FROM items WHERE name LIKE ?", (f"%{q}%",))
                    )
                # ── a value handed to a shell, and the same as an argument ──
                case ["api", "ping", host]:
                    api.commands.append(host)
                    done = subprocess.run(  # noqa: S602 — the weakness under test
                        f"echo pinging {host}",
                        shell=True,
                        capture_output=True,
                        text=True,
                        timeout=10,
                        check=False,
                    )
                    self._answer(200, {"output": done.stdout, "ok": True})
                case ["api", "safe-ping", host]:
                    done = subprocess.run(  # noqa: S603
                        ["/bin/echo", "pinging", host],
                        capture_output=True,
                        text=True,
                        timeout=10,
                        check=False,
                    )
                    self._answer(200, {"output": done.stdout, "ok": True})
                # ── whose objects, and who is asked ──
                case ["api", "users", number]:
                    # Signed in is enough: any account's object by its number.
                    if self._caller() is None:
                        self._answer(401, {"error": "sign in first"})
                    elif api.fixed and str(self._caller()) != number:
                        self._answer(403, {"error": "not yours"})
                    else:
                        self._object(USERS, number)
                case ["api", "safe-users", number]:
                    caller = self._caller()
                    if caller is None:
                        self._answer(401, {"error": "sign in first"})
                    elif str(caller) != number:
                        self._answer(403, {"error": "not yours"})
                    else:
                        self._object(USERS, number)
                case ["api", "products", number]:
                    if self._caller() is None:
                        self._answer(401, {"error": "sign in first"})
                    else:
                        self._object(PRODUCTS, number)
                case ["api", "catalog" | "safe-catalog" | "echo-catalog", number]:
                    self._object(api.catalog, number)
                case ["api", "profile"]:
                    # Never looks at the session at all.
                    self._answer(200, USERS[1])
                case ["api", "me"]:
                    caller = self._caller()
                    if caller is None:
                        self._answer(401, {"error": "sign in first"})
                    else:
                        self._answer(200, USERS[caller])
                case ["api", "settings"]:
                    self._answer(200, dict(api.settings))
                case ["openapi.json"]:
                    # Its own description of itself, for anyone who asks.
                    self._answer(200, OPENAPI)
                case ["api", "config"]:
                    self._answer(200, {"theme": "dark", "min_version": 4})
                case ["api", "orders", _number, "cancel"]:
                    api.cancelled += 1
                    self._answer(200, {"cancelled": True})
                case _:
                    self._answer(404, {"error": "no such function"})

        def _one(self, rows: list[dict] | None) -> None:
            if rows is None:
                self._answer(500, {"error": "query failed"})
            elif not rows:
                self._answer(404, {"error": "no such item"})
            else:
                self._answer(200, rows[0])

        def _many(self, rows: list[dict] | None) -> None:
            if rows is None:
                self._answer(500, {"error": "query failed"})
            else:
                self._answer(200, {"count": len(rows), "items": rows})

        def _object(self, table: dict[int, dict], number: str) -> None:
            found = table.get(int(number)) if number.isdigit() else None
            if found is None:
                self._answer(404, {"error": "no such object"})
            else:
                self._answer(200, found)

        def do_OPTIONS(self) -> None:
            api.requests.append(("OPTIONS", self.path))
            parts = [p for p in urlsplit(self.path).path.split("/") if p]
            if len(parts) == 3 and parts[0] == "api" and parts[1].endswith("catalog"):
                self.send_response(204)
                self.send_header("Allow", "GET, PUT, OPTIONS")
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self._answer(405, {"error": "method not allowed"})

        def do_POST(self) -> None:
            path = urlsplit(self.path).path
            api.requests.append(("POST", self.path))
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            try:
                doc = json.loads(raw or b"{}")
            except ValueError:
                self._answer(415, {"error": "JSON only"})
                return
            parts = [p for p in path.split("/") if p]
            if (
                self.command == "PUT"
                and len(parts) == 3
                and parts[0] == "api"
                and parts[1].endswith("catalog")
            ):
                held = api.catalog.get(int(parts[2])) if parts[2].isdigit() else None
                signed_in = self._caller() is not None
                if held is None or not isinstance(doc, dict):
                    self._answer(404, {"error": "no such object"})
                elif parts[1] == "safe-catalog" and not signed_in:
                    self._answer(401, {"error": "sign in first"})
                elif parts[1] == "echo-catalog":
                    # Says what it was sent, and keeps none of it.
                    api.catalog_writes.append((parts[1], signed_in, dict(doc)))
                    self._answer(200, {**held, **doc})
                else:
                    api.catalog_writes.append((parts[1], signed_in, dict(doc)))
                    held.update({k: v for k, v in doc.items() if k != "id"})
                    self._answer(200, held)
                return
            if path == "/api/auth/login":
                user, password = str(doc.get("username", "")), str(doc.get("password", ""))
                api.logins.append((user, password))
                if api.lock_after and api.failed_logins >= api.lock_after:
                    self._answer(429, {"error": "too many attempts"})
                elif (user, password) == (api.user, api.password):
                    self._answer(200, {"token": token_for(1), "user": {"id": 1}})
                else:
                    api.failed_logins += 1
                    self._answer(401, {"error": "invalid credentials"})
            elif path == "/api/v2/login":
                # Reads its credentials from names nobody would guess.
                api.logins.append((str(doc.get("u", "")), str(doc.get("p", ""))))
                self._answer(422, {"detail": [{"loc": ["body", "u"], "msg": "field required"}]})
            elif path == "/api/auth/refresh":
                api.written += 1
                self._answer(200, {"token": token_for(1)})
            elif path in ("/api/bookings", "/api/safe-bookings") and isinstance(doc, dict):
                api.bodies.setdefault(path, []).append(doc)
                self._book(doc, sound=path == "/api/safe-bookings")
            elif path == "/api/settings" and isinstance(doc, dict):
                api.bodies.setdefault(path, []).append(doc)
                display = doc.get("display", api.settings["display"])
                if not isinstance(display, str) or len(display) > 30:
                    self._answer(422, {"error": "display: at most 30 characters"})
                    return
                # The age is kept as it came.
                api.settings = {"display": display, "age": doc.get("age", api.settings["age"])}
                self._answer(200, dict(api.settings))
            else:
                api.written += 1
                self._answer(201, {"id": 99})

        def _book(self, doc: dict, *, sound: bool) -> None:
            guest, size, note = doc.get("guest"), doc.get("size", "m"), doc.get("note", "")
            seats = doc.get("seats")
            if not isinstance(guest, str) or not 2 <= len(guest) <= 40:
                self._answer(422, {"error": "guest: 2 to 40 characters"})
            elif size not in ("s", "m", "l"):
                self._answer(422, {"error": "size: one of s, m, l"})
            elif seats is None:
                self._answer(422, {"error": "seats: required"})
            elif sound and (
                isinstance(seats, bool) or not isinstance(seats, int) or not 1 <= seats <= 8
            ):
                self._answer(422, {"error": "seats: a number from 1 to 8"})
            elif sound and (not isinstance(note, str) or len(note) > 100):
                self._answer(422, {"error": "note: at most 100 characters"})
            else:
                try:
                    with lock:
                        if sound:
                            db.execute("INSERT INTO notes (text) VALUES (?)", (str(note),))
                        else:
                            db.execute(f"INSERT INTO notes (text) VALUES ('{note}')")  # noqa: S608
                except sqlite3.Error as e:
                    self._answer(500, {"error": f"sqlite3.OperationalError: {e}"})
                    return
                api.written += 1
                self._answer(201, {"id": api.written, "seats": seats})

        do_PUT = do_PATCH = do_DELETE = do_POST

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


# The catalog's functions of this backend, as a Focus plan carries them
# (``focus.focus_scope_endpoints``).
BOOKING = [
    {
        "name": "guest",
        "in": "body",
        "type": "string",
        "required": True,
        "min_length": 2,
        "max_length": 40,
    },
    {"name": "seats", "in": "body", "type": "integer", "required": True, "min": 1, "max": 8},
    {"name": "size", "in": "body", "type": "string", "enum": ["s", "m", "l"]},
    {"name": "note", "in": "body", "type": "string", "max_length": 100},
]
SETTINGS = [
    {"name": "display", "in": "body", "type": "string", "max_length": 30},
    {"name": "age", "in": "body", "type": "integer", "min": 18, "max": 120},
]
ACCOUNT = [
    {"name": "email", "in": "body", "type": "string", "required": True, "format": "email"},
    {"name": "password", "in": "body", "type": "string", "required": True, "secret": True},
]


def _schema(fields: list[dict]) -> dict:
    """The fields of a body as an OpenAPI schema states them."""
    names = {
        "min": "minimum",
        "max": "maximum",
        "min_length": "minLength",
        "max_length": "maxLength",
        "enum": "enum",
        "format": "format",
        "type": "type",
    }
    return {
        "type": "object",
        "required": [f["name"] for f in fields if f.get("required")],
        "properties": {
            f["name"]: {theirs: f[ours] for ours, theirs in names.items() if ours in f}
            for f in fields
        },
    }


def _takes(fields: list[dict]) -> dict:
    return {"requestBody": {"content": {"application/json": {"schema": _schema(fields)}}}}


# What the backend says of itself at /openapi.json.
OPENAPI = {
    "openapi": "3.0.3",
    "info": {"title": "Shop backend", "version": "1"},
    "paths": {
        "/api/bookings": {"post": {"operationId": "book", **_takes(BOOKING)}},
        "/api/safe-bookings": {"post": {"operationId": "bookSafely", **_takes(BOOKING)}},
        "/api/settings": {
            "get": {"operationId": "readSettings"},
            "put": {"operationId": "writeSettings", **_takes(SETTINGS)},
        },
        "/api/items/{id}": {
            "get": {"operationId": "item", "parameters": [{"name": "id", "in": "path"}]}
        },
    },
}


def scoped(*paths: str) -> list[dict]:
    known: dict[str, dict] = {
        "/api/bookings": {"methods": ["POST"], "bodies": {"POST": BOOKING}},
        "/api/safe-bookings": {"methods": ["POST"], "bodies": {"POST": BOOKING}},
        "/api/settings": {"methods": ["GET", "PUT"], "bodies": {"PUT": SETTINGS}},
        "/api/accounts": {"methods": ["POST"], "bodies": {"POST": ACCOUNT}},
        "/api/users/{id}/name": {
            "methods": ["PUT"],
            "bodies": {"PUT": [{"name": "name", "in": "body", "type": "string"}]},
        },
        "/api/items/{id}": {"methods": ["GET"]},
        "/api/safe-items/{id}": {"methods": ["GET"]},
        "/api/search": {"methods": ["GET"], "params": [{"name": "q", "in": "query"}]},
        "/api/safe-search": {"methods": ["GET"], "params": [{"name": "q", "in": "query"}]},
        "/api/ping/{host}": {"methods": ["GET"]},
        "/api/safe-ping/{host}": {"methods": ["GET"]},
        "/api/users/{id}": {"methods": ["GET", "PUT", "DELETE"]},
        "/api/safe-users/{id}": {"methods": ["GET"]},
        "/api/products/{id}": {"methods": ["GET"]},
        "/api/catalog/{id}": {"methods": ["GET"]},
        "/api/safe-catalog/{id}": {"methods": ["GET"]},
        "/api/echo-catalog/{id}": {"methods": ["GET"]},
        "/api/profile": {"methods": ["GET"]},
        "/api/me": {"methods": ["GET"]},
        "/api/config": {"methods": ["GET"]},
        "/api/orders/{id}/cancel": {"methods": ["GET"]},
        "/api/orders": {"methods": ["POST"]},
        "/api/auth/login": {"methods": ["POST"]},
        "/api/v2/login": {"methods": ["POST"]},
        "/api/auth/refresh": {"methods": ["POST"]},
    }
    out = []
    for path in paths or tuple(known):
        entry = known[path]
        out.append(
            {
                "function_id": "",
                "path": path,
                "method": entry["methods"][0],
                "methods": entry["methods"],
                "params": entry.get("params", []),
                "name": path,
                "role": "",
                "bodies": entry.get("bodies", {}),
            }
        )
    return out
