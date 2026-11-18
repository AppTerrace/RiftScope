"""The backend of a mobile app with the weaknesses the destructive classes look
for on an API's functions, and beside each one a function that is sound, for
the tests of ``app/scanning/api_attacks.py``.

It listens on 127.0.0.1 for as long as a test runs and answers JSON. The
weaknesses are real: a path segment pasted into SQL (SQLite, in memory) or
handed to a shell, a sign-in with a default password, objects handed to any
account that asks by number, a function that never looks at the session, and
— when a test asks for it — a token whose signature nobody checks.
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
    # ── what happened ──
    requests: list[tuple[str, str]] = field(default_factory=list)
    logins: list[tuple[str, str]] = field(default_factory=list)
    failed_logins: int = 0
    commands: list[str] = field(default_factory=list)
    written: int = 0
    cancelled: int = 0
    tokens_seen: list[str] = field(default_factory=list)
    port: int = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"


def _database() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.executescript(
        "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT);"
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
                case ["api", "profile"]:
                    # Never looks at the session at all.
                    self._answer(200, USERS[1])
                case ["api", "me"]:
                    caller = self._caller()
                    if caller is None:
                        self._answer(401, {"error": "sign in first"})
                    else:
                        self._answer(200, USERS[caller])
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

        def do_POST(self) -> None:
            path = urlsplit(self.path).path
            api.requests.append(("POST", self.path))
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            try:
                doc = json.loads(raw or b"{}")
            except ValueError:
                self._answer(415, {"error": "JSON only"})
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
            else:
                api.written += 1
                self._answer(201, {"id": 99})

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
def scoped(*paths: str) -> list[dict]:
    known: dict[str, dict] = {
        "/api/items/{id}": {"methods": ["GET"]},
        "/api/safe-items/{id}": {"methods": ["GET"]},
        "/api/search": {"methods": ["GET"], "params": [{"name": "q", "in": "query"}]},
        "/api/safe-search": {"methods": ["GET"], "params": [{"name": "q", "in": "query"}]},
        "/api/ping/{host}": {"methods": ["GET"]},
        "/api/safe-ping/{host}": {"methods": ["GET"]},
        "/api/users/{id}": {"methods": ["GET", "PUT", "DELETE"]},
        "/api/safe-users/{id}": {"methods": ["GET"]},
        "/api/products/{id}": {"methods": ["GET"]},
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
            }
        )
    return out
