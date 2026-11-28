"""A web application with the weaknesses the destructive classes look for, and
beside each one a page that is sound, for the tests of ``app/scanning/attacks.py``.

It listens on 127.0.0.1 for as long as a test runs. The weaknesses are real:
queries built by pasting a value into SQL (SQLite, in memory), a value handed
to a shell, a login with a default password, an upload folder that is served.
What the tests assert is what the checks conclude from the answers, so the
answers have to be what such an application gives.
"""

from __future__ import annotations

import html
import http.server
import re
import secrets
import sqlite3
import subprocess
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from urllib.parse import parse_qs, parse_qsl, urlsplit

INDEX = """<!doctype html><html><head><title>Shop</title></head><body>
<h1>Shop</h1>
<a href="/item?id=1">First item</a>
<a href="/safe-item?id=1">First item, safely</a>
<a href="/quiet-item?id=1">Stock</a>
<form action="/search" method="get">
  <input type="text" name="q" value="app">
  <input type="submit" name="go" value="Search">
</form>
<form action="/safe-search" method="get"><input type="text" name="q" value="app"></form>
<form action="/lookup" method="post">
  <input type="text" name="host" value="localhost">
  <input type="hidden" name="csrf_token" value="t0k3n">
</form>
<form action="/safe-lookup" method="post">
  <input type="text" name="host" value="localhost">
</form>
<form action="/quiet-lookup" method="post">
  <input type="text" name="host" value="localhost">
</form>
<form action="/account/delete" method="post">
  <input type="text" name="reason" value="">
  <input type="submit" value="Delete my account">
</form>
<form action="/upload" method="post" enctype="multipart/form-data">
  <input type="hidden" name="folder" value="docs">
  <input type="file" name="document">
  <input type="submit" value="Upload">
</form>
<a href="/login">Sign in</a>
</body></html>"""

# A page by itself (the classes are pointed at it): a form that keeps what it
# is sent, written the way pages write forms — a box that is ticked and one
# that is not, a choice that is not the list's first, text of two lines, a
# field no visitor sees (whoever fills it in is taken for a robot), a field
# the page disables, and a button with a name.
PREFERENCES = """<!doctype html><html><head><title>Preferences</title></head><body>
<h1>Preferences</h1>
<form action="/preferences" method="post">
  <input type="hidden" name="csrf_token" value="t0k3n">
  <input type="text" name="nick" value="ada">
  <label><input type="checkbox" name="newsletter" value="1"> Newsletter</label>
  <label><input type="checkbox" name="digest" value="1" checked> Weekly digest</label>
  <label><input type="radio" name="theme" value="light"> Light</label>
  <label><input type="radio" name="theme" value="dark" checked> Dark</label>
  <select name="lang"><option value="en">English</option>
    <option value="id" selected>Indonesia</option></select>
  <textarea name="about">Line one
Line two</textarea>
  <div style="display:none"><input type="text" name="website"></div>
  <input type="text" name="frozen" value="x" disabled>
  <button name="save" value="yes">Save</button>
</form>
</body></html>"""


@dataclass
class Target:
    """How this instance of the application behaves, and what it was sent."""

    # The one account, and how many wrong sign-ins it takes before the login
    # refuses everyone (0 = never).
    user: str = "admin"
    password: str = "admin123"
    lock_after: int = 0
    # What the upload folder does with a .php file: "run" it, "show" its text,
    # or "refuse" every file that is not a picture by name.
    uploads: str = "run"
    # Whether an upload that calls itself a picture is taken whatever its name.
    trusts_mime: bool = False
    # Whether a request that changes something must say it comes from this
    # site's own pages (``Origin`` and ``Referer``), as a framework's guard
    # against forged requests asks.
    checks_origin: bool = False
    # The fixed twin: /item, /search and /lookup do as their sound neighbours
    # do — the value goes into the query as a parameter, and is shown and not
    # run. A test turns it on between a scan and a retest.
    fixed: bool = False
    # ── what happened ──
    requests: list[tuple[str, str]] = field(default_factory=list)
    deleted: int = 0
    commands: list[str] = field(default_factory=list)
    logins: list[tuple[str, str]] = field(default_factory=list)
    files: dict[str, bytes] = field(default_factory=dict)
    failed_logins: int = 0
    tokens: dict[str, str] = field(default_factory=dict)
    forged: int = 0  # requests refused for not coming from this site
    trapped: int = 0  # …and submissions that filled in the field no visitor sees
    # How often /safe-clock was asked: what it says it took follows from it.
    clocked: int = 0
    # What /preferences was sent, each time, and where each POST said it came from.
    preferences: list[list[tuple[str, str]]] = field(default_factory=list)
    came_from: list[tuple[str, str, str]] = field(default_factory=list)
    port: int = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"


def _database() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.create_function("SLEEP", 1, lambda seconds: 0)  # MySQL's, as far as parsing goes
    db.executescript(
        "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT);"
        "INSERT INTO items VALUES (1, 'apple'), (2, 'application form'), (3, 'pear');"
    )
    return db


def _handler(target: Target) -> type[http.server.BaseHTTPRequestHandler]:
    db = _database()
    lock = threading.Lock()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:  # silence
            pass

        def _answer(
            self, status: int, body: str, ctype: str = "text/html", headers: dict | None = None
        ) -> None:
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)

        def _page(self, inner: str, status: int = 200) -> None:
            self._answer(status, f"<html><body>\n<h1>Shop</h1>\n{inner}\n</body></html>")

        def _rows(self, sql: str, args: tuple = ()) -> str | None:
            """The names a query finds, one a line; None after an error page."""
            try:
                with lock:
                    rows = db.execute(sql, args).fetchall()
            except sqlite3.Error as e:
                # As a debug page prints it: the driver's own words.
                self._page(f"<pre>sqlite3.OperationalError: {e}</pre>", 500)
                return None
            return "\n".join(f"<li>{html.escape(str(r[0]))}</li>" for r in rows) or "<p>Nothing</p>"

        def _shell(self, command: str) -> str:
            target.commands.append(command)
            done = subprocess.run(  # noqa: S602 — the weakness under test, on loopback
                command, shell=True, capture_output=True, text=True, timeout=20
            )
            return done.stdout + done.stderr

        def do_GET(self) -> None:
            parts = urlsplit(self.path)
            qs = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
            target.requests.append(("GET", self.path))
            path = parts.path
            if path == "/":
                return self._answer(200, INDEX)
            if path == "/preferences":
                return self._answer(200, PREFERENCES)
            if path == "/item" and target.fixed:
                rows = self._rows("SELECT name FROM items WHERE id = ?", (qs.get("id", ""),))
                return None if rows is None else self._page(f"<ul>\n{rows}\n</ul>")
            if path == "/item":  # a number pasted into the query
                rows = self._rows(f"SELECT name FROM items WHERE id = {qs.get('id', '')}")  # noqa: S608
                return None if rows is None else self._page(f"<ul>\n{rows}\n</ul>")
            if path == "/safe-item":
                rows = self._rows("SELECT name FROM items WHERE id = ?", (qs.get("id", ""),))
                return None if rows is None else self._page(f"<ul>\n{rows}\n</ul>")
            if path == "/quiet-item":  # injectable, and the page never shows it
                sql = f"SELECT name FROM items WHERE id = {qs.get('id', '')}"  # noqa: S608
                try:
                    with lock:
                        db.execute(sql)
                except sqlite3.Error:
                    pass
                else:
                    # SQLite has no SLEEP and never works out a subquery
                    # nothing reads. MySQL does: a query it accepts waits.
                    if (m := re.search(r"SLEEP\((\d+)\)", sql)) is not None:
                        time.sleep(int(m.group(1)))
                return self._page("<p>In stock</p>")
            if path == "/search":  # text pasted between wildcards, and shown again
                q = qs.get("q", "")
                rows = (
                    self._rows("SELECT name FROM items WHERE name LIKE ?", (f"%{q}%",))
                    if target.fixed
                    else self._rows(f"SELECT name FROM items WHERE name LIKE '%{q}%'")  # noqa: S608
                )
                if rows is None:
                    return None
                return self._page(f"<p>Results for {html.escape(q)}</p>\n<ul>\n{rows}\n</ul>")
            if path == "/safe-search":
                q = qs.get("q", "")
                rows = self._rows("SELECT name FROM items WHERE name LIKE ?", (f"%{q}%",))
                if rows is None:
                    return None
                return self._page(f"<p>Results for {html.escape(q)}</p>\n<ul>\n{rows}\n</ul>")
            if path == "/safe-clock":
                # Sound: the value goes nowhere near a query. The page says how
                # long it took to make, which changes by itself — here in the
                # order that looks, to its first eight readers, like a
                # condition being followed: the same for the page as it is
                # (read once for its parameters, then twice), the quote and
                # each true condition, another for the first two false ones.
                # After that it is plainly a clock.
                target.clocked += 1
                order = ("1ms", "1ms", "1ms", "1ms", "1ms", "2ms", "1ms", "2ms")
                took = (
                    order[target.clocked - 1]
                    if target.clocked <= len(order)
                    else ("2ms" if target.clocked % 2 else "3ms")
                )
                rows = self._rows("SELECT name FROM items WHERE name LIKE ?", ("%app%",))
                return self._page(
                    f"<p>Notifications</p>\n<ul>\n{rows}\n</ul>\n"
                    f"<footer>Page: <strong>{took}</strong></footer>"
                )
            if path == "/login":
                if "session=s3ss" in self.headers.get("Cookie", ""):
                    # Someone who is signed in is not shown the form.
                    return self._answer(302, "", headers={"Location": "/dashboard"})
                return self._login_form()
            if path == "/dashboard":
                return self._page("<p>Welcome back</p>")
            if path.startswith("/uploads/"):
                return self._serve(path[len("/uploads/") :])
            return self._page("<p>Not found</p>", 404)

        def do_POST(self) -> None:
            parts = urlsplit(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length)
            target.requests.append(("POST", self.path))
            path = parts.path
            origin, referer = self.headers.get("Origin", ""), self.headers.get("Referer", "")
            target.came_from.append((path, origin, referer))
            if target.checks_origin and not (
                origin == target.url and referer.startswith(target.url + "/")
            ):
                target.forged += 1
                return self._page("<p>Forged request</p>", 403)
            if path == "/upload":
                return self._upload(raw)
            form = {k: v[0] for k, v in parse_qs(raw.decode(), keep_blank_values=True).items()}
            if path == "/preferences":
                target.preferences.append(parse_qsl(raw.decode(), keep_blank_values=True))
                if form.get("website"):
                    target.trapped += 1  # a robot: thanked, and nothing is kept
                    return self._page("<p>Thanks</p>")
                return self._page("<p>Saved</p>")
            if path == "/lookup" and target.fixed:
                return self._page(f"<pre>looking up {html.escape(form.get('host', ''))}</pre>")
            if path == "/lookup":  # a value handed to a shell, its output shown
                out = self._shell(f"echo looking up {form.get('host', '')}")
                return self._page(f"<pre>{html.escape(out)}</pre>")
            if path == "/quiet-lookup":  # handed to a shell, nothing shown
                self._shell(f"echo looking up {form.get('host', '')} > /dev/null")
                return self._page("<p>Queued</p>")
            if path == "/safe-lookup":  # shown, never run
                return self._page(f"<pre>looking up {html.escape(form.get('host', ''))}</pre>")
            if path == "/account/delete":
                target.deleted += 1
                return self._page("<p>Gone</p>")
            if path == "/login":
                return self._login(form)
            return self._page("<p>Not found</p>", 404)

        # ── the login ──

        def _login_form(self, message: str = "", status: int = 200) -> None:
            session, token = secrets.token_hex(8), secrets.token_hex(8)
            target.tokens[session] = token
            self._answer(
                status,
                "<html><body>\n<h1>Sign in</h1>\n"
                + (f"<p>{message}</p>\n" if message else "")
                + '<form action="/login" method="post">\n'
                f'<input type="hidden" name="csrf_token" value="{token}">\n'
                '<input type="text" name="username">\n<input type="password" name="password">\n'
                '<input type="submit" name="login" value="Sign in">\n</form>\n</body></html>',
                headers={"Set-Cookie": f"pre={session}; Path=/"},
            )

        def _login(self, form: dict[str, str]) -> None:
            cookie = self.headers.get("Cookie", "")
            m = re.search(r"pre=([0-9a-f]+)", cookie)
            if m is None or target.tokens.get(m.group(1)) != form.get("csrf_token"):
                return self._page("<p>Your session has expired</p>", 403)
            if target.lock_after and target.failed_logins >= target.lock_after:
                return self._page("<p>Too many attempts. Try again later.</p>", 429)
            target.logins.append((form.get("username", ""), form.get("password", "")))
            if (form.get("username"), form.get("password")) == (target.user, target.password):
                return self._answer(
                    302,
                    "",
                    headers={"Location": "/dashboard", "Set-Cookie": "session=s3ss; Path=/"},
                )
            target.failed_logins += 1
            return self._login_form("Wrong user name or password")

        # ── the upload folder ──

        def _upload(self, raw: bytes) -> None:
            m = re.search(
                rb'filename="([^"]+)"\r\nContent-Type: ([^\r]+)\r\n\r\n(.*?)\r\n--', raw, re.S
            )
            if m is None:
                return self._page("<p>No file</p>", 400)
            name, mime, content = m.group(1).decode(), m.group(2).decode(), m.group(3)
            picture = name.endswith((".png", ".gif", ".jpg"))
            taken_for_a_picture = picture or (target.trusts_mime and mime.startswith("image/"))
            if target.uploads == "refuse" and not taken_for_a_picture:
                return self._page("<p>Pictures only</p>", 415)
            target.files[name] = content
            return self._page(
                f'<p>Stored as <a href="/uploads/{html.escape(name)}">{html.escape(name)}</a></p>'
            )

        def _serve(self, name: str) -> None:
            content = target.files.get(name)
            if content is None:
                return self._page("<p>Not found</p>", 404)
            text = content.decode()
            if name.endswith(".html"):
                return self._answer(200, text, "text/html")
            if name.endswith(".php") and target.uploads != "show":
                # What a PHP handler does with the file the check sends.
                ran = re.sub(
                    r"<\?php echo (\d+)\*(\d+); \?>",
                    lambda m: str(int(m.group(1)) * int(m.group(2))),
                    text,
                )
                return self._answer(200, ran, "text/html")
            return self._answer(200, text, "text/plain")

    return Handler


@contextmanager
def serving(target: Target | None = None) -> Iterator[Target]:
    target = target or Target()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _handler(target))
    target.port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield target
    finally:
        server.shutdown()
        server.server_close()
