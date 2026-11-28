"""A small shop with accounts of two kinds, for the tests of what one account
reaches of another's and of how a session is handled
(test_access_matrix.py, test_session_checks.py).

Three people sign in through one form: ``admin`` (who runs the shop), and
``alice`` and ``bob`` (who buy from it). ``carol`` buys too, and is asked for
a one-time code on a page of its own. What each is *shown* differs — the
navigation is written for the visitor — and beside each page that checks too
little there is one that checks properly:

  - ``/admin/users`` checks that somebody is signed in; ``/admin/reports``
    checks that it is the admin.
  - ``/orders/<n>`` hands any signed-in visitor any order; ``/invoices/<n>``
    only its owner's.
  - ``/account/export?user=…`` is linked for signed-in visitors and hands
    out whichever account its address names, session or none; ``/account``
    sends a visitor without a session to the login.
  - ``/help`` is linked only for signed-in visitors and is meant for
    everybody: nothing in it is anyone's.

How the session behaves is set on :class:`Shop`: whether signing in issues a
new session (``renews``), whether logging out ends it on the server
(``logout_ends``), whether the one-time code is waited for (``code_enforced``),
and whether every unknown address answers with the home page (``catch_all``).
"""

from __future__ import annotations

import html
import http.server
import re
import secrets
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlsplit

from app.scanning import totp

_SQL_ERROR_PAGE = (
    "<html><p>You have an error in your SQL syntax; check the manual that corresponds to "
    "your MySQL server version for the right syntax to use near the value at line 1</p></html>"
)
_SQL_PAUSE = re.compile(r"' AND \(SELECT 1 FROM \(SELECT SLEEP\((\d+)\)\)")

TOTP_SECRET = "JBSWY3DPEHPK3PXP"  # noqa: S105 — a fixture's, on loopback
PASSWORDS = {
    "admin": "admin-pass-1",
    "alice": "alice-pass-1",
    "bob": "bob-pass-1",
    "carol": "carol-pass-1",
}
ROLE = {"admin": "admin", "alice": "customer", "bob": "customer", "carol": "customer"}
ORDERS = {"alice": 1041, "bob": 1042, "carol": 1043}


@dataclass
class Shop:
    """How this instance behaves, and what it was sent."""

    renews: bool = True
    logout_ends: bool = True
    code_enforced: bool = True
    catch_all: bool = False
    # Whether /admin/reports checks who asks for a GET alone: a HEAD of it is
    # then answered as the page's own account would be.
    guards_get_only: bool = False
    # Whether the sign-in says which of the two was wrong: the user name, or
    # the password (a shop that tells its user names apart).
    tells_users: bool = False
    # Wrong one-time codes a login takes before it is ended (None: any number).
    code_attempts: int | None = None
    # Whether the code step looks at the code at all.
    code_checked: bool = True
    # Wrong passwords an account takes before it is locked (None: any number).
    lock_after: int | None = None
    # Whether a locked account says so, or answers as to a wrong password.
    lock_silent: bool = False
    # How the sign-in builds its query: "" from parameters, as it should;
    # "error" by joining text, and showing the database's complaint; "blind"
    # by joining text, and showing nothing. ``sql_field`` is the field joined.
    sql_login: str = ""
    sql_field: str = "username"
    # Wrong passwords in a row an account takes before further ones are
    # refused (HTTP 429) until it is signed in properly (None: any number).
    limit_after: int | None = None
    in_a_row: dict[str, int] = field(default_factory=dict)
    wrong_passwords: dict[str, int] = field(default_factory=dict)
    wrong_codes: int = 0
    # Whether the reset form at /forgot says that no such account exists, and
    # the accounts it sent a mail to.
    reset_tells: bool = False
    reset_mails: list[str] = field(default_factory=list)
    # The fixed twin: each page that checked too little checks properly —
    # /admin/users that it is the admin, /orders/<n> and the export whose
    # they are. A test turns it on between a scan and a retest.
    fixed: bool = False
    port: int = 0
    # ── what happened ──
    requests: list[tuple[str, str, str]] = field(default_factory=list)  # method, path, who
    sessions: dict[str, dict] = field(default_factory=dict)
    logins: list[str] = field(default_factory=list)
    logouts: int = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def asked_as(self, who: str) -> list[str]:
        return [path for _method, path, asked in self.requests if asked == who]


def _nav(user: str | None, start: bool = False) -> str:
    links = ['<a href="/">Home</a>', '<a href="/about">About</a>']
    if user is None:
        links.append('<a href="/login">Sign in</a>')
        return " ".join(links)
    links += [
        '<a href="/dashboard">Dashboard</a>',
        '<a href="/account">Account</a>',
        f'<a href="/account/export?user={user}">Export my data</a>',
        '<a href="/help">Help</a>',
    ]
    if start:
        # A link to an address the shop has no page for: with ``catch_all``
        # it is answered like any other, with the home page.
        links.append('<a href="/start">Start</a>')
    if ROLE[user] == "admin":
        links += ['<a href="/admin/users">Users</a>', '<a href="/admin/reports">Reports</a>']
    else:
        number = ORDERS[user]
        links += [
            f'<a href="/orders/{number}">Order {number}</a>',
            f'<a href="/invoices/{number}">Invoice {number}</a>',
        ]
    links.append('<a href="/logout">Sign out</a>')
    return " ".join(links)


def _handler(shop: Shop) -> type[http.server.BaseHTTPRequestHandler]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:  # silence
            pass

        # ── who is asking ──
        def _sid(self) -> str:
            for part in self.headers.get("Cookie", "").split(";"):
                name, _, value = part.strip().partition("=")
                if name == "sid":
                    return value
            return ""

        def _session(self) -> dict:
            return shop.sessions.get(self._sid(), {})

        def _user(self) -> str | None:
            """The signed-in user — for one with a code, only once it was
            given (or when the shop does not wait for it)."""
            session = self._session()
            user = session.get("user")
            if user is None:
                return None
            if session.get("awaits_code") and shop.code_enforced:
                return None
            return user

        # ── answering ──
        def _send(self, status: int, body: str, headers: dict | None = None) -> None:
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def do_HEAD(self) -> None:  # noqa: N802
            """Answered as a GET is, without its body — but for a shop that
            guards the reports page for GET alone, which answers a HEAD of it
            200 to whoever asks."""
            if shop.guards_get_only and urlsplit(self.path).path == "/admin/reports":
                shop.requests.append(("HEAD", self.path, self._user() or "nobody"))
                return self._send(200, "<p>Turnover this month.</p>")
            self.do_GET()

        def _page(self, title: str, inner: str, status: int = 200, headers=None) -> None:
            self._send(
                status,
                f"<!doctype html><html><head><title>{title}</title></head><body>\n"
                f"<nav>{_nav(self._user(), shop.catch_all)}</nav>\n<h1>{title}</h1>\n{inner}\n"
                "<footer>Roles shop, all rights reserved</footer>\n</body></html>",
                headers,
            )

        def _to_login(self) -> None:
            self._send(302, "", {"Location": "/login"})

        def _login_form(self, message: str = "", status: int = 200) -> None:
            headers = {}
            if not self._sid() or self._sid() not in shop.sessions:
                sid = secrets.token_hex(12)
                shop.sessions[sid] = {}
                headers["Set-Cookie"] = f"sid={sid}; Path=/; HttpOnly; SameSite=Lax"
            self._page(
                "Sign in",
                (f"<p>{html.escape(message)}</p>\n" if message else "")
                + '<form action="/login" method="post">\n'
                '<input type="text" name="username">\n<input type="password" name="password">\n'
                '<input type="submit" value="Sign in">\n</form>',
                status,
                headers,
            )

        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            user = self._user()
            shop.requests.append(("GET", self.path, user or "nobody"))
            if path == "/":
                return self._page("Roles shop", "<p>Welcome to the shop.</p><p>Open daily.</p>")
            if path == "/about":
                return self._page("About", "<p>A shop of roles.</p><p>Founded on loopback.</p>")
            if path == "/login":
                return self._login_form()
            if path == "/login/code":
                return self._page(
                    "One-time code",
                    '<form action="/login/code" method="post">\n'
                    '<input type="text" name="code">\n<input type="submit" value="Verify">\n'
                    "</form>",
                )
            if path == "/forgot":
                return self._page(
                    "Forgot your password",
                    '<form action="/forgot" method="post">\n'
                    '<input type="hidden" name="step" value="ask">\n'
                    '<input type="text" name="account">\n'
                    '<input type="submit" value="Send me a link">\n</form>',
                )
            if path == "/logout":
                shop.logouts += 1
                if shop.logout_ends:
                    shop.sessions.pop(self._sid(), None)
                return self._send(
                    302, "", {"Location": "/", "Set-Cookie": "sid=; Path=/; Max-Age=0"}
                )
            if path == "/account/export":  # whose records, the address says; nobody is asked
                whose = parse_qs(urlsplit(self.path).query).get("user", [""])[0]
                if whose not in ROLE:
                    return self._page("Not found", "<p>No such page.</p>", 404)
                if shop.fixed and user is None:
                    return self._to_login()
                if shop.fixed and user != whose and ROLE[user or ""] != "admin":
                    return self._page("Forbidden", "<p>Not for this account.</p>", 403)
                return self._page(
                    "Export",
                    f"<p>Exported records of {html.escape(whose)}.</p><p>Format: CSV.</p>",
                )
            if path == "/help":  # linked for the signed-in; meant for everybody
                if shop.fixed and user is None:
                    return self._to_login()
                return self._page("Help", "<p>How to order.</p><p>How to pay.</p>")
            if path in ("/dashboard", "/account"):
                if user is None:
                    return self._to_login()
                return self._page(
                    path.strip("/").title(),
                    f"<p>Signed in as {user}</p><p>Role: {ROLE[user]}</p>",
                )
            if path == "/admin/users":  # checks that somebody is signed in
                if user is None:
                    return self._to_login()
                if shop.fixed and ROLE[user] != "admin":
                    return self._page("Forbidden", "<p>Not for this account.</p>", 403)
                rows = "".join(f"<li>{name} ({ROLE[name]})</li>" for name in sorted(ROLE))
                return self._page("Users", f"<ul>{rows}</ul><p>Every account of the shop.</p>")
            if path == "/admin/reports":  # checks that it is the admin
                if user is None:
                    return self._to_login()
                if ROLE[user] != "admin":
                    return self._page("Forbidden", "<p>Not for this account.</p>", 403)
                return self._page("Reports", "<p>Turnover this month.</p><p>Returns: 3.</p>")
            for kind, checks_owner in (("orders", False), ("invoices", True)):
                if path.startswith(f"/{kind}/"):
                    if user is None:
                        return self._to_login()
                    number = path.rsplit("/", 1)[1]
                    owner = next((u for u, n in ORDERS.items() if str(n) == number), None)
                    checks = checks_owner or shop.fixed
                    if owner is None or (checks and owner != user and ROLE[user] != "admin"):
                        return self._page("Not found", "<p>No such page.</p>", 404)
                    return self._page(
                        f"{kind.title()[:-1]} {number}",
                        f"<p>Placed by {owner}</p><p>Ships to {owner}'s address.</p>",
                    )
            if shop.catch_all:
                return self._page("Roles shop", "<p>Welcome to the shop.</p><p>Open daily.</p>")
            return self._page("Not found", "<p>No such page.</p>", 404)

        def do_POST(self) -> None:
            path = urlsplit(self.path).path
            length = int(self.headers.get("Content-Length") or 0)
            form = {
                k: v[0]
                for k, v in parse_qs(
                    self.rfile.read(length).decode(), keep_blank_values=True
                ).items()
            }
            shop.requests.append(("POST", self.path, self._user() or "nobody"))
            if path == "/login":
                name, password = form.get("username", ""), form.get("password", "")
                if shop.sql_login:
                    # A query built by joining text: an odd quote breaks it,
                    # and a pause written after a quote is taken.
                    written = form.get(shop.sql_field, "")
                    if written.count("'") % 2 == 1:
                        if shop.sql_login == "error":
                            return self._send(500, _SQL_ERROR_PAGE)
                        return self._login_form("Wrong user name or password", 200)
                    # (The one that shows its errors is given a database that
                    # takes no pause in this syntax: an error alone is a lead.)
                    pause = _SQL_PAUSE.search(written)
                    if pause and shop.sql_login == "blind":
                        time.sleep(int(pause.group(1)))
                locked = (
                    shop.lock_after is not None
                    and shop.wrong_passwords.get(name, 0) >= shop.lock_after
                )
                if PASSWORDS.get(name) != password or locked:
                    if name in PASSWORDS:
                        shop.wrong_passwords[name] = shop.wrong_passwords.get(name, 0) + 1
                        shop.in_a_row[name] = shop.in_a_row.get(name, 0) + 1
                    if locked and not shop.lock_silent:
                        return self._login_form("This account is locked", 200)
                    if (
                        shop.limit_after is not None
                        and shop.in_a_row.get(name, 0) > shop.limit_after
                    ):
                        return self._login_form("Too many attempts. Try again later.", 429)
                    if shop.tells_users:
                        return self._login_form(
                            f"Wrong password for {name}"
                            if name in PASSWORDS
                            else f"No account is called {name}",
                            200,
                        )
                    return self._login_form("Wrong user name or password", 200)
                shop.logins.append(name)
                shop.in_a_row[name] = 0
                old = self._sid()
                headers = {}
                if shop.renews or old not in shop.sessions:
                    shop.sessions.pop(old, None)
                    sid = secrets.token_hex(12)
                    headers["Set-Cookie"] = f"sid={sid}; Path=/; HttpOnly; SameSite=Lax"
                else:
                    sid = old  # the visitor's session before the login, kept
                shop.sessions[sid] = {"user": name, "awaits_code": name == "carol"}
                headers["Location"] = "/login/code" if name == "carol" else "/dashboard"
                return self._send(302, "", headers)
            if path == "/forgot":
                name = form.get("account", "")
                if form.get("step") != "ask":
                    return self._page("Forgot your password", "<p>Start again.</p>", 400)
                if name in PASSWORDS:
                    shop.reset_mails.append(name)
                elif shop.reset_tells:
                    return self._page(
                        "Forgot your password", "<p>We know no account of that name.</p>"
                    )
                return self._page(
                    "Forgot your password",
                    "<p>If that account exists, a link is on its way.</p>",
                )
            if path == "/login/code":
                session = self._session()
                if not session.get("user"):
                    return self._to_login()
                if shop.code_checked and form.get("code") != totp.code(TOTP_SECRET):
                    shop.wrong_codes += 1
                    session["codes_wrong"] = session.get("codes_wrong", 0) + 1
                    if shop.code_attempts is not None and (
                        session["codes_wrong"] >= shop.code_attempts
                    ):
                        # Too many: the login is ended, and starts again.
                        shop.sessions.pop(self._sid(), None)
                        return self._to_login()
                    return self._page(
                        "One-time code",
                        "<p>Wrong code.</p>\n"
                        '<form action="/login/code" method="post">\n'
                        '<input type="text" name="code">\n'
                        '<input type="submit" value="Verify">\n</form>',
                        200,
                    )
                session["awaits_code"] = False
                return self._send(302, "", {"Location": "/dashboard"})
            return self._page("Not found", "<p>No such page.</p>", 404)

    return Handler


@contextmanager
def serving(shop: Shop | None = None) -> Iterator[Shop]:
    shop = shop or Shop()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _handler(shop))
    shop.port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield shop
    finally:
        server.shutdown()
        server.server_close()
