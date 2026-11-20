"""A small shop whose pages ask for more than its server checks: the target
of the input-test tests (test_input_tests.py, test_ai_input_tests.py).

  - /signup: a POST form with a fresh token per page. The server checks the
    e-mail address and nothing else: an age outside 18-120, a plan it does
    not sell and a postal code of any shape are taken; a quote in the bio
    breaks its (pretend) SQL query; the nickname is written back as sent.
  - /search: a GET form that refuses a term longer than its page allows and
    encodes what it shows — the control case.
  - /account: a form named for deleting the account, and a login.
"""

import html
import http.server
import re
import secrets
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

_HOME = """<html><body><h1>The shop</h1>
<a href="/signup">Join</a> <a href="/search">Search</a> <a href="/account">Account</a>
</body></html>"""

_SIGNUP = """<html><body><h1>Join the shop</h1>
<form action="/signup" method="post">
  <input type="hidden" name="csrf" value="{token}">
  <label for="em">Email</label>
  <input id="em" name="email" type="email" required maxlength="40">
  <label for="age">Age</label><input id="age" name="age" type="number" min="18" max="120">
  <select name="plan"><option value="free">Free</option><option value="pro">Pro</option></select>
  <input name="zip" pattern="[0-9]{{5}}" aria-label="Postal code">
  <input name="nickname" placeholder="What we call you">
  <textarea name="bio"></textarea>
  <input type="submit" value="Join">
</form></body></html>"""

_SEARCH = """<html><body><form action="/search"><input name="q" type="search" maxlength="20">
</form></body></html>"""

_ACCOUNT = """<html><body>
<form action="/account/delete" method="post"><input name="reason"></form>
<form action="/login" method="post"><input name="user"><input name="pass" type="password"></form>
</body></html>"""


@contextmanager
def serving() -> Iterator[SimpleNamespace]:
    state = SimpleNamespace(tokens=set(), posts=[], gets=[], port=0)

    class Handler(http.server.BaseHTTPRequestHandler):
        def _send(self, code: int, body: str, cookie: str = "") -> None:
            data = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            if cookie:
                self.send_header("Set-Cookie", cookie)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            parts = urlsplit(self.path)
            state.gets.append(self.path)
            if parts.path == "/":
                self._send(200, _HOME)
            elif parts.path == "/signup":
                token = secrets.token_hex(8)
                state.tokens.add(token)
                self._send(200, _SIGNUP.format(token=token), cookie=f"sid={token}; Path=/")
            elif parts.path == "/search":
                q = parse_qs(parts.query).get("q", [""])[0]
                if not parts.query:
                    self._send(200, _SEARCH)
                elif len(q) > 20:
                    self._send(200, "<p>Search terms must be at most 20 characters.</p>")
                else:
                    self._send(200, f"<p>Results for {html.escape(q)}</p>")
            elif parts.path == "/account":
                self._send(200, _ACCOUNT)
            else:
                self._send(404, "<p>Nothing here</p>")

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
            state.posts.append((self.path, form))
            if urlsplit(self.path).path != "/signup":
                self._send(404, "<p>Nothing here</p>")
                return
            if form.get("csrf") not in state.tokens:
                self._send(403, "<p>Your session has expired.</p>")
                return
            state.tokens.discard(form["csrf"])
            email = form.get("email", "")
            if len(email) > 40 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
                self._send(200, "<p>Please enter a valid email address.</p>")
                return
            if "'" in form.get("bio", ""):
                self._send(500, "<pre>You have an error in your SQL syntax near ''</pre>")
                return
            # Age, plan and postal code are taken as they come; the nickname
            # is written back as it came.
            self._send(200, f"<h1>Thanks, {form.get('nickname', '')}!</h1>")

        def log_message(self, *args: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    state.port = server.server_address[1]
    state.url = f"http://127.0.0.1:{state.port}"
    try:
        yield state
    finally:
        server.shutdown()
