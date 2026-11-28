"""An application whose logins need a browser, for the tests of the browser
login (app/scanning/auth.py, render_page.cjs ``login``).

Two servers, as two hosts: the application at ``127.0.0.1`` and an identity
provider at ``localhost``.

  - ``/signin``: a page with nothing in it but a script, which builds the
    form — the e-mail first, the password once that was entered, and (when
    the instance asks for one) a one-time code after it. The script sends
    them as JSON and keeps the token it is given in the page's storage, not
    in a cookie. ``/app`` and ``/api/me`` want that token.
  - ``/signin/choice``: a page that offers two ways in, as tabs — single
    sign-on, shown first, and an e-mail and password, whose form shows only
    once its tab is chosen. The form sends what ``/signin``'s does.
  - ``/sso/start``: sends the visitor to the identity provider, whose form
    sends them back with a code the application trades for a cookie.
    ``/portal`` wants that cookie.
"""

from __future__ import annotations

import http.server
import json
import secrets
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from urllib.parse import parse_qs, quote, urlsplit

USER, PASSWORD = "ada@example.test", "correct horse 9!"

SIGNIN = """<!doctype html><html><head><title>Sign in</title></head><body>
<div id="root"></div><p id="said"></p>
<script>
const root = document.getElementById("root");
const say = (text) => { document.getElementById("said").textContent = text; };
const field = (id, type, more) => {
  const input = document.createElement("input");
  input.id = id; input.name = id; input.type = type;
  for (const [k, v] of Object.entries(more || {})) input.setAttribute(k, v);
  return input;
};
const email = field("email", "email", { autocomplete: "username" });
const form = document.createElement("form");
const next = document.createElement("button");
next.type = "submit"; next.textContent = "Continue";
form.append(email, next);
root.append(form);
let asked = "email";
form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (asked === "email") {
    next.before(field("password", "password"));
    asked = "password";
    return;
  }
  const body = { email: email.value, password: form.password.value };
  if (asked === "code") body.code = form.code.value;
  const r = await fetch("/api/session", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  });
  const said = await r.json();
  if (said.need_code) {
    next.before(field("code", "text", { autocomplete: "one-time-code", inputmode: "numeric" }));
    asked = "code";
  } else if (said.token) {
    localStorage.setItem("token", said.token);
    location.href = "/app";
  } else {
    say("Wrong e-mail or password");
  }
});
</script></body></html>"""

CHOICE = """<!doctype html><html><head><title>Sign in</title></head><body>
<h1>Sign in</h1><p>Choose how you want to sign in</p>
<div><button type="button" id="tab-password">Credentials</button>
<button type="button" id="tab-sso">Company SSO</button></div>
<div id="sso"><a id="go-sso" href="/sso/start">Login using Company SSO</a></div>
<div id="password" hidden><form id="form">
<label>Email address <input id="email" type="email"></label>
<label>Password <input id="pw" type="password"></label>
<button type="submit">Sign in</button></form></div>
<p id="said"></p>
<script>
const show = (which) => {
  document.getElementById("sso").hidden = which !== "sso";
  document.getElementById("password").hidden = which !== "password";
};
document.getElementById("tab-password").addEventListener("click", () => show("password"));
document.getElementById("tab-sso").addEventListener("click", () => show("sso"));
document.getElementById("form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const value = (id) => document.getElementById(id).value;
  const body = { email: value("email"), password: value("pw") };
  const r = await fetch("/api/session", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  });
  const said = await r.json();
  if (said.token) {
    localStorage.setItem("token", said.token);
    location.href = "/app";
  } else {
    document.getElementById("said").textContent = "Wrong e-mail or password";
  }
});
</script></body></html>"""

# The workspace looks in the page's storage first: with no token there it
# shows a visitor nothing but the way to the sign-in, whatever the request
# for it carried.
APP = """<!doctype html><html><head><title>App</title></head><body>
<h1>Workspace</h1><p id="who">…</p><nav id="nav"></nav>
<script>
const token = localStorage.getItem("token");
const nav = document.getElementById("nav");
const link = (href, text) => {
  const a = document.createElement("a"); a.href = href; a.textContent = text; nav.append(a);
};
if (!token) {
  document.getElementById("who").textContent = "Signed in as nobody";
  link("/signin", "Sign in");
} else {
  fetch("/api/me", { headers: { Authorization: "Bearer " + token } })
    .then((r) => r.json())
    .then((me) => {
      document.getElementById("who").textContent = "Signed in as " + (me.email || "nobody");
      if (me.email) { link("/app/settings", "Settings"); link("/app/invoices", "Invoices"); }
    });
}
</script></body></html>"""

# What the page's storage holds for "token", as a link a crawl can read; and
# a page that writes one of its own first, as an application does that
# renews its token.
SHOWS = """<!doctype html><html><body><nav id="nav"></nav><script>
const a = document.createElement("a");
a.href = "/seen/" + encodeURIComponent(localStorage.getItem("token") || "none")
  + "/" + encodeURIComponent(sessionStorage.getItem("tab") || "none");
a.textContent = "seen";
document.getElementById("nav").append(a);
</script></body></html>"""
RENEWS = """<!doctype html><html><body><script>
localStorage.setItem("token", "renewed-by-the-page-0123456789");
</script><a href="/storage/show">show</a></body></html>"""

IDP_FORM = """<!doctype html><html><head><title>Identity provider</title></head><body>
<script>localStorage.setItem("idp_session", "kept-by-the-identity-provider-42");</script>
<form method="post" action="/authorize?return={back}">
<input name="username" autocomplete="username"><input name="password" type="password">
<button type="submit">Sign in</button></form></body></html>"""


@dataclass
class Sso:
    asks_code: bool = False
    code: str = ""  # the one-time code the instance takes, when it asks for one
    # What the application's request to the identity provider carries beside
    # the address to come back to: the parameters of an authorization request
    # (response_type, client_id, state …), for the tests of how a sign-in is
    # read (app/scanning/signin_flow.py). Empty: none, as before.
    authorize_with: dict[str, str] = field(default_factory=dict)
    port: int = 0
    idp_port: int = 0
    tokens: set[str] = field(default_factory=set)
    sessions: set[str] = field(default_factory=set)
    grants: set[str] = field(default_factory=set)
    # What each server was asked: (host, method, path with its query).
    requests: list[tuple[str, str, str]] = field(default_factory=list)
    bodies: list[str] = field(default_factory=list)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def idp(self) -> str:
        return f"http://localhost:{self.idp_port}"


def _handler(sso: Sso, role: str) -> type[http.server.BaseHTTPRequestHandler]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:  # silence
            pass

        def _send(
            self,
            status: int,
            body: str = "",
            ctype: str = "text/html; charset=utf-8",
            headers: dict[str, str] | None = None,
        ) -> None:
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)

        def _json(self, status: int, **doc: object) -> None:
            self._send(status, json.dumps(doc), "application/json")

        def _cookie(self, name: str) -> str:
            for part in self.headers.get("Cookie", "").split(";"):
                key, _, value = part.strip().partition("=")
                if key == name:
                    return value
            return ""

        def do_GET(self) -> None:
            parts = urlsplit(self.path)
            sso.requests.append((role, "GET", self.path))
            query = parse_qs(parts.query)
            if role == "idp":
                if parts.path == "/authorize":
                    back = quote(query.get("return", [""])[0], safe="")
                    return self._send(200, IDP_FORM.replace("{back}", back))
                return self._send(404, "<p>Not found</p>")
            if parts.path == "/":
                return self._send(200, '<a href="/signin">Sign in</a> <a href="/sso/start">SSO</a>')
            if parts.path == "/signin":
                return self._send(200, SIGNIN)
            if parts.path == "/signin/choice":
                return self._send(200, CHOICE)
            if parts.path == "/app":
                return self._send(200, APP)
            if parts.path in ("/app/settings", "/app/invoices"):
                return self._send(200, f"<h1>{parts.path.rsplit('/', 1)[1].title()}</h1>")
            if parts.path == "/storage/show":
                return self._send(200, SHOWS)
            if parts.path == "/storage/renew":
                return self._send(200, RENEWS)
            if parts.path.startswith("/seen/"):
                return self._send(200, "<p>Seen.</p>")
            if parts.path == "/api/me":
                token = self.headers.get("Authorization", "").removeprefix("Bearer ")
                if token in sso.tokens:
                    return self._json(200, email=USER)
                return self._json(401, error="sign in first")
            if parts.path == "/sso/start":
                back = quote(f"{sso.url}/sso/callback", safe="")
                more = "".join(
                    f"&{quote(k, safe='')}={quote(v, safe='')}"
                    for k, v in sso.authorize_with.items()
                )
                return self._send(
                    302, headers={"Location": f"{sso.idp}/authorize?return={back}{more}"}
                )
            if parts.path == "/sso/callback":
                code = query.get("code", [""])[0]
                if code not in sso.grants:
                    return self._send(403, "<p>Unknown code</p>")
                sso.grants.discard(code)
                sid = secrets.token_hex(12)
                sso.sessions.add(sid)
                cookie = f"sid={sid}; Path=/; HttpOnly; SameSite=Lax"
                return self._send(302, headers={"Location": "/portal", "Set-Cookie": cookie})
            if parts.path == "/portal":
                if self._cookie("sid") in sso.sessions:
                    return self._send(200, f"<h1>Portal</h1><p>Portal of {USER}</p>")
                return self._send(302, headers={"Location": "/sso/start"})
            return self._send(404, "<p>Not found</p>")

        def do_POST(self) -> None:
            parts = urlsplit(self.path)
            sso.requests.append((role, "POST", self.path))
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
            sso.bodies.append(raw)
            if role == "idp" and parts.path == "/authorize":
                form = parse_qs(raw)
                if (form.get("username", [""])[0], form.get("password", [""])[0]) != (
                    USER,
                    PASSWORD,
                ):
                    return self._send(401, "<p>Wrong user name or password</p>")
                code = secrets.token_hex(8)
                sso.grants.add(code)
                back = parse_qs(parts.query).get("return", [""])[0]
                return self._send(302, headers={"Location": f"{back}?code={code}"})
            if role == "app" and parts.path == "/api/session":
                try:
                    doc = json.loads(raw)
                except ValueError:
                    return self._json(400, error="not JSON")
                if (doc.get("email"), doc.get("password")) != (USER, PASSWORD):
                    return self._json(401, error="wrong e-mail or password")
                if sso.asks_code and doc.get("code") != sso.code:
                    return self._json(200, need_code=True)
                token = secrets.token_urlsafe(24)
                sso.tokens.add(token)
                return self._json(200, token=token)
            return self._send(404, "<p>Not found</p>")

    return Handler


@contextmanager
def serving(sso: Sso | None = None) -> Iterator[Sso]:
    sso = sso or Sso()
    servers = []
    for role in ("app", "idp"):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _handler(sso, role))
        servers.append(server)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    sso.port, sso.idp_port = servers[0].server_address[1], servers[1].server_address[1]
    try:
        yield sso
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
