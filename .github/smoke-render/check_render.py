"""Render a page the way a rendering crawl does, and say whether it worked.

    docker compose exec -T worker python - < check_render.py

Run inside the worker container, as the image's service user, against a small
single-page application this script starts in the same container. The API
tests start a browser only where one happens to be installed; this is the
image's own Node, Playwright and Chromium, started by RiftScope's own
``Renderer``. Exits non-zero unless:

  - Chromium started (with its sandbox where the container is given
    deploy/seccomp-chromium.json and the host allows it, without otherwise:
    RS_RENDER_SANDBOX=auto, as an installation runs it);
  - the page's script ran: the request it made and the link it added are in
    what the renderer hands back;
  - the server received only what the scan's client admitted — no POST the
    script tried, nothing under the excluded path, no icon, no socket — each
    with the header the scan adds and the plan's User-Agent;
  - what was admitted went out through the scope proxy, and what Chromium
    tried by itself ended at the dead end it is given for a proxy;
  - a form its page's script sends was filled and submitted in the browser,
    the request the script made for it was handed back — the values typed,
    the header the script adds — and the server never received it;
  - the page was asked what it says of a value (an age below its minimum,
    an e-mail address its script does not take) and said so, of a value it
    takes it said nothing, and none of that reached the server either;
  - a login was signed in to by the browser: the one POST of this whole
    check was the login's, the cookie its redirect set was taken, and the
    scan's own client was then served the page behind the login;
  - what the page the login ended on kept in its storage was taken with the
    session, and a page opened afterwards in the scan's browser was given it
    before its own script ran.
"""

import http.server
import json
import socket
import sys
import threading
from datetime import UTC, datetime, timedelta

from app.enums import TargetAuthKind
from app.scanning import render
from app.scanning.auth import AuthError, AuthSession, build_auth_spec
from app.scanning.policy import EgressContext
from app.scanning.transport import RateLimiter, ScopedHttpClient

USER_AGENT = "RiftScope-CI/1.0 (smoke test, authorized)"
SHELL = (
    '<!doctype html><html><head><link rel="icon" href="/excluded/icon.png"></head><body>'
    '<a href="#/more">more</a><script src="/app.js"></script></body></html>'
)
APP = """
fetch('/api/items?page=1').then(r => r.json()).then(j => {
  const a = document.createElement('a'); a.href = '/item/' + j.id; document.body.appendChild(a);
});
fetch('/api/track', {method: 'POST', body: 'x'}).catch(() => {});
fetch('/excluded/stats').catch(() => {});
try { new WebSocket('ws://' + location.host + '/socket'); } catch (e) {}
window.addEventListener('hashchange', () => { fetch('/api/more?cursor=2'); });
"""
# A form with no address: its script sends what is typed as JSON.
SIGNUP = """<!doctype html><html><body>
<form id="signup">
  <input name="email" type="email" required>
  <input name="age" type="number" min="18" max="120" required>
  <button type="submit">Create account</button>
  <p id="said" role="alert"></p>
</form>
<script>
document.getElementById("signup").addEventListener("submit", (event) => {
  event.preventDefault();
  const f = event.target;
  const taken = f.email.value.endsWith("@example.com");
  document.getElementById("said").textContent = taken ? "" : "Use your example.com address";
  if (!taken) return;
  fetch("/api/signup", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Requested-With": "fetch" },
    body: JSON.stringify({ user: { email: f.email.value }, age: Number(f.age.value) }),
  }).catch(() => {});
});
</script>
</body></html>"""

LOGIN = (
    '<!doctype html><html><body><form method="post" action="/login">'
    '<input name="username"><input name="password" type="password">'
    '<button type="submit">Sign in</button></form></body></html>'
)
SESSION = "smoke-session-0123456789abcdef"
# What the signed-in page keeps in its storage, and a page that shows — as a
# link — what its storage holds when its script runs.
STORED = "smoke-storage-0123456789abcdef"
MEMBERS = (
    "<!doctype html><html><body><p>Members only: welcome</p>"
    f'<script>localStorage.setItem("workspace", "{STORED}");</script></body></html>'
)
SHOWS = (
    '<!doctype html><html><body><nav id="nav"></nav><script>'
    'const a = document.createElement("a");'
    'a.href = "/seen/" + (localStorage.getItem("workspace") || "none");'
    'a.textContent = "seen"; document.getElementById("nav").append(a);'
    "</script></body></html>"
)

host = socket.gethostname()
try:
    address = socket.gethostbyname(host)
except OSError:
    address = "127.0.0.1"
if address.startswith("127."):
    host = address = "127.0.0.1"

received: list[tuple[str, str, dict[str, str]]] = []


class Target(http.server.BaseHTTPRequestHandler):
    def _any(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        received.append((self.command, self.path, {k.lower(): v for k, v in self.headers.items()}))
        path = self.path.split("?")[0]
        if path == "/login" and self.command == "POST":
            # Signed in: the session comes with the redirect, as it usually does.
            self.send_response(302)
            self.send_header("Location", "/members")
            self.send_header("Set-Cookie", f"sid={SESSION}; Path=/; HttpOnly")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path == "/members":
            signed_in = f"sid={SESSION}" in self.headers.get("Cookie", "")
            page = MEMBERS.encode() if signed_in else b"<p>Sign in first</p>"
            self.send_response(200 if signed_in else 401)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            self.wfile.write(page)
            return
        ctype, body = "application/json", b'{"id": 7}'
        if path == "/":
            ctype, body = "text/html", SHELL.encode()
        elif path == "/signup":
            ctype, body = "text/html", SIGNUP.encode()
        elif path == "/login":
            ctype, body = "text/html", LOGIN.encode()
        elif path == "/stored":
            ctype, body = "text/html", SHOWS.encode()
        elif path == "/app.js":
            ctype, body = "application/javascript", APP.encode()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = _any

    def log_message(self, *args: object) -> None:
        pass


server = http.server.ThreadingHTTPServer((address, 0), Target)
port = server.server_address[1]
threading.Thread(target=server.serve_forever, daemon=True).start()
base = f"http://{host}:{port}"

now = datetime.now(UTC)
client = ScopedHttpClient(
    EgressContext(
        allowed_hosts=frozenset({host}),
        allowed_ports=frozenset({port}),
        window_start=now - timedelta(hours=1),
        window_end=now + timedelta(hours=1),
        allow_private_ips=True,
        # A lab listener on the installation's own network, which a scan of a
        # client's target is refused (RS_SCAN_DENIED_NETWORKS, "auto").
        practice=True,
    ),
    rate_limiter=RateLimiter(50),
    excluded_paths=("/excluded",),
    extra_headers={"X-RiftScope-Smoke": "1"},
    user_agent=USER_AGENT,
)
problems: list[str] = []
renderer = render.Renderer(client, base + "/", user_agent=USER_AGENT)
try:
    renderer.start()
except render.RenderUnavailable as e:
    print(f"FAILED: {e}", file=sys.stderr)
    sys.exit(1)
shown = renderer.render(base + "/")
typed = {"email": "smoke@example.com", "age": "33"}
captured = renderer.capture(base + "/signup", list(typed), typed, submit=True)
asked_of_page = [("age", "5"), ("email", "smoke@elsewhere.test"), ("age", "44")]
said = renderer.probe(base + "/signup", list(typed), typed, asked_of_page)
renderer.close()

# A login the browser signs in to: a browser of its own, started for it.
session = AuthSession(
    build_auth_spec(
        kind=TargetAuthKind.BROWSER,
        config={
            "login_url": base + "/login",
            "username": "smoke",
            "logged_in_url": base + "/members",
            "logged_in_contains": "Members only",
        },
        secret={"password": "smoke-password"},
    ),
    base,
)
client.auth = session
signed_in = ""
try:
    client.prepare()
except AuthError as e:
    signed_in = str(e)
members = None if signed_in else client.get(base + "/members")
# A browser of the scan's, started after the login: is a page it opens given
# what the login left in the page's storage?
seen_stored: list[str] = []
if not signed_in:
    second = render.Renderer(client, base + "/", user_agent=USER_AGENT)
    try:
        second.start()
        page = second.render(base + "/stored")
        seen_stored = [u.replace(base, "") for u in (page.links if page else [])]
    except render.RenderUnavailable as e:
        problems.append(f"the browser did not start a second time: {e}")
    finally:
        second.close()
server.shutdown()

print(f"stats: {renderer.stats}; through the scope proxy: {renderer.proxied}")
for method, path, _headers in received:
    print(f"  the server saw {method} {path}")
if shown is None or shown.error:
    problems.append(f"the page did not render: {renderer.stats.error or (shown and shown.error)}")
else:
    asked = {url.replace(base, "") for _m, url, _k in shown.requests}
    for wanted in ("/app.js", "/api/items?page=1", "/api/more?cursor=2"):
        if wanted not in asked:
            problems.append(f"the page's request for {wanted} was not seen: {sorted(asked)}")
    if f"{base}/item/7" not in shown.links:
        problems.append(f"the link the script added is not among the links: {shown.links}")
admitted = sorted(r.url.replace(base, "") for r in client.records if r.allowed)
if sorted(path for _m, path, _h in received) != admitted:
    problems.append(f"the server received what the scan did not admit: admitted {admitted}")
if signed_in:
    problems.append(f"the browser could not sign in: {signed_in}")
elif not session.verified or session.cookies().get("sid") != SESSION:
    problems.append(f"the login's session was not taken: {session.login_detail}")
elif members is None or "Members only" not in (members.text or ""):
    problems.append("the scan's client was not served the page behind the login")
if not signed_in:
    if session.storage().get("local") != [["workspace", STORED]]:
        problems.append(f"the page's storage was not taken with the session: {session.login_detail}")
    if f"/seen/{STORED}" not in seen_stored:
        problems.append(f"a page of the scan's browser was not given the storage: {seen_stored}")
    if STORED in " ".join(r.url for r in client.records) or STORED in client.masked(STORED):
        problems.append("what was kept of the page's storage is not masked")
if [(m, p) for m, p, _h in received if m != "GET"] != [("POST", "/login")]:
    problems.append("the one POST the server may receive is the login's")
for method, path, headers in received:
    if method != "GET" and (method, path) != ("POST", "/login"):
        problems.append(f"the server received a {method} {path}")
    if path.startswith(("/excluded", "/socket", "/favicon")):
        problems.append(f"the server was asked for {path}")
    if headers.get("x-riftscope-smoke") != "1" or headers.get("user-agent") != USER_AGENT:
        problems.append(
            f"{path} came without the scan's header or as {headers.get('user-agent')!r}"
        )
request = (captured or {}).get("request")
if not isinstance(request, dict):
    problems.append(f"the form's request was not captured: {captured}")
else:
    try:
        sent = json.loads(request.get("body") or "")
    except ValueError:
        sent = None
    if (request.get("method"), request.get("url")) != ("POST", f"{base}/api/signup"):
        problems.append(f"the captured request is {request.get('method')} {request.get('url')}")
    if sent != {"user": {"email": typed["email"]}, "age": 33}:
        problems.append(f"the captured body is not what was typed: {request.get('body')!r}")
    if (request.get("headers") or {}).get("x-requested-with") != "fetch":
        problems.append(f"the header the script adds was not captured: {request.get('headers')}")
if (captured or {}).get("typed") != typed:
    problems.append(f"the form was not read back as filled: {(captured or {}).get('typed')}")
# One POST by the first page's script, one by the form's: seen, never sent.
if renderer.stats.writes != 2:
    problems.append(f"the scripts' POSTs were counted {renderer.stats.writes} times, not twice")
if said is None:
    problems.append("the page could not be asked what its script says")
else:
    if ("age", "5") not in said:
        problems.append(f"the page was not seen to refuse an age below its minimum: {said}")
    if said.get(("email", "smoke@elsewhere.test")) != "Use your example.com address":
        problems.append(f"what the page's script says of an address was not read: {said}")
    if ("age", "44") in said:
        problems.append(f"the page was taken to refuse a value it takes: {said}")
if renderer.stats.probe_loads != 1:
    problems.append(f"{renderer.stats.probe_loads} loads were counted for one page asked")
if renderer.stats.capture_loads != 1:
    problems.append(f"{renderer.stats.capture_loads} loads were counted for one captured form")
if renderer.proxied < 1:
    problems.append("nothing went through the scope proxy")

for problem in dict.fromkeys(problems):
    print(f"FAILED: {problem}", file=sys.stderr)
sys.exit(1 if problems else 0)
