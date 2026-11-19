"""Render a page the way a rendering crawl does, and say whether it worked.

    docker compose exec -T -e RS_RENDER_NO_SANDBOX=true worker python - < check_render.py

Run inside the worker container, as the image's service user, against a small
single-page application this script starts in the same container. The API
tests start a browser only where one happens to be installed; this is the
image's own Node, Playwright and Chromium, started by RiftScope's own
``Renderer``. Exits non-zero unless:

  - Chromium started (without its sandbox here: the CI container, like most,
    allows no user namespaces — which is what RS_RENDER_NO_SANDBOX is for);
  - the page's script ran: the request it made and the link it added are in
    what the renderer hands back;
  - the server received only what the scan's client admitted — no POST the
    script tried, nothing under the excluded path, no icon, no socket — each
    with the header the scan adds and the plan's User-Agent;
  - what was admitted went out through the scope proxy, and what Chromium
    tried by itself ended at the dead end it is given for a proxy.
"""

import http.server
import socket
import sys
import threading
from datetime import UTC, datetime, timedelta

from app.scanning import render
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
        ctype, body = "application/json", b'{"id": 7}'
        if path == "/":
            ctype, body = "text/html", SHELL.encode()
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
    ),
    rate_limiter=RateLimiter(50),
    excluded_paths=("/excluded",),
    extra_headers={"X-RiftScope-Smoke": "1"},
)
problems: list[str] = []
renderer = render.Renderer(client, base + "/", user_agent=USER_AGENT)
try:
    renderer.start()
except render.RenderUnavailable as e:
    print(f"FAILED: {e}", file=sys.stderr)
    sys.exit(1)
shown = renderer.render(base + "/")
renderer.close()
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
for method, path, headers in received:
    if method != "GET":
        problems.append(f"the server received a {method} {path}")
    if path.startswith(("/excluded", "/socket", "/favicon")):
        problems.append(f"the server was asked for {path}")
    if headers.get("x-riftscope-smoke") != "1" or headers.get("user-agent") != USER_AGENT:
        problems.append(
            f"{path} came without the scan's header or as {headers.get('user-agent')!r}"
        )
if renderer.stats.writes != 1:
    problems.append(f"the script's POST was counted {renderer.stats.writes} times, not once")
if renderer.proxied < 1:
    problems.append("nothing went through the scope proxy")

for problem in dict.fromkeys(problems):
    print(f"FAILED: {problem}", file=sys.stderr)
sys.exit(1 if problems else 0)
