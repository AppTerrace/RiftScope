"""A single-page application whose fields have no names: its scripts read
each control by reference and build a request of their own — the target of
the tests of fields known by a handle (test_nameless_forms.py).

  - ``/join``: a form of four controls, none with a name: an e-mail (an id),
    a display name of 20 characters at most (an aria-label), an age from 18
    to 120 (a placeholder) and a plan (nothing but its place). Its script
    sends ``POST /api/join`` as JSON. The server checks the e-mail and the
    plan — not the age, and not how long the name is.
  - ``/sound``: the same form, sent to ``POST /api/sound``, whose server
    checks everything its page states: the sound twin.
  - ``/box``: no form at all. A title, a count from 1 to 9 and two buttons,
    "Delete" and "Save"; "Save" sends ``POST /api/box`` as JSON, "Delete"
    sends ``DELETE /api/box``. The server checks the title, not the count.
  - ``/upload``: a note and a file, neither with a name; its script sends
    both as a form's parts to ``POST /api/upload``.
  - ``/app``: an application that keeps its views in the fragment. Its
    ``#/register`` view draws a form with one field without a name, sent to
    ``POST /api/register``.
  - ``/scroll``: a list that draws its next items when it is scrolled to its
    end, each a link, read from ``/api/items?page=N``.
  - ``/framed``: a page with a frame of its own site, ``/inner``, which
    holds a link and a form.

:class:`Shop` keeps what the server was sent.
"""

from __future__ import annotations

import http.server
import json
import re
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlsplit

PLANS = ("basic", "plus")


def _join(form_id: str, sends_to: str) -> str:
    return f"""<!doctype html><html><head><title>Join</title></head><body>
<h1>Join</h1>
<form id="{form_id}">
  <input id="mail" type="email" required>
  <input aria-label="Display name" maxlength="20">
  <input placeholder="Age" type="number" min="18" max="120" required>
  <select><option value="basic">Basic</option><option value="plus">Plus</option></select>
  <button type="submit">Join</button>
</form>
<script>
document.getElementById("{form_id}").addEventListener("submit", (event) => {{
  event.preventDefault();
  const c = event.target.querySelectorAll("input, select");
  fetch("{sends_to}", {{
    method: "POST",
    headers: {{ "Content-Type": "application/json" }},
    body: JSON.stringify({{
      email: c[0].value, profile: {{ name: c[1].value }}, age: Number(c[2].value), plan: c[3].value,
    }}),
  }}).catch(() => {{}});
}});
</script>
</body></html>"""


BOX = """<!doctype html><html><head><title>Box</title></head><body>
<h1>A box</h1>
<div class="card">
  <div class="row"><input id="title" maxlength="30"></div>
  <div class="row"><input aria-label="Count" type="number" min="1" max="9" value="1"></div>
  <button type="button" id="wipe">Delete</button>
  <button type="button" id="save">Save</button>
</div>
<script>
const row = (n) => document.querySelectorAll(".card input")[n].value;
document.getElementById("save").addEventListener("click", () => {
  fetch("/api/box", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ title: row(0), count: Number(row(1)) }),
  }).catch(() => {});
});
document.getElementById("wipe").addEventListener("click", () => {
  fetch("/api/box", { method: "DELETE" }).catch(() => {});
});
</script>
</body></html>"""

UPLOAD = """<!doctype html><html><head><title>Upload</title></head><body>
<form id="send">
  <input aria-label="Note" maxlength="40">
  <input type="file" id="doc">
  <button type="submit">Send</button>
</form>
<script>
document.getElementById("send").addEventListener("submit", (event) => {
  event.preventDefault();
  const c = event.target.querySelectorAll("input");
  const parts = new FormData();
  parts.append("note", c[0].value);
  if (c[1].files.length) parts.append("document", c[1].files[0]);
  fetch("/api/upload", { method: "POST", body: parts }).catch(() => {});
});
</script>
</body></html>"""

APP = """<!doctype html><html><head><title>App</title></head><body>
<nav><a href="#/home">Home</a> <a href="#/register">Register</a></nav>
<div id="view"></div>
<script>
function draw() {
  const view = document.getElementById("view");
  if (location.hash === "#/register") {
    view.innerHTML =
      '<form id="reg"><input id="who" maxlength="12"><button type="submit">Go</button></form>';
    document.getElementById("reg").addEventListener("submit", (event) => {
      event.preventDefault();
      fetch("/api/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ who: document.getElementById("who").value }),
      }).catch(() => {});
    });
  } else {
    view.innerHTML = "<p>Home</p>";
  }
}
window.addEventListener("hashchange", draw);
draw();
</script>
</body></html>"""

SCROLL = """<!doctype html><html><head><title>List</title>
<style>li { height: 300px; }</style></head><body>
<h1>Everything</h1><ul id="list"></ul>
<script>
let page = 0, busy = false, done = false;
async function more() {
  if (busy || done) return;
  busy = true;
  page += 1;
  const items = await (await fetch("/api/items?page=" + page)).json();
  if (!items.length) done = true;
  for (const item of items) {
    const li = document.createElement("li");
    li.innerHTML = '<a href="/item/' + item + '">Item ' + item + "</a>";
    document.getElementById("list").appendChild(li);
  }
  busy = false;
}
window.addEventListener("scroll", () => {
  if (window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 50) more();
});
more();
</script>
</body></html>"""

FRAMED = """<!doctype html><html><head><title>Framed</title></head><body>
<h1>Outside</h1><iframe src="/inner" width="400" height="200"></iframe>
<iframe src="http://elsewhere.invalid/x"></iframe>
</body></html>"""

INNER = """<!doctype html><html><head><title>Inner</title></head><body>
<a href="/only-in-the-frame">Inside</a>
<form action="/inner/find"><input name="term"><button>Find</button></form>
</body></html>"""

PAGES = {
    "/": '<!doctype html><html><body><a href="/join">Join</a> <a href="/box">Box</a></body></html>',
    "/join": _join("join", "/api/join"),
    "/sound": _join("sound", "/api/sound"),
    "/box": BOX,
    "/upload": UPLOAD,
    "/app": APP,
    "/scroll": SCROLL,
    "/framed": FRAMED,
    "/inner": INNER,
    "/only-in-the-frame": "<!doctype html><html><body><p>inside</p></body></html>",
}
# Items the list has, three a page.
ITEMS = [[1, 2, 3], [4, 5, 6], [7, 8, 9]]


@dataclass
class Shop:
    port: int = 0
    # What the server was sent, each time: method, path, the body as read.
    calls: list[tuple[str, str, object]] = field(default_factory=list)
    gets: list[str] = field(default_factory=list)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"


def _handler(shop: Shop) -> type[http.server.BaseHTTPRequestHandler]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:  # silence
            pass

        def _send(self, status: int, body: str, ctype: str = "text/html; charset=utf-8") -> None:
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _json(self, status: int, body: object) -> None:
            self._send(status, json.dumps(body), "application/json")

        def do_GET(self) -> None:
            parts = urlsplit(self.path)
            shop.gets.append(self.path)
            if parts.path == "/api/items":
                number = int((parse_qs(parts.query).get("page") or ["1"])[0])
                return self._json(200, ITEMS[number - 1] if 1 <= number <= len(ITEMS) else [])
            if parts.path.startswith("/item/"):
                return self._send(200, "<!doctype html><html><body><p>An item</p></body></html>")
            page = PAGES.get(parts.path)
            if page is None:
                return self._send(404, "<html><body><p>Not found</p></body></html>")
            return self._send(200, page)

        def _raw(self) -> bytes:
            return self.rfile.read(int(self.headers.get("Content-Length") or 0))

        def do_DELETE(self) -> None:
            shop.calls.append(("DELETE", urlsplit(self.path).path, None))
            self._json(200, {"message": "Gone"})

        def do_POST(self) -> None:
            path = urlsplit(self.path).path
            raw = self._raw()
            if path == "/api/upload":
                shop.calls.append(("POST", path, raw))
                return self._json(201, {"message": "Kept"})
            try:
                doc = json.loads(raw)
            except ValueError:
                return self._json(400, {"message": "Invalid request: not JSON"})
            shop.calls.append(("POST", path, doc))
            if not isinstance(doc, dict):
                return self._json(400, {"message": "Invalid request"})
            if path in ("/api/join", "/api/sound"):
                email = doc.get("email")
                if not isinstance(email, str) or not re.fullmatch(
                    r"[^@\s]+@[^@\s]+\.[^@\s]+", email
                ):
                    return self._json(422, {"message": "Invalid e-mail address"})
                if doc.get("plan") not in PLANS:
                    return self._json(422, {"message": "Invalid plan: choose one that is offered"})
                if path == "/api/sound":
                    age = doc.get("age")
                    name = (doc.get("profile") or {}).get("name")
                    if not isinstance(age, int) or isinstance(age, bool) or not 18 <= age <= 120:
                        return self._json(422, {"message": "Invalid age: must be 18 to 120"})
                    if not isinstance(name, str) or len(name) > 20:
                        return self._json(422, {"message": "Invalid name: too long"})
                # /api/join takes the age and the name as they come.
                return self._json(201, {"message": "Joined"})
            if path == "/api/box":
                title = doc.get("title")
                if not isinstance(title, str) or len(title) > 30:
                    return self._json(422, {"message": "Invalid title: too long"})
                # The count is taken as it comes.
                return self._json(201, {"message": "Saved"})
            if path == "/api/register":
                return self._json(201, {"message": "Registered"})
            return self._json(404, {"message": "Not found"})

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
