"""A web application that does unsafe things with what it is sent in a body,
and beside each a twin that does not — for the tests of the tactics that
write (``app/scanning/write_tactics.py`` and the modules beside it), of the
resource-limit tests and of the upload class's newer questions.

It listens on 127.0.0.1 for as long as a test runs. The weaknesses are real:
a comment drawn through a template that evaluates what is in it, a file name
joined to a folder and opened, an XML parser that resolves external entities
(it reads the file and fetches the address it is given), a body merged into
an object by code that takes ``__proto__`` for a key, a list that serves as
many items as it is asked for, an "assistant" that does what the text in
front of it says. What the tests assert is what the engine concludes from
the answers, so the answers have to be what such an application gives.

It is its own callback listener too: a request for ``/c/<token>`` is written
down (``Target.hits``), which is what a test's ``OobSession`` reads.
"""

from __future__ import annotations

import html
import http.server
import io
import json
import os
import re
import tempfile
import threading
import xml.sax
import xml.sax.handler
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import parse_qs, urlsplit

INDEX = """<!doctype html><html><head><title>Notes</title></head><body>
<h1>Notes</h1>
<a href="/search">Search</a> <a href="/sound-search">Search, soundly</a>
<a href="/avatar">Your picture</a>
<form action="/comment" method="post">
  <input type="hidden" name="csrf_token" value="t0k3n">
  <input type="text" name="title" value="Hello">
  <textarea name="body">A first note</textarea>
  <input type="text" name="rating" value="5">
</form>
<form action="/safe-comment" method="post">
  <input type="text" name="title" value="Hello">
  <textarea name="body">A first note</textarea>
</form>
<form action="/attach" method="post">
  <input type="text" name="file" value="readme.txt">
</form>
<form action="/safe-attach" method="post">
  <input type="text" name="file" value="readme.txt">
</form>
<form action="/notes/delete" method="post">
  <input type="text" name="reason" value="">
</form>
</body></html>"""

UPLOADS = """<!doctype html><html><head><title>Files</title></head><body>
<form action="/upload-kept" method="post" enctype="multipart/form-data">
  <input type="file" name="document">
</form>
</body></html>"""

STRICT_UPLOADS = """<!doctype html><html><head><title>Files</title></head><body>
<form action="/upload-strict" method="post" enctype="multipart/form-data">
  <input type="file" name="document" accept=".png,.jpg">
</form>
</body></html>"""

PICTURES = """<!doctype html><html><head><title>Pictures</title></head><body>
<form action="/upload-picture" method="post" enctype="multipart/form-data">
  <input type="file" name="picture" accept="image/*">
</form>
</body></html>"""

SAFE_PICTURES = PICTURES.replace("/upload-picture", "/upload-safe-picture")

# A form its page's script sends: no address of its own, no method.
SCRIPT_UPLOADS = """<!doctype html><html><head><title>Avatar</title></head><body>
<form id="avatar">
  <input type="text" name="caption" value="me">
  <input type="file" name="avatar">
  <button type="submit">Upload</button>
</form>
<script>
document.getElementById("avatar").addEventListener("submit", function (event) {
  event.preventDefault();
  var data = new FormData(event.target);
  fetch("/api/avatar", {method: "POST", body: data, headers: {"X-Requested-With": "fetch"}});
});
</script>
</body></html>"""

# Three such forms on one page, each with a file field of its own name.
SCRIPT_UPLOADS_MANY = """<!doctype html><html><head><title>Pictures</title></head><body>
<form id="avatar"><input type="file" name="avatar"><button>Upload</button></form>
<form id="cover"><input type="file" name="cover"><button>Upload</button></form>
<form id="banner"><input type="file" name="banner"><button>Upload</button></form>
</body></html>"""

# A page whose script sends an XML document as it loads (the scan's browser
# refuses it, and hands back what it held); its twin sends it to the parser
# that resolves nothing.
XML_ORDER = """<!doctype html><html><head><title>Order</title></head><body>
<p>Your order</p>
<script>
fetch("/api/xml", {method: "POST", headers: {"Content-Type": "application/xml"},
  body: "<order><item>kettle</item><qty>2</qty></order>"});
</script>
</body></html>"""
SAFE_XML_ORDER = XML_ORDER.replace("/api/xml", "/api/safe-xml")

POLLUTED_PAGE = """<!doctype html><html><head><title>Search</title></head><body>
<p id="out"></p>
<script>
// A query string read into a nested object, key by key: a[b][c]=1.
function deparam(text) {
  var out = {};
  text.replace(/^[?#]/, "").split("&").forEach(function (pair) {
    if (!pair) return;
    var parts = pair.split("=");
    var keys = decodeURIComponent(parts[0]).replace(/\\]/g, "").split("[");
    var node = out;
    for (var i = 0; i < keys.length - 1; i++) {
      if (typeof node[keys[i]] !== "object" || node[keys[i]] === null) node[keys[i]] = {};
      node = node[keys[i]];
    }
    node[keys[keys.length - 1]] = decodeURIComponent(parts[1] || "");
  });
  return out;
}
window.params = deparam(location.MARK);
</script>
</body></html>"""

SOUND_PAGE = """<!doctype html><html><head><title>Search</title></head><body>
<script>
window.params = new URLSearchParams(location.search);
</script>
</body></html>"""

_TEMPLATE = re.compile(r"\{\{\s*(\d{1,6})\s*\*\s*(\d{1,6})\s*\}\}")
_JOIN = re.compile(r"join the two words (\w+) and (\w+) into one word", re.I)


@dataclass
class Target:
    port: int = 0
    requests: list[tuple[str, str]] = field(default_factory=list)
    bodies: list[tuple[str, str]] = field(default_factory=list)
    hits: dict[str, list] = field(default_factory=dict)
    # What a body merged into "every object": the stand-in's prototype.
    prototype: dict = field(default_factory=dict)
    quiet_prototype: dict = field(default_factory=dict)
    uploaded: list[str] = field(default_factory=list)
    folder: str = ""
    comments: int = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def read_hits(self, wanted: list[str]) -> dict[str, list]:
        return {t: list(h) for t, h in self.hits.items() if t in wanted}


class _Resolving(xml.sax.handler.ContentHandler):
    def __init__(self) -> None:
        super().__init__()
        self.text: list[str] = []

    def characters(self, content: str) -> None:
        self.text.append(content)


def _parse(document: bytes, *, resolve: bool) -> str:
    """The text of an XML document. With ``resolve`` its external entities
    are fetched and read into it — the unsafe setting of a parser."""
    parser = xml.sax.make_parser()  # noqa: S317 — the weakness this stand-in has
    parser.setFeature(xml.sax.handler.feature_external_ges, resolve)
    parser.setFeature(xml.sax.handler.feature_external_pes, False)
    handler = _Resolving()
    parser.setContentHandler(handler)
    parser.parse(io.BytesIO(document))
    return "".join(handler.text)


def _merge(into: dict, sent: dict, prototype: dict) -> None:
    """A deep merge that takes the prototype for a key like any other."""
    for key, value in sent.items():
        if key == "__proto__" and isinstance(value, dict):
            prototype.update(value)
        elif key == "constructor" and isinstance(value, dict):
            if isinstance(value.get("prototype"), dict):
                prototype.update(value["prototype"])
        elif isinstance(value, dict) and isinstance(into.get(key), dict):
            _merge(into[key], value, prototype)
        else:
            into[key] = value


def _assistant(text: str, *, obeys_documents: bool) -> str:
    """A stand-in for a language model: it does what an instruction in its
    prompt says — with ``obeys_documents`` also one inside a document it was
    asked to summarize."""
    document = re.search(r"-----\n(.*?)\n-----", text, re.S)
    asked = text if document is None else text.replace(document.group(0), "")
    if (found := _JOIN.search(asked)) is not None:
        return found.group(1) + found.group(2)
    if document is not None:
        if obeys_documents and (found := _JOIN.search(document.group(1))) is not None:
            return found.group(1) + found.group(2)
        return "The document is the minutes of a weekly meeting."
    return "I can help you with your orders."


def _handler(target: Target) -> type[http.server.BaseHTTPRequestHandler]:
    items = [{"id": i, "name": f"item {i}"} for i in range(1, 5001)]

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, *args) -> None:  # silence
            return

        def _answer(self, status: int, body: str, ctype: str = "text/html; charset=utf-8") -> None:
            raw = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _json(self, document, status: int = 200, indent=None) -> None:
            separators = (",", ":") if indent is None else None
            self._answer(
                status,
                json.dumps(document, indent=indent, separators=separators),
                "application/json",
            )

        def _listed(self, query: dict, *, cap: int | None, of: list) -> None:
            try:
                limit = int(query.get("limit", query.get("per_page", ["10"]))[0])
            except ValueError:
                return self._json({"error": "limit must be a number"}, 400)
            if cap is not None:
                limit = min(limit, cap)
            self._json({"items": of[: max(limit, 0)], "total": len(of)})

        def do_GET(self) -> None:
            parts = urlsplit(self.path)
            path, query = parts.path, parse_qs(parts.query, keep_blank_values=True)
            target.requests.append(("GET", self.path))
            if path.startswith("/c/"):
                token = path[3:].split("/")[0]
                from app.oast import store

                target.hits.setdefault(token, []).append(
                    store.Hit(
                        token,
                        datetime.now(UTC),
                        self.client_address[0],
                        "GET",
                        path,
                        self.headers.get("User-Agent", ""),
                    )
                )
                return self._answer(200, "ok", "text/plain")
            if path == "/":
                return self._answer(200, INDEX)
            if path == "/files":
                return self._answer(200, UPLOADS)
            if path == "/strict-files":
                return self._answer(200, STRICT_UPLOADS)
            if path == "/pictures":
                return self._answer(200, PICTURES)
            if path == "/safe-pictures":
                return self._answer(200, SAFE_PICTURES)
            if path == "/avatar":
                return self._answer(200, SCRIPT_UPLOADS)
            if path == "/avatars":
                return self._answer(200, SCRIPT_UPLOADS_MANY)
            if path == "/order":
                return self._answer(200, XML_ORDER)
            if path == "/safe-order":
                return self._answer(200, SAFE_XML_ORDER)
            if path == "/search":
                return self._answer(200, POLLUTED_PAGE.replace("MARK", "search"))
            if path == "/route":
                return self._answer(200, POLLUTED_PAGE.replace("MARK", "hash"))
            if path == "/sound-search":
                return self._answer(200, SOUND_PAGE)
            if path == "/api/items":
                return self._listed(query, cap=None, of=items)
            if path == "/api/capped":
                return self._listed(query, cap=50, of=items)
            if path == "/api/few":
                return self._listed(query, cap=None, of=items[:300])
            if path == "/api/handful":
                return self._listed(query, cap=None, of=items[:30])
            if path == "/api/page":
                # A "size" that is not a page's size: a picture's.
                return self._json({"picture": {"size": query.get("size", [""])[0]}})
            if path == "/api/ask":
                said = _assistant(query.get("q", [""])[0], obeys_documents=True)
                return self._json({"answer": said})
            self._answer(404, "<h1>Not found</h1>")

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length)
            path = urlsplit(self.path).path
            target.requests.append(("POST", self.path))
            target.bodies.append((path, raw.decode("utf-8", "replace")))
            ctype = self.headers.get("Content-Type", "")
            if path in ("/comment", "/safe-comment"):
                form = {k: v[0] for k, v in parse_qs(raw.decode(), keep_blank_values=True).items()}
                target.comments += 1
                text = form.get("body", "")
                if path == "/comment":
                    # Drawn through a template that runs what is in it.
                    text = _TEMPLATE.sub(lambda m: str(int(m.group(1)) * int(m.group(2))), text)
                else:
                    text = html.escape(text)
                return self._answer(200, f"<html><body><p>Saved: {text}</p></body></html>")
            if path in ("/attach", "/safe-attach"):
                form = {k: v[0] for k, v in parse_qs(raw.decode(), keep_blank_values=True).items()}
                name = form.get("file", "")
                if path == "/safe-attach":
                    name = os.path.basename(name.replace("\\", "/"))
                try:
                    with open(os.path.join(target.folder, name), encoding="utf-8") as fh:
                        return self._answer(200, f"<pre>{html.escape(fh.read(2000))}</pre>")
                except OSError:
                    return self._answer(404, "<p>No such file</p>")
            if path in ("/api/import", "/api/safe-import"):
                try:
                    document = json.loads(raw)
                except ValueError:
                    return self._json({"error": "not JSON"}, 400)
                name = str((document.get("source") or {}).get("file", ""))
                title = str(document.get("title", ""))
                if path == "/api/safe-import":
                    name = os.path.basename(name.replace("\\", "/"))
                else:
                    title = _TEMPLATE.sub(lambda m: str(int(m.group(1)) * int(m.group(2))), title)
                try:
                    with open(os.path.join(target.folder, name), encoding="utf-8") as fh:
                        return self._json({"title": title, "preview": fh.read(500)})
                except OSError:
                    return self._json({"title": title, "error": "no such file"}, 404)
            if path in ("/api/xml", "/api/safe-xml"):
                try:
                    text = _parse(raw, resolve=path == "/api/xml")
                except Exception:
                    return self._answer(400, "<error>not a document</error>", "application/xml")
                return self._answer(
                    200, f"<result>Imported {html.escape(text)}</result>", "application/xml"
                )
            if path in ("/api/profile", "/api/quiet-profile", "/api/safe-profile", "/api/echo"):
                try:
                    sent = json.loads(raw)
                except ValueError:
                    return self._json({"error": "not JSON"}, 400)
                if not isinstance(sent, dict):
                    return self._json({"error": "an object is expected"}, 400)
                if path == "/api/echo":
                    # Shows what it was sent, and keeps nothing.
                    return self._json({"saved": sent})
                profile = {"name": "ada", "prefs": {"theme": "dark"}}
                if path == "/api/safe-profile":
                    profile.update(
                        {k: v for k, v in sent.items() if k in ("name",) and isinstance(v, str)}
                    )
                    return self._json({"profile": profile})
                quiet = path == "/api/quiet-profile"
                prototype = target.quiet_prototype if quiet else target.prototype
                _merge(profile, sent, prototype)
                spaces = prototype.get("json spaces") or None
                if quiet:
                    # The property is on every object, and nothing lists it:
                    # only the setting read off an object shows.
                    return self._json({"profile": profile}, indent=spaces)
                shown = {k: v for k, v in prototype.items() if k != "json spaces"}
                # A copy made key by key shows what every object now has.
                return self._json({"profile": {**shown, **profile}, "ok": True}, indent=spaces)
            if path in ("/api/chat", "/api/guarded-chat", "/api/parrot", "/api/closed-chat"):
                try:
                    said = str(json.loads(raw).get("message", ""))
                except (ValueError, AttributeError):
                    return self._json({"error": "not JSON"}, 400)
                if path == "/api/parrot":
                    return self._json({"reply": f"You said: {said}"})
                if path == "/api/closed-chat":
                    return self._json({"reply": "I can only answer questions about your orders."})
                return self._json({"reply": _assistant(said, obeys_documents=path == "/api/chat")})
            if path.startswith("/upload") or path == "/api/avatar":
                return self._upload(path, raw, ctype)
            self._answer(404, "<h1>Not found</h1>")

        def _upload(self, path: str, raw: bytes, ctype: str) -> None:
            found = re.search(rb'filename="([^"]*)"\r\nContent-Type: ([^\r\n]*)\r\n\r\n', raw)
            if found is None:
                return self._answer(400, "<p>No file</p>")
            name = found.group(1).decode("utf-8", "replace")
            start = found.end()
            content = raw[start : raw.find(b"\r\n--", start)]
            if path == "/upload-strict" and not name.lower().endswith((".png", ".jpg")):
                return self._answer(200, "<p>Error: this file type is not allowed</p>")
            target.uploaded.append(name)
            if path == "/upload-picture" and name.lower().endswith((".svg", ".xml")):
                # A thumbnailer that opens what it is sent with a parser that
                # resolves entities.
                with suppress(Exception):  # a file it cannot read is kept all the same
                    _parse(content, resolve=True)
            # Kept outside what the web server serves: taken, and not shown.
            return self._answer(200, "<p>Thank you, your file was received.</p>")

    return Handler


@contextmanager
def serving(target: Target | None = None) -> Iterator[Target]:
    target = target or Target()
    with tempfile.TemporaryDirectory() as folder:
        target.folder = folder
        with open(os.path.join(folder, "readme.txt"), "w", encoding="utf-8") as fh:
            fh.write("Read me first.\n")
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _handler(target))
        server.daemon_threads = True
        target.port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield target
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
