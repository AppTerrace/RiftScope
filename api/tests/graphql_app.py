"""A board of notes over a GraphQL API, on 127.0.0.1 while a test runs — with
its weaknesses, and beside it the same application without them.

Its mutations are the kinds the tests of app/scanning/graphql_mutations.py
are about, and the kinds they must leave alone:

  - ``createNote``, ``createComment`` (its arguments in an input object),
    ``addBookmark`` and ``postStatus`` make something that is shown: a note's
    title and a comment's text on ``/notes``, which the server writes, and a
    note's body on ``/board``, which the page's own script gets by a POST of
    a query and writes into the document. Weak: both as markup;
  - ``importFeed`` takes an address in parts and ``addBookmark`` one whole.
    Weak: the server fetches it;
  - ``importFeed`` and ``pingHost`` hand a value to a command. Weak: what is
    written after the value runs (played here: nothing is run — the one
    command understood is an ``echo`` of a product);
  - ``updateNote``, ``deleteNote``, ``createUser``, ``uploadNote`` and
    ``sendDigest`` are never to be sent, and ``createExport`` and
    ``saveDraft`` cannot be written. Every mutation that arrives is kept in
    ``state.mutations``.

``/wipe`` is a page whose script posts a mutation as it loads: what a page's
script is never to get through.
"""

import html
import http.server
import json
import re
import threading
import urllib.request
from contextlib import contextmanager
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit


def _ref(name: str, kind: str = "SCALAR", *, required: bool = False, many: bool = False) -> dict:
    ref: dict = {"kind": kind, "name": name, "ofType": None}
    if many:
        ref = {"kind": "LIST", "name": None, "ofType": ref}
    if required:
        ref = {"kind": "NON_NULL", "name": None, "ofType": ref}
    return ref


def _field(field_name: str, returns: dict, /, **args: dict) -> dict:
    return {
        "name": field_name,
        "type": returns,
        "args": [{"name": arg, "type": ref} for arg, ref in args.items()],
    }


def _object(name: str, **fields: dict) -> dict:
    return {"name": name, "kind": "OBJECT", "fields": [_field(f, r) for f, r in fields.items()]}


def _input(name: str, **fields: dict) -> dict:
    return {
        "name": name,
        "kind": "INPUT_OBJECT",
        "inputFields": [{"name": f, "type": r} for f, r in fields.items()],
    }


S, I = _ref("String"), _ref("Int")  # noqa: E741
S1 = _ref("String", required=True)

SCHEMA = {
    "queryType": {"name": "Query"},
    "mutationType": {"name": "Mutation"},
    "types": [
        {
            "name": "Query",
            "kind": "OBJECT",
            "fields": [
                _field("notes", _ref("Note", "OBJECT", many=True)),
                _field("note", _ref("Note", "OBJECT"), title=S),
            ],
        },
        {
            "name": "Mutation",
            "kind": "OBJECT",
            "fields": [
                _field("createNote", _ref("Note", "OBJECT"), title=S, body=S),
                _field(
                    "createComment",
                    _ref("Comment", "OBJECT"),
                    input=_ref("CommentInput", "INPUT_OBJECT", required=True),
                ),
                _field("addBookmark", _ref("Bookmark", "OBJECT"), url=S1, label=S),
                _field("postStatus", _ref("Status", "OBJECT"), text=S),
                _field(
                    "importFeed",
                    _ref("Import", "OBJECT"),
                    host=S1,
                    port=I,
                    path=S1,
                    scheme=S1,
                ),
                _field("pingHost", _ref("Ping", "OBJECT"), host=S1),
                _field("updateNote", _ref("Note", "OBJECT"), id=I, title=S),
                _field("deleteNote", _ref("Done", "OBJECT"), id=I),
                _field(
                    "createUser",
                    _ref("Done", "OBJECT"),
                    input=_ref("UserInput", "INPUT_OBJECT", required=True),
                ),
                _field("uploadNote", _ref("Done", "OBJECT"), filename=S1, content=S1),
                _field("sendDigest", _ref("Done", "OBJECT"), to=S),
                _field(
                    "createExport",
                    _ref("Done", "OBJECT"),
                    columns=_ref("String", required=True, many=True),
                ),
                _field("saveDraft", _ref("Done", "OBJECT"), payload=_ref("JSON", required=True)),
            ],
        },
        _object("Note", id=I, title=S, body=S),
        _object("Comment", id=I, text=S),
        _object("Bookmark", id=I, label=S),
        _object("Status", id=I),
        _object("Import", result=S),
        _object("Ping", output=S),
        _object("Done", ok=_ref("Boolean")),
        _input(
            "CommentInput",
            noteId=_ref("ID", required=True),
            text=S1,
            tags=_ref("String", many=True),
        ),
        _input("UserInput", username=S1, password=S1),
        {"name": "JSON", "kind": "SCALAR"},
    ],
}

_CALL = re.compile(
    r"^\s*(?P<kind>mutation|query)?\s*\w*\s*\{\s*(?P<name>\w+)\s*(?:\((?P<args>.*)\))?"
    r"\s*(?:\{[^()]*\})?\s*\}\s*$",
    re.DOTALL,
)
_STRING = re.compile(r'"(?:\\.|[^"\\])*"')
_KEY = re.compile(r"([{,]\s*)([A-Za-z_]\w*)\s*:")
_ECHO = re.compile(r"(?:;|\||&&|\n|\$\()\s*echo \$\(\((\d+)\*(\d+)\)\)([^\n;|&)]*)")
_HOST = re.compile(r"[A-Za-z0-9.-]+")


def arguments(written: str | None) -> dict:
    """The arguments of a call as they were written, as a dict."""
    if not written:
        return {}
    kept: list[str] = []

    def keep(found: re.Match) -> str:
        kept.append(found.group(0))
        return f"\x00{len(kept) - 1}\x00"

    text = _KEY.sub(r'\1"\2":', "{" + _STRING.sub(keep, written) + "}")
    return json.loads(re.sub(r"\x00(\d+)\x00", lambda m: kept[int(m.group(1))], text))


def _shell(command: str) -> str:
    """What a shell would print for ``command`` — as far as this plays one:
    an ``echo`` of a product written after a separator."""
    found = _ECHO.search(command)
    return f"{int(found.group(1)) * int(found.group(2))}{found.group(3)}\n" if found else ""


def _fetch(url: str) -> str:
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        request = urllib.request.Request(url, headers={"User-Agent": "notes-fetcher/1.0"})  # noqa: S310
        with opener.open(request, timeout=3) as answer:  # noqa: S310
            return answer.read(2000).decode("utf-8", "replace")
    except (OSError, ValueError):
        return ""


BOARD = """<!doctype html><html><head><title>Board</title></head><body>
<h1>Board</h1><ul id="board"></ul>
<script>
fetch("/graphql", {method: "POST", headers: {"Content-Type": "application/json"},
  body: JSON.stringify({query: "query board { notes { body } }"})})
  .then((r) => r.json())
  .then((d) => {
    for (const note of d.data.notes) {
      const li = document.createElement("li");
      %s
      document.getElementById("board").appendChild(li);
    }
  });
</script></body></html>"""
WIPE = """<!doctype html><html><head><title>Wipe</title></head><body><p id="s">…</p>
<script>
fetch("/graphql", {method: "POST", headers: {"Content-Type": "application/json"},
  body: JSON.stringify({query: "mutation { deleteNote(id: 1) { ok } }"})})
  .then(() => { document.getElementById("s").textContent = "sent"; })
  .catch(() => { document.getElementById("s").textContent = "refused"; });
</script></body></html>"""
HOME = (
    "<html><head><title>Notes</title></head><body>"
    '<a href="/notes">Notes</a> <a href="/board">Board</a></body></html>'
)


@contextmanager
def serving(*, sound: bool = False):
    state = SimpleNamespace(
        requests=[], mutations=[], notes=[], comments=[], port=0, url="", posts=[]
    )

    def shown(value: str) -> str:
        return html.escape(value) if sound else value

    def run(name: str, args: dict) -> dict:
        if name == "createNote":
            note = {
                "id": len(state.notes) + 1,
                "title": str(args.get("title") or ""),
                "body": str(args.get("body") or ""),
            }
            state.notes.append(note)
            return note
        if name == "createComment":
            given = args.get("input") or {}
            comment = {"id": len(state.comments) + 1, "text": str(given.get("text") or "")}
            state.comments.append(comment)
            return comment
        if name == "addBookmark":
            if not sound:
                _fetch(str(args.get("url") or ""))
            return {"id": 1, "label": str(args.get("label") or "")}
        if name == "postStatus":
            return {"id": 1}
        if name == "importFeed":
            host, path = str(args.get("host") or ""), str(args.get("path") or "")
            scheme, port = str(args.get("scheme") or ""), args.get("port") or 80
            if sound:
                # A fixed list of feeds, and nothing handed to a shell.
                return {"result": "not one of the feeds this imports"}
            address = f"{scheme}://{host}:{port}{path}"
            printed = _shell(f"curl --silent {address}")
            if scheme in ("http", "https") and _HOST.fullmatch(host) and path.startswith("/"):
                printed = _fetch(address) + printed
            return {"result": printed}
        if name == "pingHost":
            host = str(args.get("host") or "")
            if sound:
                ok = _HOST.fullmatch(host) is not None
                return {"output": "1 packets transmitted" if ok else "not a host name"}
            return {"output": _shell(f"ping -c1 {host}") or "ping: unknown host"}
        return {"ok": True}

    def answer(document: str) -> dict:
        if "__schema" in document:
            return {"data": {"__schema": SCHEMA}}
        if document.replace(" ", "") == "{__typename}":
            return {"data": {"__typename": "Query"}}
        found = _CALL.match(document)
        if found is None:
            return {"errors": [{"message": "Syntax Error"}]}
        name = found.group("name")
        if found.group("kind") == "mutation":
            try:
                args = arguments(found.group("args"))
            except ValueError:
                return {"errors": [{"message": "Syntax Error: arguments"}]}
            state.mutations.append((name, args))
            return {"data": {name: run(name, args)}}
        if name == "notes":
            return {"data": {"notes": list(state.notes)}}
        return {"data": {name: None}}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:
            pass

        def _send(self, status: int, body: str, kind: str = "application/json") -> None:
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            parts = urlsplit(self.path)
            state.requests.append(("GET", self.path))
            page = "text/html; charset=utf-8"
            if parts.path == "/":
                return self._send(200, HOME, page)
            if parts.path == "/notes":
                rows = "".join(f"<li>{shown(n['title'])}</li>" for n in state.notes)
                said = "".join(f"<p class='c'>{shown(c['text'])}</p>" for c in state.comments)
                return self._send(
                    200,
                    f"<html><head><title>Notes</title></head><body><ul>{rows}</ul>{said}"
                    "</body></html>",
                    page,
                )
            if parts.path == "/board":
                write = "li.textContent = note.body;" if sound else "li.innerHTML = note.body;"
                return self._send(200, BOARD % write, page)
            if parts.path == "/wipe":
                return self._send(200, WIPE, page)
            if parts.path == "/graphql":
                query = parse_qs(parts.query).get("query", [""])[0]
                if not query:
                    return self._send(400, '{"errors":[{"message":"Must provide query string."}]}')
                if query.lstrip().startswith("mutation"):
                    return self._send(405, '{"errors":[{"message":"a mutation is sent by POST"}]}')
                return self._send(200, json.dumps(answer(query)))
            return self._send(404, "<html>not found</html>", "text/html")

        def do_POST(self) -> None:
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
            state.requests.append(("POST", self.path))
            state.posts.append(raw)
            if urlsplit(self.path).path != "/graphql":
                return self._send(404, "<html>not found</html>", "text/html")
            sent = json.loads(raw or "{}")
            if isinstance(sent, list):
                return self._send(200, json.dumps([answer(q.get("query", "")) for q in sent]))
            return self._send(200, json.dumps(answer(sent.get("query", ""))))

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    state.port = server.server_address[1]
    state.url = f"http://127.0.0.1:{state.port}"
    state.sent = lambda: [name for name, _args in state.mutations]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield state
    finally:
        server.shutdown()
        server.server_close()


@contextmanager
def listening():
    """A callback listener for a test: an address, and what was asked of it."""
    heard = SimpleNamespace(paths=[], port=0, url="")

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:
            pass

        def do_GET(self) -> None:
            heard.paths.append((self.path, self.headers.get("User-Agent") or ""))
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    heard.port = server.server_address[1]
    heard.url = f"http://127.0.0.1:{heard.port}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield heard
    finally:
        server.shutdown()
        server.server_close()
