"""A small site with what only a scan that sees more of it finds — and its
sound twin (``sound=True``), which has the same pages and none of it: the
target of the run-level tests of discovery (test_discovery_forms.py,
test_content_discovery.py).

  - ``/``: links to ``/about``, ``/report?year=2024``, ``/setup.php`` and
    ``/docs/``; a search form sent by GET; and beside it the forms a
    discovery must leave alone: one named for removing something, a
    newsletter, a sign-in, an order sent by POST, a sign-out.
  - ``/search?q=…``: names ``/catalog/behind?ref=search``, a page no link
    names. It writes ``ref`` back as it came (the twin escapes it).
  - ``/report``: reads ``year`` — and ``lang``, which nothing names, and
    writes it back as it came (the twin reads no ``lang``).
  - ``/static/``: a directory that lists its files and a folder ``old/``;
    beneath it, ``/static/old/`` and ``/static/logs/`` list theirs (the
    twin's ``/static/`` is a page of its own, with nothing beneath it).
  - ``/setup.php.bak`` and ``/docs.zip``: a copy of a script the site runs,
    and an archive of a folder (the twin has neither).

:class:`Site` keeps every request it was sent.
"""

from __future__ import annotations

import html
import http.server
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlsplit

HOME = """<!doctype html><html><head><title>Shop</title></head><body>
<a href="/about">About</a> <a href="/report?year=2024">Report</a>
<a href="/setup.php">Setup</a> <a href="/docs/">Docs</a>
<form action="/search" method="get">
  <input name="q"><input name="per" type="number" min="10" max="50">
  <input type="hidden" name="shelf" value="s-17"><button>Find</button>
</form>
<form action="/items/delete"><input name="id"><button>Go</button></form>
<form action="/newsletter"><input name="email" type="email"><button>Join</button></form>
<form action="/signin"><input name="user"><input name="pw" type="password"></form>
<form action="/order" method="post"><input name="qty"></form>
<form action="/logout"><input name="next"></form>
</body></html>"""

LISTING = (
    "<html><head><title>Index of {d}</title></head><body><h1>Index of {d}</h1>{links}</body></html>"
)
SOURCE = "<?php\n$db_password = 'not-for-a-report';\ninclude 'header.php';\n"
ARCHIVE = "PK\x03\x04\x14\x00\x00\x00\x08\x00the-rest-of-an-archive"
# Paths a discovery must never ask for.
LEFT_ALONE = ("/items/delete", "/newsletter", "/signin", "/order", "/logout")


def _page(body: str) -> str:
    return f"<!doctype html><html><body>{body}</body></html>"


def _listing(d: str, *names: str) -> str:
    links = "".join(f'<a href="{n}">{n}</a>' for n in ("../", *names))
    return LISTING.format(d=d, links=links)


@dataclass
class Site:
    sound: bool = False
    port: int = 0
    # Every request: method, path, query.
    seen: list[tuple[str, str, str]] = field(default_factory=list)

    @property
    def url(self) -> str:
        return f"http://localhost:{self.port}"

    def asked(self, path: str) -> list[str]:
        """The queries ``path`` was asked with."""
        return [q for _m, p, q in self.seen if p == path]


def _handler(site: Site) -> type[http.server.BaseHTTPRequestHandler]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:  # silence
            pass

        def _send(self, status: int, body: str, ctype: str = "text/html; charset=utf-8") -> None:
            data = body.encode("latin-1", "replace") if "zip" in ctype else body.encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def _route(self) -> None:
            parts = urlsplit(self.path)
            path, query = parts.path or "/", parse_qs(parts.query)
            site.seen.append((self.command, path, parts.query))
            if self.command not in ("GET", "HEAD", "OPTIONS"):
                return self._send(405, _page("<p>Not here</p>"))

            def one(name: str) -> str:
                return (query.get(name) or [""])[0]

            def shown(value: str) -> str:
                return html.escape(value) if site.sound else value

            if path == "/":
                return self._send(200, HOME)
            if path == "/about":
                return self._send(200, _page("<p>About the shop.</p>"))
            if path == "/search":
                if not one("q"):
                    return self._send(200, _page("<p>Type something to search for.</p>"))
                return self._send(
                    200, _page('<p>One result:</p><a href="/catalog/behind?ref=search">A lamp</a>')
                )
            if path == "/catalog/behind":
                return self._send(200, _page(f"<p>A lamp, found by {shown(one('ref'))}.</p>"))
            if path == "/report":
                body = f"<h1>Report for {html.escape(one('year'))}</h1>"
                if not site.sound and "lang" in query:
                    body += f"<p>Language: {one('lang')}</p>"
                return self._send(200, _page(body))
            if path == "/setup.php":
                return self._send(200, _page("<p>Configured.</p>"))
            if path == "/docs/":
                return self._send(200, _page("<p>The documents.</p>"))
            if path == "/static/":
                if site.sound:
                    return self._send(200, _page("<p>Static files are served from here.</p>"))
                return self._send(200, _listing("/static/", "app.css", "old/"))
            if not site.sound:
                if path == "/static/old/":
                    return self._send(200, _listing("/static/old/", "v1.css"))
                if path == "/static/logs/":
                    return self._send(200, _listing("/static/logs/", "today.log"))
                if path == "/setup.php.bak":
                    return self._send(200, SOURCE, "text/plain")
                if path == "/docs.zip":
                    return self._send(200, ARCHIVE, "application/zip")
            return self._send(404, _page("<p>Not found</p>"))

        do_GET = do_HEAD = do_OPTIONS = do_POST = do_PUT = do_DELETE = _route

    return Handler


@contextmanager
def serving(*, sound: bool = False) -> Iterator[Site]:
    site = Site(sound=sound)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _handler(site))
    site.port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield site
    finally:
        server.shutdown()
        server.server_close()
