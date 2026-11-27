"""Crawl — find the pages a scan should look at, without leaving the target.

Without a crawl the per-page checks see only the target's base URL (and, on a
Focus scan, the endpoints of an uploaded spec). An opted-in crawl walks the site
from the base URL and hands back the pages it found and the query-parameter
names it saw, so the same checks run on each of them.

It is deliberately small and polite:

  - **GET only, through the scan's client.** The crawl never opens a connection
    itself: every fetch is the ``fetch`` callable the runner passes in, which
    goes through :class:`~app.scanning.transport.ScopedHttpClient` — egress
    policy, rate limit, kill switch / stop, request budget and request log.
  - **Same origin.** Scheme, host and port must match the base URL; anything
    else is counted and dropped.
  - **Bounded.** At most ``max_pages`` pages are fetched and links are followed
    at most ``max_depth`` steps from the base URL, plus a fixed number of seed
    files (:data:`SEED_REQUESTS`). The page cap is what keeps the plan's request
    estimate an upper bound. Of pages that differ only by a number or an
    identifier in the path, a few are fetched (:data:`MAX_PAGES_PER_TEMPLATE`),
    and pages that take parameters are fetched before those that do not.
  - **Leaves alone what it is told to.** The target's excluded paths, logout
    links and — without the destructive authorization — links named for what
    they do (``/cart/add``, ``?delete=1``) are never queued (``skip``), and
    neither are static files.

Sources of links: ``<a href>`` and ``<area href>``, ``<form>`` actions whose
method is GET (their field names become parameter names), ``Sitemap:`` and
``Allow:`` lines of robots.txt, and ``<loc>`` entries of sitemap.xml (a sitemap
index's entries are read as sitemaps). A redirect to the same origin is followed
as a link; one to the page's own path under another query is followed at once.
``Disallow:`` lines are not followed.

With ``render`` (a rendering crawl, app/scanning/render.py) each page that is
read for its links is also opened in a browser, and what the rendered page
shows is added: its links and GET forms once its scripts have run, and the
requests those scripts made to the target — a single-page application's calls
to its own API, with their parameter names. They are queued like any link:
same origin, the same caps, the same things left alone.

Every page it reads also adds to the scan's input inventory
(app/scanning/inputs.py): the controls its forms — and, when rendering, its
scripts — ask a visitor to fill in. Nothing is typed into them here.
"""

from __future__ import annotations

import html
import re
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from app.scanning import inputs, markup, script_routes, seen_api
from app.scanning.actions import sends_a_message
from app.scanning.transport import ScopedResponse, url_port

# robots.txt, and at most four sitemap documents: /sitemap.xml, the ones
# robots.txt names and the ones a sitemap index lists, in that order.
SEED_REQUESTS = 5
# Pages fetched of one kind — the same path but for a number or an identifier
# in it (/product/1, /product/2 …). The first few show what such a page is;
# the rest would spend the page cap on more of the same.
MAX_PAGES_PER_TEMPLATE = 3
# Parameter names kept per page; each one adds a reflection and a redirect probe.
MAX_PARAMS_PER_PAGE = 10
# Links remembered beyond the page cap, so a link-heavy page cannot grow the
# queue without bound.
_QUEUE_FACTOR = 20
_MAX_SITEMAP_URLS = 500

# Not pages: fetching them would spend the page cap on bytes no check reads.
_STATIC_EXTENSIONS = frozenset(
    {
        "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp", "avif", "css", "js", "mjs",
        "map", "woff", "woff2", "ttf", "eot", "otf", "pdf", "zip", "gz", "tgz", "tar", "rar",
        "7z", "bz2", "mp3", "mp4", "m4a", "avi", "mov", "webm", "ogg", "wav", "exe", "dmg",
        "iso", "apk", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "csv",
    }
)  # fmt: skip
# How the crawl counts a form sent by GET that it left alone because it would
# send a mail or a message (app/scanning/actions.py).
MESSAGE_FORM = "form that sends a message"
# Session-ending links are skipped even on an anonymous scan: nothing is gained
# by requesting them, and a crawl that logs somebody out is a bad guest.
_LOGOUT_MARKERS = ("logout", "signout", "sign-out", "log-out", "/logoff")
# Logout links a crawl remembers the address of.
MAX_LOGOUT_LINKS = 5
_PARAM_OK = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.[]")
_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)
_SITEMAP_INDEX_RE = re.compile(r"<sitemapindex[\s>]", re.IGNORECASE)
_NUMBER_RE = re.compile(r"^\d+$")
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$|^[0-9a-f]{24,64}$", re.I
)
_ROBOTS_LINE_RE = re.compile(r"^\s*(sitemap|allow)\s*:\s*(\S+)", re.IGNORECASE)

Fetch = Callable[[str], ScopedResponse | None]
# What a browser showed of a page (app/scanning/render.py: ``Rendered``), or
# None when it showed nothing. Typed loosely: the crawl reads three lists.
# Called with the page's address — and, where the page's scripts named views
# kept in the fragment, with those too (``routes=``).
Render = Callable[..., Any]
# The text of one of the target's script files, or None (not served, not a
# script, past the run's allowance of files).
ReadScript = Callable[[str], str | None]
# Script files of the target read for the routes and addresses they name, per
# run: a site's pages share their bundles.
MAX_SCRIPTS_MINED = 8
# Bodies of writes a page's script tried to send that one run keeps.
MAX_SEEN_BODIES = 40
# The requests of a rendered page that are queued as pages: a document (a
# frame), and what its scripts asked for.
_REQUESTED_AS_PAGES = frozenset({"document", "xhr", "fetch", "eventsource"})


# A site may keep all its pages at one path and say which one is meant in a
# parameter (``index.php?page=about``, ``/?route=product/list``): kept by
# its path alone, such a site was one page to the crawl. A parameter of one
# of these names whose value is a name — not a number: ``page=2`` is the
# second page of a list — says which page it is.
_ROUTING_PARAMS = frozenset(
    {
        "page", "p", "route", "r", "view", "module", "mod", "controller", "c", "action",
        "act", "do", "task", "option", "section", "tab", "content", "pg", "show",
    }
)  # fmt: skip
_ROUTE_VALUE = re.compile(r"^[A-Za-z][A-Za-z0-9_\-./]{0,60}$")
# Pages of one path told apart by such a parameter.
MAX_ROUTED_PAGES_PER_PATH = 20


def page_key(path: str, query: list[tuple[str, str]]) -> str:
    """What a page is known by: its path — and, where a parameter of its
    address says which page of that path it is, that parameter with it."""
    for name, value in query:
        if name.lower() in _ROUTING_PARAMS and _ROUTE_VALUE.match(value):
            return f"{path}?{name}={value}"
    return path


@dataclass
class DiscoveredPage:
    """One page of the target, known by its path (and by the parameter that
    says which page it is, where the site keeps its pages at one path)."""

    url: str  # as first linked, query included (what the checks request)
    path: str
    depth: int  # link steps from the base URL
    # What the crawl knows it by (:func:`page_key`): its path, as a rule.
    key: str = ""
    params: list[str] = field(default_factory=list)  # query / GET-form field names seen
    fetched: bool = False
    status: int | None = None  # the page's answer; None when it gave none

    @property
    def answered_ok(self) -> bool:
        """Fetched and served (2xx): a page worth running the per-page checks on."""
        return self.fetched and self.status is not None and 200 <= self.status < 300


class Crawler:
    """Walk a site breadth-first from ``base_url``.

    State is kept on the instance and filled in as the crawl goes, so a crawl
    stopped part-way (the kill switch, the request budget) still hands over
    what it had found: read :attr:`pages` whether or not :meth:`run` returned.
    """

    def __init__(
        self,
        base_url: str,
        fetch: Fetch,
        *,
        max_pages: int,
        max_depth: int,
        skip: Callable[[str], str | None] | None = None,
        on_page: Callable[[int], None] | None = None,
        render: Render | None = None,
        scripts: ReadScript | None = None,
    ) -> None:
        parts = urlsplit(base_url)
        self.base_url = base_url
        self._origin = (parts.scheme.lower(), (parts.hostname or "").lower(), url_port(base_url))
        self._root = f"{parts.scheme}://{parts.netloc}"
        self._fetch = fetch
        self.max_pages = max(1, max_pages)
        self.max_depth = max(0, max_depth)
        self._skip = skip
        self._on_page = on_page
        self._render = render
        self._scripts = scripts
        try:
            base_query = parse_qsl(parts.query, keep_blank_values=True)
        except ValueError:
            base_query = []
        self._base_key = page_key(parts.path or "/", base_query)
        # Pages of one path told apart by a routing parameter, per path.
        self._routed: dict[str, int] = {}
        # What the pages' scripts named (app/scanning/script_routes.py): the
        # addresses of the application's own API and the views of its router.
        # Candidates: each address is asked for like a link, once.
        self.mined = script_routes.Mined()
        self.mined_queued = 0  # how many of them were new pages to the crawl
        self._scripts_read: set[str] = set()
        self._routes_given: set[str] = set()
        # Pages by path, in the order they were discovered (the base URL first).
        self.pages: dict[str, DiscoveredPage] = {}
        self._queue: deque[DiscoveredPage] = deque()
        self.fetched = 0  # pages requested (not counting the seed files)
        self.seed_requests = 0
        # Links not followed, by reason — for the scan's coverage note.
        self.skipped: dict[str, int] = {}
        # The logout links among them, as linked: left alone by the crawl,
        # and where a session of its own is signed out by the session checks
        # (app/scanning/session_checks.py). A few are enough.
        self.logout_links: list[str] = []
        # True when the page cap was reached with links still unvisited.
        self.truncated = False
        self.finished = False
        # Pages queued per kind of page (see :func:`path_template`).
        self._per_template: dict[str, int] = {}
        # Every control the pages ask a visitor to fill in (app/scanning/inputs.py).
        self.inputs = inputs.Inventory(base_url)
        # The calls the pages' scripts made to the application's own API, as
        # the browser saw them (app/scanning/seen_api.py): their shape only.
        self.seen_api = seen_api.Seen(self._same_origin)
        # What the scripts tried to send with a write the browser refused:
        # (method, url, content type, body, the page). In memory, for this
        # run's places; never stored.
        self.seen_bodies: list[tuple[str, str, str, str, str]] = []

    # ── results ──────────────────────────────────────────────────────────────

    @property
    def base_path(self) -> str:
        return urlsplit(self.base_url).path or "/"

    def checkable(self) -> list[DiscoveredPage]:
        """Pages to run the per-page checks on: fetched and served, other than
        the base URL itself (which every scan already checks)."""
        return [
            p for p in self.pages.values() if p.answered_ok and (p.key or p.path) != self._base_key
        ]

    def params_for(self, key: str) -> tuple[str, ...]:
        """The parameter names seen on the page of this key (its path, as a
        rule: :func:`page_key`)."""
        page = self.pages.get(key)
        return tuple(page.params) if page is not None else ()

    # ── the walk ─────────────────────────────────────────────────────────────

    def run(self) -> None:
        self._consider(self.base_url, 0)
        # The seed files are read after the base page, so the links a visitor
        # sees first are queued ahead of a sitemap's (possibly very long) list.
        seeded = self.max_depth < 1
        while self._queue:
            if self.fetched >= self.max_pages:
                self.truncated = True
                break
            self._visit(self._next())
            if not seeded:
                seeded = True
                self._seed()
        self.finished = True

    def _next(self) -> DiscoveredPage:
        """The page to fetch next: the first in the queue that takes input (a
        query, a form's fields), else the first. Under a page cap, a page
        with parameters gives the checks more to look at than one without."""
        for i, page in enumerate(self._queue):
            if page.params:
                del self._queue[i]
                return page
        return self._queue.popleft()

    def _fetch_page(self, page: DiscoveredPage) -> ScopedResponse | None:
        self.fetched += 1
        resp = self._fetch(page.url)
        page.fetched = True
        page.status = resp.status if resp is not None else None
        if self._on_page is not None:
            self._on_page(self.fetched)
        return resp

    def _same_page_elsewhere(self, page: DiscoveredPage, location: str) -> str | None:
        """The URL a redirect names when it is this same page under another
        query (``/`` to ``/?lang=en``), or None."""
        target = _join(page.url, location)
        try:
            parts = urlsplit(target or "")
        except ValueError:
            return None
        if not target or not self._same_origin(target) or (parts.path or "/") != page.path:
            return None
        clean = urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))
        if clean == page.url or (self._skip is not None and self._skip(clean)):
            return None
        return clean

    def _visit(self, page: DiscoveredPage) -> None:
        """Fetch one page and queue what it links to."""
        resp = self._fetch_page(page)
        if resp is not None and 300 <= resp.status < 400:
            location = resp.headers.get("location", "")
            # Followed as a link (same origin only), at this page's depth.
            self._consider(_join(page.url, location) if location else None, page.depth)
            # A redirect to the page's own path is no new page to queue — and
            # left at that, the page is never read: a site that sends "/" to
            # "/?lang=en" was crawled no further than its first answer. It is
            # followed, once, and is this page's address from then on.
            again = self._same_page_elsewhere(page, location) if location else None
            if again is None or self.fetched >= self.max_pages:
                return
            page.url = again
            resp = self._fetch_page(page)
            if resp is not None and 300 <= resp.status < 400:
                location = resp.headers.get("location", "")
                self._consider(_join(page.url, location) if location else None, page.depth)
                return
        if resp is None:
            return
        if resp.status != 200 or not markup.looks_like_html(
            resp.headers.get("content-type", ""), resp.text
        ):
            return
        doc = markup.parse(resp.text)
        base = (_join(page.url, doc.base_href) if doc.base_href else None) or page.url
        # What the page asks a visitor to fill in is taken in at every depth:
        # it costs no request, and the deepest pages hold many of the forms.
        self.inputs.add_document(page.url, doc, base)
        if page.depth >= self.max_depth:
            return
        for href in doc.links:
            self._consider(_join(base, href), page.depth + 1)
        for form in doc.forms:
            if form.method != "GET":
                continue  # submitting it would be a state-changing request
            if sends_a_message((name, kind) for name, kind, _value in form.inputs):
                # Sent by GET, and it takes an e-mail address or a message:
                # asked like a link and probed like one, it would send a mail
                # a request. Its address and its fields are left alone.
                self._note(MESSAGE_FORM)
                continue
            self._consider(_join(base, form.action or page.url), page.depth + 1, form.fields)
        routes = self._mine(page, doc, base) if self._scripts is not None else ()
        if self._render is not None:
            self._add_rendered(page, routes)

    def _mine(self, page: DiscoveredPage, doc: markup.Document, base: str) -> tuple[str, ...]:
        """Read the page's own script files for the addresses and the views
        they name, and queue the addresses as links. Returns the views kept
        in the fragment (``#/search``) that no page was yet rendered with:
        what the browser is to open on this one."""
        assert self._scripts is not None  # noqa: S101
        here = script_routes.Mined()
        for resource in doc.resources:
            if resource.tag != "script":
                continue
            src = _join(base, resource.url)
            if src is None or not self._same_origin(src):
                continue
            src = src.split("#", 1)[0]
            if src not in self._scripts_read:
                if len(self._scripts_read) >= MAX_SCRIPTS_MINED:
                    continue
                self._scripts_read.add(src)
                found = script_routes.read(self._scripts(src) or "")
                self.mined.add(found)
                here.add(found)
        before = len(self.pages)
        for address in here.endpoints:
            self._consider(self._root + address, page.depth + 1)
        if not self.mined.hash_routing:
            # Views kept in the path: asked for like links.
            for route in here.routes:
                self._consider(f"{self._root}/{route}", page.depth + 1)
        self.mined_queued += len(self.pages) - before
        if not self.mined.hash_routing:
            return ()
        fresh = [f"#/{r}" for r in self.mined.routes if f"#/{r}" not in self._routes_given]
        self._routes_given.update(fresh)
        return tuple(fresh)

    def _add_rendered(self, page: DiscoveredPage, routes: tuple[str, ...] = ()) -> None:
        """Queue what the page shows in a browser, beyond what its HTML names."""
        assert self._render is not None  # noqa: S101
        shown = self._render(page.url, routes=routes) if routes else self._render(page.url)
        if shown is None:
            return
        self.inputs.add_rendered(page.url, getattr(shown, "controls", None) or [])
        for href in shown.links:
            self._consider(href, page.depth + 1)
        for method, action, fields in shown.forms:
            if method != "GET":
                continue
            if sends_a_message((name, "") for name in fields):
                self._note(MESSAGE_FORM)
                continue
            self._consider(action, page.depth + 1, list(fields))
        for method, url, kind in shown.requests:
            self.seen_api.add(method, url, kind)
            if method == "GET" and kind in _REQUESTED_AS_PAGES:
                self._consider(url, page.depth + 1)
        # What a script tried to send and the browser did not let through.
        for method, url in getattr(shown, "writes", None) or []:
            self.seen_api.add(method, url)
        # …and, where that was a JSON document or a form, what it held: the
        # fields are places of this run (app/scanning/places.py).
        for method, url, ctype, body in getattr(shown, "write_bodies", None) or []:
            if self._same_origin(url) and len(self.seen_bodies) < MAX_SEEN_BODIES:
                self.seen_bodies.append((method, url, ctype, body, page.url))

    def _seed(self) -> None:
        """robots.txt (Sitemap and Allow lines) and sitemap.xml, as depth-1 links."""
        sitemaps = [self._root + "/sitemap.xml"]
        self.seed_requests += 1
        robots = self._fetch(self._root + "/robots.txt")
        if (
            robots is not None
            and robots.status == 200
            and not markup.looks_like_html(robots.headers.get("content-type", ""), robots.text)
        ):
            for line in robots.text.splitlines():
                m = _ROBOTS_LINE_RE.match(line.split("#", 1)[0])
                if m is None:
                    continue
                kind, value = m.group(1).lower(), m.group(2)
                if kind == "sitemap":
                    url = _join(self._root + "/", value)
                    if url and self._same_origin(url) and url not in sitemaps:
                        sitemaps.append(url)
                elif value.startswith("/") and "*" not in value and "$" not in value:
                    self._consider(self._root + value, 1)
        # (The list grows as it is read: an index names more sitemaps.)
        for sitemap in sitemaps:
            if self.seed_requests >= SEED_REQUESTS:
                break
            if self._skip is not None and self._skip(sitemap):
                continue
            self.seed_requests += 1
            resp = self._fetch(sitemap)
            if resp is None or resp.status != 200:
                continue
            locs = [html.unescape(loc) for loc in _LOC_RE.findall(resp.text)[:_MAX_SITEMAP_URLS]]
            if _SITEMAP_INDEX_RE.search(resp.text):
                # A sitemap index lists sitemaps, not pages: they are read as
                # such, as far as the seed requests go.
                for loc in locs:
                    if self._same_origin(loc) and loc not in sitemaps:
                        sitemaps.append(loc)
                continue
            for loc in locs:
                self._consider(loc, 1)

    def _same_origin(self, url: str) -> bool:
        try:
            parts = urlsplit(url)
            origin = (parts.scheme.lower(), (parts.hostname or "").lower(), url_port(url))
        except ValueError:
            return False
        return origin == self._origin

    def _note(self, reason: str) -> None:
        self.skipped[reason] = self.skipped.get(reason, 0) + 1

    def _consider(self, url: str | None, depth: int, extra_params: list[str] | None = None) -> None:
        """Queue ``url`` if it is a new same-origin page the crawl may fetch;
        either way, remember the parameter names it carries for its page."""
        if not url:
            return
        try:
            parts = urlsplit(url)
            query = parse_qsl(parts.query, keep_blank_values=True)
        except ValueError:
            return
        if parts.scheme.lower() not in ("http", "https"):
            return  # mailto:, javascript:, tel: …
        if not self._same_origin(url):
            self._note("off-origin")
            return
        path = parts.path or "/"
        # The URL as linked, minus the fragment. (An empty path stays empty, so
        # the base URL is requested exactly as the checks request it and the
        # page is fetched once for both.)
        clean = urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))
        names = [n for n, _ in query] + list(extra_params or [])
        key = page_key(path, query)
        if (
            key != path
            and key not in self.pages
            and self._routed.get(path, 0) >= MAX_ROUTED_PAGES_PER_PATH
        ):
            key = path  # past the bound: one more link to the page of that path
        page = self.pages.get(key)
        if page is None:
            leaf = path.rsplit("/", 1)[-1]
            if "." in leaf and leaf.rsplit(".", 1)[-1].lower() in _STATIC_EXTENSIONS:
                self._note("static file")
                return
        # Asked of every link, also one to a page already known: a link the
        # scan leaves alone (a logout, something that acts when asked for)
        # does not lend that page its parameters either.
        reason = self._skip(clean) if self._skip is not None else None
        if reason is None and page is None and any(m in path.lower() for m in _LOGOUT_MARKERS):
            reason = "logout link"
        if reason is not None:
            self._note(reason)
            if reason == "logout link" and clean not in self.logout_links:
                self.logout_links[:] = [*self.logout_links, clean][:MAX_LOGOUT_LINKS]
            return
        if page is None:
            if depth > self.max_depth:
                self._note("too deep")
                return
            if len(self.pages) >= self.max_pages * _QUEUE_FACTOR:
                self.truncated = True
                return
            template = path_template(path)
            if template != path:
                if self._per_template.get(template, 0) >= MAX_PAGES_PER_TEMPLATE:
                    self._note("more of the same kind of page")
                    return
                self._per_template[template] = self._per_template.get(template, 0) + 1
            page = DiscoveredPage(url=clean, path=path, depth=depth, key=key)
            self.pages[key] = page
            if key != path:
                self._routed[path] = self._routed.get(path, 0) + 1
            self._queue.append(page)
        for name in names:
            if (
                name
                and len(name) <= 100
                and set(name) <= _PARAM_OK
                and name not in page.params
                and len(page.params) < MAX_PARAMS_PER_PAGE
                # Not a parameter whose name alone makes the request one the
                # scan will not send (a GET form's "delete" field).
                and (self._skip is None or not self._skip(f"{self._root}{path}?{name}=1"))
            ):
                page.params.append(name)


def path_template(path: str) -> str:
    """``path`` with the segments that are a number or an identifier (a UUID,
    a long hex string) folded to ``{n}``: what the pages of one kind share.
    A path with no such segment is its own template."""
    return "/".join(
        "{n}" if _NUMBER_RE.match(segment) or _UUID_RE.match(segment) else segment
        for segment in path.split("/")
    )


def _join(base: str, ref: str) -> str | None:
    try:
        return urljoin(base, ref.strip())
    except ValueError:
        return None
