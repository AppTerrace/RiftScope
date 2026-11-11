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
    estimate an upper bound.
  - **Leaves alone what it is told to.** The target's excluded paths and logout
    links are never queued (``skip``), and neither are static files.

Sources of links: ``<a href>`` and ``<area href>``, ``<form>`` actions whose
method is GET (their field names become parameter names), ``Sitemap:`` and
``Allow:`` lines of robots.txt, and ``<loc>`` entries of sitemap.xml. A redirect
to the same origin is followed as a link. ``Disallow:`` lines are not followed.
"""

from __future__ import annotations

import html
import re
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from app.scanning import markup
from app.scanning.transport import ScopedResponse, url_port

# robots.txt, /sitemap.xml, and one more sitemap named in robots.txt.
SEED_REQUESTS = 3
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
# Session-ending links are skipped even on an anonymous scan: nothing is gained
# by requesting them, and a crawl that logs somebody out is a bad guest.
_LOGOUT_MARKERS = ("logout", "signout", "sign-out", "log-out", "/logoff")
_PARAM_OK = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.[]")
_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)
_ROBOTS_LINE_RE = re.compile(r"^\s*(sitemap|allow)\s*:\s*(\S+)", re.IGNORECASE)

Fetch = Callable[[str], ScopedResponse | None]


@dataclass
class DiscoveredPage:
    """One page of the target, known by its path."""

    url: str  # as first linked, query included (what the checks request)
    path: str
    depth: int  # link steps from the base URL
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
        # Pages by path, in the order they were discovered (the base URL first).
        self.pages: dict[str, DiscoveredPage] = {}
        self._queue: deque[DiscoveredPage] = deque()
        self.fetched = 0  # pages requested (not counting the seed files)
        self.seed_requests = 0
        # Links not followed, by reason — for the scan's coverage note.
        self.skipped: dict[str, int] = {}
        # True when the page cap was reached with links still unvisited.
        self.truncated = False
        self.finished = False

    # ── results ──────────────────────────────────────────────────────────────

    @property
    def base_path(self) -> str:
        return urlsplit(self.base_url).path or "/"

    def checkable(self) -> list[DiscoveredPage]:
        """Pages to run the per-page checks on: fetched and served, other than
        the base URL itself (which every scan already checks)."""
        return [p for p in self.pages.values() if p.answered_ok and p.path != self.base_path]

    def params_for(self, path: str) -> tuple[str, ...]:
        page = self.pages.get(path)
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
            self._visit(self._queue.popleft())
            if not seeded:
                seeded = True
                self._seed()
        self.finished = True

    def _visit(self, page: DiscoveredPage) -> None:
        """Fetch one page and queue what it links to."""
        self.fetched += 1
        resp = self._fetch(page.url)
        page.fetched = True
        page.status = resp.status if resp is not None else None
        if self._on_page is not None:
            self._on_page(self.fetched)
        if resp is None:
            return
        if 300 <= resp.status < 400:
            location = resp.headers.get("location", "")
            if location:
                # Followed as a link (same origin only), at this page's depth.
                self._consider(_join(page.url, location), page.depth)
            return
        if (
            resp.status != 200
            or page.depth >= self.max_depth
            or not markup.looks_like_html(resp.headers.get("content-type", ""), resp.text)
        ):
            return
        doc = markup.parse(resp.text)
        base = (_join(page.url, doc.base_href) if doc.base_href else None) or page.url
        for href in doc.links:
            self._consider(_join(base, href), page.depth + 1)
        for form in doc.forms:
            if form.method != "GET":
                continue  # submitting it would be a state-changing request
            self._consider(_join(base, form.action or page.url), page.depth + 1, form.fields)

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
        for sitemap in sitemaps[: SEED_REQUESTS - 1]:
            if self._skip is not None and self._skip(sitemap):
                continue
            self.seed_requests += 1
            resp = self._fetch(sitemap)
            if resp is None or resp.status != 200:
                continue
            for loc in _LOC_RE.findall(resp.text)[:_MAX_SITEMAP_URLS]:
                self._consider(html.unescape(loc), 1)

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
        page = self.pages.get(path)
        if page is None:
            leaf = path.rsplit("/", 1)[-1]
            if "." in leaf and leaf.rsplit(".", 1)[-1].lower() in _STATIC_EXTENSIONS:
                self._note("static file")
                return
            reason = self._skip(clean) if self._skip is not None else None
            if reason is None and any(m in path.lower() for m in _LOGOUT_MARKERS):
                reason = "logout link"
            if reason is not None:
                self._note(reason)
                return
            if depth > self.max_depth:
                self._note("too deep")
                return
            if len(self.pages) >= self.max_pages * _QUEUE_FACTOR:
                self.truncated = True
                return
            page = DiscoveredPage(url=clean, path=path, depth=depth)
            self.pages[path] = page
            self._queue.append(page)
        for name in names:
            if (
                name
                and len(name) <= 100
                and set(name) <= _PARAM_OK
                and name not in page.params
                and len(page.params) < MAX_PARAMS_PER_PAGE
            ):
                page.params.append(name)


def _join(base: str, ref: str) -> str | None:
    try:
        return urljoin(base, ref.strip())
    except ValueError:
        return None
