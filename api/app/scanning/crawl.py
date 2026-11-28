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
  - **What is no page does not use up the page cap.** An address that answers
    with an API's document, sends the visitor elsewhere, fails, or serves the
    application's first page again under another path is counted apart,
    twice as many as pages (:func:`others_cap`): an application drawn in the
    browser names sixty
    addresses of its API in its script, and a cap of thirty *pages* spent on
    them left its pages unread. Addresses that look like pages are asked
    before those that look like an API's.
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
scripts — ask a visitor to fill in.

With ``submit_forms`` a form sent by GET — a search, a filter, a list's
paging — is also submitted, once, with a value of the kind each field asks
for (app/scanning/discovery_forms.py), and what it answers is read like any
page: its links are queued and it counts against the page cap. Not a login,
not a form that sends a message, not one named for what it does; never a
form sent by POST.
"""

from __future__ import annotations

import hashlib
import html
import re
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from app.scanning import forms, inputs, markup, script_routes, seen_api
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
# Lists of an API one run follows to an object of theirs: a list is asked
# for (``/api/orders``), and the first object it shows is asked for at the
# list's address and its id (``/api/orders/17``) — what a page's script does
# when a visitor opens one, and the function the checks that ask as another
# account need to know of.
MAX_LIST_ITEMS = 20
# The first segment of a path that is an API's, not a page's: asked after
# what looks like a page.
_API_PATH = re.compile(r"^/(?:api|apis|rest|v\d+|graphql|gql|rpc|ajax|json)(?:/|$)", re.I)
_ITEM_ID = re.compile(r'"id"\s*:\s*(?:(\d{1,18})|"([A-Za-z0-9_\-]{1,64})")')


def others_cap(max_pages: int) -> int:
    """How many addresses a crawl of ``max_pages`` pages may ask beside them
    that turn out to be no page: an API's answer, a redirect elsewhere, an
    error, the first page again under another path."""
    return 2 * max(1, max_pages)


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
# Views kept in the fragment that one run keeps, with what each asked for.
MAX_VIEWS_KEPT = 80
# Addresses that sent the visitor elsewhere whose own parameters the
# open-redirect check asks about.
MAX_REDIRECTING_ASKED = 5
# A view kept in the fragment, as the browser names the one a control was
# drawn by.
_VIEW = re.compile(r"#[!/][A-Za-z0-9_\-./]{0,120}")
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
    # The application's first page, served again under this path (a
    # single-page application answers every path it does not know with its
    # shell): not another page.
    shell: bool = False
    # Its address is a form sent by GET, filled in
    # (app/scanning/discovery_forms.py) — and, with ``apart``, one asked for
    # beside the page of its path, which was read without the form's values.
    submitted: bool = False
    apart: bool = False

    @property
    def answered_ok(self) -> bool:
        """Fetched and served (2xx): a page worth running the per-page checks on."""
        return (
            self.fetched and self.status is not None and 200 <= self.status < 300 and not self.shell
        )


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
        max_others: int | None = None,
        submit_forms: int = 0,
        action_words: Iterable[str] = (),
    ) -> None:
        parts = urlsplit(base_url)
        self.base_url = base_url
        self._origin = (parts.scheme.lower(), (parts.hostname or "").lower(), url_port(base_url))
        self._root = f"{parts.scheme}://{parts.netloc}"
        self._fetch = fetch
        self.max_pages = max(1, max_pages)
        # 0: whatever is asked counts against the page cap (a caller whose
        # bound is the page cap alone).
        self.max_others = others_cap(self.max_pages) if max_others is None else max(0, max_others)
        self.max_depth = max(0, max_depth)
        self._skip = skip
        self._on_page = on_page
        self._render = render
        self._scripts = scripts
        # Forms sent by GET this crawl may submit, one submission each
        # (0: none — a crawl that reads addresses and types nothing) — and
        # the words the target's own settings add to those that name what a
        # form does, which leave such a form alone whatever the scan may.
        self._submit_forms = max(0, submit_forms)
        self._action_words = frozenset(action_words)
        self.forms_submitted = 0
        self._forms_seen: set[tuple[str, tuple[str, ...]]] = set()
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
        # Addresses asked that were no page (:func:`others_cap`).
        self.others = 0
        # The first page's text, by its digest: served again under another
        # path it is the application's shell.
        self._first_page: str = ""
        # Addresses with a query that sent the visitor to another address:
        # no page for the per-page checks, and the first place to ask
        # whether a parameter decides where a visitor is sent.
        self.redirecting: list[DiscoveredPage] = []
        # The views kept in the fragment the browser opened: (the document's
        # address, the view, the names of the parameters its reads of the
        # application's API carried, those of them sent to a function named
        # as the view is).
        self.views: list[tuple[str, str, tuple[str, ...], tuple[str, ...]]] = []
        self._items_followed = 0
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
        out: list[DiscoveredPage] = []
        for p in self.pages.values():
            if not p.answered_ok or (p.key or p.path) == self._base_key:
                continue
            if p.apart:
                # A form's submission asked for beside the page of its path:
                # that page is checked, with the form's fields among its
                # parameters. Only where it is no page is this one.
                own = self.pages.get(p.path)
                if own is not None and (own.answered_ok or (own.key or own.path) == self._base_key):
                    continue
            out.append(p)
        return out

    def taking_parameters(self) -> list[DiscoveredPage]:
        """The pages whose parameters the checks ask about and that take
        some: the base URL's, and those of :meth:`checkable`."""
        base = self.pages.get(self._base_key)
        first = [base] if base is not None and base.answered_ok else []
        return [p for p in (*first, *self.checkable()) if p.params]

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
            if self.fetched >= self.max_pages or 0 < self.max_others <= self.others:
                self.truncated = True
                break
            self._visit(self._next())
            if not seeded:
                seeded = True
                self._seed()
        self.finished = True

    def _next(self) -> DiscoveredPage:
        """The page to fetch next: the first in the queue that takes input (a
        query, a form's fields), else the first that does not look like an
        address of an API, else the first. Under a page cap, a page with
        parameters gives the checks more to look at than one without, and a
        page more than one more answer of an API."""
        for i, page in enumerate(self._queue):
            if page.params:
                del self._queue[i]
                return page
        for i, page in enumerate(self._queue):
            if not _API_PATH.match(page.path):
                del self._queue[i]
                return page
        return self._queue.popleft()

    def _no_page(self) -> None:
        """What was just fetched was no page: counted beside the page cap."""
        if self.max_others <= 0:
            return
        self.fetched -= 1
        self.others += 1

    def _follow_list(self, page: DiscoveredPage, text: str) -> None:
        """Queue the first object a list of an API shows, at the list's
        address and its id — one a list, :data:`MAX_LIST_ITEMS` a run."""
        if self._items_followed >= MAX_LIST_ITEMS or "?" in page.url:
            return
        leaf = page.path.rstrip("/").rsplit("/", 1)[-1]
        if not leaf or _NUMBER_RE.match(leaf) or _UUID_RE.match(leaf):
            return  # an object already, not a list
        head = text.lstrip()[:4000]
        # A list at the top, or the one list an envelope holds
        # ({"status": "success", "data": [{…}, …]}).
        if not re.match(
            r'\[\s*\{|\{(?:\s*"[^"]{1,40}"\s*:\s*(?:"[^"]{0,80}"|[\w.+\-]+)\s*,)*'
            r'\s*"[^"]{1,40}"\s*:\s*\[\s*\{',
            head,
        ):
            return
        found = _ITEM_ID.search(head)
        if found is None:
            return
        ident = found.group(1) or found.group(2)
        before = len(self.pages)
        self._consider(f"{self._root}{page.path.rstrip('/')}/{ident}", page.depth)
        if len(self.pages) > before:
            self._items_followed += 1
            # Asked for next among the addresses of the API: an object is
            # worth more to the checks than one more list, and what is left
            # of the allowance may not reach the end of the queue.
            self._queue.appendleft(self._queue.pop())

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
            self._no_page()  # a redirect is no page: the page, if any, is what follows
            if again is None:
                if page.params and len(self.redirecting) < self.max_pages:
                    self.redirecting.append(page)
                return
            if self.fetched >= self.max_pages or 0 < self.max_others <= self.others:
                return
            page.url = again
            resp = self._fetch_page(page)
            if resp is not None and 300 <= resp.status < 400:
                location = resp.headers.get("location", "")
                self._consider(_join(page.url, location) if location else None, page.depth)
                self._no_page()
                return
        if resp is None:
            return
        if resp.status != 200 or not markup.looks_like_html(
            resp.headers.get("content-type", ""), resp.text
        ):
            self._no_page()
            if resp.status == 200 and "json" in resp.headers.get("content-type", "").lower():
                # An address that answers as an API does is a call to it,
                # whoever named it — a link, the page's script — and is kept
                # with the calls the browser saw (app/scanning/seen_api.py).
                self.seen_api.add("GET", page.url)
                self._follow_list(page, resp.text or "")
            return
        digest = hashlib.sha256((resp.text or "").encode("utf-8", "replace")).hexdigest()
        if not self._first_page:
            self._first_page = digest
        elif (
            digest == self._first_page
            and (page.key or page.path) != self._base_key
            # Only where the application is known to keep its views in the
            # fragment: there a path it does not know is answered with its
            # shell. Elsewhere two addresses with one answer are two pages
            # that may read their address differently.
            and self.mined.hash_routing
            and "?" not in page.url
        ):
            page.shell = True
            self._no_page()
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
            sent_to = _join(base, form.action or page.url)
            self._consider(sent_to, page.depth + 1, form.fields)
            self._submit_form(form, sent_to, page, forms.page_charset(resp))
        routes = self._mine(page, doc, base) if self._scripts is not None else ()
        if self._render is not None:
            self._add_rendered(page, routes)

    def _submit_form(
        self,
        form: markup.Form,
        sent_to: str | None,
        page: DiscoveredPage,
        charset: str = "utf-8",
    ) -> None:
        """Queue one submission of a form sent by GET that ``page`` shows:
        the address a browser asks for when a visitor fills it in. Asked for
        like any page of the queue — through the scan's client, against the
        page cap — and read like one."""
        if self._submit_forms <= 0 or not sent_to or not self._same_origin(sent_to):
            return
        # (Imported here: it fills a form as the input tests do, and they
        # read this module.)
        from app.scanning import discovery_forms

        url, why = discovery_forms.submission(
            form, sent_to, page.url, charset=charset, skip=self._skip, words=self._action_words
        )
        if url is None:
            if why:
                self._note(why)
            return
        known = discovery_forms.identity(url)
        if known in self._forms_seen:
            return
        if self.forms_submitted >= self._submit_forms:
            self._note(discovery_forms.OVER)
            return
        self._forms_seen.add(known)
        path, names = known
        own = self.pages.get(path)
        if own is not None and not own.fetched and "?" not in own.url and own in self._queue:
            # Its address is waiting to be asked for bare: it is asked for
            # with the form filled in instead — one request for both.
            own.url, own.submitted = url, True
            self.forms_submitted += 1
            return
        if len(self.pages) >= self.max_pages * _QUEUE_FACTOR:
            self.truncated = True
            return
        key = f"{path} (form: {' '.join(names)})"[:300]
        entry = DiscoveredPage(
            url=url,
            path=path,
            depth=page.depth + 1,
            key=key,
            params=[n for n in names if n and len(n) <= 100 and set(n) <= _PARAM_OK][
                :MAX_PARAMS_PER_PAGE
            ],
            submitted=True,
            apart=True,
        )
        self.pages[key] = entry
        self._queue.append(entry)
        self.forms_submitted += 1

    def _shown_at(self, page_url: str, control: Any) -> str:
        """The page a control the browser showed is on: the page that was
        rendered — or, for a control read inside a frame of the target's
        own, that frame's document; or, for one a view kept in the fragment
        drew, the page at that view (``/#/register``). The input tests look
        for a form where the inventory says it is."""
        if not isinstance(control, dict):
            return page_url
        frame = control.get("frame")
        if (
            isinstance(frame, str)
            and frame.startswith(("http://", "https://"))
            and self._same_origin(frame)
        ):
            return frame.split("#", 1)[0]
        view = control.get("view")
        if isinstance(view, str) and _VIEW.fullmatch(view):
            return page_url.split("#", 1)[0] + view
        return page_url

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
        # Where the views are kept in the fragment, a path the script names
        # that is one of its router's views (``/basket`` beside
        # ``path: "basket"``) is that view: the browser opens it, and asked
        # for like a link it is the application's first page again.
        views = {r.strip("/") for r in self.mined.routes} if self.mined.hash_routing else set()
        for address in here.endpoints:
            if address.split("?", 1)[0].strip("/") in views:
                continue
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
        controls = getattr(shown, "controls", None) or []
        by_page: dict[str, list[Any]] = {}
        for control in controls:
            by_page.setdefault(self._shown_at(page.url, control), []).append(control)
        for where, group in by_page.items():
            self.inputs.add_rendered(where, group)
        for route, names, own in getattr(shown, "views", None) or []:
            if len(self.views) < MAX_VIEWS_KEPT:
                self.views.append((page.url, route, tuple(names), tuple(own)))
        for href in shown.links:
            self._consider(href, page.depth + 1)
        for method, action, fields in shown.forms:
            if method != "GET":
                continue
            if sends_a_message((name, "") for name in fields):
                self._note(MESSAGE_FORM)
                continue
            self._consider(action, page.depth + 1, list(fields))
        if self._submit_forms > 0:
            from app.scanning import discovery_forms

            # The forms sent by GET that only the browser showed.
            for action, form in discovery_forms.rendered_forms(controls):
                if not sends_a_message((n, k) for n, k, _v in form.inputs):
                    self._submit_form(form, action, page)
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
