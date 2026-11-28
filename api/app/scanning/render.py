"""A crawl that renders: the pages a browser shows, not only the ones the
HTML names.

A single-page application's first answer is a shell: its links, and the
requests it makes to its own API, exist only once its scripts have run. The
plain crawl (app/scanning/crawl.py) reads addresses out of markup and sees
none of that. With this, each page the crawl fetches is also opened in
Chromium, and what the *rendered* page links to, the fields of its forms, and
the requests its scripts made are handed back to the crawl as links — and the
parameter names among them to the checks.

What is sent is decided here, not in the page:

  - The browser (app/scanning/render_page.cjs) intercepts every request the
    page makes and sends none by itself. One to another origin, one that is
    not GET, HEAD or OPTIONS, an image, a font, a stylesheet or a media file
    is dropped there. For each of the others it asks this process, and the
    answer is :meth:`ScopedHttpClient.admit`'s: the scan's kill switch, its
    excluded paths, logout and state-changing links, the egress policy, the
    request budget and the target's rate bind a page's script as they bind a
    check. A redirect is asked about hop by hop. (One write is ever asked
    about: a POST a page's own script sends the GraphQL endpoint while the
    page is drawn for a value a listed mutation stored — :meth:`Renderer.shown`.
    The scan admits it where it is a document of queries, and refuses a
    mutation there as the browser refuses every other write.)
  - Every request so admitted is written to the scan's request log and counts
    against its budget; a page may make :data:`MAX_REQUESTS_PER_PAGE` at most
    and the views kept in its fragment :data:`MAX_ROUTE_REQUESTS` more a run,
    which is what the plan's estimate allows for.
  - Chromium itself has no way out. The one proxy it is given accepts a
    connection and closes it (:class:`_DeadEnd`): what a browser asks for on
    its own — a favicon, a WebSocket, a prefetch — ends there and is counted.
    The requests that were admitted are made by the script that drives it,
    through the scope proxy, and their answers handed to the page.

What it does beyond loading a page, and no more: it opens a few things a page
keeps folded shut (:data:`MAX_OPENS`), scrolls a page that draws more of
itself as it is scrolled to its end a few times (:data:`MAX_SCROLLS`), and
reads a frame of the target's own where it stands (:data:`MAX_FRAMES`) —
each asking for nothing that a browser showing the page would not ask for,
and each request asked of the scan first.

What it does not do: press a button that submits. A view that only appears
after one is pressed is not found. Scripts a page loads from another host are not fetched
(that host is out of scope), so a page that needs one does not come up; how
many were held back is in the crawl's account of itself.

The pages are the target's, and they run in a browser inside the scanner.
Chromium is started with its sandbox. Where the host refuses that (a container
without user namespaces: deploy/seccomp-chromium.json allows them), what
happens is ``RS_RENDER_SANDBOX``'s to say: "auto" starts it without and
remembers that it had to (:func:`sandbox_state`, which the system check
reads); "required" does not start it, and the crawl goes on without rendering
and says why; "off" never tries the sandbox.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import json
import logging
import os
import queue
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from app import workdirs
from app.config import get_settings
from app.scanning import auth, exchanges, flows
from app.scanning.proxy_thread import ProxyThread
from app.scanning.transport import (
    EgressDenied,
    NonDestructiveViolation,
    RequestBudgetExhausted,
    ScanHalted,
    ScopedHttpClient,
    url_port,
)

log = logging.getLogger("riftscope.render")

# A view kept in the fragment, as the browser is handed one to open.
_HASH_ROUTE = re.compile(r"#[!/][A-Za-z0-9_\-./]{0,120}")

_SCRIPT = os.path.join(os.path.dirname(__file__), "render_page.cjs")

# The most one rendered page may send (the plan's estimate counts this), and
# how many of its fragment routes (#/users) are opened.
MAX_REQUESTS_PER_PAGE = 60
MAX_HASH_ROUTES = 40
# A view kept in the fragment is a page of its own to the application: each
# asks its API for what it shows. Sixty requests for the document were spent
# after nine views of forty, and the rest — the registration, the search —
# were never opened. A view may ask for this much beyond what the document
# has left, out of this much for all the views of one run.
MAX_REQUESTS_PER_ROUTE = 15
MAX_ROUTE_REQUESTS = 450
# How many things a page keeps folded shut (a menu, a tab, a section) the
# browser opens on it, to see what they hold.
MAX_OPENS = 8
# How often one rendered page — its document and the views kept in its
# fragment together — is scrolled to its end for what it draws only then (a
# list that loads on), and how many frames of the target's own are read
# where they stand. What a page asks for while it is scrolled counts against
# its allowance of requests like everything else it asks for.
MAX_SCROLLS = 6
MAX_FRAMES = 5
# Times, in seconds: for the document to load, for its requests to die down,
# for a route's, and — the outer bound — for one page start to finish.
PAGE_TIMEOUT = 20.0
SETTLE = 2.5
ROUTE_SETTLE = 1.5
# A recorded flow, walked: what its pages may ask for in all, and how long
# the whole walk may take.
MAX_FLOW_REQUESTS = 200
WALK_DEADLINE = 300.0
# A view whose reads are still out when its settling time is up — each
# request waits its turn at the scan's rate — is given this much longer.
ROUTE_BUSY = 3.0
PAGE_DEADLINE = (
    PAGE_TIMEOUT
    + SETTLE
    + (MAX_HASH_ROUTES + MAX_OPENS) * (ROUTE_SETTLE + 0.5)
    + MAX_HASH_ROUTES * ROUTE_BUSY
    + MAX_SCROLLS * (ROUTE_SETTLE + ROUTE_BUSY + 0.5)
    + 15.0
)
START_TIMEOUT = 40.0
# A load that only asks whether a script ran (:meth:`Renderer.confirm`): the
# document and its own scripts, this many requests at most, and this long for
# an event handler to fire after the load.
MAX_CONFIRM_REQUESTS = 5
CONFIRM_WAIT = 0.4
# …and a load that asks it of a view kept in the fragment: the application
# draws the view from what its API answers, so its reads go out too.
MAX_VIEW_CONFIRM_REQUESTS = 25
# …and is given this long for those reads to come back: each waits its turn
# at the scan's rate, and a view asked about before it is drawn shows nothing.
VIEW_SETTLE = 12.0
# How long a submitted form's script is given to make its request
# (:meth:`Renderer.capture`).
CAPTURE_WAIT = 2.0
# Asking a page what its script says about a value (:meth:`Renderer.probe`):
# how many values one load is asked about, how long the page is given each
# time to send its form, and how long all of it may take.
MAX_PROBE_CASES = 16
PROBE_WAIT = 0.4
PROBE_BUDGET = 14.0


class _DeadEnd:
    """The proxy Chromium is given: it accepts a connection, counts it and
    closes it. Nothing the browser sends by itself goes anywhere."""

    def __init__(self) -> None:
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._socket.bind(("127.0.0.1", 0))
        self._socket.listen(64)
        self.port = self._socket.getsockname()[1]
        self.attempts = 0
        self._thread = threading.Thread(target=self._serve, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def __enter__(self) -> _DeadEnd:
        self._thread.start()
        return self

    def _serve(self) -> None:
        while True:
            try:
                conn, _peer = self._socket.accept()
            except OSError:
                return  # closed
            self.attempts += 1
            with contextlib.suppress(OSError):
                conn.close()

    def __exit__(self, *exc: object) -> None:
        with contextlib.suppress(OSError):
            self._socket.close()


class RenderUnavailable(Exception):
    """The browser could not be started. Says why, for the crawl's account.
    ``sandbox``: it was started with its sandbox, and that is what the host
    refused."""

    def __init__(self, why: str, *, sandbox: bool = False) -> None:
        super().__init__(why)
        self.sandbox = sandbox


# What starting Chromium on this host has shown of its sandbox: None until a
# browser has started, then whether the last one started with it. A host that
# refuses the sandbox is asked once, not at every start; a container that is
# given the profile that allows it is a new process, and is asked again.
_sandbox_seen: bool | None = None


def sandbox_mode() -> str:
    """ "auto", "required" or "off": RS_RENDER_SANDBOX, and "off" where the
    older RS_RENDER_NO_SANDBOX is true."""
    settings = get_settings()
    return "off" if settings.render_no_sandbox else settings.render_sandbox


def sandbox_state() -> bool | None:
    """Whether the scan's browser last started with its sandbox on this host
    (None: none has started in this process)."""
    return _sandbox_seen


def available() -> bool:
    """Whether a rendering crawl can be asked for on this host: Node and the
    script are there. (Whether Chromium starts is known when it is tried.)"""
    return shutil.which("node") is not None and os.path.exists(_SCRIPT)


@dataclass
class Rendered:
    """What one rendered page showed."""

    url: str
    final_url: str = ""
    status: int | None = None
    links: list[str] = field(default_factory=list)
    # (method, action, field names) of each form.
    forms: list[tuple[str, str, list[str]]] = field(default_factory=list)
    # (method, url, resource type) of each request the page made and was
    # allowed: its scripts' calls to the application's own API among them.
    requests: list[tuple[str, str, str]] = field(default_factory=list)
    # (method, url) of each request that would have changed something: the
    # page's script tried it, and it was not sent.
    writes: list[tuple[str, str]] = field(default_factory=list)
    # (method, url, content type, body) of those of them that would have sent
    # a JSON document or a form: what a script sends, as it sends it. For the
    # run's memory only (app/scanning/places.py): nothing of a body is stored.
    write_bodies: list[tuple[str, str, str, str]] = field(default_factory=list)
    # Each control the rendered page shows (render_page.cjs, ``collect``),
    # as the browser read it: what app/scanning/inputs.py makes the input
    # inventory of. Untrusted: the page wrote every word of it.
    controls: list[dict[str, Any]] = field(default_factory=list)
    # The views kept in the fragment that were opened, each with the names
    # of the parameters its reads of the application's API carried, and
    # which of those went to a function named as the view is:
    # ("#/search", ("fields", "q"), ("q",)).
    views: list[tuple[str, tuple[str, ...], tuple[str, ...]]] = field(default_factory=list)
    error: str = ""


@dataclass
class RenderStats:
    pages: int = 0
    failed: int = 0
    requests: int = 0
    refused: int = 0  # asked for, and not allowed by the scan's client
    writes: int = 0  # POST, PUT, …: never sent
    off_origin: int = 0
    off_origin_scripts: int = 0
    over_cap: int = 0
    routes: int = 0
    # Menus, tabs and folded sections the browser opened on the pages.
    opened: int = 0
    # Times a page was scrolled to its end and showed more for it, and
    # frames of the target's own that were read where they stand.
    scrolled: int = 0
    frames: int = 0
    # What Chromium tried to fetch by itself, past the interception: none of
    # it was sent.
    unasked: int = 0
    # Loads made to see whether a reflected script runs (not pages of the crawl).
    confirm_loads: int = 0
    # Loads made to read a form its script sends, or to have it submitted.
    capture_loads: int = 0
    probe_loads: int = 0  # pages loaded to ask what their script says of a value
    login_loads: int = 0  # logins signed in to
    error: str = ""  # why rendering stopped ("" = it did not)

    def note(self) -> str:
        """One sentence for the crawl's stage."""
        if self.error and not self.pages:
            return f"pages were not rendered — {self.error}"
        parts = [f"{self.pages} page(s) rendered in a browser ({self.requests} request(s))"]
        held = []
        if self.writes:
            held.append(f"{self.writes} that would change something (POST, PUT, …)")
        if self.off_origin:
            scripts = (
                f", {self.off_origin_scripts} of them scripts a page may need to come up"
                if self.off_origin_scripts
                else ""
            )
            held.append(f"{self.off_origin} to other hosts{scripts}")
        if self.refused:
            held.append(f"{self.refused} the scan's own rules refuse")
        if self.over_cap:
            held.append(f"{self.over_cap} past a page's allowance of {MAX_REQUESTS_PER_PAGE}")
        if self.unasked:
            held.append(f"{self.unasked} the browser tried by itself (a favicon, a socket)")
        if held:
            parts.append("requests the pages wanted and were not sent: " + ", ".join(held))
        if self.scrolled:
            parts.append(f"{self.scrolled} time(s) a page showed more when scrolled to its end")
        if self.frames:
            parts.append(f"{self.frames} frame(s) of the target's own read where they stand")
        if self.failed:
            parts.append(f"{self.failed} page(s) did not render")
        if self.error:
            parts.append(f"rendering stopped — {self.error}")
        return "; ".join(parts)


def _start_failure(why: str, *, no_sandbox: bool) -> str:
    """What is said when Chromium does not start. Where its sandbox is the
    cause — the usual one, in a container — the fix comes first and short:
    callers quote the start of this, and Playwright's own account of it runs
    to several hundred characters of advice for another setting. That account
    goes to the log."""
    if _sandbox_refused(why, no_sandbox=no_sandbox):
        log.warning("Chromium did not start with its sandbox: %s", why[:900])
        return (
            "Chromium did not start: its sandbox is not allowed in this container — "
            "run the container with deploy/seccomp-chromium.json, or set "
            'RS_RENDER_SANDBOX=auto (deploy/README.md, "The sandbox")'
        )
    return f"Chromium did not start: {why[:400]}"


def _sandbox_refused(why: str, *, no_sandbox: bool) -> bool:
    """Whether a start that failed, failed for the sandbox it was started with."""
    return "sandbox" in why.lower() and not no_sandbox


_PROBE_SCRIPT = os.path.join(os.path.dirname(__file__), "render_probe.cjs")
PROBE_TIMEOUT = 40.0


def _probe_once(node: str, *, no_sandbox: bool) -> tuple[bool, str, str]:
    """(started, why not, Chromium's version) of one start and stop."""
    with tempfile.TemporaryDirectory(prefix=workdirs.prefix("render")) as work:
        home, tmp = os.path.join(work, "home"), os.path.join(work, "tmp")
        os.mkdir(home, 0o700)
        os.mkdir(tmp, 0o700)
        config = {
            "noSandbox": no_sandbox,
            "chromiumPath": os.environ.get("RS_CHROMIUM_PATH", ""),
        }
        try:
            done = subprocess.run(  # noqa: S603  (fixed argv, no shell)
                [node, _PROBE_SCRIPT, json.dumps(config)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=_environment(home, tmp),
                cwd=work,
                timeout=PROBE_TIMEOUT,
                start_new_session=True,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return False, f"it gave no sign of life in {PROBE_TIMEOUT:.0f} s", ""
        except OSError as e:
            return False, f"it could not be run ({type(e).__name__})", ""
    said: dict = {}
    for line in reversed(done.stdout.splitlines()):
        if line.strip().startswith("{"):
            with contextlib.suppress(ValueError):
                said = json.loads(line)
                break
    if said.get("ready"):
        return True, "", str(said.get("version") or "")[:40]
    tail = " | ".join(x.strip()[:300] for x in done.stderr.splitlines()[-3:] if x.strip())
    return False, str(said.get("fatal") or tail or "it gave no sign of life"), ""


def probe() -> dict[str, Any]:
    """Start Chromium as a scan would, and stop it: what the system check
    says of the scan's browser on this host. ``started``; ``sandboxed`` (None
    where it did not start); ``mode`` (RS_RENDER_SANDBOX); ``why`` it did not
    start; Chromium's ``version``. Under "auto" a host that refuses the
    sandbox is tried once more without, as a scan's browser is."""
    global _sandbox_seen
    mode = sandbox_mode()
    node = shutil.which("node")
    if node is None or not os.path.exists(_PROBE_SCRIPT):
        return {
            "started": False,
            "sandboxed": None,
            "mode": mode,
            "why": "Node or the rendering script is not installed on this host",
            "version": "",
        }
    without = mode == "off"
    started, why, version = _probe_once(node, no_sandbox=without)
    if not started and mode == "auto" and _sandbox_refused(why, no_sandbox=without):
        without = True
        started, why, version = _probe_once(node, no_sandbox=True)
    if started:
        _sandbox_seen = not without
    return {
        "started": started,
        "sandboxed": (not without) if started else None,
        "mode": mode,
        "why": "" if started else _start_failure(why, no_sandbox=without),
        "version": version,
    }


def _environment(home: str, tmp: str) -> dict[str, str]:
    """What the browser is started with: nothing of this process's own
    environment but what Node needs to find Playwright and Chromium. The pages
    it opens are the target's; the database address and the secret key are not
    for a process that runs them."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": home,
        "XDG_CONFIG_HOME": os.path.join(home, ".config"),
        "XDG_CACHE_HOME": os.path.join(home, ".cache"),
        "LANG": "C.UTF-8",
        "TMPDIR": tmp,
    }
    for name in ("NODE_PATH", "PLAYWRIGHT_BROWSERS_PATH"):
        if os.environ.get(name):
            env[name] = os.environ[name]
    return env


def _picture(encoded: object) -> tuple[bytes, str] | None:
    """A screenshot the browser handed back (base64 JPEG), or None where it
    handed none, or one that is not a JPEG of a size that is kept."""
    if not isinstance(encoded, str) or not encoded:
        return None
    try:
        data = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        return None
    if not data.startswith(b"\xff\xd8") or len(data) > exchanges.MAX_SCREENSHOT:
        return None
    return data, "image/jpeg"


def _cookies_of(headers: dict[str, str]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for name, value in headers.items():
        if name.lower() != "cookie":
            continue
        for part in value.split(";"):
            key, sep, val = part.strip().partition("=")
            if sep and key:
                out.append({"name": key, "value": val})
    return out


class Renderer:
    """One browser for one crawl. :meth:`start` it, :meth:`render` pages,
    :meth:`close` it — however the crawl ends."""

    def __init__(
        self,
        client: ScopedHttpClient,
        base_url: str,
        *,
        user_agent: str,
        verify_tls: bool = True,
        halt_check: Callable[[], bool] | None = None,
        request_timeout: float = 10.0,
        sign_in_hosts: frozenset[str] = frozenset(),
        screenshots: bool = False,
        certificate: Any = None,
    ) -> None:
        self.client = client
        self.base_url = base_url
        # The client certificate the browser's requests to the target's own
        # origin present (mutual TLS): the one named — the account's that is
        # signing in — else the scan's own. It reaches the browser's process
        # on its standard input, not in the configuration file: the key is
        # kept off the disk.
        own = getattr(client, "own_certificate", None)
        self.certificate = certificate if certificate is not None else (own() if own else None)
        # Who is asked for a code a person types while a login is under way
        # (:meth:`sign_in`), and why none came where none did.
        self._ask_code: Callable[[bool], str] | None = None
        self._code_refused: Exception | None = None
        # Whether the browser hands back a picture of the page with what it
        # witnessed (a page refusing a value, a script that ran): only for a
        # project that keeps screenshots. ``shots`` are those of the last
        # :meth:`probe`, by (field, value); ``last_shot`` the last
        # :meth:`confirm`'s.
        self.screenshots = screenshots
        self.shots: dict[tuple[str, str], tuple[bytes, str]] = {}
        self.last_shot: tuple[bytes, str] | None = None
        # For a browser that signs in (:meth:`sign_in`): the hosts beside
        # the target's own its login may reach while it does.
        self.sign_in_hosts = frozenset(h.lower() for h in sign_in_hosts)
        parts = urlsplit(base_url)
        self._origin = (parts.scheme.lower(), (parts.hostname or "").lower(), url_port(base_url))
        self.user_agent = user_agent
        self.verify_tls = verify_tls
        self.halt_check = halt_check
        self.request_timeout = request_timeout
        self.stats = RenderStats()
        self.proxied = 0
        self._proc: subprocess.Popen | None = None
        self._messages: queue.Queue[dict | None] = queue.Queue()
        self._stderr: deque[str] = deque(maxlen=40)
        self._cleanup = contextlib.ExitStack()
        # Requests admitted and not yet reported back: id -> (url as logged, method, started).
        self._open: dict[int, tuple[str, str, float]] = {}
        self._dead = False
        # Whether it started with Chromium's sandbox (set by :meth:`start`).
        self.sandboxed = True
        # Whether a login is under way: only then is a request of the
        # browser's vetted as a login's (any method, the sign-in hosts).
        self._signing_in = False
        # What the sign-in under way has asked: a trace of where and with
        # which parameter names (app/scanning/signin_flow.py), and the
        # authorization requests it made of the target's own host.
        self._login_trace: list[dict[str, Any]] = []
        self._login_authorizations: list[str] = []
        # …and whether a recorded flow is being walked: only then is a
        # request of the browser's vetted as a flow's (a method that changes
        # something, for a scan that holds the destructive authorization).
        self._walking = False
        # …and whether a page is being drawn for a value a mutation stored
        # (:meth:`shown`): only then, and only at this path, is a POST of a
        # page's own script asked of the scan at all.
        self._queries_at = ""
        self._proxy: Any = None
        self._dead_end: _DeadEnd | None = None
        # The sign-in whose storage the browser was last handed.
        self._storage_sent = 0
        # What the views of this run may still ask for beyond their
        # documents' allowance (MAX_ROUTE_REQUESTS).
        self._for_views = MAX_ROUTE_REQUESTS

    # ── the process ──────────────────────────────────────────────────────────

    def start(self) -> None:
        """Start the browser: with its sandbox, unless the setting says "off"
        or this host has already refused it and the setting is "auto" — and,
        under "auto", once more without it where the host refuses now."""
        global _sandbox_seen
        mode = sandbox_mode()
        without = mode == "off" or (mode == "auto" and _sandbox_seen is False)
        try:
            self._start(no_sandbox=without)
        except RenderUnavailable as e:
            if without or mode != "auto" or not e.sandbox:
                raise
            log.warning(
                "Chromium's sandbox is not allowed on this host: the scan's browser "
                "runs without it (RS_RENDER_SANDBOX=auto). "
                "deploy/seccomp-chromium.json is the Docker profile that allows it."
            )
            without = True
            # close() left this object stopped; it is started afresh.
            self._dead = False
            self._messages = queue.Queue()
            self._stderr = deque(maxlen=40)
            self._start(no_sandbox=True)
        self.sandboxed = not without
        _sandbox_seen = self.sandboxed

    def _start(self, *, no_sandbox: bool) -> None:
        node = shutil.which("node")
        if node is None or not os.path.exists(_SCRIPT):
            raise RenderUnavailable("Node or the rendering script is not installed on this host")
        try:
            work = self._cleanup.enter_context(
                tempfile.TemporaryDirectory(prefix=workdirs.prefix("render"))
            )
            home, tmp = os.path.join(work, "home"), os.path.join(work, "tmp")
            os.mkdir(home, 0o700)
            os.mkdir(tmp, 0o700)
            proxy = self._cleanup.enter_context(
                ProxyThread(
                    self.client.login_context(self.sign_in_hosts),
                    halt_check=self.halt_check,
                    excluded_paths=self.client.excluded_paths,
                )
            )
            self._proxy = proxy
            self._dead_end = self._cleanup.enter_context(_DeadEnd())
            _url, headers = self.client._decorate(self.base_url, None)
            config = {
                "origin": self.base_url,
                # Whether a client certificate follows on standard input.
                "expectCertificate": self.certificate is not None,
                "proxy": proxy.proxy_url,
                "deadProxy": self._dead_end.url,
                "userAgent": self.user_agent,
                "ignoreHTTPSErrors": not self.verify_tls,
                "cookies": _cookies_of(headers),
                # …and what its sign-in left in the page's storage, which a
                # page of the target's origin is given before its scripts run.
                "storage": self._storage_now(),
                "maxStorageEntries": auth.MAX_STORAGE_ENTRIES,
                "maxStorageValue": auth.MAX_STORAGE_VALUE,
                "maxStorageTotal": auth.MAX_STORAGE_TOTAL,
                # A recorded flow, walked (:meth:`walk`): what its pages may
                # ask for in all, and what is read of one request and answer.
                "maxFlowRequests": MAX_FLOW_REQUESTS,
                "maxFlowBody": flows.MAX_BODY,
                "maxFlowAnswer": flows.MAX_ANSWER,
                "noSandbox": no_sandbox,
                "chromiumPath": os.environ.get("RS_CHROMIUM_PATH", ""),
                "pageTimeoutMs": int(PAGE_TIMEOUT * 1000),
                "requestTimeoutMs": int(max(1.0, self.request_timeout) * 1000),
                "settleMs": int(SETTLE * 1000),
                "routeSettleMs": int(ROUTE_SETTLE * 1000),
                "routeBusyMs": int(ROUTE_BUSY * 1000),
                "maxRequestsPerPage": MAX_REQUESTS_PER_PAGE,
                "maxConfirmRequests": MAX_CONFIRM_REQUESTS,
                "maxViewConfirmRequests": MAX_VIEW_CONFIRM_REQUESTS,
                "viewSettleMs": int(VIEW_SETTLE * 1000),
                "maxRequestsPerRoute": MAX_REQUESTS_PER_ROUTE,
                "captureWaitMs": int(CAPTURE_WAIT * 1000),
                "probeWaitMs": int(PROBE_WAIT * 1000),
                "probeBudgetMs": int(PROBE_BUDGET * 1000),
                "maxProbeCases": MAX_PROBE_CASES,
                "confirmWaitMs": int(CONFIRM_WAIT * 1000),
                "maxHashRoutes": MAX_HASH_ROUTES,
                "maxOpens": MAX_OPENS,
                "maxScrolls": MAX_SCROLLS,
                "maxFrames": MAX_FRAMES,
                "screenshots": bool(self.screenshots),
                "maxScreenshotBytes": exchanges.MAX_SCREENSHOT,
                # What a picture must not show: the run's secrets, blanked in
                # the page before it is taken (best effort: a picture cannot
                # be masked afterwards).
                "mask": self.client.secret_strings() if self.screenshots else [],
            }
            # The session's cookies are in it: this user's alone.
            config_path = os.path.join(work, "config.json")
            fd = os.open(config_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(config, fh)
            self._proc = subprocess.Popen(  # noqa: S603  (fixed argv, no shell)
                [node, _SCRIPT, config_path],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=_environment(home, tmp),
                cwd=work,
                start_new_session=True,
            )
            if self.certificate is not None:
                self._send(
                    {
                        "certificate": {
                            "certificate": self.certificate.certificate,
                            "key": self.certificate.key,
                            "passphrase": self.certificate.passphrase,
                        }
                    }
                )
        except RenderUnavailable:
            self.close()
            raise
        except Exception as e:
            self.close()
            raise RenderUnavailable(f"the browser could not be started ({e})") from e
        # Each reader is handed what it fills: a browser started again must
        # not be told of the end of the one before it.
        threading.Thread(
            target=self._read_stdout, args=(self._proc, self._messages), daemon=True
        ).start()
        threading.Thread(
            target=self._read_stderr, args=(self._proc, self._stderr), daemon=True
        ).start()
        first = self._next(START_TIMEOUT)
        if first is None or not first.get("ready"):
            why = (first or {}).get("fatal") or self._last_error() or "it gave no sign of life"
            self.close()
            raise RenderUnavailable(
                _start_failure(why, no_sandbox=no_sandbox),
                sandbox=_sandbox_refused(why, no_sandbox=no_sandbox),
            )

    @staticmethod
    def _read_stdout(proc: subprocess.Popen, messages: queue.Queue[dict | None]) -> None:
        if proc.stdout is None:
            return
        try:
            for line in proc.stdout:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    message = json.loads(line)
                except ValueError:
                    continue
                if isinstance(message, dict):
                    messages.put(message)
        except (OSError, ValueError):
            pass
        finally:
            messages.put(None)  # the process has gone quiet for good

    @staticmethod
    def _read_stderr(proc: subprocess.Popen, said: deque[str]) -> None:
        if proc.stderr is None:
            return
        with contextlib.suppress(OSError, ValueError):
            for line in proc.stderr:
                if line.strip():
                    said.append(line.strip()[:300])

    def _last_error(self) -> str:
        return " | ".join(list(self._stderr)[-3:])

    def _next(self, timeout: float) -> dict | None:
        try:
            return self._messages.get(timeout=max(0.05, timeout))
        except queue.Empty:
            return None

    def _send(self, message: dict) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None:
            return
        with contextlib.suppress(OSError, ValueError):
            proc.stdin.write(json.dumps(message) + "\n")
            proc.stdin.flush()

    def close(self) -> None:
        """Stop the browser and everything it started; write down the requests
        it was allowed and never reported on."""
        proc, self._proc = self._proc, None
        self._dead = True
        if proc is not None:
            with contextlib.suppress(OSError, ValueError):
                if proc.stdin is not None:
                    proc.stdin.write('{"cmd":"quit"}\n')
                    proc.stdin.flush()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                for sig in (signal.SIGTERM, signal.SIGKILL):
                    with contextlib.suppress(ProcessLookupError, PermissionError):
                        os.killpg(proc.pid, sig)
                    try:
                        proc.wait(timeout=3)
                        break
                    except subprocess.TimeoutExpired:
                        continue
            # A browser that outlived Node is in the same process group.
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(proc.pid, signal.SIGKILL)
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                with contextlib.suppress(Exception):
                    if stream is not None:
                        stream.close()
        for logged, method, _started in self._open.values():
            self.client.settle(logged, method, None, error="the browser was stopped")
        self._open.clear()
        self.refresh()
        self._cleanup.close()

    def _storage_now(self) -> dict[str, list[list[str]]]:
        """The storage of the scan's own session, as the browser is handed
        it — and noted as handed, so that a later sign-in is told apart."""
        session = getattr(self.client, "auth", None)
        self._storage_sent = int(getattr(session, "storage_version", 0) or 0)
        held = getattr(session, "storage", None)
        return held() if callable(held) else {"local": [], "session": []}

    def _renew_storage(self) -> None:
        """After the scan signed in again, the pages opened from now on are
        given what that sign-in left — not what the one before it did."""
        session = getattr(self.client, "auth", None)
        if int(getattr(session, "storage_version", 0) or 0) == self._storage_sent:
            return
        self._ask_browser({"cmd": "storage", "storage": self._storage_now()})

    def refresh(self) -> None:
        """Bring the counts that others keep (the dead end's, the scope
        proxy's) up to date, for an account given while the browser is up."""
        if self._dead_end is not None:
            self.stats.unasked = self._dead_end.attempts
        if self._proxy is not None:
            # Connections the scope proxy opened for the admitted requests.
            self.proxied = int(getattr(self._proxy, "allowed", 0) or 0)

    # ── one page ─────────────────────────────────────────────────────────────

    def _same_origin(self, url: str) -> bool:
        try:
            parts = urlsplit(url)
            return (
                parts.scheme.lower(),
                (parts.hostname or "").lower(),
                url_port(url),
            ) == self._origin
        except ValueError:
            return False

    def _answer(self, message: dict) -> None:
        """Decide one request the page wants to make — or, for a login that
        has come to a code a person types, ask for that code."""
        ident = message.get("ask")
        if message.get("need") == "code":
            # Only a login asks, and only one whose settings say a person
            # types its code. Whoever is asked waits (and gives way to a halt
            # and to the run's time limit, which end the login as they end
            # anything). No code: the browser is told so, and the login fails
            # for the reason kept here.
            code = ""
            if self._signing_in and self._ask_code is not None:
                try:
                    # ("again": the page shows the field again after a code.)
                    code = self._ask_code(message.get("again") is True)
                except auth.AuthError as e:
                    self._code_refused = e
                except BaseException:
                    self._send({"answer": ident, "code": ""})
                    raise
            self._send({"answer": ident, "code": code})
            return
        url, method = str(message.get("url") or ""), str(message.get("method") or "GET")
        signing_in = message.get("login") is True and self._signing_in
        if not signing_in and not self._same_origin(url):
            self.stats.off_origin += 1
            self._send({"answer": ident, "allow": False})
            return
        try:
            if signing_in:
                send_url, headers, logged = self.client.admit_login(method, url, self.sign_in_hosts)
            elif message.get("flow") is True and self._walking:
                send_url, headers, logged = self.client.admit_flow(method, url)
            elif message.get("query") is True and self._queries_at:
                send_url, headers, logged = self.client.admit_query(
                    method, url, str(message.get("body") or ""), self._queries_at
                )
            else:
                send_url, headers, logged = self.client.admit(method, url)
        except (EgressDenied, NonDestructiveViolation):
            self.stats.refused += 1
            self._send({"answer": ident, "allow": False})
            return
        except (ScanHalted, RequestBudgetExhausted):
            self._send({"answer": ident, "allow": False})
            raise
        if isinstance(ident, int):
            self._open[ident] = (logged, method, time.monotonic())
        if signing_in:
            self._trace_login(method, url, message)
        self.stats.requests += 1
        self._send({"answer": ident, "allow": True, "url": send_url, "headers": headers})

    def _trace_login(self, method: str, url: str, message: dict) -> None:
        """Keep one admitted request of a sign-in for its trace: where it
        went and the names of its parameters (app/scanning/signin_flow.py).
        Admitted means the target's own host or a sign-in host its login
        names — nothing else is ever in a trace. An authorization request of
        the target's own host is also kept whole, in memory, for the one
        test that asks it again."""
        from app.scanning import signin_flow

        entry = signin_flow.traced(
            method, url, str(message.get("type") or ""), message.get("nav") is True
        )
        if entry is None or len(self._login_trace) >= signin_flow.MAX_TRACE:
            return
        self._login_trace.append(entry)
        if (
            signin_flow.is_authorization(entry)
            and self._same_origin(url)
            and len(self._login_authorizations) < signin_flow.MAX_KEPT_REQUESTS
        ):
            self._login_authorizations.append(url)

    def _done(self, message: dict) -> None:
        opened = self._open.pop(message.get("done"), None)  # type: ignore[arg-type]
        if opened is None:
            return
        logged, method, started = opened
        status = message.get("status")
        self.client.settle(
            logged,
            method,
            status if isinstance(status, int) else None,
            int((time.monotonic() - started) * 1000),
            error=str(message.get("error") or "no answer"),
        )

    @property
    def alive(self) -> bool:
        return not self._dead and self._proc is not None

    def render(self, url: str, routes: tuple[str, ...] = ()) -> Rendered | None:
        """Open ``url`` in the browser and say what the rendered page shows.
        None once the browser has failed (:attr:`stats` says why). Raises what
        the scan's client raises when the run is halted or its budget spent.

        ``routes``: views of the page kept in the fragment (``#/search``)
        that its scripts name and no link on it shows
        (app/scanning/script_routes.py); they are opened after those the
        page links, within the same bound."""
        asked: dict[str, Any] = {
            "cmd": "render",
            "url": url,
            "routeAllowance": max(0, self._for_views),
        }
        if routes:
            asked["routes"] = [r for r in routes if _HASH_ROUTE.fullmatch(r)][:MAX_HASH_ROUTES]
        result = self._ask_browser(asked)
        if isinstance(result, dict):
            used = result.get("route_requests")
            if isinstance(used, int) and not isinstance(used, bool) and used > 0:
                self._for_views -= min(used, self._for_views)
        return self._rendered(url, result) if result is not None else None

    def confirm(self, url: str, token: int, *, view: bool = False) -> bool | None:
        """Load ``url`` and say whether the script the scan placed in it ran
        (it sets ``window.__rsx`` to ``token``, and does nothing else). None
        when the browser could not load it. Only the document and its own
        scripts are fetched, each asked of the scan's client like any other
        request of a page — and, for a ``view`` kept in the fragment, what
        its scripts read from the application's own API to draw it
        (MAX_VIEW_CONFIRM_REQUESTS; a write is refused as always)."""
        asked = {"cmd": "confirm", "url": url, "token": token}
        if view:
            asked["view"] = True
        result = self._ask_browser(asked)
        self.last_shot = None
        if not isinstance(result, dict) or result.get("error"):
            return None
        self.stats.confirm_loads += 1
        self.last_shot = _picture(result.get("shot"))
        return bool(result.get("ran"))

    def framed(self, url: str) -> dict[str, Any] | None:
        """Load ``url`` inside a frame of a page of another origin and say
        whether the browser drew it there: ``drew``, the address the frame
        ended on without its query (``at``), how many form controls the
        framed document holds (``controls``) and the origin of the page
        around it (``parent``: "null", no site's). None when the browser
        could not be asked.

        The page around the frame is written into an empty tab by the
        browser's driver: nothing is fetched for it and nothing is sent
        anywhere for it. Only the frame's document is fetched, through the
        scan's client like any other request of a page
        (app/scanning/framing.py)."""
        result = self._ask_browser({"cmd": "framed", "url": url})
        if not isinstance(result, dict) or result.get("error"):
            return None
        self.stats.confirm_loads += 1
        return {
            "drew": result.get("drew") is True,
            "at": str(result.get("at") or "")[:300],
            "controls": int(result.get("controls") or 0),
            "parent": str(result.get("parent") or "")[:80],
        }

    def holds(self, url: str, names: list[str]) -> list[str] | None:
        """Load ``url`` and say which of ``names`` the prototype of every
        object holds once the page's scripts have run: the scan put each in
        the address as ``__proto__[name]=1`` (app/scanning/
        prototype_pollution.py). None when the browser could not load the
        page. Loaded as :meth:`confirm` loads a page: only the document and
        its own scripts are fetched, each asked of the scan's client. The
        property is set in the scan's own browser, in a tab that is closed
        when it has been read."""
        wanted = [str(n) for n in names if re.fullmatch(r"rs[a-z][0-9a-f]{8}", str(n))][:8]
        if not wanted:
            return []
        result = self._ask_browser({"cmd": "confirm", "url": url, "token": 0, "holds": wanted})
        self.last_shot = None
        if not isinstance(result, dict) or result.get("error"):
            return None
        self.stats.confirm_loads += 1
        held = result.get("held")
        return [name for name in wanted if isinstance(held, list) and name in held]

    def shown(self, url: str, markers: list[str], endpoint_path: str) -> dict[str, str] | None:
        """Draw ``url`` as a visitor's browser does and say which of
        ``markers`` — marked values the scan stored through a mutation
        (app/scanning/graphql_mutations.py) — stand in the document as
        markup: by marker, the tag its element stands in. Empty where none
        does, or the page could not be loaded; None once the browser has
        failed.

        While it is drawn, and at no other time, a POST the page's own
        script sends ``endpoint_path`` is asked of the scan's client, which
        admits it only where it is a GraphQL document of queries
        (:meth:`ScopedHttpClient.admit_query`): a page over a GraphQL API
        gets what it shows by one. Every other write of the page is stopped
        as always."""
        self._queries_at = endpoint_path
        try:
            result = self._ask_browser(
                {
                    "cmd": "shown",
                    "url": url,
                    "markers": [str(m) for m in markers][:20],
                    "endpoint": endpoint_path,
                }
            )
        finally:
            self._queries_at = ""
        if result is None:
            return None
        if not isinstance(result, dict):
            return {}
        self.stats.pages += 1
        self.stats.failed += bool(result.get("error"))
        self.stats.writes += int(result.get("writes_total") or 0)
        self.stats.over_cap += int(result.get("over_cap") or 0)
        found = result.get("found")
        wanted = set(markers)
        return {
            str(marker): str(tag)[:40]
            for marker, tag in (found.items() if isinstance(found, dict) else ())
            if marker in wanted
        }

    def capture(
        self,
        url: str,
        fields: list[str],
        values: dict[str, str] | None = None,
        *,
        submit: bool = False,
        file: dict[str, str] | None = None,
        files: dict[str, dict[str, str]] | None = None,
    ) -> dict[str, Any] | None:
        """Load ``url``, find the form that holds ``fields``, type ``values``
        into it and — with ``submit`` — submit it; hand back the form as it
        then stands (``html``, and what each field holds: ``typed``) and the
        request its script made (``request``: method, url, headers, body).

        ``file``: for a form that sends a file — a small file of the scan's
        own (``name``, ``mime``, ``text``) is chosen in the form's file field
        before it is submitted, as a visitor chooses one; ``file_field`` then
        says what that field is called. The file goes nowhere from the
        browser: the request that would carry it is stopped like any other.

        A field is named by its name — or, where it has none, by the handle
        the browser gave it when the page was rendered (``#id``,
        ``@label:…``, ``@placeholder:…``, ``@nth:3``: render_page.cjs,
        ``HANDLES``). The form written out carries such a field under its
        handle, so that what reads it reads a form whose fields all have
        names. A box of controls with a button that is in no form at all is
        read, and submitted, as one.

        ``files``: for a field that takes a file, a small file to hand it
        (``{"name", "type", "content"}``, text of at most 4,096 bytes) — so
        that the request an upload's script makes can be read
        (app/scanning/script_forms.py, ``read_upload``). It goes nowhere.

        That request is not sent. The browser sends nothing that is not a
        GET, and this is no exception: it is stopped where every other is,
        and what comes back here is a description of it for the scan to send
        itself, through its own client, if its plan and its authorization
        allow (app/scanning/script_forms.py). The page's GETs are asked of
        the scan's client like those of any rendered page.

        None once the browser has failed, or when the page could not be
        loaded or shows no such form."""
        command: dict[str, Any] = {
            "cmd": "capture",
            "url": url,
            "fields": [str(f) for f in fields][:60],
            "values": {str(k): str(v) for k, v in (values or {}).items()},
            "submit": bool(submit),
            "files": {
                str(name): {
                    "name": str(given.get("name") or "")[:80],
                    "type": str(given.get("type") or "")[:80],
                    "content": str(given.get("content") or "")[:4096],
                }
                for name, given in list((files or {}).items())[:4]
                if isinstance(given, dict)
            },
        }
        if file is not None:
            command["file"] = {
                "name": str(file.get("name") or "rs.txt")[:120],
                "mime": str(file.get("mime") or "text/plain")[:120],
                "text": str(file.get("text") or "")[:4000],
            }
        result = self._ask_browser(command)
        if not isinstance(result, dict):
            return None
        self.stats.capture_loads += 1
        self.stats.writes += int(result.get("writes_total") or 0)
        if result.get("error") or not result.get("found") or not result.get("html"):
            return None
        return result

    def sign_in(
        self, spec: Any, code: str = "", *, ask_code: Callable[[bool], str] | None = None
    ) -> dict[str, Any] | None:
        """Sign in to the login ``spec`` describes (an
        :class:`app.scanning.auth.AuthSpec` of the browser kind) as a person
        would, and hand back what the browser was given: ``cookies`` (the
        target's own: name, value), ``authorization`` (the header the
        target's pages then send, if any), ``steps`` (what was done, and
        where — never what was typed), ``refused_hosts`` and ``error``.

        Each request of the login is vetted by the scan's client first
        (:meth:`ScopedHttpClient.admit_login`): the target's own hosts and
        the login's sign-in hosts, nothing else — and it is the one thing
        this browser does for which a POST is sent.

        ``ask_code`` is for a login whose code a person types: when a page
        of the login shows a field for a code, the browser asks, and this
        asks ``ask_code`` — which waits for a person — and has the browser
        type what comes back. It is told (True) when the page shows the
        field again after a code was typed: that one was not taken. Raises
        what ``ask_code`` raised where no code came
        (:class:`app.scanning.auth.AuthError`).

        None once the browser has failed."""
        self._signing_in = True
        self._ask_code, self._code_refused = ask_code, None
        self._login_trace, self._login_authorizations = [], []
        try:
            result = self._ask_browser(
                {
                    "cmd": "login",
                    "url": spec.login_url,
                    "username": spec.username,
                    "password": spec.password,
                    "code": code,
                    "ask_code": ask_code is not None and not code,
                    # By name: which port each is served on is the scan's
                    # client's to hold it to.
                    "hosts": sorted({h.partition(":")[0] for h in self.sign_in_hosts}),
                    "steps": [dict(step) for step in spec.recorded_steps],
                    "check_url": spec.logged_in_url,
                }
            )
        finally:
            self._signing_in = False
            self._ask_code = None
        if self._code_refused is not None:
            refused, self._code_refused = self._code_refused, None
            raise refused
        if not isinstance(result, dict):
            return None
        self.stats.login_loads += 1
        # What the login asked, as the scan's client saw it: written here,
        # where each request was vetted, not by the page or the browser.
        result["trace"] = list(self._login_trace)
        result["authorization_requests"] = list(self._login_authorizations)
        return result

    def walk(self, steps: list[dict[str, str]], spec: Any = None) -> dict[str, Any] | None:
        """Walk a recorded flow once (app/scanning/flow_steps.py), signed
        in, and hand back what its pages asked for on the way: ``seen`` —
        each request with how it was answered —, ``steps`` (what was done,
        and where), ``shows`` (what the last page says) and ``error``.

        Each request is vetted by the scan's client first
        (:meth:`ScopedHttpClient.admit_flow`): the target's own origin, and a
        method that changes something only for a scan that may send one.
        A field the recording fills from the login is filled from ``spec``.

        None once the browser has failed."""
        self._walking = True
        try:
            result = self._ask_browser(
                {
                    "cmd": "walk",
                    "steps": [dict(step) for step in steps],
                    "username": getattr(spec, "username", "") or "",
                    "password": getattr(spec, "password", "") or "",
                    "code": "",
                },
                within=WALK_DEADLINE,
            )
        finally:
            self._walking = False
        return result if isinstance(result, dict) else None

    def probe(
        self,
        url: str,
        fields: list[str],
        values: dict[str, str],
        cases: list[tuple[str, str]],
    ) -> dict[tuple[str, str], str] | None:
        """Ask the page at ``url`` what its own script says about values:
        for each of ``cases`` (a field, a value), whether the page refuses
        that value in that field of the form that holds ``fields`` — the
        form otherwise filled with ``values``, which the page takes.

        The answer holds the cases the page was seen to refuse, each with
        what the page said ("" where it said nothing and only did not send
        the form). A case that is not in it was not refused, or could not be
        typed, or was not got to (:data:`MAX_PROBE_CASES`): absence says
        nothing against the page.

        Nothing is sent. The form is submitted in the browser with every
        request the page then makes stopped — a GET as well — and the
        browser's own sending of the form cancelled: what is read is whether
        the page would have sent it (render_page.cjs, ``probe``).

        None once the browser has failed, or when the page could not be
        loaded or shows no such form."""
        result = self._ask_browser(
            {
                "cmd": "probe",
                "url": url,
                "fields": [str(f) for f in fields][:60],
                "values": {str(k): str(v) for k, v in values.items()},
                "cases": [{"name": n, "value": v} for n, v in cases[:MAX_PROBE_CASES]],
            }
        )
        if not isinstance(result, dict):
            return None
        self.stats.probe_loads += 1
        self.stats.writes += int(result.get("writes_total") or 0)
        if not result.get("found"):
            return None
        refused: dict[tuple[str, str], str] = {}
        self.shots = {}
        for verdict in result.get("verdicts") or []:
            if isinstance(verdict, dict) and verdict.get("refused") is True:
                key = (str(verdict.get("name")), str(verdict.get("value")))
                refused[key] = str(verdict.get("says") or "")[:200]
                if picture := _picture(verdict.get("shot")):
                    self.shots[key] = picture
        return refused

    def _ask_browser(self, command: dict, within: float = 0.0) -> Any:
        """Send one command and answer the browser's questions until its
        result comes. None once the browser has failed. ``within``: how long
        it may take, where not a page's time."""
        if self._dead or self._proc is None:
            return None
        if command.get("cmd") not in ("login", "storage"):
            self._renew_storage()
            if self._dead or self._proc is None:
                return None
        self._send(command)
        allowed = within or PAGE_DEADLINE
        deadline = time.monotonic() + allowed
        try:
            while True:
                message = self._next(deadline - time.monotonic())
                if message is None:
                    gone = self._proc is None or self._proc.poll() is not None
                    self.stats.error = (
                        f"the browser ended unexpectedly ({self._last_error()[:200]})"
                        if gone
                        else f"the browser took longer than {allowed:.0f} s over one request"
                    )
                    self.close()
                    return None
                if "ask" in message:
                    began = time.monotonic()
                    self._answer(message)
                    if message.get("need") == "code":
                        # The wait for a person is not the page's time.
                        deadline += time.monotonic() - began
                elif "done" in message:
                    self._done(message)
                elif "result" in message:
                    return message["result"]
        except (ScanHalted, RequestBudgetExhausted):
            self.close()
            raise

    def _rendered(self, url: str, result: Any) -> Rendered:
        if not isinstance(result, dict):
            result = {}
        out = Rendered(url=url, final_url=str(result.get("final_url") or url))
        status = result.get("status")
        out.status = status if isinstance(status, int) else None
        out.error = str(result.get("error") or "")[:300]
        out.links = [str(u) for u in result.get("links") or [] if isinstance(u, str)][:3000]
        out.links += [str(u) for u in result.get("redirects") or [] if isinstance(u, str)][:50]
        for form in result.get("forms") or []:
            if isinstance(form, dict) and isinstance(form.get("action"), str):
                fields = [str(f) for f in form.get("fields") or [] if isinstance(f, str)][:50]
                out.forms.append((str(form.get("method") or "GET").upper(), form["action"], fields))
        out.controls = [c for c in result.get("controls") or [] if isinstance(c, dict)][:300]
        for view in (result.get("views") or [])[:60]:
            if not isinstance(view, dict) or not isinstance(view.get("route"), str):
                continue
            if not _HASH_ROUTE.fullmatch(view["route"]):
                continue

            def named(key: str, view: dict = view) -> tuple[str, ...]:
                return tuple(
                    n
                    for n in view.get(key) or []
                    if isinstance(n, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_\-.]{0,40}", n)
                )[:6]

            names = named("queries")
            out.views.append((view["route"], names, tuple(n for n in named("own") if n in names)))
        for request in result.get("requests") or []:
            if isinstance(request, dict) and isinstance(request.get("url"), str):
                out.requests.append(
                    (
                        str(request.get("method") or "GET").upper(),
                        request["url"],
                        str(request.get("type") or ""),
                    )
                )
        for request in result.get("writes") or []:
            if isinstance(request, dict) and isinstance(request.get("url"), str):
                method = str(request.get("method") or "POST").upper()
                out.writes.append((method, request["url"]))
                body, ctype = request.get("body"), request.get("ctype")
                if isinstance(body, str) and isinstance(ctype, str) and len(body) <= 20000:
                    out.write_bodies.append((method, request["url"], ctype, body))
        self.stats.pages += 1
        self.stats.failed += bool(out.error)
        self.stats.routes += int(result.get("routes") or 0)
        self.stats.opened += int(result.get("opened") or 0)
        self.stats.scrolled += int(result.get("scrolled") or 0)
        self.stats.frames += int(result.get("frames") or 0)
        self.stats.writes += int(result.get("writes_total") or 0)
        self.stats.off_origin += int(result.get("off_origin") or 0)
        self.stats.off_origin_scripts += int(result.get("off_origin_scripts") or 0)
        self.stats.over_cap += int(result.get("over_cap") or 0)
        return out
