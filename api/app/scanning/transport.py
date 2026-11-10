"""Scoped HTTP transport — the engine's only way to reach the network.

Each request is resolved, checked against the egress policy against the
*resolved* addresses (so a host that points at a private or metadata IP is
refused), rate-limited per host, and then sent. Only non-destructive methods
are permitted. The forward proxy enforces the same policy for external engines;
this client is what the built-in baseline checks use.

When the scan is authenticated (:mod:`app.scanning.auth`) the client carries the
session: it logs in before the first probe, attaches the credentials/cookies to
every request, re-logs-in if the session is dropped mid-scan, and refuses to
request logout links. A login request is authorized (not an attack), so it may
use a state-changing method even on a non-destructive scan — it still passes the
same scope, window and address checks as everything else.
"""

from __future__ import annotations

import ipaddress
import socket
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urlsplit, urlunsplit

from app.scanning.auth import AuthError, AuthSession
from app.scanning.policy import EgressContext, evaluate
from app.scanning.ratelimit import RateLimiter

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
# State-changing methods: refused by default, permitted only inside a scan whose
# EgressContext carries allow_destructive (the two-key destructive authorization).
DESTRUCTIVE_METHODS = frozenset({"POST", "PUT", "DELETE", "PATCH"})
MAX_BODY_BYTES = 64 * 1024
DEFAULT_USER_AGENT = "RiftScope/0.1 (+authorized assessment)"
DEFAULT_TIMEOUT = 8.0


class EgressDenied(Exception):
    def __init__(self, url: str, reasons: list[str]) -> None:
        self.url = url
        self.reasons = reasons
        super().__init__(f"Egress denied for {url}: {'; '.join(reasons)}")


class NonDestructiveViolation(Exception):
    pass


class ScanHalted(Exception):
    """Raised when the kill switch, or a stop of this one scan, ends it mid-flight.
    Carries what had been sent by then, so the halted scan still accounts for it."""

    def __init__(self, message: str, requests_made: int = 0, requests_blocked: int = 0) -> None:
        super().__init__(message)
        self.requests_made = requests_made
        self.requests_blocked = requests_blocked


class RequestBudgetExhausted(Exception):
    """Raised when a scan has sent its configured maximum number of requests.

    A safety cap, not an error: the runner stops probing, keeps what it found
    and reports the run as partial."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        super().__init__(f"Request budget of {limit} reached")


class RequestFailed(Exception):
    def __init__(self, url: str, detail: str) -> None:
        self.url = url
        self.detail = detail
        super().__init__(f"Request to {url} failed: {detail}")


@dataclass
class ScopedResponse:
    url: str
    status: int
    headers: dict[str, str]
    text: str
    elapsed_ms: int
    resolved_ips: list[str]


@dataclass
class RequestRecord:
    url: str
    method: str
    allowed: bool
    status: int | None
    reasons: list[str] = field(default_factory=list)
    elapsed_ms: int | None = None


def _resolve(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return []
    ips: list[str] = []
    for info in infos:
        ip = str(info[4][0])
        if ip not in ips:
            ips.append(ip)
    return ips


# Tests inject a fake with this shape; production uses :func:`pinned_send`, which
# additionally connects to the exact address the egress policy vetted. The
# (optional) headers and body carry authentication and login form data.
Sender = Callable[
    [str, str, float, dict[str, str] | None, bytes | None], tuple[int, dict[str, str], str]
]


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _outbound_proxy_applies(url: str) -> bool:
    """True when the environment routes this URL through an outbound HTTP proxy.

    Behind a forward proxy the proxy resolves the name itself, so a pin on our
    side cannot bind it (and an HTTPS tunnel cannot carry a separate SNI name);
    the request is then sent by hostname, as before."""
    parts = urlsplit(url)
    proxies = urllib.request.getproxies()
    if not (proxies.get(parts.scheme) or proxies.get("all")):
        return False
    try:
        return not urllib.request.proxy_bypass(parts.hostname or "")
    except OSError:
        return True


def _pin_url(url: str, ip: str) -> tuple[str, str]:
    """Rewrite ``url`` to connect to ``ip``; return (pinned url, Host header)."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    port = f":{parts.port}" if parts.port else ""
    ip_host = f"[{ip}]" if ":" in ip else ip
    host_header = (f"[{host}]" if ":" in host else host) + port
    pinned = urlunsplit((parts.scheme, ip_host + port, parts.path, parts.query, ""))
    return pinned, host_header


def _read_capped(resp) -> str:
    """Read at most MAX_BODY_BYTES of the body, so a huge (or endless) response
    cannot exhaust the scanner's memory."""
    chunks: list[bytes] = []
    size = 0
    for chunk in resp.iter_bytes():
        chunks.append(chunk)
        size += len(chunk)
        if size >= MAX_BODY_BYTES:
            break
    raw = b"".join(chunks)[:MAX_BODY_BYTES]
    try:
        return raw.decode(resp.encoding or "utf-8", errors="replace")
    except LookupError:  # a charset Python doesn't know
        return raw.decode("utf-8", errors="replace")


def pinned_send(
    method: str,
    url: str,
    timeout: float,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    *,
    ips: list[str] | None = None,
    user_agent: str = DEFAULT_USER_AGENT,
) -> tuple[int, dict[str, str], str]:
    """Send one request, connecting only to addresses the egress policy vetted.

    Resolving the name a second time at connect would let a hostile DNS answer
    differ from the one that was checked (DNS rebinding: public address for the
    policy, internal address for the socket). So the connection goes to the
    vetted IP, with the original name kept in ``Host`` and TLS SNI — certificate
    verification still runs against the hostname."""
    import httpx

    final_headers = {"User-Agent": user_agent}
    if headers:
        final_headers.update(headers)
    host = urlsplit(url).hostname or ""
    pin = bool(ips) and not _is_ip_literal(host) and not _outbound_proxy_applies(url)
    attempts: list[tuple[str, dict[str, str], dict]] = []
    if pin:
        for ip in ips or []:
            pinned, host_header = _pin_url(url, ip)
            # A caller-supplied Host (never set by the engine itself) must not
            # redirect the request to another virtual host.
            hdrs = {k: v for k, v in final_headers.items() if k.lower() != "host"}
            hdrs["Host"] = host_header
            attempts.append((pinned, hdrs, {"sni_hostname": host}))
    else:
        attempts.append((url, final_headers, {}))

    last: Exception | None = None
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        for send_url, hdrs, ext in attempts:
            try:
                with client.stream(
                    method, send_url, headers=hdrs, content=body, extensions=ext
                ) as resp:
                    resp_headers = dict(resp.headers)
                    # dict() folds repeated headers into one comma-joined value,
                    # which is ambiguous for Set-Cookie (an Expires date has a
                    # comma too). Keep the cookies apart.
                    cookies = resp.headers.get_list("set-cookie")
                    if len(cookies) > 1:
                        resp_headers["set-cookie"] = "\n".join(cookies)
                    return resp.status_code, resp_headers, _read_capped(resp)
            except (httpx.ConnectError, httpx.ConnectTimeout) as e:
                last = e  # this address is unreachable; try the next vetted one
    assert last is not None  # noqa: S101 — attempts is never empty
    raise last


class ScopedHttpClient:
    def __init__(
        self,
        ctx: EgressContext,
        *,
        rate_limiter: RateLimiter,
        resolver: Callable[[str], list[str]] = _resolve,
        sender: Sender | None = None,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        timeout: float = DEFAULT_TIMEOUT,
        halt_check: Callable[[], bool] | None = None,
        on_record: Callable[[RequestRecord], None] | None = None,
        auth: AuthSession | None = None,
        user_agent: str = DEFAULT_USER_AGENT,
        max_requests: int = 0,
    ) -> None:
        self.ctx = ctx
        self.rate_limiter = rate_limiter
        self.resolver = resolver
        # None = the built-in sender, pinned to the vetted address.
        self.sender = sender
        self.now = now
        self.timeout = timeout
        self.user_agent = user_agent
        # Hard cap on requests actually sent (0 = unlimited).
        self.max_requests = max_requests
        self.sent = 0
        self.halt_check = halt_check
        self.on_record = on_record  # e.g. a scan's live request log
        self.auth = auth
        # Mask any credential (static secrets + captured cookies) out of logged
        # URLs — an API key carried in the query string must not leak to the log.
        self._scrub = auth.scrubber() if auth is not None else (lambda s: s or "")
        self.records: list[RequestRecord] = []

    def _record(self, rec: RequestRecord) -> None:
        self.records.append(rec)
        if self.on_record is not None:
            self.on_record(rec)

    @property
    def request_count(self) -> int:
        return len(self.records)

    def prepare(self) -> None:
        """Log in before the first probe (form auth only; a no-op otherwise).

        Raises :class:`AuthError` if the login can't be completed, so the scan
        fails loudly rather than silently running unauthenticated."""
        if self.auth is not None:
            self.auth.ensure_logged_in(self._login_send)
            # Captured session cookies are secrets too; refresh the scrubber.
            self._scrub = self.auth.scrubber()

    def _halt_guard(self) -> None:
        if self.halt_check is not None and self.halt_check():
            raise ScanHalted(
                "Scanning halted",
                requests_made=self.request_count,
                requests_blocked=sum(1 for r in self.records if not r.allowed),
            )

    def request(
        self, method: str, url: str, headers: dict[str, str] | None = None
    ) -> ScopedResponse:
        """Send one probe. ``headers`` are extra request headers a check needs
        (e.g. an ``Origin`` to test a CORS policy); the session's own credentials
        are applied on top, so a probe can never replace them."""
        method = method.upper()
        self._halt_guard()
        if self.auth is not None and self.auth.should_skip(url):
            # Never follow a logout/session-ending link during a scan.
            self._record(
                RequestRecord(self._scrub(url), method, False, None, ["logout link skipped"])
            )
            raise EgressDenied(url, ["authentication: logout link skipped to keep the session"])
        # A state-changing method is allowed only for an explicitly authorized
        # destructive scan; everything else stays non-destructive by default.
        authorized_destructive = method in DESTRUCTIVE_METHODS and self.ctx.allow_destructive
        if method not in SAFE_METHODS and not authorized_destructive:
            raise NonDestructiveViolation(
                f"{method} is not allowed — RiftScope is non-destructive by default"
            )
        resp = self._dispatch(method, url, headers)
        # Session dropped mid-scan? Re-login once and retry the same request.
        if self.auth is not None and self.auth.is_logged_out(resp.status, resp.headers):
            self.auth.invalidate()
            try:
                self.auth.login(self._login_send)
                self._scrub = self.auth.scrubber()
            except AuthError:
                return resp  # couldn't re-establish the session; return as-is
            resp = self._dispatch(method, url, headers)
        return resp

    def _dispatch(
        self, method: str, url: str, extra: dict[str, str] | None = None
    ) -> ScopedResponse:
        """One probe: apply auth, egress-check, rate-limit, send, record."""
        base = dict(extra or {})
        send_url, headers = self.auth.decorate(url, base) if self.auth is not None else (url, base)
        status, resp_headers, text, elapsed, ips = self._egress_send(
            method, send_url, headers or None, None
        )
        return ScopedResponse(
            url=send_url,
            status=status,
            headers=resp_headers,
            text=text,
            elapsed_ms=elapsed,
            resolved_ips=ips,
        )

    def _login_send(
        self, method: str, url: str, headers: dict[str, str], body: bytes | None
    ) -> tuple[int, dict[str, str], str]:
        """Low-level sender handed to the auth session for login / check requests.

        Scope- and window-checked like any request, but not method-restricted:
        authenticating is authorized, not a destructive probe on the target."""
        status, resp_headers, text, _elapsed, _ips = self._egress_send(
            method.upper(), url, headers or None, body
        )
        return status, resp_headers, text

    def _egress_send(
        self, method: str, url: str, headers: dict[str, str] | None, body: bytes | None
    ) -> tuple[int, dict[str, str], str, int, list[str]]:
        self._halt_guard()
        host = urlsplit(url).hostname or ""
        ips = self.resolver(host)
        decision = evaluate(self.ctx, host, ips, self.now())
        logged_url = self._scrub(url)
        if not decision.allowed:
            self._record(RequestRecord(logged_url, method, False, None, decision.reasons))
            raise EgressDenied(url, decision.reasons)

        if self.max_requests and self.sent >= self.max_requests:
            raise RequestBudgetExhausted(self.max_requests)
        self.sent += 1
        self.rate_limiter.acquire(host)
        import time as _time

        t0 = _time.monotonic()
        try:
            if self.sender is not None:
                status, resp_headers, text = self.sender(method, url, self.timeout, headers, body)
            else:
                status, resp_headers, text = pinned_send(
                    method,
                    url,
                    self.timeout,
                    headers,
                    body,
                    ips=ips,
                    user_agent=self.user_agent,
                )
        except Exception as e:  # network error, timeout, TLS failure
            elapsed = int((_time.monotonic() - t0) * 1000)
            self._record(RequestRecord(logged_url, method, True, None, [str(e)[:200]], elapsed))
            raise RequestFailed(url, str(e)) from e
        elapsed = int((_time.monotonic() - t0) * 1000)
        self._record(RequestRecord(logged_url, method, True, status, elapsed_ms=elapsed))
        return (
            status,
            {k.lower(): v for k, v in resp_headers.items()},
            text,
            elapsed,
            ips,
        )

    def get(self, url: str, headers: dict[str, str] | None = None) -> ScopedResponse:
        return self.request("GET", url, headers)

    @property
    def answered(self) -> bool:
        """Whether the target has answered at least one request."""
        return any(r.status is not None for r in self.records)
