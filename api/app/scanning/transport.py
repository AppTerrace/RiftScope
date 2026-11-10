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

import socket
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urlsplit

from app.scanning.auth import AuthError, AuthSession
from app.scanning.policy import EgressContext, evaluate
from app.scanning.ratelimit import RateLimiter

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
# State-changing methods: refused by default, permitted only inside a scan whose
# EgressContext carries allow_destructive (the two-key destructive authorization).
DESTRUCTIVE_METHODS = frozenset({"POST", "PUT", "DELETE", "PATCH"})
MAX_BODY_BYTES = 64 * 1024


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


# Injected in production with an httpx-backed sender; tests pass a fake. The
# (optional) headers and body carry authentication and login form data.
Sender = Callable[
    [str, str, float, dict[str, str] | None, bytes | None], tuple[int, dict[str, str], str]
]


def _httpx_sender(
    method: str,
    url: str,
    timeout: float,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], str]:
    import httpx

    final_headers = {"User-Agent": "RiftScope/0.1 (+authorized assessment)"}
    if headers:
        final_headers.update(headers)
    resp = httpx.request(
        method,
        url,
        timeout=timeout,
        follow_redirects=False,
        headers=final_headers,
        content=body,
    )
    resp_headers = dict(resp.headers)
    # dict() folds repeated headers into one comma-joined value, which is ambiguous
    # for Set-Cookie (an Expires date has a comma too). Keep the cookies apart.
    cookies = resp.headers.get_list("set-cookie")
    if len(cookies) > 1:
        resp_headers["set-cookie"] = "\n".join(cookies)
    return resp.status_code, resp_headers, resp.text[:MAX_BODY_BYTES]


class ScopedHttpClient:
    def __init__(
        self,
        ctx: EgressContext,
        *,
        rate_limiter: RateLimiter,
        resolver: Callable[[str], list[str]] = _resolve,
        sender: Sender = _httpx_sender,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        timeout: float = 8.0,
        halt_check: Callable[[], bool] | None = None,
        on_record: Callable[[RequestRecord], None] | None = None,
        auth: AuthSession | None = None,
    ) -> None:
        self.ctx = ctx
        self.rate_limiter = rate_limiter
        self.resolver = resolver
        self.sender = sender
        self.now = now
        self.timeout = timeout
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
        send_url, headers = (
            (self.auth.decorate(url, base)) if self.auth is not None else (url, base)
        )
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

        self.rate_limiter.acquire(host)
        import time as _time

        t0 = _time.monotonic()
        try:
            status, resp_headers, text = self.sender(method, url, self.timeout, headers, body)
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
