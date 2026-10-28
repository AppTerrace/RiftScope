"""Scoped HTTP transport — the engine's only way to reach the network.

Each request is resolved, checked against the egress policy against the
*resolved* addresses (so a host that points at a private or metadata IP is
refused), rate-limited per host, and then sent. Only non-destructive methods
are permitted. The forward proxy enforces the same policy for external engines;
this client is what the built-in baseline checks use.
"""

from __future__ import annotations

import socket
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urlsplit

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
    """Raised when the global kill switch stops a scan mid-flight."""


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


# Injected in production with an httpx-backed sender; tests pass a fake.
Sender = Callable[[str, str, float], tuple[int, dict[str, str], str]]


def _httpx_sender(method: str, url: str, timeout: float) -> tuple[int, dict[str, str], str]:
    import httpx

    resp = httpx.request(
        method,
        url,
        timeout=timeout,
        follow_redirects=False,
        headers={"User-Agent": "RiftScope/0.1 (+authorized assessment)"},
    )
    return resp.status_code, dict(resp.headers), resp.text[:MAX_BODY_BYTES]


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
    ) -> None:
        self.ctx = ctx
        self.rate_limiter = rate_limiter
        self.resolver = resolver
        self.sender = sender
        self.now = now
        self.timeout = timeout
        self.halt_check = halt_check
        self.on_record = on_record  # e.g. a scan's live request log
        self.records: list[RequestRecord] = []

    def _record(self, rec: RequestRecord) -> None:
        self.records.append(rec)
        if self.on_record is not None:
            self.on_record(rec)

    @property
    def request_count(self) -> int:
        return len(self.records)

    def request(self, method: str, url: str) -> ScopedResponse:
        method = method.upper()
        if self.halt_check is not None and self.halt_check():
            raise ScanHalted("Scanning halted by the kill switch")
        # A state-changing method is allowed only for an explicitly authorized
        # destructive scan; everything else stays non-destructive by default.
        authorized_destructive = method in DESTRUCTIVE_METHODS and self.ctx.allow_destructive
        if method not in SAFE_METHODS and not authorized_destructive:
            raise NonDestructiveViolation(
                f"{method} is not allowed — RiftScope is non-destructive by default"
            )
        host = urlsplit(url).hostname or ""
        ips = self.resolver(host)
        decision = evaluate(self.ctx, host, ips, self.now())
        if not decision.allowed:
            self._record(RequestRecord(url, method, False, None, decision.reasons))
            raise EgressDenied(url, decision.reasons)

        self.rate_limiter.acquire(host)
        import time as _time

        t0 = _time.monotonic()
        try:
            status, headers, text = self.sender(method, url, self.timeout)
        except Exception as e:  # network error, timeout, TLS failure
            elapsed = int((_time.monotonic() - t0) * 1000)
            self._record(RequestRecord(url, method, True, None, [str(e)[:200]], elapsed))
            raise RequestFailed(url, str(e)) from e
        elapsed = int((_time.monotonic() - t0) * 1000)
        self._record(RequestRecord(url, method, True, status, elapsed_ms=elapsed))
        return ScopedResponse(
            url=url,
            status=status,
            headers={k.lower(): v for k, v in headers.items()},
            text=text,
            elapsed_ms=elapsed,
            resolved_ips=ips,
        )

    def get(self, url: str) -> ScopedResponse:
        return self.request("GET", url)
