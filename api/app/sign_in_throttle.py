"""A limit on failed sign-ins for each client address.

The lock on an account (``RS_MAX_FAILED_LOGINS``) stops many guesses at one
account. It does nothing about one client that tries a common password
against every account, a guess or two at each. This counts failures by the
address they came from, whatever account they named and whether or not that
account exists, and refuses the address for the rest of the window once it
has had too many.

The count is kept in this process's memory: the API is one process
(deploy/Dockerfile.api), so one count is the whole count, and a restart
forgets it. A wrong guess at an account still counts towards that account's
lock, which is kept in the database.

The address is the one ``app.deps.client_ip`` gives: what the shipped web
server saw. Behind a platform proxy that hands every request on from one
address, every person shares one count; set ``RS_SIGN_IN_CLIENT_FAILURES=0``
there and limit by client at that proxy.
"""

from __future__ import annotations

import ipaddress
import threading
import time
from collections import deque

from app.config import get_settings

# Past this many addresses, those with nothing left in the window are dropped;
# past the hard cap, the oldest are, so that memory stays bounded whatever is
# sent.
_PRUNE_ABOVE = 4096
_HARD_CAP = 50_000


def client_key(ip: str) -> str:
    """What one client is counted under: an IPv4 address, or the /64 an IPv6
    address is in (one subscriber holds the whole /64 and can use any of it)."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return ip or "unknown"
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        return str(ipaddress.ip_network(f"{address}/64", strict=False))
    return str(address)


class FailureWindow:
    """Failures for each key in a sliding window."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seen: dict[str, deque[float]] = {}

    def _current(self, key: str, window_s: float, now: float) -> deque[float]:
        seen = self._seen.get(key)
        if seen is None:
            seen = self._seen[key] = deque()
        while seen and now - seen[0] >= window_s:
            seen.popleft()
        return seen

    def wait_seconds(self, key: str, limit: int, window_s: float, now: float | None = None) -> int:
        """0 while the key is under its limit; otherwise how many seconds until
        its oldest counted failure leaves the window. Counts nothing."""
        now = time.monotonic() if now is None else now
        with self._lock:
            seen = self._current(key, window_s, now)
            if len(seen) < limit:
                if not seen:
                    del self._seen[key]
                return 0
            return max(1, int(window_s - (now - seen[0]) + 0.999))

    def add(self, key: str, limit: int, window_s: float, now: float | None = None) -> bool:
        """Count one failure. True when it is the one that reaches the limit."""
        now = time.monotonic() if now is None else now
        with self._lock:
            seen = self._current(key, window_s, now)
            seen.append(now)
            if len(self._seen) > _PRUNE_ABOVE:
                for other in [k for k, v in self._seen.items() if not v or now - v[-1] >= window_s]:
                    del self._seen[other]
                while len(self._seen) > _HARD_CAP:
                    del self._seen[next(iter(self._seen))]
            return len(seen) == limit

    def reset(self) -> None:
        with self._lock:
            self._seen.clear()


failures = FailureWindow()


def _limits() -> tuple[int, float]:
    settings = get_settings()
    return settings.sign_in_client_failures, settings.sign_in_client_window_minutes * 60.0


def wait_seconds(ip: str) -> int:
    """How long this client must wait before it may try to sign in again; 0
    when it may try now."""
    limit, window_s = _limits()
    if limit <= 0:
        return 0
    return failures.wait_seconds(client_key(ip), limit, window_s)


def failed(ip: str) -> bool:
    """Count a failed sign-in from this client. True when that failure is the
    one that reaches the limit, so that the caller records it once."""
    limit, window_s = _limits()
    if limit <= 0:
        return False
    return failures.add(client_key(ip), limit, window_s)
