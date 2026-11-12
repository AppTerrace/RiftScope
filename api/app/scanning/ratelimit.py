"""Per-target rate limiting. Keeps the engine's request rate polite and bounded."""

import threading
import time
from collections.abc import Callable

# The longest a wait goes on without asking whether to give it up.
_WAIT_SLICE = 0.25


class RateLimiter:
    """Minimum-interval limiter keyed by host. Blocks to maintain spacing."""

    def __init__(
        self,
        per_second: float,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.min_interval = 1.0 / per_second if per_second > 0 else 0.0
        self._clock = clock
        self._sleep = sleep
        self._last: dict[str, float] = {}
        self._lock = threading.Lock()

    def acquire(self, key: str, *, interrupt: Callable[[], bool] | None = None) -> float:
        """Wait until another request to `key` is allowed. Returns the seconds
        it had to wait.

        ``interrupt`` is asked while waiting, and ends the wait early when it
        says so: at one request every ten seconds, a stop or the kill switch
        would otherwise sit out the rest of the interval. The caller decides
        what an interrupted wait means (the scan's client sends nothing)."""
        with self._lock:
            now = self._clock()
            last = self._last.get(key)
            wait = 0.0
            if last is not None:
                elapsed = now - last
                if elapsed < self.min_interval:
                    wait = self.min_interval - elapsed
            self._last[key] = now + wait
        if wait > 0:
            if interrupt is None:
                self._sleep(wait)
            else:
                left = wait
                while left > 0 and not interrupt():
                    step = min(left, _WAIT_SLICE)
                    self._sleep(step)
                    left -= step
        return wait
