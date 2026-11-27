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
        # How much slower than its own rate this limiter goes for now: 1 as
        # planned, 2 at half the rate. Raised when a target keeps answering
        # that it is asked too fast, never below 1 — a limiter does not go
        # faster than it was made to.
        self.factor = 1.0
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
        interval = self.interval
        with self._lock:
            now = self._clock()
            last = self._last.get(key)
            wait = 0.0
            if last is not None:
                elapsed = now - last
                if elapsed < interval:
                    wait = interval - elapsed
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

    @property
    def interval(self) -> float:
        """The spacing kept between two requests, as things stand."""
        return self.min_interval * max(1.0, self.factor)

    def slow_down(self, most: float) -> float:
        """Halve the rate, down to one ``most``-th of what was planned. Returns
        the factor now in force."""
        self.factor = min(max(1.0, most), max(1.0, self.factor) * 2)
        return self.factor

    def ease(self) -> float:
        """Take back one halving, up to the planned rate and no further."""
        self.factor = max(1.0, self.factor / 2)
        return self.factor

    def hold(self, key: str, seconds: float) -> None:
        """Nothing to ``key`` for ``seconds`` from now: the next
        :meth:`acquire` waits them out (and a halt still ends that wait)."""
        if seconds <= 0:
            return
        with self._lock:
            until = self._clock() + seconds - self.interval
            self._last[key] = max(self._last.get(key, until), until)
