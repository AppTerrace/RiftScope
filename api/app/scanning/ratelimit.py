"""Per-target rate limiting. Keeps the engine's request rate polite and bounded."""

import threading
import time
from collections.abc import Callable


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

    def acquire(self, key: str) -> float:
        """Wait until another request to `key` is allowed. Returns seconds waited."""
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
            self._sleep(wait)
        return wait
