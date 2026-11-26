"""One request rate per target, whoever is sending.

A rate limiter of one's own only limits oneself. Three retests started
together each kept to the target's ceiling of two requests a second, and the
target got six; a retest during a scan added its rate to the scan's.

So everything in this process that sends to one target takes its turns from
the same clock (:func:`limiter`). Each sender still waits its own interval —
a scan planned at 8 requests a second and a retest at 4 do not become one
rate — but they wait it from the last request *anybody* sent to the target,
so together they never send faster than the fastest of them is allowed to.
Every caller caps its rate at the target's ceiling before asking, so that
is never above the ceiling either.

Process-wide, not system-wide: the API (retests, test logins) and a separate
scan worker each have their own. External engines pace themselves.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections import OrderedDict
from collections.abc import Callable

from app.scanning.ratelimit import RateLimiter

# The longest a wait goes on without asking whether to give it up.
_WAIT_SLICE = 0.25


class _Clock:
    """When each host of one target may next be sent to."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.next_at: dict[str, float] = {}


# The clocks of the targets most recently sent to. Kept whether or not a
# sender is still alive: when the clock went with its last sender, the next
# one started from nothing, and its first request could follow the last of
# the one before it at once — two retests one after the other sent closer
# together than the target's ceiling allows.
_KEPT_CLOCKS = 1024
_CLOCKS: OrderedDict[uuid.UUID, _Clock] = OrderedDict()
_REGISTRY_LOCK = threading.Lock()


class TargetRateLimiter(RateLimiter):
    """A :class:`RateLimiter` whose turns are counted on a clock shared with
    every other limiter of the same target."""

    def __init__(
        self,
        per_second: float,
        clock: _Clock,
        *,
        now: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        super().__init__(per_second, clock=now, sleep=sleep)
        self._shared = clock  # held, so the clock lives as long as a sender does
        self._now = now
        self._pause = sleep

    def acquire(self, key: str, *, interrupt: Callable[[], bool] | None = None) -> float:
        """Wait for this sender's turn at ``key``. Returns the seconds waited.
        ``interrupt`` ends the wait early, as for :class:`RateLimiter`."""
        interval = self.interval
        with self._shared.lock:
            now = self._now()
            last = self._shared.next_at.get(key)
            wait = 0.0
            if last is not None and now - last < interval:
                wait = interval - (now - last)
            # The moment this request goes out: the next one, from anybody,
            # is spaced from it.
            self._shared.next_at[key] = now + wait
        left = wait
        while left > 0:
            if interrupt is not None and interrupt():
                break
            step = min(left, _WAIT_SLICE) if interrupt is not None else left
            self._pause(step)
            left -= step
        return wait

    def hold(self, key: str, seconds: float) -> None:
        """Nothing to ``key`` for ``seconds`` from now — for every sender to
        this target: the wait a target asked for is not one sender's alone."""
        if seconds <= 0:
            return
        with self._shared.lock:
            until = self._now() + seconds - self.interval
            self._shared.next_at[key] = max(self._shared.next_at.get(key, until), until)


def limiter(target_id: uuid.UUID, per_second: float) -> TargetRateLimiter:
    """A limiter for one sender to ``target_id`` at ``per_second`` (already
    capped at the target's ceiling), sharing its turns with the others."""
    with _REGISTRY_LOCK:
        clock = _CLOCKS.get(target_id)
        if clock is None:
            clock = _Clock()
            _CLOCKS[target_id] = clock
        _CLOCKS.move_to_end(target_id)
        while len(_CLOCKS) > _KEPT_CLOCKS:
            _CLOCKS.popitem(last=False)
    return TargetRateLimiter(per_second, clock)
