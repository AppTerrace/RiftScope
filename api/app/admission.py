"""How many requests are inside the application at once.

Every route is a plain ``def``: FastAPI runs each of a request's dependencies,
and then its handler, as separate jobs on a pool of 40 threads, and the request
keeps its database connection from the first query until it ends. Left to
itself that deadlocks under load: requests holding a connection wait for a
thread, while every thread waits for a connection. Nothing moves until the
pool's timeouts fire, the health check included, and the queue that built up
keeps the server down long after the load has gone
(docs/load-test-2026-11-13.md).

So requests are admitted a few at a time. The ones that are in hold at most
one thread each and, with the odd short-lived second session, about one
connection each; ``RS_MAX_CONCURRENT_REQUESTS`` is kept below both the thread
pool and the connection pool (``Settings.capacity_problem``), so neither can
run out. The rest wait their turn here, on the event loop, holding neither.
A request that has waited ``RS_REQUEST_QUEUE_SECONDS`` is answered 503 with
``Retry-After``: an overloaded server says so at once and recovers the moment
the load does.
"""

import asyncio
import contextlib
from collections import deque

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

# Starlette's (anyio's) default thread pool. The admission limit stays under it.
THREAD_POOL_SIZE = 40
# Requests allowed to wait, per admitted one. Past that a new arrival is refused
# at once: a queue nobody will reach the head of only costs memory.
WAITING_PER_SLOT = 20
# Answered without a slot: the health check must tell a busy server from a dead
# one, and it is what the orchestrator restarts on.
EXEMPT_PATHS = frozenset({"/api/health"})
# A refused request's body is read and dropped up to this size before the
# answer, so a proxy still sending it does not see a reset in place of the 503.
_DRAIN_BYTES = 4 * 1024 * 1024
_BODYLESS = frozenset({"GET", "HEAD", "OPTIONS"})

BUSY = "The server is busy. Try again in a moment."
RETRY_AFTER_SECONDS = "2"


class AdmissionMiddleware:
    """Pure ASGI: a request waits here before anything of it is read."""

    def __init__(self, app: ASGIApp, limit: int, queue_seconds: float) -> None:
        self.app = app
        self.limit = limit
        self.queue_seconds = queue_seconds
        self.max_waiting = limit * WAITING_PER_SLOT
        self.active = 0
        # First come, first served. Futures, not a semaphore: these belong to
        # whichever event loop the request runs on.
        self._waiting: deque[asyncio.Future[bool]] = deque()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["path"] in EXEMPT_PATHS:
            await self.app(scope, receive, send)
            return
        if not await self._enter():
            await self._refuse(scope, receive, send)
            return
        try:
            await self.app(scope, receive, send)
        finally:
            self._leave()

    async def _enter(self) -> bool:
        if self.active < self.limit:
            self.active += 1
            return True
        if len(self._waiting) >= self.max_waiting:
            return False
        loop = asyncio.get_running_loop()
        turn: asyncio.Future[bool] = loop.create_future()
        self._waiting.append(turn)
        timer = loop.call_later(self.queue_seconds, self._give_up, turn)
        try:
            return await turn
        except asyncio.CancelledError:
            # The request went away while waiting. If its turn had just come,
            # the slot it was handed goes to the next in line.
            if turn.done() and not turn.cancelled() and turn.result():
                self._leave()
            else:
                self._forget(turn)
            raise
        finally:
            timer.cancel()

    def _give_up(self, turn: asyncio.Future[bool]) -> None:
        if not turn.done():
            self._forget(turn)
            turn.set_result(False)

    def _forget(self, turn: asyncio.Future[bool]) -> None:
        with contextlib.suppress(ValueError):
            self._waiting.remove(turn)

    def _leave(self) -> None:
        """Hand the slot to whoever has waited longest, or free it."""
        while self._waiting:
            turn = self._waiting.popleft()
            if not turn.done():
                turn.set_result(True)
                return
        self.active -= 1

    async def _refuse(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["method"] not in _BODYLESS:
            seen = 0
            while seen <= _DRAIN_BYTES:
                message = await receive()
                if message["type"] != "http.request":
                    break
                seen += len(message.get("body", b""))
                if not message.get("more_body"):
                    break
        response = JSONResponse(
            {"detail": BUSY}, status_code=503, headers={"Retry-After": RETRY_AFTER_SECONDS}
        )
        await response(scope, receive, send)
