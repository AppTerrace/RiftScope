"""Run the async EgressProxy in a background thread so a blocking engine
subprocess can send its traffic through it."""

from __future__ import annotations

import asyncio
import contextlib
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

from app.scanning.egress_proxy import EgressProxy
from app.scanning.policy import EgressContext

# How long stopping the proxy, and then its thread, may each take.
STOP_TIMEOUT = 5.0


class ProxyThread:
    def __init__(
        self,
        ctx: EgressContext,
        halt_check: Callable[[], bool] | None = None,
        resolver: Callable[[str], list[str]] | None = None,
        excluded_paths: tuple[str, ...] = (),
        max_requests: int | None = None,
        rate: float | None = None,
    ) -> None:
        self.ctx = ctx
        self.halt_check = halt_check
        self.resolver = resolver  # None = the proxy's own (the system resolver)
        # The target's excluded path prefixes, refused on plain HTTP.
        self.excluded_paths = tuple(excluded_paths)
        # What is left of the run's request budget, and the rate the engine
        # was told: both held by the proxy as well (see EgressProxy).
        self.max_requests = max_requests
        self.rate = rate
        self.proxy: EgressProxy | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()

    def __enter__(self) -> EgressProxy:
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        self._ready.wait(timeout=5)
        if self.proxy is None:
            raise RuntimeError("egress proxy failed to start")
        return self.proxy

    def _run(self) -> None:
        loop = asyncio.new_event_loop()
        self._loop = loop
        asyncio.set_event_loop(loop)
        # The proxy's name lookups run here. Its own pool, so that ending the
        # proxy does not have to wait out a lookup that is still in flight.
        lookups = ThreadPoolExecutor(max_workers=8, thread_name_prefix="scope-proxy-dns")
        loop.set_default_executor(lookups)
        options: dict = {
            "halt_check": self.halt_check,
            "excluded_paths": self.excluded_paths,
            "max_requests": self.max_requests,
            "rate": self.rate,
        }
        if self.resolver is not None:
            options["resolver"] = self.resolver
        try:
            proxy = EgressProxy(self.ctx, **options)
            loop.run_until_complete(proxy.start())
            self.proxy = proxy
            self._ready.set()
            loop.run_forever()
        finally:
            # The loop goes with the thread: whatever it still held (a lookup
            # in flight, a task that was never run) ends here, not at exit.
            with contextlib.suppress(Exception):
                pending = asyncio.all_tasks(loop)
                for task in pending:
                    task.cancel()
                loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
                loop.run_until_complete(loop.shutdown_asyncgens())
            lookups.shutdown(wait=False, cancel_futures=True)
            asyncio.set_event_loop(None)
            loop.close()

    def __exit__(self, *exc: object) -> None:
        loop, proxy = self._loop, self.proxy
        if loop is not None and proxy is not None and not loop.is_closed():
            # The proxy is stopped — every connection it holds closed — before
            # the loop is. Scheduled and then not waited for, the stop never
            # ran: the loop was told to end in the same breath.
            with contextlib.suppress(Exception):
                asyncio.run_coroutine_threadsafe(proxy.stop(), loop).result(timeout=STOP_TIMEOUT)
            with contextlib.suppress(RuntimeError):  # the loop already ended
                loop.call_soon_threadsafe(loop.stop)
        if self._thread:
            self._thread.join(timeout=STOP_TIMEOUT)
