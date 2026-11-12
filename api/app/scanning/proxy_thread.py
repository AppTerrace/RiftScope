"""Run the async EgressProxy in a background thread so a blocking engine
subprocess can send its traffic through it."""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Callable

from app.scanning.egress_proxy import EgressProxy
from app.scanning.policy import EgressContext


class ProxyThread:
    def __init__(
        self,
        ctx: EgressContext,
        halt_check: Callable[[], bool] | None = None,
        resolver: Callable[[str], list[str]] | None = None,
    ) -> None:
        self.ctx = ctx
        self.halt_check = halt_check
        self.resolver = resolver  # None = the proxy's own (the system resolver)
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
        self._loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self._loop)
        if self.resolver is not None:
            self.proxy = EgressProxy(self.ctx, halt_check=self.halt_check, resolver=self.resolver)
        else:
            self.proxy = EgressProxy(self.ctx, halt_check=self.halt_check)
        self._loop.run_until_complete(self.proxy.start())
        self._ready.set()
        self._loop.run_forever()

    def __exit__(self, *exc: object) -> None:
        if self._loop and self.proxy:
            self._loop.call_soon_threadsafe(
                lambda: asyncio.ensure_future(self.proxy.stop())  # type: ignore[union-attr]
            )
            self._loop.call_soon_threadsafe(self._loop.stop)
        if self._thread:
            self._thread.join(timeout=5)
