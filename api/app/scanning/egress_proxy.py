"""Forward egress proxy.

External engines (Nuclei, ZAP) are pointed at this proxy, so every connection
they open is checked against the same EgressPolicy the built-in checks use. The
proxy refuses CONNECT and absolute-form HTTP requests whose host or port is out
of scope, outside the window, or resolves to a blocked address. This is the
enforcement point that sits *below* any engine: the engine cannot reach anything
the proxy will not open.

The port matters as much as the host: an engine told to scan
``https://app.example`` must not be able to CONNECT to ``app.example:22`` or
``:5432`` just because the name is in scope.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import socket
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import SplitResult, urlsplit

from app.scanning.policy import EgressContext, EgressDecision, evaluate
from app.scanning.transport import path_is_excluded


def _resolve(host: str) -> list[str]:
    """Every address of ``host``, in the resolver's own order (its preference:
    the family this machine can actually route comes first)."""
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


# A request body an engine sends in one piece; more than this is not a probe.
MAX_REQUEST_BODY = 8 * 1024 * 1024
# How long one vetted address is given to accept before the next is tried.
CONNECT_TIMEOUT = 10.0
# How long a host's addresses are reused before it is looked up again. An engine
# opens a new connection for nearly every request, almost all to one host;
# looking that host up each time made the lookup, not the engine's rate, the
# limit on how fast a scan could go. Every connection is still decided on its
# own (scope, port, window, the addresses' category) and still goes only to an
# address that was vetted.
RESOLVE_TTL = 30.0


# How long a relayed exchange may stand still — a client that has stopped
# sending its request, a target that has stopped answering — before the proxy
# closes both ends of it. Longer than either engine waits for an answer, so
# it only ever ends what the engine had already given up on.
IDLE_TIMEOUT = 120.0
# How often the proxy asks whether the scan was halted while connections are
# open, so that a tunnel opened before the halt does not go on carrying
# traffic after it.
HALT_POLL = 0.5
# Header lines one request may carry (each is already held to the stream's
# line limit, 64 KiB).
MAX_HEADER_LINES = 200
# Refusals remembered word for word; all of them are counted.
MAX_DENIALS_KEPT = 500

# Methods that change nothing, and the ones a scan may send once it carries
# the destructive authorization. The same two sets the built-in client holds
# itself to (app/scanning/transport.py).
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
DESTRUCTIVE_METHODS = frozenset({"POST", "PUT", "DELETE", "PATCH"})

# Headers that say how one hop's connection is kept. They are not passed on,
# in either direction: the proxy decides that for its own connections.
_HOP_HEADERS = (b"connection:", b"proxy-connection:", b"keep-alive:")
_HOP_NAMES = frozenset({b"connection", b"proxy-connection", b"keep-alive"})
# A header name is a token (RFC 9110): no whitespace, no separators.
_HEADER_NAME_RE = re.compile(rb"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")


class _Refused(Exception):
    """The request as sent cannot be relayed: answer with this status."""

    def __init__(self, code: int, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(message)


# What the proxy keeps of what it was asked for, at most: a run's request log
# is for reading, and an engine can ask for tens of thousands.
MAX_SEEN_KEPT = 20_000
BUDGET_SPENT = "the scan's request budget is used up"


@dataclass(frozen=True)
class Proxied:
    """One thing an engine asked the proxy for: a request over plain HTTP, or
    a tunnel (``CONNECT``) to a host and port over HTTPS — what goes through a
    tunnel the proxy does not see. ``url`` is as the engine wrote it."""

    method: str
    url: str
    allowed: bool
    reasons: tuple[str, ...] = ()


class EgressProxy:
    def __init__(
        self,
        ctx: EgressContext,
        *,
        resolver: Callable[[str], list[str]] = _resolve,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        host: str = "127.0.0.1",
        halt_check: Callable[[], bool] | None = None,
        excluded_paths: tuple[str, ...] = (),
        max_requests: int | None = None,
        rate: float | None = None,
    ) -> None:
        self.ctx = ctx
        self.halt_check = halt_check
        self.resolver = resolver
        self.now = now
        self.host = host
        # The target's excluded path prefixes. They can be held to only where
        # the proxy sees the path: on plain HTTP, not inside a CONNECT tunnel.
        self.excluded_paths = tuple(excluded_paths)
        self._server: asyncio.AbstractServer | None = None
        self.port = 0
        # Connections opened to the target, connections refused (with why, in
        # ``denials``), and requests that were permitted but met no vetted
        # address that accepts a connection (answered 502). An engine whose
        # every request was the last kind has tested nothing.
        self.allowed = 0
        self.denied = 0
        self.unreachable = 0
        self.denials: list[str] = []
        # What is left of the run's request budget when the engine starts
        # (None: the run has none). Each request and each tunnel the proxy
        # lets through takes one; once they are gone the rest is refused and
        # counted here. Inside a tunnel the proxy cannot count: an engine's own
        # count, where it keeps one, is what the run goes on afterwards.
        self.max_requests = max_requests
        self._taken = 0
        self.over_budget = 0
        # At most this many requests or tunnels a second are let through,
        # evenly spaced: the rate the engine itself was told, held here as
        # well, for one that does not keep to what it was told.
        self.rate = rate if rate and rate > 0 else None
        self._next_at = 0.0
        # What was asked for, in order, for the run's request log. Read from
        # another thread (the run's) while the proxy is still at work.
        self._seen: deque[Proxied] = deque()
        self._seen_lock = threading.Lock()
        self.seen_dropped = 0
        # host -> (when the answer goes stale, its addresses), and the lookups
        # in flight, so a burst of connections to a new host waits on one.
        self._resolved: dict[str, tuple[float, list[str]]] = {}
        self._resolving: dict[str, asyncio.Future[list[str]]] = {}
        # Every connection the proxy holds, towards the engine and towards the
        # target, and the tasks serving them: what stop() and a halt close.
        self._writers: set[asyncio.StreamWriter] = set()
        self._tasks: set[asyncio.Task] = set()
        self._watch: asyncio.Task | None = None

    async def _addresses(self, host: str) -> list[str]:
        """``host``'s addresses, looked up off the event loop. The lookup is
        blocking: run on the loop it stalled every connection the proxy was
        relaying, one lookup at a time. An answer is reused for RESOLVE_TTL; a
        failed lookup is not kept, so the next connection tries again."""
        key = host.lower()
        cached = self._resolved.get(key)
        if cached is not None and cached[0] > time.monotonic():
            return cached[1]
        pending = self._resolving.get(key)
        if pending is not None:
            return await asyncio.shield(pending)
        loop = asyncio.get_running_loop()
        pending = loop.run_in_executor(None, self.resolver, host)
        self._resolving[key] = pending
        try:
            ips = await asyncio.shield(pending)
        finally:
            self._resolving.pop(key, None)
        if ips:
            self._resolved[key] = (time.monotonic() + RESOLVE_TTL, ips)
        return ips

    async def _check(self, host: str, port: int) -> tuple[EgressDecision, list[str]]:
        ips = await self._addresses(host)
        return evaluate(self.ctx, host, ips, self.now(), port), ips

    @property
    def proxy_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle, self.host, 0)
        self.port = self._server.sockets[0].getsockname()[1]
        if self.halt_check is not None:
            self._watch = asyncio.ensure_future(self._watch_halt())
        return self.port

    async def stop(self) -> None:
        """Stop listening and close every connection still open, towards the
        engine and towards the target. Nothing the proxy opened outlives it:
        a target that never answered would otherwise keep its socket for as
        long as the process runs."""
        if self._watch is not None:
            self._watch.cancel()
        if self._server is not None:
            self._server.close()
        self._close_connections()
        tasks = [t for t in self._tasks if t is not asyncio.current_task()]
        for task in tasks:
            task.cancel()
        if self._watch is not None:
            tasks.append(self._watch)
        await asyncio.gather(*tasks, return_exceptions=True)
        self._close_connections()
        if self._server is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._server.wait_closed(), 2.0)

    def _close_connections(self) -> None:
        """Drop every open connection at once, without waiting to flush it."""
        for writer in list(self._writers):
            with suppress_close():
                writer.transport.abort()
        self._writers.clear()

    async def _watch_halt(self) -> None:
        """A halt closes what is open, not only what would be opened next: a
        CONNECT tunnel is checked when it is set up and carries whatever the
        engine sends after that."""
        assert self.halt_check is not None  # noqa: S101 — started only with one
        while True:
            await asyncio.sleep(HALT_POLL)
            if self._writers and self.halt_check():
                self._close_connections()

    def _deny(self, what: str, reason: str) -> None:
        self.denied += 1
        if len(self.denials) < MAX_DENIALS_KEPT:
            self.denials.append(f"{what} — {reason}")

    def _note(self, method: str, url: str, allowed: bool, *reasons: str) -> None:
        """Keep one thing the engine asked for, for the run's request log."""
        with self._seen_lock:
            if len(self._seen) >= MAX_SEEN_KEPT:
                self.seen_dropped += 1
                return
            self._seen.append(Proxied(method[:16], url, allowed, tuple(r for r in reasons if r)))

    def drain(self) -> list[Proxied]:
        """What was asked for since the last call, oldest first. Safe to call
        from another thread while the proxy runs."""
        with self._seen_lock:
            out = list(self._seen)
            self._seen.clear()
        return out

    def _take(self) -> bool:
        """One request out of what is left of the run's budget; False when
        nothing is left. (No wait between the look and the taking: two
        connections decided in the same moment cannot both have the last one.)"""
        if self.max_requests is not None and self._taken >= self.max_requests:
            self.over_budget += 1
            return False
        self._taken += 1
        return True

    async def _pace(self) -> None:
        """Wait for this connection's turn at the proxy's rate."""
        if self.rate is None:
            return
        loop = asyncio.get_running_loop()
        now = loop.time()
        at = max(now, self._next_at)
        self._next_at = at + 1.0 / self.rate
        if at > now:
            await asyncio.sleep(at - now)

    @staticmethod
    async def _idle(awaitable):
        """``awaitable``, given up on after IDLE_TIMEOUT."""
        return await asyncio.wait_for(awaitable, IDLE_TIMEOUT)

    async def _read_line(self, reader: asyncio.StreamReader) -> bytes:
        """One line of a request's head. A line longer than the stream holds
        (64 KiB) is refused rather than left to raise."""
        try:
            return await self._idle(reader.readline())
        except ValueError as e:
            raise _Refused(431, "Request Header Fields Too Large") from e

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
        self._writers.add(writer)
        try:
            request_line = await self._read_line(reader)
            if not request_line:
                return
            parts = request_line.decode("latin-1").split()
            if len(parts) != 3:
                await self._refuse(writer, 400, "Bad Request")
                return
            method, target = parts[0], parts[1]
            # The kill switch closes the proxy too: no new connection gets out.
            if self.halt_check is not None and self.halt_check():
                await self._refuse(writer, 403, "Scanning halted by the kill switch")
                return

            if method == "CONNECT":
                host, port = _split_authority(target)
                if port is None:
                    await self._refuse(writer, 400, "Bad Request")
                    return
                await self._handle_connect(reader, writer, host, port)
            else:
                try:
                    url = urlsplit(target)
                    host, port = url.hostname or "", url.port or 80
                except ValueError:  # a port that is not a number
                    await self._refuse(writer, 400, "Bad Request")
                    return
                await self._handle_http(reader, writer, method, url, host, port)
        except _Refused as e:
            with contextlib.suppress(Exception):
                await self._refuse(writer, e.code, e.message)
        except (ConnectionError, asyncio.IncompleteReadError, OSError, TimeoutError):
            pass
        finally:
            self._writers.discard(writer)
            if task is not None:
                self._tasks.discard(task)
            writer.close()

    async def _handle_connect(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, host: str, port: int
    ) -> None:
        decision, ips = await self._check(host, port)
        tunnel = f"{host}:{port}"
        if not decision.allowed:
            self._deny(f"CONNECT {tunnel}", "; ".join(decision.reasons))
            self._note("CONNECT", tunnel, False, *decision.reasons)
            await self._refuse(writer, 403, "Blocked by RiftScope egress policy")
            return
        if not self._take():
            self._deny(f"CONNECT {tunnel}", BUDGET_SPENT)
            self._note("CONNECT", tunnel, False, BUDGET_SPENT)
            await self._refuse(writer, 403, "Request budget reached")
            return
        self._note("CONNECT", tunnel, True)
        await self._pace()
        # Drain the rest of the CONNECT headers.
        for _ in range(MAX_HEADER_LINES):
            line = await self._read_line(reader)
            if line in (b"\r\n", b"\n", b""):
                break
        else:
            raise _Refused(431, "Request Header Fields Too Large")
        upstream = await self._open(ips, port)
        if upstream is None:
            self.unreachable += 1
            await self._refuse(writer, 502, "Bad Gateway")
            return
        upstream_r, upstream_w = upstream
        self._writers.add(upstream_w)
        try:
            self.allowed += 1
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            await asyncio.gather(
                self._pipe(reader, upstream_w),
                self._pipe(upstream_r, writer),
                return_exceptions=True,
            )
        finally:
            self._writers.discard(upstream_w)
            with suppress_close():
                upstream_w.close()

    async def _read_head(self, reader: asyncio.StreamReader) -> tuple[list[bytes], int, bool]:
        """The header lines of a plain-HTTP request that are passed on, the
        length of the body it declares and whether that body is chunked.

        Read to the end before anything is sent on, and held to what a header
        is: ``name: value``, the name a plain token. A name with whitespace
        before the colon, or a line folded onto the one before, is read as
        one header by some servers and as another (or as part of the previous
        one) by others; a second ``Host`` or a second length that this proxy
        did not recognise would then reach the target as the one it acts on."""
        lines: list[bytes] = []
        length: int | None = None
        chunked = False
        for _ in range(MAX_HEADER_LINES):
            line = await self._read_line(reader)
            if line == b"":
                raise ConnectionResetError("the client left before its request was complete")
            if line in (b"\r\n", b"\n"):
                break
            name, colon, value = line.partition(b":")
            if not colon or not _HEADER_NAME_RE.match(name):
                raise _Refused(400, "Bad Request")
            low = name.lower()
            # The Host the target sees is the one that was vetted, and how
            # each connection is kept is the proxy's own business.
            if low == b"host" or low in _HOP_NAMES:
                continue
            if low == b"content-length":
                value = value.strip()
                if length is not None or not value.isdigit():
                    raise _Refused(400, "Bad Request")
                if int(value) > MAX_REQUEST_BODY:
                    raise _Refused(413, "Request body too large")
                length = int(value)
            if low == b"transfer-encoding" and b"chunked" in value.lower():
                chunked = True
            lines.append(line)
        else:
            raise _Refused(431, "Request Header Fields Too Large")
        if chunked and length is not None:
            # Two ways to say where the body ends: whichever the target
            # believes, the other is a second request to it.
            raise _Refused(400, "Bad Request")
        return lines, length or 0, chunked

    async def _handle_http(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        method: str,
        url: SplitResult,
        host: str,
        port: int,
    ) -> None:
        decision, ips = await self._check(host, port)
        asked = url.geturl()
        if not decision.allowed:
            self._deny(f"{host}:{port}", "; ".join(decision.reasons))
            self._note(method, asked, False, *decision.reasons)
            await self._refuse(writer, 403, "Blocked by RiftScope egress policy")
            return
        # On plain HTTP the proxy sees the request itself, so the engine is
        # held to what the built-in client is held to: nothing that changes
        # state without the destructive authorization, and nothing under a
        # path the target's owner excluded. (Inside a CONNECT tunnel it sees
        # neither; there the engine's own configuration is all there is.)
        permitted = SAFE_METHODS | (DESTRUCTIVE_METHODS if self.ctx.allow_destructive else set())
        if method.upper() not in permitted:
            why = (
                "the method is not allowed: this scan sends GET, HEAD and OPTIONS only"
                if method.upper() in DESTRUCTIVE_METHODS
                else "the method is not one a scan sends"
            )
            self._deny(f"{method[:16]} {host}:{port}", why)
            self._note(method, asked, False, why)
            await self._refuse_unread(reader, writer, 403, "Method blocked by RiftScope")
            return
        excluded = path_is_excluded(asked, self.excluded_paths)
        if excluded is not None:
            why = f"target scan settings: paths under {excluded} are excluded from scans"
            self._deny(f"{host}:{port}", why)
            self._note(method, asked, False, why)
            await self._refuse_unread(reader, writer, 403, "Excluded path blocked by RiftScope")
            return
        if not self._take():
            self._deny(f"{host}:{port}", BUDGET_SPENT)
            self._note(method, asked, False, BUDGET_SPENT)
            await self._refuse_unread(reader, writer, 403, "Request budget reached")
            return
        try:
            lines, length, chunked = await self._read_head(reader)
        except _Refused as e:
            why = f"the request could not be relayed as sent ({e.message})"
            self._deny(f"{host}:{port}", why)
            self._note(method, asked, False, why)
            raise
        self._note(method, asked, True)
        await self._pace()
        # Minimal forwarding: establish upstream (pinned to the vetted IP), relay.
        upstream = await self._open(ips, port)
        if upstream is None:
            self.unreachable += 1
            await self._refuse(writer, 502, "Bad Gateway")
            return
        self.allowed += 1
        upstream_r, upstream_w = upstream
        self._writers.add(upstream_w)
        try:
            path = url.path or "/"
            if url.query:
                path += f"?{url.query}"
            upstream_w.write(f"{method} {path} HTTP/1.1\r\n".encode("latin-1"))
            # The Host the target sees is the one that was vetted, whatever the
            # client wrote: a template that sets its own Host would otherwise
            # reach another site served from the same address — one nobody
            # authorized.
            authority = (f"[{host}]" if ":" in host else host) + ("" if port == 80 else f":{port}")
            upstream_w.write(f"Host: {authority}\r\n".encode("latin-1"))
            for line in lines:
                upstream_w.write(line)
            # One request per connection. The target is asked to close after
            # its response: that ends the relay below, and the client's next
            # request is a new connection — and a new decision. Left open, a
            # client that keeps connections alive (ZAP does) would send its
            # next request into a relay that only reads the other way.
            upstream_w.write(b"Connection: close\r\n\r\n")
            # The body the request declared goes with it. Without it a POST
            # reaches the target as headers that promise a body, and both ends
            # wait.
            if chunked:
                await self._relay_chunked(reader, upstream_w)
            elif length:
                await self._relay_exactly(reader, upstream_w, length)
            await self._idle(upstream_w.drain())
            # The answer is waited for only as long as the client waits for
            # it. An engine that gave up on a target that never answers hangs
            # up; without this the connection to the target stayed open, one
            # for every such request.
            relay = asyncio.ensure_future(self._relay_response(upstream_r, writer))
            gone = asyncio.ensure_future(self._client_gone(reader))
            try:
                await asyncio.wait({relay, gone}, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for task in (relay, gone):
                    if not task.done():
                        task.cancel()
                await asyncio.gather(relay, gone, return_exceptions=True)
        finally:
            self._writers.discard(upstream_w)
            with suppress_close():
                upstream_w.close()

    @staticmethod
    async def _client_gone(reader: asyncio.StreamReader) -> None:
        """Returns once the client has closed its connection. Anything it
        sends in the meantime is dropped: one request per connection."""
        with contextlib.suppress(Exception):
            while await reader.read(65536):
                pass

    async def _relay_response(
        self, upstream_r: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """Pass the target's answer to the client, each wait on either side
        held to IDLE_TIMEOUT."""
        try:
            # The client is told in the response's head, whether or not the
            # target said it: it must not send another request down this
            # connection.
            while True:
                line = await self._idle(upstream_r.readline())
                if line == b"":
                    break
                if line in (b"\r\n", b"\n"):
                    writer.write(b"Connection: close\r\n\r\n")
                    break
                if line.lower().startswith(_HOP_HEADERS):
                    continue
                writer.write(line)
            await self._idle(writer.drain())
            while True:
                data = await self._idle(upstream_r.read(65536))
                if not data:
                    break
                writer.write(data)
                await self._idle(writer.drain())
        except (ConnectionError, OSError, TimeoutError, ValueError):
            # The target stopped, stalled, or sent a header line longer than
            # a line may be: the exchange is over, and closing says so.
            pass

    @staticmethod
    async def _open(
        ips: list[str], port: int
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter] | None:
        """Connect to one of the vetted addresses — only those, in order (which
        prevents DNS rebinding) — or None when none of them accepts. A name
        with an address this machine cannot route (an AAAA record and no IPv6)
        is reached on the next one, as the built-in client does."""
        for ip in ips:
            try:
                return await asyncio.wait_for(asyncio.open_connection(ip, port), CONNECT_TIMEOUT)
            except (OSError, TimeoutError):
                continue
        return None

    async def _relay_exactly(
        self, src: asyncio.StreamReader, dst: asyncio.StreamWriter, length: int
    ) -> None:
        left = length
        while left > 0:
            data = await self._idle(src.read(min(65536, left)))
            if not data:
                break
            dst.write(data)
            await self._idle(dst.drain())
            left -= len(data)

    async def _relay_chunked(self, src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
        """Pass a chunked body through as it is framed, up to its last chunk."""
        total = 0
        while True:
            size_line = await self._read_line(src)
            if not size_line:
                return
            dst.write(size_line)
            try:
                size = int(size_line.split(b";", 1)[0].strip() or b"0", 16)
            except ValueError:
                return
            total += size
            if size == 0 or total > MAX_REQUEST_BODY:
                # Trailers (usually none) up to the blank line that ends them.
                while True:
                    line = await self._read_line(src)
                    dst.write(line)
                    if line in (b"\r\n", b"\n", b""):
                        break
                await self._idle(dst.drain())
                return
            await self._relay_exactly(src, dst, size + 2)  # the chunk and its CRLF

    @staticmethod
    async def _pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
        try:
            while not src.at_eof():
                data = await src.read(65536)
                if not data:
                    break
                dst.write(data)
                await dst.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            with suppress_close():
                dst.close()

    async def _refuse_unread(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, code: int, message: str
    ) -> None:
        """Refuse a request whose headers and body have not been read. What
        the client is still sending is taken and dropped for a moment before
        the connection closes: closed with it unread, the refusal is cut off
        by a reset and the client sees a broken connection, not the answer."""
        await self._refuse(writer, code, message)
        with contextlib.suppress(Exception):
            writer.write_eof()

            async def drain_request() -> None:
                taken = 0
                while taken < MAX_REQUEST_BODY:
                    data = await reader.read(65536)
                    if not data:
                        return
                    taken += len(data)

            await asyncio.wait_for(drain_request(), 1.0)

    @staticmethod
    async def _refuse(writer: asyncio.StreamWriter, code: int, message: str) -> None:
        body = message.encode()
        writer.write(
            f"HTTP/1.1 {code} {message}\r\nContent-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n".encode()
            + body
        )
        with suppress_close():
            await writer.drain()


def _split_authority(target: str) -> tuple[str, int | None]:
    """``host:port`` of a CONNECT request line -> (host, port). The port is None
    when it is not a valid number; an IPv6 literal comes without its brackets."""
    host, sep, port_s = target.rpartition(":")
    if not sep:
        host, port_s = target, "443"
    host = host.strip("[]")
    if not port_s.isdigit() or not 0 < int(port_s) < 65536:
        return host, None
    return host, int(port_s)


class suppress_close:
    def __enter__(self) -> None:
        return None

    def __exit__(self, *exc: object) -> bool:
        return True
