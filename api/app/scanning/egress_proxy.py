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
import socket
import time
from collections.abc import Callable
from datetime import UTC, datetime
from urllib.parse import urlsplit

from app.scanning.policy import EgressContext, EgressDecision, evaluate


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


# Headers that say how one hop's connection is kept. They are not passed on,
# in either direction: the proxy decides that for its own connections.
_HOP_HEADERS = (b"connection:", b"proxy-connection:", b"keep-alive:")


class EgressProxy:
    def __init__(
        self,
        ctx: EgressContext,
        *,
        resolver: Callable[[str], list[str]] = _resolve,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        host: str = "127.0.0.1",
        halt_check: Callable[[], bool] | None = None,
    ) -> None:
        self.ctx = ctx
        self.halt_check = halt_check
        self.resolver = resolver
        self.now = now
        self.host = host
        self._server: asyncio.AbstractServer | None = None
        self.port = 0
        self.allowed = 0
        self.denied = 0
        self.denials: list[str] = []
        # host -> (when the answer goes stale, its addresses), and the lookups
        # in flight, so a burst of connections to a new host waits on one.
        self._resolved: dict[str, tuple[float, list[str]]] = {}
        self._resolving: dict[str, asyncio.Future[list[str]]] = {}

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
        return self.port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            request_line = await reader.readline()
            if not request_line:
                return
            parts = request_line.decode("latin-1").split()
            if len(parts) < 3:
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
                await self._handle_http(reader, writer, request_line, host, port)
        except (ConnectionError, asyncio.IncompleteReadError, OSError):
            pass
        finally:
            writer.close()

    async def _handle_connect(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, host: str, port: int
    ) -> None:
        decision, ips = await self._check(host, port)
        if not decision.allowed:
            self.denied += 1
            self.denials.append(f"CONNECT {host}:{port} — {'; '.join(decision.reasons)}")
            await self._refuse(writer, 403, "Blocked by RiftScope egress policy")
            return
        # Drain the rest of the CONNECT headers.
        while True:
            line = await reader.readline()
            if line in (b"\r\n", b"\n", b""):
                break
        upstream = await self._open(ips, port)
        if upstream is None:
            await self._refuse(writer, 502, "Bad Gateway")
            return
        upstream_r, upstream_w = upstream
        self.allowed += 1
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        await asyncio.gather(
            self._pipe(reader, upstream_w),
            self._pipe(upstream_r, writer),
            return_exceptions=True,
        )

    async def _handle_http(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        request_line: bytes,
        host: str,
        port: int,
    ) -> None:
        decision, ips = await self._check(host, port)
        if not decision.allowed:
            self.denied += 1
            self.denials.append(f"{host}:{port} — {'; '.join(decision.reasons)}")
            await self._refuse(writer, 403, "Blocked by RiftScope egress policy")
            return
        self.allowed += 1
        # Minimal forwarding: establish upstream (pinned to the vetted IP), relay.
        method = request_line.decode("latin-1").split()[0]
        parts = urlsplit(request_line.decode("latin-1").split()[1])
        upstream = await self._open(ips, port)
        if upstream is None:
            await self._refuse(writer, 502, "Bad Gateway")
            return
        upstream_r, upstream_w = upstream
        path = parts.path or "/"
        if parts.query:
            path += f"?{parts.query}"
        upstream_w.write(f"{method} {path} HTTP/1.1\r\n".encode("latin-1"))
        # The Host the target sees is the one that was vetted, whatever the
        # client wrote: a template that sets its own Host would otherwise reach
        # another site served from the same address — one nobody authorized.
        authority = (f"[{host}]" if ":" in host else host) + ("" if port == 80 else f":{port}")
        upstream_w.write(f"Host: {authority}\r\n".encode("latin-1"))
        length = 0
        chunked = False
        while True:
            line = await reader.readline()
            if line in (b"\r\n", b"\n", b""):
                # One request per connection. The target is asked to close after
                # its response: that ends the relay below, and the client's next
                # request is a new connection — and a new decision. Left open, a
                # client that keeps connections alive (ZAP does) would send its
                # next request into a relay that only reads the other way.
                upstream_w.write(b"Connection: close\r\n\r\n")
                break
            low = line.lower()
            if low.startswith(_HOP_HEADERS) or low.startswith(b"host:"):
                continue
            if low.startswith(b"content-length:"):
                value = line.split(b":", 1)[1].strip()
                if not value.isdigit() or int(value) > MAX_REQUEST_BODY:
                    with suppress_close():
                        upstream_w.close()
                    await self._refuse(writer, 413, "Request body too large")
                    return
                length = int(value)
            if low.startswith(b"transfer-encoding:") and b"chunked" in low:
                chunked = True
            upstream_w.write(line)
        # The body the request declared goes with it. Without it a POST reaches
        # the target as headers that promise a body, and both ends wait.
        if chunked:
            await self._relay_chunked(reader, upstream_w)
        elif length:
            await self._relay_exactly(reader, upstream_w, length)
        await upstream_w.drain()
        # The client is told the same in the response's head, whether or not the
        # target said it: it must not send another request down this connection.
        while True:
            line = await upstream_r.readline()
            if line == b"":
                break
            if line in (b"\r\n", b"\n"):
                writer.write(b"Connection: close\r\n\r\n")
                break
            if line.lower().startswith(_HOP_HEADERS):
                continue
            writer.write(line)
        await writer.drain()
        await self._pipe(upstream_r, writer)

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

    @staticmethod
    async def _relay_exactly(
        src: asyncio.StreamReader, dst: asyncio.StreamWriter, length: int
    ) -> None:
        left = length
        while left > 0:
            data = await src.read(min(65536, left))
            if not data:
                break
            dst.write(data)
            await dst.drain()
            left -= len(data)

    async def _relay_chunked(self, src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
        """Pass a chunked body through as it is framed, up to its last chunk."""
        total = 0
        while True:
            size_line = await src.readline()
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
                    line = await src.readline()
                    dst.write(line)
                    if line in (b"\r\n", b"\n", b""):
                        break
                await dst.drain()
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
