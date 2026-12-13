"""The callback listener: ``python -m app.oast``.

It listens on an address the targets can reach, and does one thing: when a
request names a token this installation made (app/oast/tokens.py), it writes
down that it came — when, from which address, with which method, path and
User-Agent. Every request, known token or not, gets the same answer, two
bytes long. It reads no body, serves no file, follows nothing.

It is reachable by whoever can reach it, so it is small on purpose:

  - a request is read to the end of its headers, 8 kB and five seconds at
    most, and the connection is closed after the answer;
  - no more than a fixed number of connections are served at once, and no
    more than a fixed number of hits are written in a minute — beyond that a
    request is answered and forgotten;
  - a token is kept a handful of hits (app/oast/store.py), and hits a week.

Its heartbeat (``oob_listener``) is what lets a scan plant a callback address
only while somebody is there to hear it.

Where a DNS zone is configured (``RS_OAST_DNS_ZONE``) the same process also
answers DNS for it (app/oast/dns.py), and a lookup of a token's name is
written down like a request is.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime

from app import keys
from app.config import get_settings
from app.logquiet import quiet_http_libraries
from app.oast import store, tokens

log = logging.getLogger("riftscope.oast")

MAX_REQUEST_BYTES = 8 * 1024
READ_TIMEOUT = 5.0
MAX_CONNECTIONS = 200
MAX_HITS_PER_MINUTE = 600
PURGE_EVERY_SECONDS = 3600
ANSWER = (
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n"
    b"Cache-Control: no-store\r\nConnection: close\r\n\r\nok"
)

# (token, remote address, method, path, user agent) -> written down or not.
Recorder = Callable[[str, str, str, str, str], bool]


def parse(head: bytes) -> tuple[str, str, str] | None:
    """(method, path, user agent) of a request's head, or None when it is not
    an HTTP request line this reads."""
    try:
        text = head.decode("latin-1")
    except UnicodeDecodeError:  # latin-1 decodes anything; kept for the type
        return None
    lines = text.split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) < 2 or not parts[0].isalpha() or len(parts[0]) > 16:
        return None
    agent = ""
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep and name.strip().lower() == "user-agent":
            agent = value.strip()
            break
    return parts[0].upper(), parts[1], agent


class Listener:
    def __init__(self, record: Recorder, *, now: Callable[[], float] = time.monotonic) -> None:
        self._record = record
        self._now = now
        self._open = 0
        self._written: deque[float] = deque()
        self.hits = 0
        self.dropped = 0
        self._server: asyncio.AbstractServer | None = None
        self.port = 0

    def _may_write(self) -> bool:
        now = self._now()
        while self._written and now - self._written[0] > 60:
            self._written.popleft()
        if len(self._written) >= MAX_HITS_PER_MINUTE:
            return False
        self._written.append(now)
        return True

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self._open >= MAX_CONNECTIONS:
            writer.close()
            return
        self._open += 1
        try:
            head = b""
            with contextlib.suppress(
                asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError
            ):
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), READ_TIMEOUT)
            request = parse(head[:MAX_REQUEST_BYTES]) if head else None
            if request is not None:
                method, path, agent = request
                token = tokens.token_in(path)
                if token is not None:
                    if self._may_write():
                        peer = writer.get_extra_info("peername")
                        remote = str(peer[0]) if peer else ""
                        try:
                            wrote = await asyncio.to_thread(
                                self._record, token, remote, method, path, agent
                            )
                        except Exception:
                            log.exception("a callback could not be written down")
                            wrote = False
                        self.hits += int(wrote)
                    else:
                        self.dropped += 1
            with contextlib.suppress(OSError):
                writer.write(ANSWER)
                await asyncio.wait_for(writer.drain(), READ_TIMEOUT)
        except (TimeoutError, OSError):
            pass
        finally:
            self._open -= 1
            with contextlib.suppress(Exception):
                writer.close()

    async def start(self, host: str, port: int) -> None:
        self._server = await asyncio.start_server(
            self._handle, host, port, limit=MAX_REQUEST_BYTES, backlog=128
        )
        self.port = self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()


async def serve(
    host: str,
    port: int,
    sessionmaker: Callable,
    stop: asyncio.Event,
    *,
    dns: tuple[str, str, str, int] | None = None,
) -> None:
    """Listen until ``stop`` is set, reporting to the database meanwhile.

    ``dns``: (zone, the address its names resolve to, where to bind, port) —
    the DNS responder is then started beside the HTTP listener
    (app/oast/dns.py). One that cannot bind is said in the log and left out:
    the heartbeat then says no DNS is answered, and probes are handed the
    listener's own address as before."""
    from app.oast import dns as oast_dns

    def record(token: str, remote: str, method: str, path: str, agent: str) -> bool:
        with sessionmaker() as db:
            return store.record(db, token, remote, method, path, agent)

    def report(started: datetime | None, port: int, dns_port: int) -> None:
        with sessionmaker() as db:
            store.beat(db, port, started, dns_port)

    def purge() -> None:
        with sessionmaker() as db:
            store.purge(db)

    listener = Listener(record)
    await listener.start(host, port)
    log.info("callback listener on %s:%s", host, listener.port)
    responder: oast_dns.Responder | None = None
    if dns is not None:
        zone, address, dns_host, dns_port = dns
        responder = oast_dns.Responder(zone, address, oast_dns.recorder(sessionmaker))
        try:
            await responder.start(dns_host, dns_port)
            log.info(
                "DNS responder for %s on %s:%s (UDP and TCP), answering %s",
                zone,
                dns_host,
                responder.port,
                address,
            )
        except OSError as e:
            log.error(
                "the DNS responder could not listen on %s:%s (%s): callbacks by DNS are off, "
                "and probes are handed the listener's own address",
                dns_host,
                dns_port,
                e,
            )
            responder = None
    started: datetime | None = datetime.now(UTC)
    last_purge = 0.0
    try:
        while not stop.is_set():
            try:
                await asyncio.to_thread(
                    report, started, listener.port, responder.port if responder else 0
                )
                started = None
                if time.monotonic() - last_purge > PURGE_EVERY_SECONDS:
                    last_purge = time.monotonic()
                    await asyncio.to_thread(purge)
            except Exception:
                # The database being away is no reason to stop listening: a
                # scan sees a stale heartbeat and plants nothing meanwhile.
                log.exception("the callback listener could not report itself")
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(stop.wait(), store.HEARTBEAT_SECONDS)
    finally:
        await listener.stop()
        if responder is not None:
            await responder.stop()


def dns_settings() -> tuple[str, str, str, int] | None:
    """What the DNS responder is started with, or None where callbacks by
    DNS are not configured (app/oast/tokens.py says when they are)."""
    settings = get_settings()
    zone = tokens.dns_zone()
    if not zone:
        return None
    return zone, tokens.dns_answer(), settings.oast_dns_bind_host, settings.oast_dns_port


def main() -> None:
    import signal

    from app.db import get_sessionmaker

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    quiet_http_libraries()
    settings = get_settings()
    # The one service targets reach: it starts with the callback tokens' key
    # and no other (app/keys.py).
    if problem := keys.listener_problem(settings):
        raise SystemExit(problem)
    try:
        from app import dbroles

        with get_sessionmaker()() as db:
            beyond = dbroles.reach(db)["beyond"]
        if beyond:
            log.warning(
                "The listener's database account can read %d table(s) besides its own (%s, "
                "...). It is reached by targets: give it a role that reaches the callback "
                "tables only (RS_CALLBACK_DB_PASSWORD in the shipped stack, or "
                "python -m app.dbroles grant-listener <role>)",
                len(beyond),
                beyond[0],
            )
    except Exception:
        log.exception("could not look at the database account's rights")
    if not tokens.public_url():
        log.warning(
            "RS_OAST_PUBLIC_URL is not set (or is not an http address): the listener runs, "
            "but no scan plans an out-of-band check until it is"
        )
    if settings.oast_dns_zone.strip() and not tokens.dns_zone():
        log.warning(
            "RS_OAST_DNS_ZONE is set but callbacks by DNS are off: the zone must be a domain "
            "name, and RS_OAST_DNS_ANSWER the IPv4 address its names resolve to"
        )

    async def run() -> None:
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            with contextlib.suppress(NotImplementedError):
                loop.add_signal_handler(sig, stop.set)
        await serve(
            settings.oast_bind_host,
            settings.oast_port,
            get_sessionmaker(),
            stop,
            dns=dns_settings(),
        )

    asyncio.run(run())
