"""Callbacks by DNS: a small authoritative responder for one zone.

A server that is handed an address looks its name up before it connects —
and many are kept from connecting out at all. The lookup still leaves: the
server's resolver asks whoever is authoritative for the name. With a zone
delegated to this responder (``RS_OAST_DNS_ZONE``; an NS record for it at the
parent, pointing at the listener's address) that is here, and a probe's
address is written with a name of its own under the zone
(``<token>.<zone>``, app/oast/tokens.py). A question for such a name is
written down as a callback of kind ``dns``, like a request to the HTTP
listener is.

What a lookup shows is less than what a request shows. It shows that the
value reached something that resolves names — which is the application's
server as a rule, and can be a mail filter, a log pipeline or a security
product that reads what the application was sent. So a probe that was only
looked up is filed as a lead for a person to confirm, and as a finding only
when the request arrived too (app/scanning/active_probes.py).

The responder is reachable from the internet at large — it has to be — so it
is small on purpose:

  - it answers for its zone and nothing else: every name under the zone
    resolves to one configured address (``RS_OAST_DNS_ANSWER``), and a
    question for any other name is refused. It never asks anyone anything:
    no recursion, no forwarding;
  - a question larger than :data:`MAX_QUERY_BYTES` is dropped, and no answer
    is larger than its question plus one record: it is no use for amplifying
    traffic at an address somebody forged;
  - what is not one well-formed question — a short packet, a response, an
    update, a pointer inside the name — is dropped without an answer;
  - each source address is answered at a limited rate, and all of them
    together at a limited rate; beyond that a question is dropped;
  - only a name that carries a token this installation made is written
    down, a few times a token (app/oast/store.py).

Written with the standard library: a question is forty lines of parsing, and
nothing else of a DNS library would be used.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import struct
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import cast

from app.oast import store, tokens

log = logging.getLogger("riftscope.oast.dns")

MAX_QUERY_BYTES = 512
MAX_NAME_BYTES = 255
READ_TIMEOUT = 5.0
MAX_TCP_CONNECTIONS = 100
MAX_TCP_QUERIES = 8
# Answers a second for one source address, and what it may save up.
RATE_PER_SOURCE = 20.0
BURST_PER_SOURCE = 40.0
# Answers a second in all.
RATE_IN_ALL = 2000.0
MAX_SOURCES = 10_000
# Hits written in a minute, as the HTTP listener's.
MAX_HITS_PER_MINUTE = 600
# Recordings waiting for the database at once; beyond that one is dropped.
MAX_PENDING = 200
# Seconds a resolver may keep an answer: each lookup is to come here.
TTL = 1

A, NS, SOA, AAAA, ANY = 1, 2, 6, 28, 255
IN = 1
NOERROR, REFUSED = 0, 5
_TYPE_NAMES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 15: "MX", 16: "TXT", 28: "AAAA", 255: "ANY"}
_POINTER_TO_QUESTION = b"\xc0\x0c"

# (token, source address, what was asked) -> written down or not.
Recorder = Callable[[str, str, str], bool]


@dataclass(frozen=True)
class Reply:
    # What to send back (None: nothing — the packet is dropped).
    data: bytes | None
    # The name asked for, lower-cased, without the final dot ("" = none read).
    name: str = ""
    qtype: int = 0
    # Whether the name is the zone's or under it.
    ours: bool = False


def _encode(name: str) -> bytes:
    out = b""
    for label in name.strip(".").split("."):
        raw = label.encode("ascii")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def _question(data: bytes) -> tuple[str, int, int, int] | None:
    """(name, type, class, where the question ends) of the first question,
    or None where the packet does not hold one that is well-formed."""
    at = 12
    labels: list[str] = []
    while True:
        if at >= len(data):
            return None
        length = data[at]
        at += 1
        if length == 0:
            break
        if length > 63 or at + length > len(data):
            return None  # a pointer, or a label that runs off the packet
        try:
            label = data[at : at + length].decode("ascii")
        except UnicodeDecodeError:
            return None
        if "." in label:
            return None  # one label written to read as several: not a name
        labels.append(label)
        at += length
        if at - 12 > MAX_NAME_BYTES:
            return None
    if at + 4 > len(data):
        return None
    qtype, qclass = struct.unpack("!HH", data[at : at + 4])
    return ".".join(labels).lower(), qtype, qclass, at + 4


def respond(data: bytes, zone: str, address: str) -> Reply:
    """The answer to one packet, for ``zone`` with every name resolving to
    ``address`` (IPv4). Pure: it reads the packet and writes one."""
    if len(data) < 17 or len(data) > MAX_QUERY_BYTES:
        return Reply(None)
    ident, flags, questions = struct.unpack("!HHH", data[:6])
    if flags & 0x8000:
        return Reply(None)  # a response: never answered, whoever sent it

    def header(rcode: int, answers: int = 0, authority: int = 0, asked: int = 0) -> bytes:
        # A response, authoritative only for what is ours; "recursion
        # desired" is said back as it was asked, "available" never.
        said = 0x8000 | (flags & 0x7900) | rcode | (0x0400 if rcode == NOERROR else 0)
        return struct.pack("!HHHHHH", ident, said, asked, answers, authority, 0)

    if (flags >> 11) & 0xF or questions != 1:
        # Not a query (a status request, an update), or not one question: a
        # resolver sends neither, and whatever does is told nothing.
        return Reply(None)
    read = _question(data)
    if read is None:
        return Reply(None)
    name, qtype, qclass, end = read
    question = data[12:end]
    zone = zone.lower().strip(".")
    ours = name == zone or name.endswith("." + zone)
    if not ours or qclass not in (IN, ANY):
        # Somebody else's name. No referral, no recursion: refused.
        return Reply(header(REFUSED, asked=1) + question, name, qtype, False)
    said = (
        _encode("ns." + zone)
        + _encode("hostmaster." + zone)
        + struct.pack("!IIIII", 1, 3600, 600, 86400, TTL)
    )
    soa = _encode(zone) + struct.pack("!HHIH", SOA, IN, TTL, len(said)) + said
    if qtype in (A, ANY):
        packed = bytes(int(part) for part in address.split("."))
        record = _POINTER_TO_QUESTION + struct.pack("!HHIH", A, IN, TTL, 4) + packed
        return Reply(header(NOERROR, answers=1, asked=1) + question + record, name, qtype, True)
    if qtype == NS and name == zone:
        target = _encode("ns." + zone)
        record = _POINTER_TO_QUESTION + struct.pack("!HHIH", NS, IN, 3600, len(target)) + target
        return Reply(header(NOERROR, answers=1, asked=1) + question + record, name, qtype, True)
    if qtype == SOA and name == zone:
        return Reply(header(NOERROR, answers=1, asked=1) + question + soa, name, qtype, True)
    # The name is ours and has no record of that type (AAAA, TXT, MX…): an
    # empty answer, with the zone's SOA so that it is not asked again at once
    # — unless that would make the answer larger than a question may be.
    if 12 + len(question) + len(soa) > MAX_QUERY_BYTES:
        return Reply(header(NOERROR, asked=1) + question, name, qtype, True)
    return Reply(header(NOERROR, authority=1, asked=1) + question + soa, name, qtype, True)


class _Limiter:
    """Answers a second for each source and for all of them: token buckets."""

    def __init__(self, now: Callable[[], float]) -> None:
        self._now = now
        self._sources: dict[str, tuple[float, float]] = {}
        self._all = (RATE_IN_ALL, now())

    def allow(self, source: str) -> bool:
        now = self._now()
        left, at = self._all
        left = min(RATE_IN_ALL, left + (now - at) * RATE_IN_ALL)
        if left < 1.0:
            self._all = (left, now)
            return False
        if len(self._sources) >= MAX_SOURCES and source not in self._sources:
            # Forged sources by the thousand: forget them all, and let the
            # limit in all do the limiting meanwhile.
            self._sources.clear()
        mine, seen = self._sources.get(source, (BURST_PER_SOURCE, now))
        mine = min(BURST_PER_SOURCE, mine + (now - seen) * RATE_PER_SOURCE)
        if mine < 1.0:
            self._sources[source] = (mine, now)
            self._all = (left, now)
            return False
        self._sources[source] = (mine - 1.0, now)
        self._all = (left - 1.0, now)
        return True


class Responder:
    """The zone's responder, on UDP and on TCP at one port."""

    def __init__(
        self,
        zone: str,
        address: str,
        record: Recorder,
        *,
        now: Callable[[], float] = time.monotonic,
    ) -> None:
        self.zone = zone.lower().strip(".")
        self.address = address
        self._record = record
        self._now = now
        self._limiter = _Limiter(now)
        self._written: list[float] = []
        self._pending = 0
        self._open = 0
        self._transport: asyncio.DatagramTransport | None = None
        self._server: asyncio.AbstractServer | None = None
        self._tasks: set[asyncio.Task] = set()
        self.port = 0
        # Counted, for the log and for tests.
        self.answered = 0
        self.refused = 0
        self.malformed = 0
        self.limited = 0
        self.hits = 0
        self.unknown = 0

    def handle(self, data: bytes, source: str) -> bytes | None:
        """The answer to one packet from ``source`` (None: none is sent), and
        — for a name that carries a token of ours — a note of the lookup."""
        if not self._limiter.allow(source):
            self.limited += 1
            return None
        reply = respond(data, self.zone, self.address)
        if reply.data is None:
            self.malformed += 1
            return None
        if not reply.ours:
            self.refused += bool(reply.name)
            return reply.data
        self.answered += 1
        token = tokens.token_in_name(reply.name, self.zone)
        if token is None:
            # Under the zone, and no token of ours in it: answered like any
            # name, and written nowhere.
            self.unknown += 1
        elif self._may_write():
            asked = f"{_TYPE_NAMES.get(reply.qtype, str(reply.qtype))} {reply.name}"
            self._note(token, source, asked)
        return reply.data

    def _may_write(self) -> bool:
        now = self._now()
        self._written = [t for t in self._written if now - t <= 60]
        if len(self._written) >= MAX_HITS_PER_MINUTE or self._pending >= MAX_PENDING:
            return False
        self._written.append(now)
        return True

    def _note(self, token: str, source: str, asked: str) -> None:
        async def write() -> None:
            try:
                wrote = await asyncio.to_thread(self._record, token, source, asked)
                self.hits += int(bool(wrote))
            except Exception:
                log.exception("a lookup could not be written down")
            finally:
                self._pending -= 1

        self._pending += 1
        task = asyncio.get_running_loop().create_task(write())
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    # ── UDP ──────────────────────────────────────────────────────────────────

    class _Udp(asyncio.DatagramProtocol):
        def __init__(self, responder: Responder) -> None:
            self.responder = responder
            self.transport: asyncio.DatagramTransport | None = None

        def connection_made(self, transport: asyncio.BaseTransport) -> None:
            self.transport = cast(asyncio.DatagramTransport, transport)

        def datagram_received(self, data: bytes, addr: tuple) -> None:
            try:
                answer = self.responder.handle(data, str(addr[0]))
            except Exception:
                log.exception("a DNS packet could not be read")
                return
            if answer is not None and self.transport is not None:
                self.transport.sendto(answer, addr)

        def error_received(self, exc: Exception) -> None:  # an ICMP error: nothing to do
            pass

    # ── TCP ──────────────────────────────────────────────────────────────────

    async def _tcp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self._open >= MAX_TCP_CONNECTIONS:
            writer.close()
            return
        self._open += 1
        try:
            peer = writer.get_extra_info("peername")
            source = str(peer[0]) if peer else ""
            for _ in range(MAX_TCP_QUERIES):
                head = await asyncio.wait_for(reader.readexactly(2), READ_TIMEOUT)
                (length,) = struct.unpack("!H", head)
                if length > MAX_QUERY_BYTES:
                    return
                data = await asyncio.wait_for(reader.readexactly(length), READ_TIMEOUT)
                answer = self.handle(data, source)
                if answer is None:
                    return
                writer.write(struct.pack("!H", len(answer)) + answer)
                await asyncio.wait_for(writer.drain(), READ_TIMEOUT)
        except (TimeoutError, asyncio.IncompleteReadError, OSError):
            pass
        finally:
            self._open -= 1
            with contextlib.suppress(Exception):
                writer.close()

    async def start(self, host: str, port: int) -> None:
        loop = asyncio.get_running_loop()
        self._transport, _ = await loop.create_datagram_endpoint(
            lambda: Responder._Udp(self), local_addr=(host, port)
        )
        self.port = self._transport.get_extra_info("sockname")[1]
        try:
            self._server = await asyncio.start_server(self._tcp, host, self.port, backlog=64)
        except OSError:
            self._transport.close()
            self._transport = None
            raise

    async def stop(self) -> None:
        if self._transport is not None:
            self._transport.close()
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
        if self._tasks:
            await asyncio.wait(self._tasks, timeout=READ_TIMEOUT)


def recorder(sessionmaker: Callable) -> Recorder:
    """Write a lookup down as a callback of kind ``dns``."""

    def record(token: str, source: str, asked: str) -> bool:
        with sessionmaker() as db:
            return store.record(db, token, source, "DNS", asked, "", store.DNS)

    return record
