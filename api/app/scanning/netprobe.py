"""Asking a network service what it is: one greeting in its own protocol.

``netscan.sweep`` opens a connection and listens. A service that speaks first
names itself there; most do not. This module is what is sent to the rest, in
a plan that says so (``service_probes``, ``udp_ports``):

- to a TCP port that accepted a connection and said nothing known: the
  greeting of the service that port usually carries, then a plain HTTP
  request, then a PostgreSQL start-up — at most ``MAX_PROBES_PER_PORT`` conversations a
  port, each on a connection of its own. What comes back is read against
  every service known here, so a Redis server on port 8000 is named Redis by
  the error it gives an HTTP request;
- to each listed UDP port: one query in the protocol of the service that port
  carries (``UDP_SERVICES``). UDP has no connection to accept, so a service
  is found only by answering, and one that does not know the query says
  nothing: a silent port is "no answer", not "closed".

Everything sent is a request a client of that protocol sends before it has
authenticated, or to learn whether it must: a ``PING``, a version request, a
status query. **No credential is sent from here** (app/scanning/netcreds.py
does that, under the destructive authorization), nothing is written, and
nothing asks the target to contact a third host (no recursive DNS query, no
multicast). The impact class is ``probes``.

A greeting can also show that a service asks for no login at all (Redis
answers ``PING`` with ``+PONG`` instead of ``-NOAUTH``): that is a fact read
off the answer, not a login tried.
"""

from __future__ import annotations

import re
import struct
from collections.abc import Callable
from dataclasses import dataclass

from app.scanning.transport import (
    TCP_OPEN,
    TCP_REFUSED,
    UDP_ANSWERED,
    UDP_CLOSED,
    UDP_REFUSED,
    ScopedHttpClient,
    Wire,
)

# The most conversations one open TCP port is given, and the most open ports
# of one host that are asked: the rest are named by their port, and said so.
MAX_PROBES_PER_PORT = 3
MAX_PROBED_PORTS_PER_HOST = 32

# What a greeting showed about logging in.
AUTH_NONE = "none"  # the service answered a client that had not authenticated
AUTH_REQUIRED = "required"  # it asked for credentials first

_PRINTABLE = re.compile(r"[^\x20-\x7e]+")


def _text(data: bytes, limit: int = 160) -> str:
    return _PRINTABLE.sub(" ", data.decode("latin-1")).strip()[:limit]


@dataclass(frozen=True)
class Answer:
    """What a service's answer to a greeting says it is."""

    service: str  # a name of ``netscan.BY_NAME``
    said: str = ""  # the answer as text, for the evidence
    software: str = ""  # ``product/version`` for the CVE matchers, "" when none
    auth: str = ""  # AUTH_NONE, AUTH_REQUIRED or "" (not shown)


# ── TCP: the greetings ───────────────────────────────────────────────────────

HTTP, REDIS, POSTGRES, MEMCACHED, ZOOKEEPER, MQTT, RDP, AJP = (
    "http",
    "redis",
    "postgres",
    "memcached",
    "zookeeper",
    "mqtt",
    "rdp",
    "ajp",
)

# An MQTT 3.1.1 CONNECT: clean session, keep-alive 30 s, a client id and no
# user name. A broker that takes anonymous clients answers CONNACK 0.
_MQTT_CONNECT = b"\x10\x15\x00\x04MQTT\x04\x02\x00\x1e\x00\x09riftscope"  # 2 + 21 bytes
TCP_GREETINGS: dict[str, bytes] = {
    HTTP: b"GET / HTTP/1.0\r\n\r\n",
    REDIS: b"PING\r\n",
    # SSLRequest (PostgreSQL protocol 3.0): length 8, code 80877103. The
    # server answers one byte, S or N, and waits.
    POSTGRES: struct.pack("!II", 8, 80877103),
    MEMCACHED: b"version\r\n",
    ZOOKEEPER: b"ruok",
    MQTT: _MQTT_CONNECT,
    # X.224 Connection Request in a TPKT (RDP negotiation: TLS offered).
    RDP: bytes.fromhex("030000130ee000000000000100080003000000"),
    # AJP13 CPing; a connector answers CPong.
    AJP: bytes.fromhex("123400010a"),
}

# The greeting for the service a port usually carries.
GREETING_BY_PORT: dict[int, str] = {
    **dict.fromkeys(
        (80, 2375, 3000, 5000, 5601, 5984, 7001, 8000, 8008, 8080, 8081, 8086, 8088, 8161, 8500,
         8888, 9000, 9090, 9200, 10000, 15672),
        HTTP,
    ),
    6379: REDIS,
    5432: POSTGRES,
    11211: MEMCACHED,
    2181: ZOOKEEPER,
    1883: MQTT,
    3389: RDP,
    8009: AJP,
}  # fmt: skip
# The greeting that shows whether a service, once named, asks for a login.
OWN_GREETING: dict[str, str] = {"Redis": REDIS, "Memcached": MEMCACHED, "MQTT": MQTT}

_SERVER = re.compile(rb"^Server:[ \t]*([^\r\n]{1,120})", re.IGNORECASE | re.MULTILINE)
_PRODUCT = re.compile(r"([A-Za-z][A-Za-z0-9_.\-]{1,40})/(\d+(?:\.\d+)+)")
_HTTP_SERVICES = (
    # (what the answer holds, the service it is, what that shows of logging in)
    (rb'"cluster_name"', "Elasticsearch", AUTH_NONE),
    (rb"Docker/", "Docker API (no TLS)", ""),
    (rb'"couchdb"', "CouchDB", ""),
    # What MongoDB answers an HTTP request on its own port.
    (rb"trying to access MongoDB over HTTP", "MongoDB", ""),
)


def read_tcp(reply: bytes) -> Answer | None:
    """What a TCP service's answer to a greeting says it is, whichever
    greeting it was given; None for an answer nothing here knows."""
    if not reply:
        return None
    if reply.startswith(b"HTTP/"):
        status = _text(reply.split(b"\r\n", 1)[0], 60)
        server = _SERVER.search(reply)
        named = _text(server.group(1), 80) if server else ""
        product = _PRODUCT.search(named)
        software = f"{product.group(1).lower()}/{product.group(2)}" if product else ""
        said = status + (f"; Server: {named}" if named else "")
        for needle, service, auth in _HTTP_SERVICES:
            # Without a login only where the server said 200 to a stranger.
            if needle in reply:
                return Answer(service, said, software, auth if b" 200" in reply[:16] else "")
        return Answer("HTTP", said, software)
    if reply.startswith(b"+PONG"):
        return Answer("Redis", "+PONG", auth=AUTH_NONE)
    if reply.startswith((b"-NOAUTH", b"-WRONGPASS")):
        return Answer("Redis", _text(reply, 60), auth=AUTH_REQUIRED)
    if reply.startswith(b"-DENIED Redis"):
        return Answer("Redis", "-DENIED (protected mode)", auth=AUTH_REQUIRED)
    if reply.startswith(b"-ERR ") and (b"command" in reply[:80] or b"redis" in reply.lower()):
        return Answer("Redis", _text(reply, 60))
    if reply.startswith(b"VERSION "):
        version = re.match(rb"VERSION (\d+(?:\.\d+)+)", reply)
        software = f"memcached/{version.group(1).decode()}" if version else ""
        return Answer("Memcached", _text(reply, 40), software, AUTH_NONE)
    if reply.startswith(b"imok"):
        return Answer("ZooKeeper", "imok", auth=AUTH_NONE)
    if len(reply) >= 4 and reply[:2] == b"\x20\x02":
        code = reply[3]
        auth = AUTH_NONE if code == 0 else AUTH_REQUIRED if code in (4, 5) else ""
        return Answer("MQTT", f"CONNACK, return code {code}", auth=auth)
    if len(reply) >= 7 and reply[:2] == b"\x03\x00" and reply[5] == 0xD0:
        return Answer("Remote Desktop (RDP)", "X.224 connection confirm")
    if reply.startswith(b"AB\x00\x01\x09"):
        return Answer("Apache JServ (AJP)", "CPong")
    if reply in (b"S", b"N"):
        return Answer("PostgreSQL", f"answered an SSL request with {reply.decode()}")
    if reply[:1] == b"E" and b"SFATAL" in reply[:16]:
        return Answer("PostgreSQL", _text(reply[5:], 80))
    return None


def _whole(greeting: str) -> Callable[[bytes], bool]:
    """When an answer to ``greeting`` is whole enough to be read."""
    if greeting == HTTP:
        return lambda got: b"\r\n\r\n" in got or len(got) >= 2048
    return lambda got: bool(got)


def greet(
    client: ScopedHttpClient,
    host: str,
    port: int,
    *,
    ports: frozenset[int],
    rate_key: str | None = None,
) -> tuple[Answer | None, list[str], bool]:
    """Ask the service on an open TCP port what it is: (what it answered or
    None, the greetings sent, whether the egress policy refused one)."""
    sent: list[str] = []
    queue = [GREETING_BY_PORT.get(port, HTTP)]
    found: Answer | None = None
    while queue and len(sent) < MAX_PROBES_PER_PORT:
        greeting = queue.pop(0)
        payload = TCP_GREETINGS[greeting]

        def talk(wire: Wire, payload: bytes = payload, greeting: str = greeting) -> bytes:
            return wire.read_until(_whole(greeting)) if wire.send(payload) else b""

        spoke = client.tcp_dialogue(
            host, port, talk, ports=ports, what=f"greeting={greeting}", rate_key=rate_key
        )
        if spoke.state == TCP_REFUSED:
            return found, sent, True
        sent.append(greeting)
        if spoke.state != TCP_OPEN:
            break  # it accepted a moment ago and no longer does: leave it alone
        answer = read_tcp(spoke.result or b"")
        if answer is not None:
            found = answer if found is None or answer.auth else found
            own = OWN_GREETING.get(answer.service)
            if own and not found.auth and own not in sent:
                queue = [own]  # named; now whether it asks for a login
                continue
            break
        # Nothing known came back: the plain request most services answer in
        # some way, then the one start-up a PostgreSQL server answers (it
        # says nothing to anything else).
        queue.extend(g for g in (HTTP, POSTGRES) if g not in sent and not queue)
    return found, sent, False


# ── UDP: one query a service ─────────────────────────────────────────────────

_XID = b"\x52\x53"  # the id every query here carries ("RS")


def _dns_query(name: tuple[bytes, ...], qtype: int, qclass: int = 1, flags: int = 0) -> bytes:
    labels = b"".join(bytes([len(part)]) + part for part in name) + b"\x00"
    return (
        _XID + struct.pack("!HHHHH", flags, 1, 0, 0, 0) + labels + struct.pack("!HH", qtype, qclass)
    )


def _ber(tag: int, body: bytes) -> bytes:
    n = len(body)
    length = (
        bytes([n]) if n < 128 else bytes([0x81, n]) if n < 256 else b"\x82" + struct.pack("!H", n)
    )
    return bytes([tag]) + length + body


def _ber_int(value: int) -> bytes:
    body = value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big", signed=True)
    return _ber(0x02, body)


def ber_read(data: bytes, at: int = 0) -> tuple[int, bytes, int]:
    """One BER element of ``data`` from ``at``: (its tag, its contents, where
    the next one starts). Raises ValueError for what is not one."""
    if at + 2 > len(data):
        raise ValueError("short")
    tag, first = data[at], data[at + 1]
    at += 2
    if first & 0x80:
        count = first & 0x7F
        if not 1 <= count <= 2 or at + count > len(data):
            raise ValueError("length")
        first = int.from_bytes(data[at : at + count], "big")
        at += count
    if at + first > len(data):
        raise ValueError("short")
    return tag, data[at : at + first], at + first


def snmp_v3_discovery() -> bytes:
    """An SNMPv3 engine discovery (RFC 3414 §4): a request with no user and
    no security, which an agent that speaks v3 answers with a report naming
    its engine. It carries no community string and asks for no object."""
    header = _ber(
        0x30, _ber_int(0x5253) + _ber_int(65507) + _ber(0x04, b"\x04") + _ber_int(3)
    )  # msgID, msgMaxSize, msgFlags (reportable), the user-based security model
    usm = _ber(
        0x30,
        _ber(0x04, b"") + _ber_int(0) + _ber_int(0) + _ber(0x04, b"") * 3,
    )  # engine id, boots, time, user name, authentication and privacy parameters
    pdu = _ber(0xA0, _ber_int(0x5253) + _ber_int(0) + _ber_int(0) + _ber(0x30, b""))
    scoped = _ber(0x30, _ber(0x04, b"") + _ber(0x04, b"") + pdu)
    return _ber(0x30, _ber_int(3) + header + _ber(0x04, usm) + scoped)


# sysDescr.0, the first object every agent has.
SYS_DESCR = bytes([0x2B, 6, 1, 2, 1, 1, 1, 0])


def snmp_get(community: str, version: int = 1) -> bytes:
    """An SNMP GET of sysDescr.0 with a community string (v2c by default)."""
    varbind = _ber(0x30, _ber(0x06, SYS_DESCR) + _ber(0x05, b""))
    pdu = _ber(0xA0, _ber_int(0x5253) + _ber_int(0) + _ber_int(0) + _ber(0x30, varbind))
    return _ber(0x30, _ber_int(version) + _ber(0x04, community.encode()) + pdu)


def snmp_read(reply: bytes) -> tuple[int, str] | None:
    """An SNMP message's (version field, what it holds as text: the engine id
    of a v3 report in hex, or the first value of a v1/v2c response). None for
    what is not an SNMP message."""
    try:
        tag, message, _ = ber_read(reply)
        if tag != 0x30:
            return None
        tag, version, at = ber_read(message)
        if tag != 0x02 or not version:
            return None
        number = int.from_bytes(version, "big")
        if number == 3:
            _t, _header, at = ber_read(message, at)
            _t, usm, at = ber_read(message, at)
            _t, fields, _ = ber_read(usm)
            _t, engine, _ = ber_read(fields)
            return 3, engine.hex()
        _t, _community, at = ber_read(message, at)
        tag, pdu, _ = ber_read(message, at)
        if tag != 0xA2:
            return None
        at = 0
        for _ in range(3):  # request id, error status, error index
            _t, _v, at = ber_read(pdu, at)
        _t, binds, _ = ber_read(pdu, at)
        _t, bind, _ = ber_read(binds)
        _t, _oid, at = ber_read(bind)
        _t, value, _ = ber_read(bind, at)
        return number, _text(value, 120)
    except (ValueError, IndexError):
        return None


def _read_dns(reply: bytes) -> Answer | None:
    if len(reply) < 12 or reply[:2] != _XID or not reply[2] & 0x80:
        return None
    rcode = reply[3] & 0x0F
    names = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
    return Answer("DNS", f"a DNS response ({names.get(rcode, f'rcode {rcode}')})")


def _read_ntp(reply: bytes) -> Answer | None:
    if len(reply) < 48 or reply[0] & 0x07 not in (2, 4):
        return None
    return Answer("NTP", f"NTP version {(reply[0] >> 3) & 0x07}, stratum {reply[1]}")


def _read_snmp(reply: bytes) -> Answer | None:
    got = snmp_read(reply)
    if got is None:
        return None
    version, said = got
    if version == 3:
        return Answer("SNMP", f"an SNMPv3 report, engine id {said[:40] or '(none)'}")
    return Answer("SNMP", f"an SNMP v{version + 1} response: {said}")


def _read_portmapper(reply: bytes) -> Answer | None:
    if len(reply) < 12 or reply[:4] != _XID * 2 or reply[4:8] != b"\x00\x00\x00\x01":
        return None
    return Answer("RPC portmapper", "an ONC RPC reply")


def _read_netbios(reply: bytes) -> Answer | None:
    if len(reply) < 12 or reply[:2] != _XID or not reply[2] & 0x80:
        return None
    return Answer("NetBIOS name service", "a node status response")


def _read_rmcp(reply: bytes) -> Answer | None:
    if len(reply) < 9 or reply[:4] != b"\x06\x00\xff\x06" or reply[8] != 0x40:
        return None
    return Answer("IPMI (RMCP)", "an RMCP presence pong")


def _read_ssdp(reply: bytes) -> Answer | None:
    if not reply.startswith(b"HTTP/1.1 200"):
        return None
    server = _SERVER.search(reply)
    return Answer(
        "SSDP (UPnP)",
        "an SSDP response" + (f"; Server: {_text(server.group(1), 80)}" if server else ""),
    )


def _read_memcached(reply: bytes) -> Answer | None:
    if len(reply) < 16 or reply[:2] != _XID or not reply[8:].startswith(b"VERSION "):
        return None
    version = re.match(rb"VERSION (\d+(?:\.\d+)+)", reply[8:])
    software = f"memcached/{version.group(1).decode()}" if version else ""
    return Answer("Memcached", _text(reply[8:], 40), software, AUTH_NONE)


@dataclass(frozen=True)
class UdpService:
    name: str
    # What is sent, in a word, for the request log and the plan.
    query: str
    payload: bytes
    read: Callable[[bytes], Answer | None]


# The UDP services asked, by the port each is on. A fixed list: a UDP service
# answers only what it knows, so a port is asked in the protocol it carries
# and no other.
UDP_SERVICES: dict[int, UdpService] = {
    # A query for the root's name servers, without the recursion bit: every
    # DNS server answers it (with the list, or with a refusal), and it sends
    # the server nowhere.
    53: UdpService("DNS", "dns-root-ns", _dns_query((), 2), _read_dns),
    # ONC RPC: the portmapper's null procedure (program 100000, version 2).
    111: UdpService(
        "RPC portmapper",
        "rpc-null",
        _XID * 2 + struct.pack("!IIIIIIIII", 0, 2, 100000, 2, 0, 0, 0, 0, 0),
        _read_portmapper,
    ),
    # A client request (mode 3) of NTP version 4.
    123: UdpService("NTP", "ntp-client", b"\x23" + b"\x00" * 47, _read_ntp),
    # NetBIOS node status of the wildcard name.
    137: UdpService(
        "NetBIOS name service",
        "nbstat",
        _XID + struct.pack("!HHHHH", 0, 1, 0, 0, 0) + b"\x20CK" + b"A" * 30 + b"\x00"
        + struct.pack("!HH", 0x21, 1),
        _read_netbios,
    ),
    161: UdpService("SNMP", "snmpv3-discovery", snmp_v3_discovery(), _read_snmp),
    # ASF presence ping (RMCP, DSP0136): what an IPMI controller answers.
    623: UdpService(
        "IPMI (RMCP)", "rmcp-ping", bytes.fromhex("0600ff06000011be80000000"), _read_rmcp
    ),
    # A search sent to the host itself, not to the multicast group.
    1900: UdpService(
        "SSDP (UPnP)",
        "ssdp-search",
        b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\n'
        b"MX: 1\r\nST: ssdp:all\r\n\r\n",
        _read_ssdp,
    ),
    # The services a host announces, asked of the host itself with the
    # unicast-response bit set (RFC 6762 §5.4).
    5353: UdpService(
        "mDNS",
        "mdns-services",
        _dns_query((b"_services", b"_dns-sd", b"_udp", b"local"), 12, 0x8001),
        lambda reply: (
            Answer("mDNS", "a multicast DNS response") if _read_dns(reply) is not None else None
        ),
    ),
    # The UDP frame header (request id, sequence 0, one datagram) and "version".
    11211: UdpService(
        "Memcached", "memcached-version", _XID + b"\x00\x00\x00\x01\x00\x00version\r\n",
        _read_memcached,
    ),
}  # fmt: skip
UDP_PORTS: tuple[int, ...] = tuple(sorted(UDP_SERVICES))
# The UDP ports a host is asked on to learn whether it is there: an answer,
# or the host's own "port unreachable", shows a host.
UDP_DISCOVERY_PORTS: tuple[int, ...] = (53, 123, 161)


@dataclass
class UdpFound:
    port: int
    service: str
    said: str = ""
    software: str = ""
    auth: str = ""


@dataclass
class UdpSweep:
    """What a UDP sweep saw, by host."""

    found: dict[str, list[UdpFound]]
    # Hosts that answered, or said "port unreachable": a host is there.
    answered: set[str]
    # Queries that got no answer of any kind, by host.
    silent: dict[str, list[int]]
    refused: int = 0
    why_refused: str = ""


def udp_sweep(
    client: ScopedHttpClient,
    hosts: list[str],
    ports: tuple[int, ...],
    rate_key: str,
    into: UdpSweep | None = None,
) -> UdpSweep:
    """One query to each listed UDP port of each host, in the protocol of the
    service that port carries. A port this module has no query for is not
    asked. ``into`` is filled as the answers come (as ``netscan.sweep``)."""
    seen = into if into is not None else UdpSweep(found={}, answered=set(), silent={})
    listed = frozenset(ports)
    for port in ports:
        service = UDP_SERVICES.get(port)
        if service is None:
            continue
        for host in hosts:
            probe = client.udp_query(
                host,
                port,
                service.payload,
                ports=listed,
                what=f"query={service.query}",
                rate_key=rate_key,
            )
            if probe.state == UDP_REFUSED:
                seen.refused += 1
                seen.why_refused = seen.why_refused or probe.detail
            elif probe.state == UDP_CLOSED:
                seen.answered.add(host)
            elif probe.state == UDP_ANSWERED:
                seen.answered.add(host)
                answer = service.read(probe.reply)
                seen.found.setdefault(host, []).append(
                    UdpFound(port, answer.service, answer.said, answer.software, answer.auth)
                    if answer is not None
                    else UdpFound(port, "unknown service", f"answered: {_text(probe.reply, 60)}")
                )
            else:
                seen.silent.setdefault(host, []).append(port)
    return seen
