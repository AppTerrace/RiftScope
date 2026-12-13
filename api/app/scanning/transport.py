"""Scoped HTTP transport — the engine's only way to reach the network.

Each request is resolved, checked against the egress policy against the
*resolved* addresses (so a host that points at a private or metadata IP is
refused), rate-limited per host, and then sent. Only non-destructive methods
are permitted. The forward proxy enforces the same policy for external engines;
this client is what the built-in baseline checks use.

A scan does not start each request from nothing: a host's addresses are kept
for RESOLVE_TTL, and the connection to the target is kept open between
requests (:class:`KeptConnections`). Neither changes what is decided — every
request passes the policy, with the addresses it will connect to, before it is
sent — only what it costs: one round trip to the target, not several.

When the scan is authenticated (:mod:`app.scanning.auth`) the client carries the
session: it logs in before the first probe, attaches the credentials/cookies to
every request, re-logs-in if the session is dropped mid-scan, and refuses to
request logout links. A login request is authorized (not an attack), so it may
use a state-changing method even on a non-destructive scan — it still passes the
same scope, window and address checks as everything else.

A target's own scan settings (:mod:`app.scanning.target_settings`) are enforced
here too, so they hold for every check, the crawl, a retest and a test login
alike: excluded paths are refused (and logged as refused), extra headers ride
on every request, and certificate verification is skipped only when the
target's owner accepted its certificate.

What a login carries beside its session is applied here as well, to the
target's own origin and nowhere else: a client certificate is presented on the
connection (the pin to the vetted address holds as before, and a kept
connection is one certificate's alone); a Digest challenge is answered; and a
signing rule signs the request last of all, once its address, headers and body
are settled and it has been vetted — it adds headers and changes nothing that
was checked.

A TLS handshake made to inspect a certificate or a protocol version
(:meth:`ScopedHttpClient.tls_probe`) is traffic to the target like any request:
it passes the same policy, rate limit, kill switch and request budget, is
logged, and connects only to the vetted address.
"""

from __future__ import annotations

import codecs
import contextlib
import errno
import functools
import http.cookiejar
import ipaddress
import os
import posixpath
import re
import selectors
import socket
import ssl
import threading
import time
import urllib.request
import warnings
import zlib
from collections import deque
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any, TypeVar
from urllib.parse import unquote, urlsplit, urlunsplit

from app.config import get_settings
from app.enums import TargetAuthKind
from app.logquiet import quiet_http_libraries
from app.scanning import exchanges, tls_groups
from app.scanning import signing as request_signing
from app.scanning import ssh_algorithms as ssh_read
from app.scanning.actions import action_word
from app.scanning.auth import (
    MIN_CAPTURED_SECRET_LENGTH,
    AuthError,
    AuthSession,
    CodeFromPerson,
    Scrubber,
    sign_in_places,
)
from app.scanning.client_cert import ClientCertificate
from app.scanning.exchanges import Exchange
from app.scanning.impact import WRITES, Declared, Impact
from app.scanning.impact import of as declared_for
from app.scanning.impact import tally as tally_impact
from app.scanning.policy import EgressContext, evaluate, normalize_host
from app.scanning.ratelimit import RateLimiter

# Whatever process loads the scan's client — the worker, the API, a tool — its
# HTTP libraries do not log request lines (app/logquiet.py).
quiet_http_libraries()

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
# State-changing methods: refused by default, permitted only inside a scan whose
# EgressContext carries allow_destructive (the two-key destructive authorization).
DESTRUCTIVE_METHODS = frozenset({"POST", "PUT", "DELETE", "PATCH"})
MAX_BODY_BYTES = 64 * 1024
# The most a check may ask for when it reads a whole file (a script bundle):
# enough for what a site ships to browsers, small enough to hold in memory.
MAX_LARGE_BODY_BYTES = 4 * 1024 * 1024
DEFAULT_USER_AGENT = "RiftScope/0.1 (+authorized assessment)"
DEFAULT_TIMEOUT = 8.0
# The request timeout bounds one wait on the socket, not the request: a server
# that sends a byte every few seconds never trips it. So each request also has
# a wall-clock limit, this many times the timeout (and at least the floor).
TOTAL_TIMEOUT_FACTOR = 4.0
MIN_TOTAL_TIMEOUT = 5.0
# How often a scan logs in again because the session looked lost, in all. More
# than this is not a dropped session but a target that answers that way.
MAX_RELOGINS = 5
# How many logins may turn out not to have been needed — the path answered
# "logged out" to the fresh session as well — before such answers are no
# longer followed up. A target with many password-protected directories would
# otherwise be logged in to once for each.
MAX_NEEDLESS_RELOGINS = 10
# How many pages a redirect led to are fetched to see whether they are a login
# page (once each).
MAX_LOGIN_PAGE_LOOKUPS = 10
# How long a host's addresses are reused before it is looked up again (the
# scope proxy keeps the same time, app/scanning/egress_proxy.py). A scan sends
# nearly all its requests to one host; looking it up before each one put a
# resolver's round trip on every request. Each request is still decided on its
# own (scope, port, window, the addresses' category) and still connects only
# to an address that was vetted.
RESOLVE_TTL = 30.0
# How long a connection a scan keeps open may sit unused before it is closed
# rather than used again. Long enough for the slowest request rate a plan can
# carry (one request in ten seconds); short enough to hold nothing open on a
# target the scan has finished with.
KEEPALIVE_SECONDS = 30.0


# How a request to a state-changing link, declined by design, is recorded in
# the request log.
ACTION_LINK_SKIPPED = "state-changing link skipped"
_ACTION_LINK = "state-changing link"
# …as a crawl's coverage counts them ("state-changing link (word)").
ACTION_LINK = _ACTION_LINK


class EgressDenied(Exception):
    def __init__(self, url: str, reasons: list[str]) -> None:
        self.url = url
        self.reasons = reasons
        super().__init__(f"Egress denied for {url}: {'; '.join(reasons)}")


def _sent_at(elapsed_ms: int) -> datetime:
    """When a request that was just answered was sent, by this machine's
    clock: now, less the time the answer took."""
    return datetime.now(UTC) - timedelta(milliseconds=max(0, int(elapsed_ms)))


class NonDestructiveViolation(Exception):
    pass


class ImpactRefused(NonDestructiveViolation):
    """A request under an impact class the scan's approved plan does not
    carry (app/scanning/impact.py)."""


class ScanHalted(Exception):
    """Raised when the kill switch, or a stop of this one scan, ends it mid-flight.
    Carries what had been sent by then, so the halted scan still accounts for it."""

    def __init__(self, message: str, requests_made: int = 0, requests_blocked: int = 0) -> None:
        super().__init__(message)
        self.requests_made = requests_made
        self.requests_blocked = requests_blocked


class RequestBudgetExhausted(Exception):
    """Raised when a scan has sent its configured maximum number of requests.

    A safety cap, not an error: the runner stops probing, keeps what it found
    and reports the run as partial.

    It is also what the run's other limits are a kind of (below): whatever
    already lets this through, or ends its asking on it, does the same for
    them. ``reached`` says which limit, in words for a person; ``final`` is
    whether the rest of the run is over with it (a budget, a time limit) or
    only what was being asked (a target that stopped answering may answer the
    next stage)."""

    final = True

    def __init__(self, limit: int) -> None:
        self.limit = limit
        super().__init__(f"Request budget of {limit} reached")

    @property
    def reached(self) -> str:
        return f"the request budget of {self.limit} was reached"


def _span(seconds: float) -> str:
    """A length of time in a person's units: 45 s, 90 min, 4 h."""
    seconds = int(round(seconds))
    if seconds >= 7200 and seconds % 3600 == 0:
        return f"{seconds // 3600} h"
    if seconds >= 120:
        return f"{seconds // 60} min"
    return f"{seconds} s"


class TimeLimitReached(RequestBudgetExhausted):
    """The scan has run for as long as its plan lets a scan run. Like a spent
    request budget: nothing more is sent, what was found is kept, and the run
    is partial."""

    def __init__(self, seconds: float) -> None:
        self.seconds = seconds
        self.limit = 0
        Exception.__init__(self, f"Time limit of {_span(seconds)} reached")

    @property
    def reached(self) -> str:
        return f"the scan's time limit of {_span(self.seconds)} was reached"


class SessionGone(RequestBudgetExhausted):
    """The scan's own session is gone and cannot be had again: a credential
    that was pasted for the target and is no longer taken, or a login that
    was repeated as often as a run repeats one. What a scan asks after that
    it asks as nobody — and a result that reads "completed" would pass for a
    test of the account. So nothing more is asked: what was found is kept,
    the stages not reached say why they did not run, and the run is partial."""

    def __init__(self, why: str) -> None:
        self.why = why
        self.limit = 0
        Exception.__init__(self, f"The scan's session is gone: {why}")

    @property
    def reached(self) -> str:
        return (
            f"the scan's session was lost and could not be established again ({self.why}): "
            "nothing more was asked without it"
        )


# How many of its own requests a scan sends between two askings of the
# logged-in check, where the target has one. A target that answers a dead
# session with the pages it shows anybody (200, no redirect, no login form)
# gives no other sign that the scan has become a visitor.
SESSION_CHECK_EVERY = 250


# How often a run that waits for a code a person types looks whether one
# has come (and whether it was halted meanwhile), in seconds.
CODE_POLL_SECONDS = 0.25


class TargetNotAnswering(RequestBudgetExhausted):
    """The target has left this many requests in a row unanswered — refused
    connections, timeouts. Asking on would take a timeout a request and look
    at nothing: what was being asked ends here. The next stage asks once
    whether the target answers again (:meth:`ScopedHttpClient.answering`)."""

    final = False

    def __init__(self, unanswered: int) -> None:
        self.unanswered = unanswered
        self.limit = 0
        Exception.__init__(self, f"The target left {unanswered} requests in a row unanswered")

    @property
    def reached(self) -> str:
        return f"the target left {self.unanswered} requests in a row unanswered"


# How many requests to one origin may go unanswered in a row before the
# asking stops (0 switches that off).
UNANSWERED_IN_A_ROW = 10
# A target that answers "too many requests": the wait it names is kept, up to
# this many seconds a time; where it names none, this many.
MAX_RETRY_AFTER = 30.0
DEFAULT_RETRY_AFTER = 2.0
# …and the run as a whole waits no longer than this on such answers: past it
# a target that keeps saying "later" is taken at its word no more, and the
# checks say they were turned away.
MAX_WAITED_ON_TARGET = 600.0
# A wait that did not help is not kept for ever: after this many waits in a
# row with no answer in between that was not another "later", the target is
# refusing, not pacing — the run stops waiting (and asking again) until it is
# answered once, and keeps to the slower rate below.
WAITS_IN_A_ROW = 3
# After this many such answers in a row the run halves its rate, down to an
# eighth of the plan's; this many answers in a row that are not, and it takes
# one halving back.
SLOW_AFTER = 3
SLOWEST = 8.0
EASE_AFTER = 20


def retry_after(headers: dict[str, str], now: datetime | None = None) -> float | None:
    """The wait a ``Retry-After`` header names, in seconds (None: it names
    none, or nothing that can be read). Both forms: a number of seconds, and
    a date."""
    raw = str(headers.get("retry-after") or "").strip()
    if not raw:
        return None
    if raw.isdigit():
        return float(raw)
    try:
        from email.utils import parsedate_to_datetime

        when = parsedate_to_datetime(raw)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return max(0.0, (when - (now or datetime.now(UTC))).total_seconds())


class RequestFailed(Exception):
    """A request was sent, or tried, and got no answer.

    ``url`` is the address as it was asked for. What the exception *says* —
    which ends up in a check's coverage, a scan's error and the process log —
    names ``shown`` instead where one is given: the same address with the
    run's credentials masked, as the request log has it."""

    def __init__(self, url: str, detail: str, shown: str | None = None) -> None:
        self.url = url
        self.detail = detail
        super().__init__(f"Request to {shown if shown is not None else url} failed: {detail}")


@dataclass
class ScopedResponse:
    url: str
    status: int
    headers: dict[str, str]
    text: str
    elapsed_ms: int
    resolved_ips: list[str]
    # The request this answers, with the answer: what a finding keeps as its
    # proof (app/scanning/exchanges.py). None from a stand-in for the client.
    exchange: Exchange | None = None


@dataclass
class RequestRecord:
    url: str
    method: str
    allowed: bool
    status: int | None
    reasons: list[str] = field(default_factory=list)
    elapsed_ms: int | None = None
    # Whether the target answered. None = read it off ``status`` (an HTTP
    # response has one). A TLS probe has no HTTP status: a server that refuses
    # a handshake has still answered, and one that completes it logs status 0.
    answered: bool | None = None
    # Who it was sent as, when not as the scan's own session (or, on a scan
    # without one, as the visitor it is): "anonymous" for a request that left
    # the session off on purpose, else the label of another account of the
    # target. An answer to one of these says nothing of the scan's session.
    who: str = ""
    # The target answered "too many requests", the wait it asked for was
    # kept, and the same request was sent once more (the next record). This
    # one is then not a request that looked at nothing.
    asked_again: bool = False
    # The impact class it was sent or refused under (app/scanning/impact.py):
    # "" where nothing named the check that sent it.
    impact: str = ""

    @property
    def got_answer(self) -> bool:
        return self.answered if self.answered is not None else self.status is not None


# What a TLS probe may ask for: the library's best handshake, or one pinned to a
# single legacy protocol version (to learn whether the server still accepts it).
TLS_LEGACY_VERSIONS: dict[str, ssl.TLSVersion] = {
    "TLSv1.0": ssl.TLSVersion.TLSv1,
    "TLSv1.1": ssl.TLSVersion.TLSv1_1,
}
# Or a handshake that offers everything this host's library has — every
# protocol version from TLS 1.0 up, every cipher suite — for a server that
# refuses the best one: to read its certificate and see what it does accept.
TLS_PERMISSIVE = "TLS-any"
# Anonymous and unencrypted suites are offered last, so a server that has
# anything better presents its certificate.
_PERMISSIVE_CIPHERS = "ALL:COMPLEMENTOFALL:+aNULL:+eNULL:@SECLEVEL=0"
# OpenSSL reasons that mean *this host* could not offer the handshake at all, so
# the attempt says nothing about the server. ("UNSUPPORTED_PROTOCOL" is not one
# of them: it is what the library says when a server answers with a version
# other than the one asked for — a server that speaks only TLS 1.0, asked for
# 1.1. That is the server's answer, and the answer is no.)
_TLS_LOCAL_FAILURES = frozenset({"NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE"})


@dataclass
class TlsHandshake:
    """What one TLS handshake attempt showed."""

    established: bool
    protocol: str = ""  # as negotiated, e.g. "TLSv1.3"
    cipher: str = ""
    cert_der: bytes | None = None  # the server's own (leaf) certificate
    # Every certificate the server sent, its own first, when the local Python
    # can say (3.13); empty otherwise.
    chain_der: tuple[bytes, ...] = ()
    # The vetted address the handshake was made with, and all the addresses
    # vetted for it that this host has a route to.
    address: str = ""
    addresses: tuple[str, ...] = ()
    error: str = ""  # why the handshake did not complete
    # Set when the handshake failed certificate verification (verify=True):
    # OpenSSL's X509 error code and its message.
    verify_code: int | None = None
    verify_message: str = ""
    # False when the local TLS library could not offer the requested protocol
    # version. Nothing was learned about the server; callers must not report.
    offered: bool = True


class TlsProbeUnsupported(Exception):
    """A direct TLS handshake cannot be made from here (outbound proxy)."""


def _resolve(host: str) -> list[str]:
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


# What one TCP connection attempt showed (``ScopedHttpClient.tcp_sweep``).
TCP_OPEN = "open"  # the connection was accepted
TCP_CLOSED = "closed"  # it was actively refused: a host is there, the port is not served
TCP_FILTERED = "filtered"  # no answer in time, or the network said unreachable
TCP_REFUSED = "refused"  # the egress policy refused it: nothing was sent
# The most a sweep keeps open at once, and the most it reads of what a service
# says first.
TCP_MAX_IN_FLIGHT = 64
TCP_BANNER_BYTES = 512
# How long a sweep waits for a connection, and then for a service to speak.
# Shorter than a request's timeout: a port that drops packets is the common
# case, and a sweep that waited ten seconds for each would take hours.
TCP_CONNECT_TIMEOUT = 3.0
TCP_BANNER_WAIT = 1.5


@dataclass
class TcpProbe:
    """One port of one host, as a TCP connection attempt found it."""

    host: str
    port: int
    state: str
    banner: bytes = b""  # what the service said first, unasked; nothing is sent
    address: str = ""  # the vetted address that was dialled
    detail: str = ""  # why it is filtered or refused


# (vetted address, port, connect timeout, banner wait) -> (state, banner).
# Production opens the connection itself; tests inject a stand-in.
TcpSender = Callable[[str, int, float, float], tuple[str, bytes]]

# ── A service asked something (``tcp_dialogue``, ``udp_query``, ``icmp_sweep``) ──
# How long one conversation with a TCP service may take in all, and how long
# one read of it waits: a greeting and its answer, or one sign-in.
TCP_DIALOGUE_TIMEOUT = 8.0
TCP_READ_WAIT = 2.0
TCP_DIALOGUE_BYTES = 4096
# What one UDP query showed.
UDP_ANSWERED = "answered"  # a datagram came back
UDP_CLOSED = "closed"  # the host said the port is not served (ICMP port unreachable)
UDP_SILENT = "silent"  # nothing came back: no service, a filter, or one that ignores this query
UDP_REFUSED = "refused"  # the egress policy refused it: nothing was sent
UDP_WAIT = 2.0
UDP_REPLY_BYTES = 2048
# What an ICMP echo showed.
ICMP_ANSWERED = "answered"
ICMP_SILENT = "silent"
ICMP_REFUSED = "refused"
ICMP_WAIT = 2.0


@dataclass
class UdpProbe:
    """One UDP port of one host, as one query found it."""

    host: str
    port: int
    state: str
    reply: bytes = b""
    address: str = ""
    detail: str = ""


@dataclass
class Dialogue:
    """One conversation with a TCP service: how the connection ended up
    (``TCP_OPEN``: it was accepted and the conversation ran), what the
    conversation returned, and why not where it did not run."""

    host: str
    port: int
    state: str
    result: Any = None
    detail: str = ""


class Wire:
    """An accepted TCP connection, for the length of one conversation: what
    is sent and read is held to one deadline, and a read that gets nothing
    in its time returns nothing instead of raising."""

    def __init__(self, sock: socket.socket, deadline: float) -> None:
        self._sock = sock
        self._deadline = deadline
        self.sent = 0

    def _left(self, wait: float) -> float:
        return max(0.05, min(wait, self._deadline - time.monotonic()))

    def send(self, data: bytes) -> bool:
        try:
            self._sock.settimeout(self._left(TCP_READ_WAIT))
            self._sock.sendall(data)
        except OSError:
            return False
        self.sent += len(data)
        return True

    def read(self, wait: float = TCP_READ_WAIT, limit: int = TCP_DIALOGUE_BYTES) -> bytes:
        """What the service says next, waiting ``wait`` at most: b"" for
        silence, and for a connection the service closed."""
        if time.monotonic() >= self._deadline:
            return b""
        try:
            self._sock.settimeout(self._left(wait))
            return self._sock.recv(limit)
        except OSError:
            return b""

    def read_until(
        self, done: Callable[[bytes], bool], wait: float = TCP_READ_WAIT, limit: int = 65536
    ) -> bytes:
        """Read until ``done`` says the answer is whole, the service falls
        silent or closes, or ``limit`` bytes are read."""
        got = b""
        while len(got) < limit and not done(got):
            more = self.read(wait)
            if not more:
                break
            got += more
        return got


def icmp_socket() -> tuple[socket.socket | None, bool, str]:
    """A socket an ICMP echo can be sent from, as (socket, whether it is a
    raw one, why there is none). The kernel's unprivileged echo socket is
    asked for first (``net.ipv4.ping_group_range``), then a raw socket, which
    takes a privilege (CAP_NET_RAW) the scanner does not usually run with."""
    why = ""
    for kind, raw in ((socket.SOCK_DGRAM, False), (socket.SOCK_RAW, True)):
        try:
            sock = socket.socket(socket.AF_INET, kind, socket.IPPROTO_ICMP)
        except OSError as e:
            why = why or str(e)
            continue
        sock.setblocking(False)
        return sock, raw, ""
    return None, False, why or "no ICMP socket"


def _icmp_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(int.from_bytes(data[i : i + 2], "big") for i in range(0, len(data), 2))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def icmp_echo_request(ident: int, seq: int) -> bytes:
    """An ICMP echo request (RFC 792): type 8, code 0, with sixteen bytes of
    data that say what sent it."""
    body = b"riftscope-echo.."
    head = bytes([8, 0, 0, 0]) + ident.to_bytes(2, "big") + seq.to_bytes(2, "big")
    check = _icmp_checksum(head + body)
    return head[:2] + check.to_bytes(2, "big") + head[4:] + body


@dataclass
class _Flight:
    """A connection attempt of a sweep that has not ended yet."""

    host: str
    port: int
    address: str
    logged: str
    started: float
    deadline: float
    connected: bool = False


# Tests inject a fake with this shape; production uses :func:`pinned_send`, which
# additionally connects to the exact address the egress policy vetted. The
# (optional) headers and body carry authentication and login form data.
Sender = Callable[
    [str, str, float, dict[str, str] | None, bytes | None], tuple[int, dict[str, str], str]
]
# (host, port, vetted ips, timeout, verify, version) -> TlsHandshake. Production
# uses :func:`pinned_tls_handshake`; tests inject a fake.
TlsSender = Callable[[str, int, list[str], float, bool, str | None], TlsHandshake]
# (host, port, vetted ips, timeout, groups, server name) -> GroupAnswer.
# Production uses :func:`app.scanning.tls_groups.ask`; tests inject a fake.
TlsGroupSender = Callable[
    [str, int, Sequence[str], float, Sequence[int], str | None], tls_groups.GroupAnswer
]
# The request log's name for a ClientHello that asks which group a server picks.
TLS_GROUPS = "TLS-GROUPS"
# (vetted address, port, connect timeout, wait, whether the scanner's
# identification line may be sent) -> Offer. Production uses
# :func:`app.scanning.ssh_algorithms.ask`; tests inject a fake.
SshSender = Callable[[str, int, float, float, bool], ssh_read.Offer]
# The request log's name for the read of an SSH server's algorithm lists, and
# how long a server has to send them.
SSH_READ = "SSH"
SSH_WAIT = 5.0


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


# Why a scan's request is refused where an outbound proxy would carry it.
ENV_PROXY = (
    "an outbound proxy is set in the environment of the process that scans, and a request "
    "through it cannot be held to the address that was vetted for it — unset the proxy for "
    "that process or add the target to NO_PROXY, or set RS_SCAN_ALLOW_ENV_PROXY=true to "
    "scan through it knowingly"
)


def env_proxies() -> list[str]:
    """The schemes the environment of this process names an outbound proxy
    for ("http", "https", "all"): empty where it names none."""
    found = urllib.request.getproxies()
    return sorted(scheme for scheme in ("http", "https", "all") if found.get(scheme))


def _outbound_proxy_applies(url: str) -> bool:
    """True when the environment routes this URL through an outbound HTTP proxy.

    Behind a forward proxy the proxy resolves the name itself, so a pin on our
    side cannot bind it (and an HTTPS tunnel cannot carry a separate SNI name);
    the request is then sent by hostname, as before."""
    parts = urlsplit(url)
    proxies = urllib.request.getproxies()
    if not (proxies.get(parts.scheme) or proxies.get("all")):
        return False
    try:
        return not urllib.request.proxy_bypass(parts.hostname or "")
    except OSError:
        return True


def _pin_url(url: str, ip: str) -> tuple[str, str]:
    """Rewrite ``url`` to connect to ``ip``; return (pinned url, Host header)."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    port = f":{parts.port}" if parts.port else ""
    ip_host = f"[{ip}]" if ":" in ip else ip
    host_header = (f"[{host}]" if ":" in host else host) + port
    pinned = urlunsplit((parts.scheme, ip_host + port, parts.path, parts.query, ""))
    return pinned, host_header


def total_timeout(timeout: float) -> float:
    """The wall-clock limit of one request whose socket timeout is ``timeout``."""
    return max(MIN_TOTAL_TIMEOUT, timeout * TOTAL_TIMEOUT_FACTOR)


class _Deadline:
    """One request's wall-clock limit, and a way to cut it short."""

    def __init__(self, seconds: float, should_abort: Callable[[], bool] | None = None) -> None:
        self.at = time.monotonic() + seconds
        self.seconds = seconds
        self.should_abort = should_abort

    def remaining(self) -> float:
        return self.at - time.monotonic()

    def over(self) -> bool:
        """No time is left, or the scan was halted: nothing more is sent."""
        return self.remaining() <= 0 or (self.should_abort is not None and self.should_abort())

    def check(self) -> float:
        """Seconds left; raises when there are none, or the scan was halted."""
        import httpcore

        if self.should_abort is not None and self.should_abort():
            raise httpcore.ReadError("the scan was halted during this request")
        left = self.remaining()
        if left <= 0:
            raise httpcore.ReadTimeout(f"the response was not complete after {self.seconds:.0f}s")
        return left


_T = TypeVar("_T")


class _DeadlineSlot:
    """The deadline of whichever request is using a kept connection at the
    moment. A connection that outlives one request is held to the limit of
    the request it is serving now, not of the one that opened it."""

    def __init__(self) -> None:
        self.current: _Deadline | None = None

    def check(self) -> float:
        if self.current is None:
            # Between requests only the pool's own housekeeping touches a
            # connection (closing one that went stale).
            return MIN_TOTAL_TIMEOUT
        return self.current.check()


def _ack_at_once(stream) -> None:
    """Ask the kernel to acknowledge what arrives on ``stream`` without its
    usual short wait (Linux; a no-op elsewhere).

    A server that writes a response's head and its body separately waits for
    the first to be acknowledged before it sends the second. On a new
    connection the acknowledgement goes out at once; on one that has carried
    a request before, the kernel holds it back for 40 ms, hoping for
    something to send it with — on every request. The setting lasts only
    until the kernel next changes its mind, so it is asked for at each read."""
    quickack = getattr(socket, "TCP_QUICKACK", None)
    if quickack is None:
        return
    with contextlib.suppress(Exception):
        sock = stream.get_extra_info("socket")
        if sock is not None:
            sock.setsockopt(socket.IPPROTO_TCP, quickack, 1)


def _ssl_context(verify: bool, certificate: ClientCertificate | None = None) -> ssl.SSLContext:
    """The TLS context of the scan's own requests: the trust store of any
    httpx client here (SSL_CERT_FILE included), and — for a target that asks
    for one — the client certificate it presents."""
    import httpx

    context = httpx.create_ssl_context(verify=verify)
    if certificate is not None:
        certificate.load_into(context)
    return context


def _deadline_transport(
    verify: bool,
    deadline: _Deadline | _DeadlineSlot,
    *,
    keepalive: float | None = None,
    on_connect: Callable[[], None] | None = None,
    certificate: ClientCertificate | None = None,
):
    """An httpx transport whose every socket read and write is held to
    ``deadline`` — the whole request, headers and body, not each wait.

    With ``keepalive`` a connection is kept that long after a response for
    the next request to the same address; without, each request opens its
    own. ``on_connect`` is called whenever a new connection is opened.
    ``certificate`` is presented in every handshake this transport makes."""
    import httpcore
    import httpx

    class Stream(httpcore.NetworkStream):
        def __init__(self, inner: httpcore.NetworkStream) -> None:
            self._inner = inner

        def _limit(self, timeout: float | None) -> float:
            left = deadline.check()
            return left if timeout is None else min(timeout, left)

        def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
            if keepalive:
                _ack_at_once(self._inner)
            return self._inner.read(max_bytes, self._limit(timeout))

        def write(self, buffer: bytes, timeout: float | None = None) -> None:
            self._inner.write(buffer, self._limit(timeout))

        def close(self) -> None:
            self._inner.close()

        def start_tls(self, ssl_context, server_hostname=None, timeout=None):
            return Stream(self._inner.start_tls(ssl_context, server_hostname, self._limit(timeout)))

        def get_extra_info(self, info: str):
            return self._inner.get_extra_info(info)

    class Backend(httpcore.NetworkBackend):
        def __init__(self) -> None:
            self._real = httpcore.SyncBackend()

        def connect_tcp(
            self, host, port, timeout=None, local_address=None, socket_options=None
        ) -> httpcore.NetworkStream:
            left = deadline.check()
            if on_connect is not None:
                on_connect()
            return Stream(
                self._real.connect_tcp(
                    host,
                    port,
                    left if timeout is None else min(timeout, left),
                    local_address,
                    socket_options,
                )
            )

        def sleep(self, seconds: float) -> None:
            self._real.sleep(seconds)

    # The same trust store as any httpx client here (SSL_CERT_FILE included).
    # Built once and handed to both: reading the CA bundle is the expensive
    # part of setting a client up.
    ssl_context = _ssl_context(verify, certificate)
    transport = httpx.HTTPTransport(verify=ssl_context)
    # httpx builds its connection pool itself and offers no way to hand it a
    # network backend; the pool is replaced with one that has ours. (Pinned by
    # tests/test_egress.py: a response dripped past the limit must be cut off.)
    transport._pool = httpcore.ConnectionPool(
        ssl_context=ssl_context,
        network_backend=Backend(),
        max_connections=4,
        max_keepalive_connections=2 if keepalive else 0,
        keepalive_expiry=keepalive,
        http1=True,
        http2=False,
    )
    return transport


def _holds_leftover_bytes(pool: Any) -> bool:
    """Whether a connection of ``pool`` has received bytes beyond the end of
    the response it last carried — an answer sent in advance, a body sent
    with the answer to a HEAD.

    The HTTP library keeps such bytes and reads them as the start of the next
    response on that connection; it offers no way to ask for them, so they are
    read off the parser each of its connections holds. (Pinned by
    tests/test_review_net.py: if a new version keeps them elsewhere, the
    tests of this say so.)"""
    try:
        for connection in pool.connections:
            parser = getattr(getattr(connection, "_connection", None), "_h11_state", None)
            if parser is not None and parser.trailing_data[0]:
                return True
    except Exception:  # noqa: BLE001 — never a reason to fail the request that was answered
        return False
    return False


@dataclass
class _HostConnections:
    """One hostname's kept connections: the client that holds them, the slot
    for the deadline of the request using one, and how many it has opened."""

    slot: _DeadlineSlot
    client: Any = None
    opened: int = 0
    pool: Any = None  # the client's connection pool, to see what a connection still holds


class _NoCookies(http.cookiejar.CookieJar):
    """A cookie jar that keeps nothing. The library's client puts every
    cookie an answer sets into its jar and sends it with each later request
    that names none of its own — and the client that keeps a scan's
    connections open serves every asker of the run. Whose cookies go with a
    request is the session's to say (``AuthSession``), never the socket's: a
    request sent as nobody would otherwise carry the session an earlier
    answer handed out, and be answered as that account."""

    def extract_cookies(self, response: Any, request: Any) -> None:
        return None

    def set_cookie(self, cookie: http.cookiejar.Cookie) -> None:
        return None


class KeptConnections:
    """The connections one scan keeps open between its requests.

    Opened fresh for each request, a connection costs a TCP handshake and,
    over HTTPS, a TLS handshake and a trust store read — several round trips
    to the target before the one that carries the request. A scan sends
    hundreds of requests to one host; kept open, a connection carries them
    one after another, as a browser's would.

    What a connection may be used for does not widen:

      - there is one set of connections per hostname (and per "verify the
        certificate or not"), so a connection whose certificate was verified
        for one name never carries a request for another name that happens
        to share its address;
      - …and per client certificate: a connection on which one account's
        certificate was presented carries that account's requests only, and
        one opened without a certificate never carries a request that is to
        present one;
      - a request is sent down a kept connection only when that connection
        leads to an address vetted *for this request* — the request is still
        addressed to the vetted addresses, in their order, and a host whose
        addresses changed gets a new connection to the new one;
      - only requests that change nothing (SAFE_METHODS, no body) go this
        way. A login or a destructive probe opens its own connection, as
        before: one that is not sent twice (below).

    A kept connection can have been closed by the target in the moment
    before it is used. The request that finds it closed, before any part of
    an answer came back, is sent once more on a new connection — once, and
    only when no connection was opened for the failed attempt."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hosts: dict[tuple[str, bool, str], _HostConnections] = {}
        self.reused = 0  # requests answered over a connection that was already open
        self.discarded = 0  # connections closed because the target had sent more than was asked

    def _for(
        self,
        key: tuple[str, bool, str],
        timeout: float,
        certificate: ClientCertificate | None = None,
    ) -> _HostConnections:
        kept = self._hosts.get(key)
        if kept is None:
            import httpx

            kept = _HostConnections(slot=_DeadlineSlot())

            def opened(kept: _HostConnections = kept) -> None:
                kept.opened += 1

            transport = _deadline_transport(
                key[1],
                kept.slot,
                keepalive=KEEPALIVE_SECONDS,
                on_connect=opened,
                certificate=certificate,
            )
            kept.pool = transport._pool
            kept.client = httpx.Client(
                timeout=timeout,
                follow_redirects=False,
                transport=transport,
                # Only used where no outbound proxy applies: keep it that way.
                trust_env=False,
                # One client carries the requests of every account of the run,
                # and of nobody: it must remember no cookie of any of them.
                cookies=_NoCookies(),
            )
            self._hosts[key] = kept
        return kept

    def _drop(self, key: tuple[str, bool, str]) -> None:
        kept = self._hosts.pop(key, None)
        if kept is not None and kept.client is not None:
            with contextlib.suppress(Exception):
                kept.client.close()

    def exchange(
        self,
        host: str,
        verify: bool,
        timeout: float,
        deadline: _Deadline,
        run: Callable[[Any, list[bool]], _T],
        certificate: ClientCertificate | None = None,
    ) -> _T:
        """``run(client, answered)`` over this host's kept connections —
        those ``certificate`` was presented on, where one is given;
        ``run`` adds to ``answered`` once a response has begun to arrive."""
        import httpx

        presented = certificate.fingerprint if certificate is not None else ""
        key = (host.rstrip(".").lower(), verify, presented)
        with self._lock:
            for attempt in (1, 2):
                kept = self._for(key, timeout, certificate)
                opened_before = kept.opened
                answered: list[bool] = []
                kept.slot.current = deadline
                try:
                    result = run(kept.client, answered)
                except (httpx.RemoteProtocolError, httpx.ReadError, httpx.WriteError):
                    # Whatever else is open to this host is no better known
                    # to be alive: the next request starts from a new one.
                    self._drop(key)
                    found_closed = kept.opened == opened_before and not answered
                    if attempt == 2 or not found_closed or deadline.over():
                        raise
                    continue  # the target had closed it: once more, on a new one
                finally:
                    kept.slot.current = None
                if kept.opened == opened_before:
                    self.reused += 1
                if _holds_leftover_bytes(kept.pool):
                    # The target sent more than the response it was asked
                    # for. Read as the answer to the next request, those bytes
                    # would put one path's evidence under another's name; the
                    # next request gets a connection that holds nothing.
                    self._drop(key)
                    self.discarded += 1
                return result
        raise AssertionError("unreachable")  # pragma: no cover

    def close(self) -> None:
        """Close every kept connection. The object can be used again after."""
        with self._lock:
            for key in list(self._hosts):
                self._drop(key)


def _is_zlib_header(head: bytes) -> bool:
    """Whether a body begins as a zlib stream does (RFC 1950)."""
    return (head[0] & 0x0F) == 8 and (head[0] >> 4) <= 7 and ((head[0] << 8) | head[1]) % 31 == 0


class _BodyDecoder:
    """Undoes a ``Content-Encoding`` we asked for, piece by piece and bounded.

    Servers do not always send what the header says. ``deflate`` is, by the
    standard, a zlib stream, and from some servers the bare deflate data
    inside one; a gzip body can be several gzip members one after another; and
    a header can claim an encoding the body never had. So the body's first
    bytes say how it is read: as what the header named when it begins that
    way; a ``deflate`` body that does not, as bare deflate; and one that is
    neither (or not gzip, under a gzip header), as the bytes that came. Every
    member of a gzip body is read. A stream that breaks after it has begun
    ends the body there: what was read so far is kept."""

    def __init__(self, encoding: str) -> None:
        encoding = encoding.strip().lower()
        self._gzip = encoding in ("gzip", "x-gzip")
        self._plain = not self._gzip and encoding != "deflate"
        self._inflate: Any = None  # chosen once the body's first two bytes are in
        self._bare = False  # reading bare deflate, which nothing announces
        self._held = b""  # what came before the reading was settled
        self.ended = False  # nothing more of the body can be read

    def _begin(self, head: bytes) -> None:
        if self._gzip:
            if head.startswith(b"\x1f\x8b"):
                self._inflate = zlib.decompressobj(16 + zlib.MAX_WBITS)
            else:
                self._plain = True
        elif _is_zlib_header(head):
            self._inflate = zlib.decompressobj()
        else:
            self._bare = True
            self._inflate = zlib.decompressobj(-zlib.MAX_WBITS)

    def feed(self, chunk: bytes, room: int) -> bytes:
        """At most ``room`` (> 0) bytes of body from the next piece off the wire."""
        if self._plain:
            return chunk
        if self._inflate is None:
            self._held += chunk
            if len(self._held) < 2:
                return b""
            chunk, self._held = self._held, b""
            self._begin(chunk)
            if self._plain:
                return chunk
        out = bytearray()
        data = chunk
        while data and len(out) < room:
            if self._inflate.eof:
                # What follows the end of a gzip member is the next member, or
                # nothing that belongs to the body.
                if not (self._gzip and data.startswith(b"\x1f\x8b")):
                    self.ended = True
                    break
                self._inflate = zlib.decompressobj(16 + zlib.MAX_WBITS)
            try:
                out += self._inflate.decompress(data, room - len(out))
            except zlib.error:
                if self._bare:
                    # Not deflate data either: the bytes are kept as they
                    # came, these and the ones that follow.
                    self._plain = True
                    return self._held + data
                self.ended = True  # broke part-way: keep what was read so far
                break
            if self._bare:
                if out or self._inflate.eof:
                    self._bare = False  # it has yielded something: it is deflate
                    self._held = b""
                elif len(self._held) < MAX_BODY_BYTES:
                    self._held += data
            # More after the end of a member is looked at above; anything left
            # for another reason is beyond what the caller has room for.
            data = self._inflate.unused_data if self._inflate.eof else b""
        return bytes(out)

    def rest(self) -> bytes:
        """What is still held when the body ends: a body too short to tell
        what it is (it is then what came)."""
        return self._held if self._inflate is None and not self._plain else b""


# The charsets a body is decoded as when it names one: text encodings in use
# on the web, by their Python codec names. Python knows many more "encodings"
# that a server may name and that are not text at all: ``punycode`` takes time
# quadratic in the body (a megabyte: half a minute, outside any deadline),
# ``idna`` and ``undefined`` raise instead of decoding. Anything not listed
# here is read as UTF-8.
_TEXT_ENCODINGS = frozenset(
    {
        "utf-8", "utf-8-sig", "ascii", "utf-16", "utf-16-le", "utf-16-be", "utf-32", "utf-32-le",
        "utf-32-be", "iso8859-1", "iso8859-2", "iso8859-3", "iso8859-4", "iso8859-5", "iso8859-6",
        "iso8859-7", "iso8859-8", "iso8859-9", "iso8859-10", "iso8859-11", "iso8859-13",
        "iso8859-14", "iso8859-15", "iso8859-16", "cp1250", "cp1251", "cp1252", "cp1253",
        "cp1254", "cp1255", "cp1256", "cp1257", "cp1258", "cp437", "cp850", "cp852", "cp866",
        "cp874", "cp932", "cp936", "cp949", "cp950", "koi8-r", "koi8-u", "mac-roman", "tis-620",
        "shift_jis", "shift_jisx0213", "euc_jp", "iso2022_jp", "gbk", "gb2312", "gb18030", "big5",
        "big5hkscs", "euc_kr", "hz", "johab",
    }
)  # fmt: skip


def _text_encoding(declared: str | None) -> str:
    """The codec to decode a body with: the charset it declares if that is a
    text encoding, else UTF-8."""
    try:
        name = codecs.lookup(declared or "utf-8").name
    except (LookupError, ValueError, TypeError):  # unknown, or not a name at all
        return "utf-8"
    return name if name in _TEXT_ENCODINGS else "utf-8"


_CHARSET = re.compile(r"charset\s*=\s*[\"']?([A-Za-z0-9._:-]{1,40})", re.I)


def body_encoding(headers: dict[str, str]) -> str:
    """The codec the body of a response with these headers was read with: the
    charset its ``Content-Type`` names when that is a text encoding, else
    UTF-8. A browser sends a form in the encoding of the page it is on."""
    named = _CHARSET.search(headers.get("content-type", ""))
    return _text_encoding(named.group(1) if named else None)


def _read_capped(resp, deadline: _Deadline | None = None, cap: int = MAX_BODY_BYTES) -> str:
    """Read at most ``cap`` bytes of the body (MAX_BODY_BYTES unless the caller
    asked for more), so a huge (or endless) response cannot exhaust the
    scanner's memory.

    The cap is applied to the bytes as decompressed here, piece by piece: left
    to the HTTP library, one small compressed piece is inflated in full before
    anyone can count it (64 kB of gzip is 67 MB of zeros)."""
    decoder = _BodyDecoder(resp.headers.get("content-encoding", ""))
    raw = bytearray()
    for chunk in resp.iter_raw():
        raw += decoder.feed(chunk, cap - len(raw))
        if len(raw) >= cap or decoder.ended:
            break
        if deadline is not None and deadline.remaining() <= 0:
            break  # a body dripped past the limit: what arrived is kept
    raw += decoder.rest()
    data = bytes(raw[:cap])
    try:
        return data.decode(_text_encoding(resp.charset_encoding), errors="replace")
    except (LookupError, ValueError):  # a codec that would not decode after all
        return data.decode("utf-8", errors="replace")


def pinned_send(
    method: str,
    url: str,
    timeout: float,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    *,
    ips: list[str] | None = None,
    user_agent: str = DEFAULT_USER_AGENT,
    verify: bool = True,
    should_abort: Callable[[], bool] | None = None,
    max_body: int = MAX_BODY_BYTES,
    connections: KeptConnections | None = None,
    certificate: ClientCertificate | None = None,
) -> tuple[int, dict[str, str], str]:
    """Send one request, connecting only to addresses the egress policy vetted.

    The whole exchange is held to :func:`total_timeout` of wall-clock time —
    connecting, the headers and the body together — and ``should_abort`` (the
    kill switch, a stop) is asked at every read, so a target that answers a
    byte at a time can neither hold a scan for days nor outlast a halt.

    Resolving the name a second time at connect would let a hostile DNS answer
    differ from the one that was checked (DNS rebinding: public address for the
    policy, internal address for the socket). So the connection goes to the
    vetted IP, with the original name kept in ``Host`` and TLS SNI — certificate
    verification still runs against the hostname.

    ``verify=False`` skips certificate verification. Only a target whose owner
    accepted its certificate (target scan settings) is sent that way; scope,
    port, window and address checks have already run and the pin still holds.

    ``connections`` are a scan's kept connections (:class:`KeptConnections`):
    a request that changes nothing is then sent down one that is already open
    to the vetted address, when there is one. Without them — and for every
    request with a body or a state-changing method — the request opens its
    own connection and closes it.

    ``certificate`` is the client certificate to present (mutual TLS). It
    changes nothing above: the connection still goes to the vetted address
    with the name in SNI, and the server's certificate is verified as it
    would be without one."""
    import httpx

    # Only encodings the capped reader can undo piece by piece.
    final_headers = {"User-Agent": user_agent, "Accept-Encoding": "gzip, deflate"}
    if headers:
        final_headers.update(headers)
    host = urlsplit(url).hostname or ""
    proxied = _outbound_proxy_applies(url)
    pin = bool(ips) and not _is_ip_literal(host) and not proxied
    attempts: list[tuple[str, dict[str, str], dict]] = []
    if pin:
        for ip in ips or []:
            pinned, host_header = _pin_url(url, ip)
            # A caller-supplied Host (never set by the engine itself) must not
            # redirect the request to another virtual host.
            hdrs = {k: v for k, v in final_headers.items() if k.lower() != "host"}
            hdrs["Host"] = host_header
            # SNI carries the name without the root dot ("example.com." is the
            # same host, but not a valid server_name).
            attempts.append((pinned, hdrs, {"sni_hostname": host.rstrip(".")}))
    else:
        attempts.append((url, final_headers, {}))

    deadline = _Deadline(total_timeout(timeout), should_abort)

    def exchange(client, answered: list[bool] | None = None) -> tuple[int, dict[str, str], str]:
        last: Exception | None = None
        for send_url, hdrs, ext in attempts:
            try:
                with client.stream(
                    method, send_url, headers=hdrs, content=body, extensions=ext, timeout=timeout
                ) as resp:
                    if answered is not None:
                        answered.append(True)
                    resp_headers = dict(resp.headers)
                    # dict() folds repeated headers into one comma-joined value,
                    # which is ambiguous for Set-Cookie (an Expires date has a
                    # comma too). Keep the cookies apart.
                    cookies = resp.headers.get_list("set-cookie")
                    if len(cookies) > 1:
                        resp_headers["set-cookie"] = "\n".join(cookies)
                    cap = min(max(max_body, MAX_BODY_BYTES), MAX_LARGE_BODY_BYTES)
                    return resp.status_code, resp_headers, _read_capped(resp, deadline, cap)
            except (httpx.ConnectError, httpx.ConnectTimeout) as e:
                last = e  # this address is unreachable; try the next vetted one
        assert last is not None  # noqa: S101 — attempts is never empty
        raise last

    if connections is not None and not proxied and body is None and method.upper() in SAFE_METHODS:
        return connections.exchange(host, verify, timeout, deadline, exchange, certificate)
    if proxied:
        # Through the environment's proxy the sockets are the library's own:
        # the limit is then applied between pieces of the body only.
        client = httpx.Client(
            timeout=timeout,
            follow_redirects=False,
            verify=_ssl_context(verify, certificate) if certificate is not None else verify,
        )
    else:
        client = httpx.Client(
            timeout=timeout,
            follow_redirects=False,
            transport=_deadline_transport(verify, deadline, certificate=certificate),
            # No proxy applies to this URL (checked above): keep it that way.
            trust_env=False,
        )
    with client:
        return exchange(client)


def _tls_context(verify: bool, version: str | None) -> ssl.SSLContext:
    """The client context for one probe. Raises ``ssl.SSLError``/``ValueError``
    when the local library cannot be configured for ``version``."""
    if verify:
        import httpx

        # The trust store the scanner's own requests use, so "not trusted" here
        # is exactly why a scan of this target would fail. The name is judged
        # separately (by the check, from the certificate), not by OpenSSL.
        ctx = httpx.create_ssl_context()
        ctx.check_hostname = False
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if version is not None:
        with warnings.catch_warnings():
            # Python warns that TLS 1.0/1.1 are deprecated — which is the point:
            # the probe asks whether the server still speaks them.
            warnings.simplefilter("ignore", DeprecationWarning)
            if version == TLS_PERMISSIVE:
                ctx.set_ciphers(_PERMISSIVE_CIPHERS)
                ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
            else:
                wanted = TLS_LEGACY_VERSIONS[version]
                # OpenSSL 3 refuses these versions at its default security level.
                ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
                ctx.minimum_version = wanted
                ctx.maximum_version = wanted
    return ctx


@functools.lru_cache(maxsize=1)
def modern_cipher_suites() -> frozenset[str]:
    """The cipher suites the scanner's own requests offer (OpenSSL's names): a
    server that completes a handshake only with a suite outside these accepts
    nothing a current client would offer."""
    return frozenset(c["name"] for c in _tls_context(True, None).get_ciphers())


def _presented_chain(tls: ssl.SSLSocket) -> tuple[bytes, ...]:
    """The certificates the server sent, as DER, its own first. Python says
    from 3.13 on; before that there is nothing to return."""
    read = getattr(tls, "get_unverified_chain", None)
    if read is None:
        return ()
    try:
        return tuple(c for c in (read() or ()) if isinstance(c, bytes))
    except (ssl.SSLError, ValueError):
        return ()


def _cannot_offer(ctx: ssl.SSLContext) -> str:
    """Why this host's library cannot even begin the handshake ``ctx`` asks
    for ("" when it can) — found out in memory, by having it write its first
    message to nowhere. A version the build or its security policy forbids
    fails right there, and nothing need be sent to learn it."""
    try:
        ctx.wrap_bio(ssl.MemoryBIO(), ssl.MemoryBIO()).do_handshake()
    except ssl.SSLWantReadError:
        return ""  # the first message is written; it waits for the server's
    except ssl.SSLError as e:
        return (e.reason or str(e))[:200]
    return ""


def _has_route(ip: str) -> bool:
    """Whether this host can send to ``ip`` at all — asked of the routing
    table with an unconnected datagram socket, which sends nothing. A host
    with no IPv6 has no route to a target's IPv6 address: no check of the scan
    reaches it, and a handshake "to" it would only ever fail here."""
    try:
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            probe.connect((ip, 9))
    except OSError:
        return False
    return True


def pinned_tls_handshake(
    host: str,
    port: int,
    ips: list[str],
    timeout: float,
    verify: bool = False,
    version: str | None = None,
) -> TlsHandshake:
    """One TLS handshake with ``host:port``, connecting only to a vetted address.

    Nothing is sent after the handshake. ``verify=True`` asks whether the chain
    is trusted (the hostname is not checked here); ``version`` pins the
    handshake to one legacy protocol version, or (``TLS_PERMISSIVE``) offers
    every version and cipher suite the local library has. Raises ``OSError``
    when no vetted address accepts the TCP connection."""
    if _outbound_proxy_applies(f"https://{host}:{port}/"):
        # Behind a forward proxy the connection would have to be tunnelled and
        # could not be pinned; say so instead of probing something else.
        raise TlsProbeUnsupported("a direct TLS handshake is not possible behind an outbound proxy")
    if version in TLS_LEGACY_VERSIONS and not (
        ssl.HAS_TLSv1 if version == "TLSv1.0" else ssl.HAS_TLSv1_1
    ):
        # Compiled out of this OpenSSL build.
        return TlsHandshake(False, offered=False, error=f"{version} is not available locally")
    try:
        ctx = _tls_context(verify, version)
    except (ssl.SSLError, ValueError) as e:
        return TlsHandshake(False, offered=False, error=str(e)[:200])
    if version is not None and (unable := _cannot_offer(ctx)):
        return TlsHandshake(False, offered=False, error=unable)

    name = host.rstrip(".")
    sni = None if _is_ip_literal(name) else name
    last: OSError | None = None
    for ip in ips or [host]:
        try:
            sock = socket.create_connection((ip, port), timeout=timeout)
        except OSError as e:
            last = e  # this address is unreachable; try the next vetted one
            continue
        try:
            with ctx.wrap_socket(sock, server_hostname=sni) as tls:
                cipher = tls.cipher()
                return TlsHandshake(
                    True,
                    protocol=tls.version() or "",
                    cipher=cipher[0] if cipher else "",
                    cert_der=tls.getpeercert(binary_form=True),
                    chain_der=_presented_chain(tls),
                    address=ip,
                )
        except ssl.SSLCertVerificationError as e:
            return TlsHandshake(
                False,
                error=str(e)[:200],
                verify_code=e.verify_code,
                verify_message=e.verify_message,
                address=ip,
            )
        except ssl.SSLError as e:
            local = (e.reason or "") in _TLS_LOCAL_FAILURES
            return TlsHandshake(
                False, offered=not local, error=(e.reason or str(e))[:200], address=ip
            )
        except OSError as e:
            # The server closed or reset the connection mid-handshake: it
            # answered, and the answer was no.
            return TlsHandshake(False, error=(str(e) or type(e).__name__)[:200], address=ip)
        finally:
            with contextlib.suppress(OSError):
                sock.close()
    assert last is not None  # noqa: S101 — the loop ran at least once
    raise last


_SLASHES_RE = re.compile(r"/{2,}")


def _origin(url: str) -> str:
    """Scheme, host and port of ``url``: what answers, or does not."""
    parts = urlsplit(url)
    return f"{parts.scheme.lower()}://{(parts.hostname or '').lower()}:{url_port(url)}"


def url_port(url: str) -> int:
    """The TCP port a URL connects to (its explicit port, or the scheme's)."""
    parts = urlsplit(url)
    return parts.port or (443 if parts.scheme.lower() == "https" else 80)


def _path_as_served(path: str) -> str:
    """``path`` as the laxest common server would read it: a backslash taken
    for a slash, ``;parameters`` dropped from each segment, repeated slashes
    merged, ``.`` and ``..`` resolved."""
    segments = [segment.split(";", 1)[0] for segment in path.replace("\\", "/").split("/")]
    # Merged before the dots are resolved: normpath keeps a leading "//".
    merged = _SLASHES_RE.sub("/", "/".join(segments))
    resolved = posixpath.normpath(merged) if merged.startswith("/") else merged
    if merged.endswith("/") and not resolved.endswith("/"):
        resolved += "/"
    return resolved


def path_is_excluded(url: str, prefixes: tuple[str, ...]) -> str | None:
    """The excluded prefix ``url``'s path falls under, or None.

    The path is compared as written and as a server may read it: percent-
    decoded (an encoded slash included), ``.`` and ``..`` resolved, repeated
    slashes merged, a backslash taken for a slash, ``;parameters`` dropped
    from each segment — and without regard to letter case, since many servers
    have none. So ``/a/../admin/``, ``/%61dmin/``, ``//admin/``, ``/Admin/``
    and ``/;x/admin/`` do not slip past an ``/admin`` exclusion. A path a
    strict server would serve as something else is refused too: leaving a
    page alone that was not excluded costs little, requesting one that was
    is what the setting exists to prevent."""
    if not prefixes:
        return None
    raw = urlsplit(url).path or "/"
    decoded = unquote(raw)
    forms = {raw, decoded, _path_as_served(raw), _path_as_served(decoded)}
    forms |= {form.casefold() for form in forms}
    for prefix in prefixes:
        if any(form.startswith((prefix, prefix.casefold())) for form in forms):
            return prefix
    return None


OUTSIDE_FUNCTIONS = "Focus scan: the address is not one of the functions this scan was approved for"


@functools.cache
def _function_pattern(template: str) -> re.Pattern[str]:
    """One approved function's path as a pattern: a ``{placeholder}`` stands
    for one segment that is not empty; everything else is as written. A
    trailing slash makes no difference."""
    parts = []
    for segment in template.strip().split("?", 1)[0].strip("/").split("/"):
        if "{" in segment or "}" in segment:
            # A placeholder with text around it (``{id}.json``) still fills
            # one segment and no more.
            literal = re.split(r"\{[^{}/]*\}", segment)
            parts.append("[^/]+".join(re.escape(piece) for piece in literal))
        else:
            parts.append(re.escape(segment))
    return re.compile("/" + "/".join(parts) + "/?", re.IGNORECASE)


def path_outside_functions(url: str, templates: tuple[str, ...]) -> bool:
    """Whether ``url``'s path is none of the approved functions' paths
    (``templates``, as a specification writes them). The path has to be one
    of them as written **and** with what is literally in it resolved (``.``
    and ``..`` segments, repeated slashes, ``;parameters``, a backslash): an
    address that leaves a function that way is outside.

    What fills a ``{placeholder}`` is the function's own input, whatever it
    holds — an attack class the plan lists puts its payload there, an
    encoded slash or encoded dots included — as long as it is one segment
    of the address as written. The paths a person excluded are held
    separately and more strictly, percent-decoded (:func:`path_is_excluded`).
    With no templates nothing is outside."""
    if not templates:
        return False
    raw = urlsplit(url).path or "/"
    forms = {raw, _path_as_served(raw)}
    patterns = [_function_pattern(t) for t in templates]
    return not all(any(p.fullmatch(form) for p in patterns) for form in forms)


def _merge_headers(*layers: dict[str, str] | None) -> dict[str, str]:
    """Combine header sets; a later layer wins, whatever the name's letter case
    (``x-api-key`` and ``X-API-Key`` are one header on the wire)."""
    out: dict[str, str] = {}
    for layer in layers:
        for name, value in (layer or {}).items():
            for existing in [k for k in out if k.lower() == name.lower()]:
                del out[existing]
            out[name] = value
    return out


def _cookie_of(headers: dict[str, str] | None) -> str:
    return next((v for k, v in (headers or {}).items() if k.lower() == "cookie"), "")


def _cookies_together(session: str, own: str) -> str:
    """The session's cookies, and after them those of a request's own that the
    session holds none of by that name. A page's own cookie — the half of a
    request-forgery token that travels as one, a message for the next page —
    goes with the form it came with, as in a browser; a cookie the session
    holds is never replaced by a request's."""
    held = {pair.split("=", 1)[0].strip() for pair in session.split(";")}
    more = [
        pair.strip()
        for pair in own.split(";")
        if pair.strip() and pair.split("=", 1)[0].strip() not in held
    ]
    return "; ".join([session, *more]) if more else session


def _tcp_begin(address: str, port: int) -> tuple[socket.socket | None, str]:
    """Start a TCP connection to ``address`` without waiting for it. Returns
    (the socket, "") or (None, why it could not even be started)."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.setblocking(False)
        error = sock.connect_ex((address, port))
    except OSError as e:
        sock.close()
        return None, str(e)
    if error not in (0, errno.EINPROGRESS, errno.EWOULDBLOCK):
        sock.close()
        return None, os.strerror(error)
    return sock, ""


class ScopedHttpClient:
    def __init__(
        self,
        ctx: EgressContext,
        *,
        rate_limiter: RateLimiter,
        resolver: Callable[[str], list[str]] = _resolve,
        sender: Sender | None = None,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        timeout: float = DEFAULT_TIMEOUT,
        halt_check: Callable[[], bool] | None = None,
        on_record: Callable[[RequestRecord], None] | None = None,
        auth: AuthSession | None = None,
        user_agent: str = DEFAULT_USER_AGENT,
        max_requests: int = 0,
        excluded_paths: tuple[str, ...] = (),
        only_paths: tuple[str, ...] = (),
        extra_headers: dict[str, str] | None = None,
        verify_tls: bool = True,
        tls_sender: TlsSender | None = None,
        keep_connections: bool = False,
        tcp_sender: TcpSender | None = None,
        tls_group_sender: TlsGroupSender | None = None,
        ssh_sender: SshSender | None = None,
        max_seconds: float = 0,
        unanswered_in_a_row: int = UNANSWERED_IN_A_ROW,
        clock: Callable[[], float] = time.monotonic,
        action_words: Iterable[str] = (),
        allow_env_proxy: bool | None = None,
    ) -> None:
        self.ctx = ctx
        self.rate_limiter = rate_limiter
        self.resolver = resolver
        # None = the built-in sender, pinned to the vetted address.
        self.sender = sender
        self.now = now
        self.timeout = timeout
        self.user_agent = user_agent
        # Hard cap on requests actually sent (0 = unlimited).
        self.max_requests = max_requests
        self.sent = 0
        # How long the run may go on sending, from the moment this client was
        # made (0 = as long as it takes).
        self.max_seconds = max_seconds
        self._clock = clock
        self._began = clock()
        # Requests to an origin left unanswered in a row, and how many of
        # those end the asking (0 = never). ``_probing``: the one request
        # that asks whether a target that stopped answering does again.
        self.unanswered_in_a_row = unanswered_in_a_row
        self._unanswered: dict[str, int] = {}
        self._probing = False
        # Answers that said "too many requests" (429, or 503 naming a wait),
        # how long the run waited on them in all, and how often it slowed
        # itself down for them.
        self.throttled = 0
        self.waited_on_target = 0.0
        self.slowed = 0
        self._throttled_run = 0
        self._calm_run = 0
        self._waits_in_a_row = 0
        # The target's own scan settings: path prefixes never requested, headers
        # sent on every request (a probe's own headers, then the credentials,
        # win), and whether its certificate is verified.
        self.excluded_paths = tuple(excluded_paths)
        # A Focus scan that stays on its functions: the paths of the functions
        # a person approved, as their specification writes them. A request of
        # the scan's own to any other path is refused here, whatever asked
        # for it. Signing the scan's accounts in and out is not held to them:
        # a sign-in page is not a function, and a scan signs in or does not
        # run. Empty: every path in scope may be asked.
        self.only_paths = tuple(only_paths)
        self.extra_headers = dict(extra_headers or {})
        self.verify_tls = verify_tls
        # Whether a request may go through an outbound proxy the environment
        # names (None: as the installation is configured — it may not, unless
        # RS_SCAN_ALLOW_ENV_PROXY says so).
        self.allow_env_proxy = (
            get_settings().scan_allow_env_proxy if allow_env_proxy is None else allow_env_proxy
        )
        # Words this target's settings add to those that mark a link as doing
        # something when it is asked for (app/scanning/actions.py).
        self.action_words = frozenset(action_words)
        # What is sending now, as the request log names it, and what it
        # declared (app/scanning/impact.py). None: nothing named it (a client
        # no run drives), and the context alone decides what may be sent.
        self.sending = ""
        self._declared: Declared | None = None
        # Who says what a name declared: the table as it stands, or — set by
        # the run — the table as it stands in the run's plan.
        self.declares: Callable[[str], Declared] = declared_for
        # The impact classes the run's approved plan carries. None: not
        # restricted (a client built by hand); the runner always sets it.
        self.carries: frozenset[Impact] | None = None
        # Set while the sign-in machinery sends: its requests are a class of
        # their own, whatever check was at work when a session had to be made.
        self._impact_now: Impact | None = None
        # What was sent, counted by label and class: {label: {class: n}}.
        self.sent_by: dict[str, dict[str, int]] = {}
        # The addresses a POST may be sent to without the destructive
        # authorization: the functions a person marked as only reading
        # (patterns of whole paths; set by the run from its plan). Empty: none.
        self.reads_only: tuple[str, ...] = ()
        # None = the built-in handshake, pinned to the vetted address.
        self.tls_sender = tls_sender
        # None = the built-in connection attempt, to the vetted address.
        self.tcp_sender = tcp_sender
        # None = the built-in ClientHello, to the vetted address.
        self.tls_group_sender = tls_group_sender
        # None = the built-in read of an SSH opening, at the vetted address.
        self.ssh_sender = ssh_sender
        # TCP connection attempts made by sweeps. They have a bound of their
        # own (hosts times ports, in the plan) and are not counted against
        # ``max_requests``, which is about requests.
        self.probes = 0
        self.halt_check = halt_check
        self.on_record = on_record  # e.g. a scan's live request log
        self.auth = auth
        # Further accounts of the target this client was handed (``sign_in``),
        # by the label their requests are logged under. A request is sent as
        # one of them only when it says so (``session=``).
        self._others: dict[int, tuple[AuthSession, str]] = {}
        # Who the request being sent is sent as ("" = the scan itself).
        self._sending_as = ""
        # …and the session that goes with that: another account's while a
        # request is sent as it or it signs in (None = the scan's own), and
        # whether the request is sent as nobody. What a login carries beside
        # its session — a client certificate, a Digest answer, a signature —
        # is this account's.
        self._session_now: AuthSession | None = None
        self._anonymous_now = False
        # Who is asked for a code a sign-in wants from a person, and waits
        # for it: set by whoever runs a scan that can be waited on
        # (app/scanning/code_wait.py). None: nobody is asked, and a sign-in
        # that needs a person fails saying so.
        self.code_from_person: CodeFromPerson | None = None
        # The headers the last request left with, the signature and a Digest
        # answer included: what its record of proof shows.
        self._sent_headers: dict[str, str] | None = None
        # How many requests of the scan's browser left without the signature
        # the target's rule asks for (their body was not this client's to
        # hash).
        self.not_signed = 0
        # Mask any credential (static secrets + captured cookies) out of logged
        # URLs — an API key carried in the query string must not leak to the log.
        # Every account's: a request as another account is logged like any other.
        # And the secrets the run itself made (:meth:`also_mask`): the
        # password of an account a test made on the target.
        self._made_secrets: list[str] = []
        self._scrub: Callable[[str | None], str] = lambda s: s or ""
        self._rescrub()
        self.records: list[RequestRecord] = []
        # The last requests of the run with their answers, newest last: where
        # a finding's proof is looked for when its check named none
        # (app/scanning/exchanges.py). In memory only, and bounded.
        self.exchanges: deque[Exchange] = deque(maxlen=exchanges.REMEMBERED)
        self.exchange_seq = 0
        # Logging in again mid-scan: how often it was done, and the paths that
        # answered "logged out" again straight after a fresh login — they answer
        # that way with a session too (a directory behind its own password).
        self.relogins = 0
        # Requests answered as logged out that were not sent again after the
        # fresh login, because they carried a body or change state.
        self.not_sent_again = 0
        self._logged_out_anyway: set[str] = set()
        # Logins that turned out not to have been needed (the path answers
        # "logged out" to a fresh session too). They are not counted against
        # the session, but they are not made without limit either.
        self._needless_relogins = 0
        self._not_followed_up = False
        # Where the session was lost (the number of the request that showed
        # it) and why, while it is lost; and the stretches it was lost for
        # before a later login brought it back: (lost at, why, back at).
        self._lost_at: int | None = None
        # The request count at which the logged-in check was last asked.
        self._session_checked_at = 0
        self._lost_why = ""
        self._session_gaps: list[tuple[int, str, int]] = []
        # Pages a redirect led to, by path: whether each holds a login form.
        self._login_pages: dict[str, bool] = {}
        # What the client keeps between requests so that each one does not
        # start from nothing: the addresses a host resolved to (host -> (stale
        # at, addresses)) and, for a caller that asked for it and closes the
        # client when it is done (a scan), the connections open to the target.
        self._resolved: dict[str, tuple[float, list[str]]] = {}
        self._connections = KeptConnections() if keep_connections else None

    def not_answering(self, url: str) -> bool:
        """Whether the origin of ``url`` has left so many requests in a row
        unanswered that nothing more is asked of it for now."""
        limit = self.unanswered_in_a_row
        return bool(limit) and self._unanswered.get(_origin(url), 0) >= limit

    def answering(self, url: str) -> bool:
        """Whether the target at ``url`` can be asked: at once where it has
        been answering, else by asking it once more — a GET, which counts,
        waits its turn and is logged like any request. An answer of any kind
        opens it again; silence leaves it closed.

        A halt, a spent budget or a time limit met on the way is not this
        method's to judge: it is raised as anywhere."""
        if not self.not_answering(url):
            return True
        self._probing = True
        try:
            self._egress_send("GET", url, self.extra_headers or None, None)
        except (RequestFailed, EgressDenied):
            return False
        finally:
            self._probing = False
        return True

    def _paced_by(
        self, url: str, status: int, headers: dict[str, str], *, again: bool = False
    ) -> bool:
        """What an answer says about the run's pace. Returns whether the
        target asked for a wait that was kept — the request can then be sent
        once more. ``again``: this is the answer to a request that was sent
        once more already; it is counted, and never waited on in its turn.

        429, or 503 that names a wait, is the target saying "not now": the
        next request to that host waits what it named (a few seconds where it
        named nothing), up to MAX_RETRY_AFTER a time and MAX_WAITED_ON_TARGET
        a run. Three such answers in a row and the run halves its rate; a
        stretch of answers that are not, and it takes a halving back. The
        rate never goes above the plan's.

        A target that answers every request so is not pacing the run, it is
        refusing it: after WAITS_IN_A_ROW waits with nothing but "later" in
        between, no more are kept until it answers once."""
        named = retry_after(headers, self.now()) if status in (429, 503) else None
        if status != 429 and named is None:
            self._throttled_run = 0
            self._waits_in_a_row = 0
            self._calm_run += 1
            if self._calm_run >= EASE_AFTER and self.rate_limiter.factor > 1:
                self.rate_limiter.ease()
                self._calm_run = 0
            return False
        self.throttled += 1
        self._calm_run = 0
        self._throttled_run += 1
        if self._throttled_run >= SLOW_AFTER and self.rate_limiter.factor < SLOWEST:
            self.rate_limiter.slow_down(SLOWEST)
            self.slowed += 1
            self._throttled_run = 0
        if again or self._waits_in_a_row >= WAITS_IN_A_ROW:
            return False
        wait = min(MAX_RETRY_AFTER, named if named is not None else DEFAULT_RETRY_AFTER)
        if self.waited_on_target + wait > MAX_WAITED_ON_TARGET:
            return False
        self._waits_in_a_row += 1
        self.waited_on_target += wait
        self.rate_limiter.hold(urlsplit(url).hostname or "", wait)
        return True

    def count_external(self, requests: int) -> None:
        """Count ``requests`` that something else sent to the target on this
        run's behalf — an engine, through the scope proxy — against the run's
        request budget, as its own are counted. They are not this client's
        requests: its records and its request count stay its own."""
        self.sent += max(0, int(requests))

    @property
    def seconds_left(self) -> float | None:
        """How long the run may still go on sending (None: it has no time
        limit; never below 0)."""
        if not self.max_seconds:
            return None
        return max(0.0, self.max_seconds - (self._clock() - self._began))

    @property
    def budget_left(self) -> int | None:
        """How many requests the run may still send (None: it has no budget)."""
        if not self.max_requests:
            return None
        return max(0, self.max_requests - self.sent)

    def close(self) -> None:
        """Close the connections kept open to the target. Call it when the
        run is over; the client still works afterwards (it opens new ones)."""
        if self._connections is not None:
            self._connections.close()

    def __enter__(self) -> ScopedHttpClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @property
    def connections_reused(self) -> int:
        """How many requests went down a connection that was already open."""
        return self._connections.reused if self._connections is not None else 0

    def _addresses(self, host: str) -> list[str]:
        """``host``'s addresses, looked up at most once in RESOLVE_TTL. An
        answer with no addresses is not kept, and neither is one the target
        then failed to answer on (see :meth:`_forget_addresses`): the next
        request asks again."""
        key = host.lower()
        cached = self._resolved.get(key)
        if cached is not None and cached[0] > time.monotonic():
            return list(cached[1])
        ips = self.resolver(host)
        if ips:
            self._resolved[key] = (time.monotonic() + RESOLVE_TTL, list(ips))
        return ips

    def _forget_addresses(self, url: str) -> None:
        """A request to ``url`` got no answer: its host may have moved, so
        the next request looks it up again rather than trusting what is kept."""
        self._resolved.pop((urlsplit(url).hostname or "").lower(), None)

    def _rescrub(self) -> None:
        """Rebuild the mask from every session this client holds: what each
        was configured with, and what each has been handed since."""
        sessions = [s for s in (self.auth, *(s for s, _label in self._others.values())) if s]
        made = list(getattr(self, "_made_secrets", ()))
        if not sessions and not made:
            self._scrub = lambda s: s or ""
            return
        stated: list[str] = [*made]
        captured: list[str] = []
        for session in sessions:
            a, b = session.secret_parts()
            stated.extend(a)
            captured.extend(b)
        self._scrub = Scrubber(tuple(stated), tuple(captured))

    def also_mask(self, *values: str) -> None:
        """Secrets the run made itself — the password of an account a test
        made on the target — masked from the next request on, wherever the
        sessions' secrets are: the log, a finding's proof, a picture."""
        added = [v for v in values if v and len(v) >= 3 and v not in self._made_secrets]
        if added:
            self._made_secrets.extend(added)
            self._rescrub()

    def account_names(self) -> set[str]:
        """The user names of every account this run holds, lower-cased: the
        scan's own and each further one, whichever way it signs in. What a
        class that guesses at sign-ins must not guess for — a wrong password
        too many locks an account the run needs."""
        names: set[str] = set()
        for session in (self.auth, *(s for s, _label in self._others.values())):
            spec = getattr(session, "spec", None)
            if spec is None:
                continue
            fields = getattr(spec, "login_fields", None) or {}
            for value in (fields.get(getattr(spec, "username_field", "")), spec.username):
                if value:
                    names.add(str(value).lower())
        return names

    def secret_strings(self) -> list[str]:
        """Every credential of every session of this run, as text: what the
        scan's browser blanks in a page before it takes a picture of it."""
        out: set[str] = set(self._made_secrets)
        for session in (self.auth, *(s for s, _label in self._others.values())):
            if session is None:
                continue
            stated, captured = session.secret_parts()
            out.update(s for s in stated if s and len(s) >= 3)
            out.update(s for s in captured if s and len(s) >= MIN_CAPTURED_SECRET_LENGTH)
        return sorted(out, key=len, reverse=True)

    def masked(self, text: str | None) -> str:
        """``text`` with every credential of every session of this run masked."""
        return self._scrub(text)

    def _record(self, rec: RequestRecord) -> None:
        if self._sending_as and not rec.who:
            rec.who = self._sending_as
        if not rec.impact and self._declared is not None:
            rec.impact = self._class_of(rec.method, rec.url).value
        if rec.impact and rec.allowed:
            tally_impact(self.sent_by, self.sending, rec.impact)
        self.records.append(rec)
        if self.on_record is not None:
            self.on_record(rec)

    # ── impact classes (app/scanning/impact.py) ──────────────────────────────

    def now_sending(self, label: str) -> None:
        """What sends from here on, as the request log names it: its
        declaration decides what it may send, and its requests are counted
        under it. A name nothing declared is held to reading."""
        self.sending = str(label)
        self._declared = self.declares(str(label))

    def may_write(self) -> bool:
        """Whether what is sending now may send a request that changes state:
        the scan holds both keys of the destructive authorization, and what
        is sending declared that it writes in such a scan. A client nothing
        named a check to is decided by the context alone."""
        if not self.ctx.allow_destructive:
            return False
        if self._declared is None:
            return True
        if self._declared.in_scan(True) not in WRITES:
            return False
        return self.carries is None or bool(self.carries & WRITES)

    def _class_of(self, method: str, url: str) -> Impact:
        """The impact class of one request of what is sending now: its
        declared class — or, for a request that writes (by its method, or a
        link named for an action) from something whose own class is lower,
        the class it declared for a scan that holds both keys. A request of
        the sign-in machinery is ``signs_in`` whatever was at work."""
        if self._impact_now is not None:
            return self._impact_now
        declared = self._declared or self.declares("")
        own = declared.impact
        if own in WRITES:
            return own
        writes = method.upper() in DESTRUCTIVE_METHODS and not (
            method.upper() == "POST" and self.marked_reads_only(url)
        )
        if not writes:
            try:
                writes = action_word(url, self.action_words) is not None
            except ValueError:
                writes = False
        if not writes:
            return own
        risen = declared.in_scan(True)
        return risen if risen in WRITES else Impact.CHANGES_STATE

    def _carried(self, method: str, url: str) -> None:
        """Refuse a request under a class the run's plan does not carry.
        Nothing is asked of a client no run drives."""
        if self._declared is None or self.carries is None:
            return
        impact = self._class_of(method, url)
        if impact in self.carries:
            return
        why = f"impact class not carried by this scan's plan: {impact.value}"
        self._record(
            RequestRecord(self._scrub(url), method, False, None, [why], impact=impact.value)
        )
        raise ImpactRefused(f"{method} {self._scrub(url)}: {why}")

    @contextlib.contextmanager
    def _signing_in(self) -> Iterator[None]:
        """While the sign-in machinery sends: its requests are ``signs_in``."""
        was = self._impact_now
        self._impact_now = Impact.SIGNS_IN
        try:
            yield
        finally:
            self._impact_now = was

    def count_sent(self, label: str, impact: Impact | str) -> None:
        """One request something else sent for this run (an engine, through
        the scope proxy), counted with the client's own."""
        tally_impact(self.sent_by, label, impact)

    @property
    def request_count(self) -> int:
        return len(self.records)

    def prepare(self) -> None:
        """Log in before the first probe — a form login — or, for credentials
        that are sent as they are, run the target's logged-in check if it has
        one.

        Raises :class:`AuthError` if the login can't be completed or the check
        does not pass, so the scan fails loudly rather than silently running
        unauthenticated."""
        if self.auth is not None:
            self._hand(self.auth, "the scan's own account", may_ask=True)
            self.auth.ensure_logged_in(self._login_send)
            # Captured session cookies are secrets too; refresh the scrubber.
            self._rescrub()

    def _hand(self, session: AuthSession, label: str, *, may_ask: bool) -> None:
        """Give a session what it needs of this client to sign in: a browser,
        word of a secret it was handed meanwhile (so that the mask holds it
        before the next line of the log is written), and — where the run may
        wait on a person for this account — who to ask for a code."""
        session.browser_sign_in = self._browser_sign_in
        session.label = label
        session.secrets_changed = self._rescrub
        session.code_from_person = self.code_from_person if may_ask else None

    def sign_in(
        self,
        session: AuthSession,
        label: str = "",
        *,
        without_code: bool = False,
        may_ask: bool = False,
    ) -> None:
        """Hand this client another account of the target, and sign it in
        (a form login, or the logged-in check of credentials sent as they
        are). Requests are sent as it only where they say so (``session=``).

        Its secrets are masked from here on, before its login is sent.
        ``without_code`` signs in up to the step that asks for a one-time
        code and leaves the code unsent (app/scanning/session_checks.py).
        ``may_ask`` lets the sign-in wait for a code a person types, where
        its login needs one: for an account of the run, signed in once — not
        for a session a check opens beside it, which fails instead.
        Raises :class:`AuthError` when the login is refused."""
        if session is self.auth:
            raise ValueError("the scan's own session is signed in by prepare()")
        self._others[id(session)] = (session, label or "another account")
        self._rescrub()
        self._sending_as = self._others[id(session)][1]
        self._session_now = session
        self._hand(session, self._sending_as, may_ask=may_ask)
        try:
            session.login(self._login_send, without_code=without_code)
        finally:
            self._sending_as = ""
            self._session_now = None
            self._rescrub()

    def wait_for_code(self, take: Callable[[], str | None], seconds: float) -> str | None:
        """Wait up to ``seconds`` for ``take`` to hand over a code a person
        typed (None: none yet). While it waits, nothing is sent — and what
        ends a run ends the wait: the kill switch and a stop of this scan
        are asked as before every request, and the run's time limit goes on
        running. None when nobody typed one in time."""
        until = time.monotonic() + max(0.0, seconds)
        while True:
            self._halt_guard()
            if self.max_seconds and self._clock() - self._began >= self.max_seconds:
                raise TimeLimitReached(self.max_seconds)
            code = take()
            if code:
                return code
            if time.monotonic() >= until:
                return None
            time.sleep(CODE_POLL_SECONDS)

    def send_code(self, session: AuthSession, code: str | None = None) -> tuple[bool, str]:
        """Send one code at the code step of a session this client signed in
        up to its code (``sign_in(…, without_code=True)``): ``code``, or the
        account's own. A request of the login like any other of it, logged
        under the session's label."""
        self._sending_as = self._label_of(session)
        self._session_now = session
        try:
            return session.try_code(self._login_send, code)
        finally:
            self._sending_as = ""
            self._session_now = None
            self._rescrub()

    def _label_of(self, session: AuthSession) -> str:
        held = self._others.get(id(session))
        if held is None:
            raise ValueError("a request is sent as an account only after sign_in() of it")
        return held[1]

    def end_session(self, session: AuthSession, url: str) -> ScopedResponse:
        """GET a logout address as ``session`` — one of the further accounts,
        never the scan's own: the one request a scan sends that ends a
        session, and only a session opened to be ended. Everything else of a
        request holds: the scope, the excluded paths, the rate, the budget,
        the kill switch, the log."""
        if session is self.auth:
            raise ValueError("the scan's own session is never ended")
        label = self._label_of(session)
        self._halt_guard()
        skip = self.would_skip(url)
        if skip is not None and skip != "logout link":
            self._record(RequestRecord(self._scrub(url), "GET", False, None, [skip], who=label))
            raise EgressDenied(url, [skip])
        # Ending a session opened to be ended is signing an account out.
        with self._signing_in():
            return self._dispatch("GET", url, None, MAX_BODY_BYTES, None, False, session)

    def _halt_guard(self) -> None:
        if self.halt_check is not None and self.halt_check():
            raise ScanHalted(
                "Scanning halted",
                requests_made=self.request_count,
                requests_blocked=sum(1 for r in self.records if not r.allowed),
            )

    def request(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        *,
        max_body: int = MAX_BODY_BYTES,
        body: bytes | None = None,
        anonymous: bool = False,
        session: AuthSession | None = None,
    ) -> ScopedResponse:
        """Send one probe. ``headers`` are extra request headers a check needs
        (e.g. an ``Origin`` to test a CORS policy); the session's own credentials
        are applied on top, so a probe can never replace them. ``max_body`` lets
        a check that reads a whole file (a script bundle) ask for more of the
        body than a page needs — never more than MAX_LARGE_BODY_BYTES.

        ``body`` is what a state-changing request carries (a form's fields, a
        file): only a method the destructive authorization allows may have
        one. ``anonymous`` sends the request without the scan's session — a
        guessed login is made as someone who is not signed in — and an answer
        to it is never taken for the session having been lost. ``session``
        sends it as another account of the target (one handed over with
        :meth:`sign_in`) in place of the scan's own: the same request in every
        other respect, and its answer says nothing of the scan's session
        either — nobody is signed in again because another account was
        turned away."""
        method = method.upper()
        if session is self.auth:
            session = None
        if session is not None:
            self._label_of(session)  # ValueError for one this client was not handed
        self._halt_guard()
        self._session_guard()
        if session is not None and session.refresh_due():
            # Another account's token that is about to end: renewed as the
            # scan's own is. (One that is turned away is not followed up.)
            self._renew(session)
        skip = self.would_skip(url)
        if skip == "logout link":
            # Never follow a logout/session-ending link during a scan.
            self._record(
                RequestRecord(self._scrub(url), method, False, None, ["logout link skipped"])
            )
            raise EgressDenied(url, ["authentication: logout link skipped to keep the session"])
        if skip is not None and skip.startswith(_ACTION_LINK):
            # A link that does something each time it is asked for is left
            # alone by the crawl and by every probe alike: a check sends the
            # same URL some forty times over.
            self._record(
                RequestRecord(self._scrub(url), method, False, None, [ACTION_LINK_SKIPPED])
            )
            raise EgressDenied(
                url, [f"{skip}: not requested without the destructive authorization"]
            )
        # A state-changing method is allowed only for an explicitly authorized
        # destructive scan, and there only to what declared that it writes
        # (app/scanning/impact.py); everything else stays non-destructive.
        authorized_destructive = method in DESTRUCTIVE_METHODS and self.may_write()
        # …or, for a POST alone, to a function a person marked as one that
        # only reads (a search sent by POST): their word, given one function
        # at a time in the Function Catalog, and nobody else's.
        if (
            method not in SAFE_METHODS
            and not authorized_destructive
            and not (method == "POST" and self.marked_reads_only(url))
        ):
            raise NonDestructiveViolation(
                f"{method} is not allowed — "
                + (
                    f"{self.sending} declared that it sends nothing that changes state"
                    if self.ctx.allow_destructive and method in DESTRUCTIVE_METHODS
                    else "RiftScope is non-destructive by default"
                )
            )
        if body is not None and method not in DESTRUCTIVE_METHODS:
            raise NonDestructiveViolation(f"{method} with a body is not a request a scan sends")
        self._carried(method, url)
        resp = self._dispatch(method, url, headers, max_body, body, anonymous, session)
        auth = self.auth
        if (
            not anonymous
            and session is None
            and auth is not None
            and self._looks_logged_out(auth, url, resp)
        ):
            resp = self._log_in_again(auth, method, url, headers, max_body, resp, body)
        return resp

    def _log_in_again(
        self,
        auth: AuthSession,
        method: str,
        url: str,
        headers: dict[str, str] | None,
        max_body: int,
        resp: ScopedResponse,
        body: bytes | None = None,
    ) -> ScopedResponse:
        """The session was dropped mid-scan: establish it again and send the
        same request once more — unless it had a body or changes state (see
        below). When that fails the session is lost, and said to be — the
        next logged-out answer tries again, MAX_RELOGINS times in all, rather
        than the scan quietly going on without one."""
        if self.relogins >= MAX_RELOGINS:
            self._session_lost(
                f"the target answered as logged out again after {self.relogins} fresh logins"
            )
            return resp
        if self._needless_relogins >= MAX_NEEDLESS_RELOGINS:
            self._not_followed_up = True
            return resp
        seen_at = self.request_count
        if (body is not None or method in DESTRUCTIVE_METHODS) and self._check_passes(auth):
            # This request is not sent again (see below), so a fresh login
            # could not show that its path answers this way to everyone. The
            # target's logged-in check can, and it passes with the session as
            # it stands: the session was not lost. The answer is this
            # request's own — a token the request itself carried was turned
            # away, a sign-in form refused what a test typed into it. Nobody
            # is signed in again for it, and the path is not followed up
            # again; the session is still watched by every other path and by
            # the check itself.
            self._logged_out_anyway.add(urlsplit(url).path)
            return resp
        # A token that can be renewed is renewed first: one request, where a
        # whole sign-in is several — and for pasted credentials the only way
        # there is.
        renewed = auth.can_refresh and self._renew(auth)
        if renewed:
            if body is not None or method in DESTRUCTIVE_METHODS:
                # (As below: the session is back, this request is not sent
                # again.)
                self.not_sent_again += 1
                self._session_back()
                return resp
            again = self._dispatch(method, url, headers, max_body, body)
            if not self._says_logged_out(auth, url, again):
                self._session_back()
                return again
            resp = again  # the renewed token is turned away as well
        if not (auth.spec.signs_in or auth.spec.logged_in_url):
            # Pasted credentials with nothing to ask: without a refresh
            # address this answer would not have been followed up at all.
            # With a token just renewed it is the path that answers so.
            if renewed:
                self._logged_out_anyway.add(urlsplit(url).path)
                self._needless_relogins += 1
            return resp
        auth.invalidate()
        try:
            auth.login(self._login_send)
        except AuthError as e:
            self.relogins += 1
            self._session_lost(f"re-login failed: {e}", seen_at)
            return resp  # couldn't re-establish the session; return as-is
        self._rescrub()
        if body is not None or method in DESTRUCTIVE_METHODS:
            # The session is back for whatever is asked next. This request is
            # not sent again: it carried a body or changes state, and a login
            # page for an answer does not say the first one did nothing — an
            # order placed twice is not what a test of it was approved for.
            # The caller gets the answer it was given: logged out.
            self.relogins += 1
            self.not_sent_again += 1
            if self._lost_at is not None:
                self._session_gaps.append((self._lost_at, self._lost_why, self.request_count))
                self._lost_at = None
            return resp
        resp = self._dispatch(method, url, headers, max_body, body)
        if self._says_logged_out(auth, url, resp):
            # Fresh session, same answer: this path says so to everyone. The
            # login was not needed, and is not held against the session.
            self._logged_out_anyway.add(urlsplit(url).path)
            self._needless_relogins += 1
        else:
            self.relogins += 1
        if self._lost_at is not None:
            self._session_gaps.append((self._lost_at, self._lost_why, self.request_count))
            self._lost_at = None
        return resp

    def _check_passes(self, auth: AuthSession) -> bool:
        """Whether the target's logged-in check passes with the session as it
        stands. False where the target has no check, where the check fails,
        and where it was not asked or not answered — which says nothing of
        the session, and leaves what was known of it as it was."""
        if not auth.spec.logged_in_url:
            return False
        was = auth.verified
        try:
            auth._verify(self._login_send)
        except AuthError:
            return False
        except (EgressDenied, RequestFailed):
            auth.verified = was
            return False
        self._session_checked_at = self.request_count
        return True

    def _session_back(self) -> None:
        """The session stands again: what was lost is a stretch, not the end."""
        if self._lost_at is not None:
            self._session_gaps.append((self._lost_at, self._lost_why, self.request_count))
            self._lost_at = None

    def _renew(self, session: AuthSession) -> bool:
        """Renew ``session``'s token through its refresh address — a request
        of the login, vetted and logged like one. True when it was renewed.
        The mask holds the new token before anything else is written."""
        mine = session is self.auth
        if not mine:
            self._sending_as, self._session_now = self._label_of(session), session
        try:
            renewed = session.refresh(self._login_send)
        finally:
            if not mine:
                self._sending_as, self._session_now = "", None
            self._rescrub()
        return renewed

    @property
    def refreshes(self) -> int:
        """How often a refresh address renewed a session of this run."""
        sessions = (self.auth, *(s for s, _label in self._others.values()))
        return sum(s.refreshes for s in sessions if s is not None)

    def _session_guard(self) -> None:
        """Before a request of the run: is the scan's own session still to be
        had? Three things are looked at, none of which sends anything unless
        the logged-in check is due or a token is renewed.

        A token that is about to end is renewed, where the target has a
        refresh address. A token that says it has ended is taken at its word.
        A session that
        is lost and cannot be made again — pasted credentials, or a login
        already repeated MAX_RELOGINS times — ends the asking
        (:class:`SessionGone`). And every SESSION_CHECK_EVERY requests the
        logged-in check is asked again, where the target has one."""
        auth = self.auth
        if auth is None or not auth.spec.active or not auth.established:
            return
        if self._lost_at is None and auth.refresh_due():
            self._renew(auth)
        if self._lost_at is None and not auth.spec.signs_in:
            ended = auth.expired()
            if ended:
                self._session_lost(ended)
        if self._lost_at is not None and (not auth.spec.signs_in or self.relogins >= MAX_RELOGINS):
            raise SessionGone(self._lost_why)
        if (
            auth.spec.logged_in_url
            and self._lost_at is None
            and self.request_count - self._session_checked_at >= SESSION_CHECK_EVERY
        ):
            self._session_checked_at = self.request_count
            self._ask_the_check_again(auth)

    def _ask_the_check_again(self, auth: AuthSession) -> None:
        """Ask the target's logged-in check with the session as it stands. A
        session that fails it is made again where it can be (a login); where
        it cannot, or the login fails too, it is lost — and the guard that
        called this ends the asking."""
        seen_at = self.request_count
        try:
            auth._verify(self._login_send)
            return
        except AuthError as first:
            why = str(first)
        except (EgressDenied, RequestFailed):
            return  # not asked, or not answered: that says nothing of the session
        if auth.can_refresh and self._renew(auth):
            # Renewed: does the check pass with the new token?
            try:
                auth._verify(self._login_send)
            except (AuthError, EgressDenied, RequestFailed):
                pass
            else:
                self._session_gaps.append(
                    (seen_at, f"the logged-in check failed: {why}"[:300], self.request_count)
                )
                return
        if auth.spec.signs_in and self.relogins < MAX_RELOGINS:
            auth.invalidate()
            self.relogins += 1
            try:
                auth.login(self._login_send)
            except AuthError as again:
                why = f"re-login failed: {again}"
            else:
                self._rescrub()
                self._session_gaps.append(
                    (seen_at, f"the logged-in check failed: {why}"[:300], self.request_count)
                )
                return
        self._session_lost(f"the logged-in check no longer passes: {why}", seen_at)
        raise SessionGone(self._lost_why)

    def _session_lost(self, why: str, at: int | None = None) -> None:
        if self._lost_at is None:
            self._lost_at = at if at is not None else self.request_count
            self._lost_why = self._scrub(why)[:300]

    @property
    def session_unstable(self) -> bool:
        """The scan stopped logging in again: it had done so MAX_RELOGINS times."""
        return self.relogins >= MAX_RELOGINS

    @property
    def session_state(self) -> str:
        """What became of the scan's session, in one word:

        ``"none"``        the scan carries no credentials;
        ``"verified"``    something showed the credentials are accepted — the
                          logged-in check passed, or the login was answered
                          with a session;
        ``"unverified"``  the credentials are sent, and nothing shows that
                          they are accepted (:attr:`session_note` says why);
        ``"lost"``        the session was dropped and could not be
                          established again: what was requested since then
                          was requested without it."""
        auth = self.auth
        if auth is None or not auth.spec.active:
            return "none"
        if self._lost_at is not None:
            return "lost"
        if not auth.verified or self._not_followed_up:
            return "unverified"
        return "verified"

    @property
    def session_was_lost(self) -> bool:
        """Whether the session was lost at some point of the run — also when
        a later login brought it back."""
        return self._lost_at is not None or bool(self._session_gaps)

    @property
    def session_note(self) -> str:
        """What a reader of the scan should know about its session, as a
        sentence ("" when there is nothing to say)."""
        auth = self.auth
        if auth is None or not auth.spec.active:
            return ""
        parts: list[str] = []
        if self._lost_at is not None:
            parts.append(f"session lost at request {self._lost_at}: {self._lost_why}")
        for lost_at, why, back_at in self._session_gaps[:3]:
            parts.append(
                f"the session was lost at request {lost_at} ({why}) and established again "
                f"at request {back_at}; the requests in between were sent without it"
            )
        if self._lost_at is None:
            if not auth.verified and auth.unverified_reason:
                parts.append(f"the session is not verified: {auth.unverified_reason}")
            if self._not_followed_up:
                parts.append(
                    f"{self._needless_relogins} paths answered as logged out to a fresh session "
                    "too; logged-out answers after that were not followed up with a login"
                )
        return "; ".join(parts)

    def _looks_logged_out(self, auth: AuthSession, url: str, resp: ScopedResponse) -> bool:
        """Whether to log in again because of this response. Not for a request
        the credentials were not sent with, and not for a path already seen to
        answer this way with a fresh session."""
        if not auth.carries_to(url) or urlsplit(url).path in self._logged_out_anyway:
            return False
        return self._says_logged_out(auth, url, resp)

    def _says_logged_out(self, auth: AuthSession, url: str, resp: ScopedResponse) -> bool:
        """Whether ``resp`` says the session is gone: by its status, by leading
        to the login, or by being the login form in place of the page."""
        if auth.is_logged_out(resp.status, resp.headers, url, resp.text):
            return True
        return self._redirects_to_a_login_page(auth, url, resp)

    def _redirects_to_a_login_page(self, auth: AuthSession, url: str, resp: ScopedResponse) -> bool:
        """A redirect to a page that is not the configured login URL can still
        be "please sign in": the login URL of an API login is not a page, and
        a form's action is not the page that shows it. The page a redirect
        leads to is looked at once (same origin only, and never more than
        MAX_LOGIN_PAGE_LOOKUPS pages in a run): does it hold a login form?"""
        if not auth.spec.signs_in or not auth.established:
            return False
        target = auth.redirect_target(resp.status, resp.headers, url)
        if target is None or not auth.carries_to(target):
            return False
        path = urlsplit(target).path
        known = self._login_pages.get(path)
        if known is None:
            if len(self._login_pages) >= MAX_LOGIN_PAGE_LOOKUPS or self.would_skip(target):
                return False
            self._login_pages[path] = False  # one look per path, whatever comes of it
            try:
                page = self._dispatch("GET", target)
            except (EgressDenied, RequestFailed):
                return False
            known = 200 <= page.status < 300 and auth.is_login_page(
                page.text, target, any_login_form=True
            )
            self._login_pages[path] = known
        return known

    def marked_reads_only(self, url: str) -> bool:
        """Whether ``url`` is the address of a function a person marked as
        only reading (:attr:`reads_only`: patterns of whole paths)."""
        if not self.reads_only:
            return False
        try:
            path = urlsplit(url).path or "/"
        except ValueError:
            return False
        return any(re.fullmatch(pattern, path) for pattern in self.reads_only)

    def would_skip(self, url: str) -> str | None:
        """Why the client would refuse ``url`` before any policy check — "excluded
        path", "logout link" or "state-changing link (word)" — or None. The
        crawl asks first, so it does not queue (or log a refusal for) links it
        will never be allowed to follow."""
        if path_is_excluded(url, self.excluded_paths) is not None:
            return "excluded path"
        if self.auth is not None and self.auth.should_skip(url):
            return "logout link"
        if not self.may_write():
            # A scan asks with GET and takes GET for reading. A link named for
            # what it does (/cart/add, ?delete=1) is not read by asking.
            try:
                word = action_word(url, self.action_words)
            except ValueError:  # not a URL that can be taken apart
                word = None
            if word is not None:
                return f"{_ACTION_LINK} ({word})"
        return None

    def _decorate(
        self, url: str, own: dict[str, str] | None, auth: AuthSession | None = None
    ) -> tuple[str, dict[str, str]]:
        """The URL and headers to send: the target's extra headers, then the
        request's own, then the credentials — each later layer wins. Cookies
        are the one header both of the last two may have a say in: the
        session's stand, and the request's own go along where the session has
        none of that name. ``auth`` is the account it is sent as (the scan's
        own when none is named)."""
        auth = auth or self.auth
        if auth is None:
            return url, _merge_headers(self.extra_headers, own)
        send_url, creds = auth.decorate(url, {})
        headers = _merge_headers(self.extra_headers, own, creds)
        session, mine = _cookie_of(creds), _cookie_of(own)
        if session and mine:
            headers = _merge_headers(headers, {"Cookie": _cookies_together(session, mine)})
        return send_url, headers

    def _dispatch(
        self,
        method: str,
        url: str,
        extra: dict[str, str] | None = None,
        max_body: int = MAX_BODY_BYTES,
        body: bytes | None = None,
        anonymous: bool = False,
        session: AuthSession | None = None,
    ) -> ScopedResponse:
        """One probe: apply auth, egress-check, rate-limit, send, record. An
        ``anonymous`` one carries the target's extra headers and its own, and
        nothing of the session: neither its credentials nor what it answers
        (a cookie it sets belongs to whoever just tried to sign in). One sent
        as another account (``session``) carries that account's credentials,
        and what it answers is that account's."""
        auth = None if anonymous else (session or self.auth)
        if anonymous:
            send_url, headers = url, _merge_headers(self.extra_headers, extra)
        else:
            send_url, headers = self._decorate(url, extra, auth)
        who = "anonymous" if anonymous else (self._label_of(session) if session else "")
        self._sending_as = who
        self._session_now, self._anonymous_now = session, anonymous
        self._sent_headers = None
        try:
            status, resp_headers, text, elapsed, ips = self._egress_send(
                method, send_url, headers or None, body, max_body
            )
            if self._paced_by(send_url, status, resp_headers) and method in SAFE_METHODS:
                # Asked too fast, and told so: the wait is kept (the limiter
                # holds the next request for it) and the same request is sent
                # once more, as a person would. Not one with a body: what
                # that did, it may have done.
                if self.records and self.records[-1].status == status:
                    self.records[-1].asked_again = True
                status, resp_headers, text, elapsed, ips = self._egress_send(
                    method, send_url, headers or None, body, max_body
                )
                self._paced_by(send_url, status, resp_headers, again=True)
        finally:
            self._sending_as = ""
            self._session_now, self._anonymous_now = None, False
        # As it left: with a Digest answer and a signature where it had them.
        headers = self._sent_headers if self._sent_headers is not None else headers
        # The mask as it stood when this was sent: a session the answer
        # renews is in the request, and is no longer in the mask afterwards.
        sent_with = self._scrub
        if (
            auth is not None
            and "set-cookie" in resp_headers
            and auth.carries_to(url)
            and auth.absorb(resp_headers)
        ):
            # A session cookie the target renewed with this answer: the next
            # request carries the new value, and the log masks it.
            self._rescrub()
        renewed = self._scrub

        def scrub(text: str | None) -> str:
            return renewed(sent_with(text))

        self.exchange_seq += 1
        exchange = Exchange(
            method=method,
            url=send_url,
            request_headers={"User-Agent": self.user_agent, **(headers or {})},
            request_body=body,
            status=status,
            response_headers=resp_headers,
            response_text=text[: exchanges.MAX_REMEMBERED_BODY],
            elapsed_ms=elapsed,
            who=who,
            seq=self.exchange_seq,
            scrub=scrub if renewed is not sent_with else sent_with,
            sent_at=_sent_at(elapsed),
        )
        self.exchanges.append(exchange)
        return ScopedResponse(
            url=send_url,
            status=status,
            headers=resp_headers,
            text=text,
            elapsed_ms=elapsed,
            resolved_ips=ips,
            exchange=exchange,
        )

    def _login_send(
        self, method: str, url: str, headers: dict[str, str], body: bytes | None
    ) -> tuple[int, dict[str, str], str]:
        """Low-level sender handed to the auth session for login / check requests.

        Scope- and window-checked like any request, but not method-restricted:
        authenticating is authorized, not a destructive probe on the target."""
        # The target's extra headers ride on the login too (a WAF allow-list
        # header must reach the login page); what the login itself sets wins.
        ctx = self._refresh_context(url)
        extra = self.extra_headers if ctx is None else {}
        with self._signing_in():
            status, resp_headers, text, _elapsed, _ips = self._egress_send(
                method.upper(), url, _merge_headers(extra, headers) or None, body, ctx=ctx
            )
        return status, resp_headers, text

    def _refresh_context(self, url: str) -> EgressContext | None:
        """The scope a login's request to ``url`` is vetted in when it is not
        the scan's own: the one address beside the target's own hosts a login
        of this client's may ask — the refresh address of the account that is
        signing in, at a sign-in host its settings name, over https (a
        refresh token is not sent to another host in the clear). None for
        every other address: the scan's scope decides, as for any request."""
        session = self._session_now or self.auth
        host = normalize_host(urlsplit(url).hostname or "")
        if session is None or host in self.ctx.allowed_hosts:
            return None
        spec = session.spec
        hosts = self._recorded(frozenset(spec.sign_in_hosts))
        if (
            not spec.refresh_url
            or url != spec.refresh_url
            or urlsplit(url).scheme.lower() != "https"
            or host not in sign_in_places(hosts)[0]
        ):
            return None
        return self.login_context(hosts)

    # ── a login the scan's browser signs in to ───────────────────────────────

    def _recorded(self, sign_in_hosts: frozenset[str]) -> frozenset[str]:
        """``sign_in_hosts`` less the ones the project's authorization on
        record does not name. The gate refuses a target whose login names
        such a host before a scan starts; this is the same rule where the
        request is made, for whatever reached here another way."""
        permitted = self.ctx.sign_in_permitted
        if permitted is None:
            return sign_in_hosts
        return frozenset(h for h in sign_in_hosts if h.lower().partition(":")[0] in permitted)

    def login_context(self, sign_in_hosts: frozenset[str]) -> EgressContext:
        """The scan's scope with the hosts a browser login may also reach
        while it signs in (single sign-on): named in the login's settings by
        whoever set it up, and nothing else's to use."""
        sign_in_hosts = self._recorded(sign_in_hosts)
        if not sign_in_hosts:
            return self.ctx
        names, served_on = sign_in_places(sign_in_hosts)
        ports = self.ctx.allowed_ports
        return replace(
            self.ctx,
            allowed_hosts=self.ctx.allowed_hosts | names,
            allowed_ports=None if ports is None else ports | served_on,
        )

    def admit_login(
        self, method: str, url: str, sign_in_hosts: frozenset[str] = frozenset()
    ) -> tuple[str, dict[str, str], str]:
        """Vet a request the scan's browser makes while it signs in
        (render_page.cjs, ``login``), as :meth:`admit` vets a rendered
        page's — with what signing in needs and a page does not get: any
        method (signing in is authorized, as for a form login), and the
        login's sign-in hosts beside the target's own. No session is added:
        there is none yet. The target's extra headers go to the target only.
        The address is logged without its query, which at a sign-in host
        carries the codes of the exchange."""
        method = method.upper()
        self._halt_guard()
        host = normalize_host(urlsplit(url).hostname or "")
        own = host in self.ctx.allowed_hosts
        logged = self._scrub(url.split("?", 1)[0].split("#", 1)[0])
        if not own and host not in sign_in_places(self._recorded(sign_in_hosts))[0]:
            reason = (
                "a sign-in host the project's authorization on record does not name"
                if host in sign_in_places(sign_in_hosts)[0]
                else "not the target, and not a sign-in host of its login"
            )
            self._record(RequestRecord(logged, method, False, None, [reason], who="login"))
            raise EgressDenied(url, [reason])
        _ips, logged = self._vet(
            url, method, ctx=None if own else self.login_context(sign_in_hosts), logged=logged
        )
        return url, dict(self.extra_headers) if own else {}, logged

    def _browser_sign_in(self, session: AuthSession, code: str) -> dict[str, Any] | None:
        """Sign a browser login in: a browser of this client's own, started
        for the login and gone when it is done. The session it brings back is
        the target's — the cookies of the target's own host — wherever the
        login itself is served."""
        from app.scanning import render

        spec = session.spec

        if not render.available():
            raise AuthError(
                "this login is signed in to with a browser, and none is installed on this scanner"
            )
        browser = render.Renderer(
            self,
            session.base_url or spec.login_url,
            user_agent=self.user_agent,
            verify_tls=self.verify_tls,
            halt_check=self.halt_check,
            request_timeout=self.timeout,
            sign_in_hosts=frozenset(spec.sign_in_hosts),
            # The account that is signing in presents its own certificate.
            certificate=self._certificate_of(session),
        )
        try:
            browser.start()
        except render.RenderUnavailable as e:
            raise AuthError(f"the browser this login needs did not start ({str(e)[:200]})") from e
        try:
            # Whatever the browser asks while it signs in is the sign-in's.
            with self._signing_in():
                return browser.sign_in(
                    spec, code, ask_code=session.person_code if spec.code_from_person else None
                )
        finally:
            browser.close()

    def _vet(
        self,
        url: str,
        method: str,
        *,
        ctx: EgressContext | None = None,
        logged: str | None = None,
    ) -> tuple[list[str], str]:
        """The checks every outbound connection passes, in order: kill switch /
        stop, the target's excluded paths, the egress policy (scope, port,
        window, resolved addresses), the request budget, then the rate limiter.
        Returns (vetted ips, url as logged); raises when refused. ``ctx``: a
        scope other than the scan's own (a login's, with its sign-in hosts);
        ``logged``: the address as it is written down, when not as sent."""
        self._halt_guard()
        logged_url = logged if logged is not None else self._scrub(url)
        excluded = path_is_excluded(url, self.excluded_paths)
        if excluded is not None:
            self._record(RequestRecord(logged_url, method, False, None, ["excluded path skipped"]))
            raise EgressDenied(
                url, [f"target scan settings: paths under {excluded} are excluded from scans"]
            )
        if (
            self.only_paths
            and ctx is None
            and self._impact_now != Impact.SIGNS_IN
            # The one GET by which a run tells whether a target that stopped
            # answering answers again (``answering``) asks the base address.
            and not self._probing
            and path_outside_functions(url, self.only_paths)
        ):
            self._record(RequestRecord(logged_url, method, False, None, [OUTSIDE_FUNCTIONS]))
            raise EgressDenied(url, [OUTSIDE_FUNCTIONS])
        if self.sender is None and not self.allow_env_proxy and _outbound_proxy_applies(url):
            # (With a stand-in sender nothing is dialled, and no proxy is in
            # anybody's way.) The address below would be vetted, and the proxy
            # would then look the name up for itself and connect where it
            # found it: not a request this client can answer for.
            self._record(RequestRecord(logged_url, method, False, None, [ENV_PROXY]))
            raise EgressDenied(url, [ENV_PROXY])
        host = urlsplit(url).hostname or ""
        ips = self._addresses(host)
        decision = evaluate(ctx or self.ctx, host, ips, self.now(), url_port(url))
        if not decision.allowed:
            self._record(RequestRecord(logged_url, method, False, None, decision.reasons))
            raise EgressDenied(url, decision.reasons)
        if self.max_requests and self.sent >= self.max_requests:
            raise RequestBudgetExhausted(self.max_requests)
        if self.max_seconds and self._clock() - self._began >= self.max_seconds:
            raise TimeLimitReached(self.max_seconds)
        if not self._probing and self.not_answering(url):
            raise TargetNotAnswering(self._unanswered[_origin(url)])
        # The wait for this request's turn gives way to a halt, and a request
        # whose turn came after one is not sent: at a slow rate the wait is
        # long, and "halted" must mean nothing more leaves — a handshake too.
        self.rate_limiter.acquire(host, interrupt=self.halt_check)
        self._halt_guard()
        self.sent += 1
        return ips, logged_url

    # ── what a login carries beside its session ──────────────────────────────

    def _sender(self) -> AuthSession | None:
        """The account the request being sent is sent as (None: as nobody)."""
        if self._anonymous_now:
            return None
        return self._session_now or self.auth

    def _certificate_of(self, session: AuthSession | None) -> ClientCertificate | None:
        """The client certificate ``session``'s connections present: its own,
        else the target's — which is how a connection to this target is made
        at all — unless the target's certificate is its whole credential
        (kind "certificate"): then it is the target's account, and another
        account, or nobody, is not sent with it."""
        own = self.auth
        gate = (
            own.spec.client_certificate
            if own is not None and own.spec.kind != TargetAuthKind.CERTIFICATE
            else None
        )
        if session is None:
            return gate
        return session.spec.client_certificate or (gate if session is not own else None)

    def own_certificate(self) -> ClientCertificate | None:
        """The certificate the scan's own connections to the target present
        (None: it has none). For whatever sends on the scan's behalf — its
        browser — and must present the same one."""
        return self._certificate_of(self.auth)

    def _certificate_for(self, url: str) -> ClientCertificate | None:
        """The certificate to present for the request being sent to ``url``,
        or None: over https, and to the target's own origin, only."""
        if urlsplit(url).scheme.lower() != "https":
            return None
        session = self._sender()
        certificate = self._certificate_of(session)
        holder = session if session is not None else self.auth
        if certificate is None or holder is None or not holder.carries_to(url):
            return None
        return certificate

    def _withholds_certificate(self, url: str) -> bool:
        """Whether the request being sent leaves the target's certificate
        off on purpose (sent as nobody, or as an account that has none, to a
        target whose certificate is its account). One that then gets no
        answer says nothing about whether the target answers."""
        own = self.auth
        return (
            own is not None
            and own.spec.client_certificate is not None
            and own.carries_to(url)
            and self._certificate_for(url) is None
        )

    def _as_sent(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None,
        body: bytes | None,
        *,
        body_known: bool = True,
    ) -> dict[str, str]:
        """``headers`` as the request leaves with them: with the answer to
        the Digest challenge the account holds, and — last of all, when
        everything else of the request is settled — the signature its rule
        asks for. To the target's own origin only; a request sent as nobody
        gets neither. ``body_known`` False is for a request something else
        sends with a body of its own (the scan's browser): a rule that signs
        the body cannot sign that one, and it is counted."""
        out = dict(headers or {})
        session = self._sender()
        if session is None or not session.carries_to(url):
            return out
        if session.digest is not None:
            answer = session.digest.header(method, url)
            if answer is not None:
                out = _merge_headers(out, {"Authorization": answer})
        own = self.auth
        rule = session.spec.signing or (own.spec.signing if own is not None else None)
        if rule is not None:
            if not body_known and ("body_hash" in rule.parts or rule.body_hash_header):
                self.not_signed += 1
            else:
                out = _merge_headers(out, request_signing.sign(rule, method, url, body))
        return out

    def _egress_send(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None,
        body: bytes | None,
        max_body: int = MAX_BODY_BYTES,
        *,
        ctx: EgressContext | None = None,
    ) -> tuple[int, dict[str, str], str, int, list[str]]:
        """Vet and send one request, and — for an account with Digest
        credentials — answer the challenge it draws: a 401 that asks for
        them (or for an answer to a newer nonce) has the same request sent
        once more, answered. The first was turned away before anything was
        done with it, so one with a body is sent again as well. A 401 to an
        answer made with the nonce the target itself just named is the
        target not taking the credentials, and stands."""
        session = self._sender()
        held = session.digest if session is not None and session.carries_to(url) else None
        answered = held is not None and held.ready
        out = self._egress_send_once(method, url, headers, body, max_body, ctx=ctx)
        if held is None:
            return out
        if out[0] != 401:
            if answered:
                held.taken()
            return out
        if not held.take(out[1].get("www-authenticate", ""), answered=answered):
            return out
        if self.records and self.records[-1].status == 401:
            self.records[-1].asked_again = True
        out = self._egress_send_once(method, url, headers, body, max_body, ctx=ctx)
        if out[0] != 401:
            held.taken()
        else:
            held.take(out[1].get("www-authenticate", ""), answered=True)
        return out

    def _egress_send_once(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None,
        body: bytes | None,
        max_body: int = MAX_BODY_BYTES,
        *,
        ctx: EgressContext | None = None,
    ) -> tuple[int, dict[str, str], str, int, list[str]]:
        ips, logged_url = self._vet(url, method, ctx=ctx)
        # Vetted: now, and only now, the request is given what it leaves
        # with. Nothing below changes its address, its method or its body.
        headers = self._as_sent(method, url, headers, body) or None
        self._sent_headers = headers
        certificate = self._certificate_for(url)
        t0 = time.monotonic()
        try:
            if self.sender is not None:
                status, resp_headers, text = self.sender(method, url, self.timeout, headers, body)
            else:
                status, resp_headers, text = pinned_send(
                    method,
                    url,
                    self.timeout,
                    headers,
                    body,
                    ips=ips,
                    user_agent=self.user_agent,
                    verify=self.verify_tls,
                    should_abort=self.halt_check,
                    max_body=max_body,
                    connections=self._connections,
                    certificate=certificate,
                )
        except Exception as e:  # network error, timeout, TLS failure
            self._forget_addresses(url)
            elapsed = int((time.monotonic() - t0) * 1000)
            # What the library says went wrong may name the address it asked:
            # masked like the address itself, wherever it is written.
            why = self._scrub(str(e))
            self._record(RequestRecord(logged_url, method, True, None, [why[:200]], elapsed))
            if not isinstance(e, ScanHalted) and not self._withholds_certificate(url):
                origin = _origin(url)
                self._unanswered[origin] = self._unanswered.get(origin, 0) + 1
            raise RequestFailed(url, why, shown=logged_url) from e
        elapsed = int((time.monotonic() - t0) * 1000)
        self._unanswered.pop(_origin(url), None)
        self._record(RequestRecord(logged_url, method, True, status, elapsed_ms=elapsed))
        return (
            status,
            {k.lower(): v for k, v in resp_headers.items()},
            text,
            elapsed,
            ips,
        )

    def get(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        *,
        max_body: int = MAX_BODY_BYTES,
    ) -> ScopedResponse:
        return self.request("GET", url, headers, max_body=max_body)

    def admit(self, method: str, url: str) -> tuple[str, dict[str, str], str]:
        """Vet a request that something else will send for this scan — the
        browser of a rendering crawl (app/scanning/render.py) — as one of the
        client's own is vetted, and count it as one.

        Everything :meth:`request` asks before it sends is asked here: the
        kill switch, a logout or state-changing link, the method (GET, HEAD
        and OPTIONS only: a page's own scripts do not get the destructive
        authorization), the excluded paths, the egress policy, the request
        budget, and the target's rate. Returns (the URL to send, the headers
        the scan adds — the target's extra ones and the session —, the URL as
        it is logged); raises as :meth:`request` does when the request may
        not be sent. Whoever sends it then says how it ended (:meth:`settle`)."""
        method = method.upper()
        self._halt_guard()
        skip = self.would_skip(url)
        if skip is not None and skip != "excluded path":
            said = "logout link skipped" if skip == "logout link" else ACTION_LINK_SKIPPED
            self._record(RequestRecord(self._scrub(url), method, False, None, [said]))
            raise EgressDenied(url, [skip])
        if method not in SAFE_METHODS:
            raise NonDestructiveViolation(f"{method} is not a request a rendered page may send")
        self._carried(method, url)
        send_url, headers = self._decorate(url, None)
        _ips, logged_url = self._vet(send_url, method)
        return send_url, self._as_sent(method, send_url, headers, None), logged_url

    def admit_flow(self, method: str, url: str) -> tuple[str, dict[str, str], str]:
        """Vet a request the scan's browser makes while it walks a recorded
        flow (app/scanning/flows.py) — as :meth:`admit` does, but for a scan
        that holds the destructive authorization a request that changes
        something is one a flow may send: that is what walking it means.
        Still the target's own hosts only, never a logout link, and every
        other check a request passes."""
        method = method.upper()
        self._halt_guard()
        if self.auth is not None and self.auth.should_skip(url):
            self._record(
                RequestRecord(self._scrub(url), method, False, None, ["logout link skipped"])
            )
            raise EgressDenied(url, ["logout link"])
        if method not in SAFE_METHODS and not (method in DESTRUCTIVE_METHODS and self.may_write()):
            raise NonDestructiveViolation(
                f"{method} is not allowed — RiftScope is non-destructive by default"
            )
        self._carried(method, url)
        send_url, headers = self._decorate(url, None)
        _ips, logged_url = self._vet(send_url, method)
        # A write of a flow carries a body the browser made: a rule that
        # signs the body cannot sign it here.
        known = method in SAFE_METHODS
        return (
            send_url,
            self._as_sent(method, send_url, headers, None, body_known=known),
            logged_url,
        )

    def admit_query(
        self, method: str, url: str, body: str, endpoint_path: str
    ) -> tuple[str, dict[str, str], str]:
        """Vet a POST a rendered page's own script sends the target's GraphQL
        endpoint — the one write of a page that is ever sent, and only while
        the pages are drawn for a value a listed mutation stored
        (app/scanning/graphql_mutations.py). A page over a GraphQL API gets
        what it shows by such a POST; without it the page is drawn empty.

        Admitted only where all of this holds: the scan carries the
        destructive authorization (a POST is sent); the address is the
        endpoint the scan's own GraphQL check found, with no query of its
        own; and the body is one GraphQL document that holds queries and
        nothing else — a mutation or a subscription in it, or a body that
        cannot be read, is refused as every other write of a page is. Then
        every check a request passes, as :meth:`admit`."""
        from app.scanning import graphql_check

        method = method.upper()
        self._halt_guard()
        parts = urlsplit(url)
        if (
            method != "POST"
            or not self.may_write()
            or not endpoint_path
            or parts.path != endpoint_path
            or parts.query
            or not graphql_check.only_queries(body)
        ):
            raise NonDestructiveViolation(f"{method} is not a request a rendered page may send")
        if self.would_skip(url) is not None:
            raise EgressDenied(url, ["logout link, or an address the target's settings exclude"])
        self._carried(method, url)
        send_url, headers = self._decorate(url, None)
        _ips, logged_url = self._vet(send_url, method)
        sent = self._as_sent(method, send_url, headers, body.encode("utf-8"))
        return send_url, sent, logged_url

    def request_pair(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        *,
        body: bytes | None = None,
    ) -> tuple[ScopedResponse | None, ScopedResponse | None]:
        """The same request twice, sent in the same instant — the one thing
        a scan sends faster than its rate (app/scanning/flows.py, "two at
        once"). Each of the two is vetted, counted and logged as a request
        of its own, and the rate is paid before they leave: the scan waits
        two intervals, then sends both. Only for a method the destructive
        authorization allows; never as another account, never anonymous.
        None for one of the two that got no answer."""
        method = method.upper()
        self._halt_guard()
        if method not in DESTRUCTIVE_METHODS or not self.may_write():
            raise NonDestructiveViolation(
                f"{method} is not sent as a pair — only a request the destructive "
                "authorization allows is"
            )
        if self.would_skip(url) is not None:
            raise EgressDenied(url, ["not a request a scan sends"])
        self._carried(method, url)
        send_url, sent_headers = self._decorate(url, headers, self.auth)
        vetted = [self._vet(send_url, method) for _ in range(2)]
        # Each of the two leaves with a signature of its own (its own nonce).
        signed = [self._as_sent(method, send_url, sent_headers, body) for _ in vetted]
        certificate = self._certificate_for(send_url)
        gate = threading.Barrier(2)
        results: list[tuple[int, dict[str, str], str, int] | Exception | None] = [None, None]

        def one(slot: int, ips: list[str]) -> None:
            # (Where the other does not come, this one is sent alone.)
            with contextlib.suppress(threading.BrokenBarrierError):
                gate.wait(timeout=10)
            began = time.monotonic()
            try:
                if self.sender is not None:
                    status, resp_headers, text = self.sender(
                        method, send_url, self.timeout, signed[slot] or None, body
                    )
                else:
                    status, resp_headers, text = pinned_send(
                        method,
                        send_url,
                        self.timeout,
                        signed[slot] or None,
                        body,
                        ips=ips,
                        user_agent=self.user_agent,
                        verify=self.verify_tls,
                        should_abort=self.halt_check,
                        certificate=certificate,
                    )
                results[slot] = (
                    status,
                    {k.lower(): v for k, v in resp_headers.items()},
                    text,
                    int((time.monotonic() - began) * 1000),
                )
            except Exception as e:  # network error, timeout, TLS failure
                results[slot] = e

        threads = [
            threading.Thread(target=one, args=(slot, ips), daemon=True)
            for slot, (ips, _logged) in enumerate(vetted)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(total_timeout(self.timeout) + 15)
        out: list[ScopedResponse | None] = []
        for slot, ((ips, logged_url), result) in enumerate(zip(vetted, results, strict=True)):
            if result is None or isinstance(result, Exception):
                why = str(result)[:200] if result is not None else "no answer"
                self._record(RequestRecord(logged_url, method, True, None, [why]))
                out.append(None)
                continue
            status, resp_headers, text, elapsed = result
            self._record(RequestRecord(logged_url, method, True, status, elapsed_ms=elapsed))
            self.exchange_seq += 1
            exchange = Exchange(
                method=method,
                url=send_url,
                request_headers={"User-Agent": self.user_agent, **(signed[slot] or {})},
                request_body=body,
                status=status,
                response_headers=resp_headers,
                response_text=text[: exchanges.MAX_REMEMBERED_BODY],
                elapsed_ms=elapsed,
                who="",
                seq=self.exchange_seq,
                scrub=self._scrub,
                sent_at=_sent_at(elapsed),
            )
            self.exchanges.append(exchange)
            out.append(
                ScopedResponse(
                    url=send_url,
                    status=status,
                    headers=resp_headers,
                    text=text,
                    elapsed_ms=elapsed,
                    resolved_ips=ips,
                    exchange=exchange,
                )
            )
        return out[0], out[1]

    def settle(
        self,
        logged_url: str,
        method: str,
        status: int | None,
        elapsed_ms: int | None = None,
        error: str = "",
    ) -> None:
        """Write down how an admitted request ended: its status, or why it
        got no answer."""
        reasons = [self._scrub(error)[:200]] if error and status is None else []
        self._record(RequestRecord(logged_url, method.upper(), True, status, reasons, elapsed_ms))

    def tls_probe(
        self,
        url: str,
        *,
        verify: bool = False,
        version: str | None = None,
        address: str | None = None,
    ) -> TlsHandshake:
        """One TLS handshake with the host and port of ``url`` — to read its
        certificate (``verify`` asks whether the chain is trusted), to learn
        whether a legacy protocol ``version`` is still accepted, or
        (``TLS_PERMISSIVE``) to see what a server that refuses the best
        handshake accepts at all. ``address`` asks for one of the host's
        vetted addresses in particular: a host answers on each of them, and
        not always with the same certificate.

        Guarded exactly like a request: kill switch / stop, excluded paths,
        egress policy, request budget and rate limit come first; the handshake
        goes only to the vetted address; and it is written to the request log
        (method ``TLS``, or the version asked for). The target's "accept this
        certificate" setting does not reach in here: that setting is about the
        scanner's requests, and the probe exists to report the problem."""
        if version is not None and version not in (*TLS_LEGACY_VERSIONS, TLS_PERMISSIVE):
            raise ValueError(f"unsupported TLS version for a probe: {version}")
        host = urlsplit(url).hostname or ""
        port = url_port(url)
        netloc = (f"[{host}]" if ":" in host else host) + f":{port}"
        probe_url = urlunsplit(("https", netloc, "/", "", ""))
        method = version or "TLS"
        self._carried(method, probe_url)
        ips, logged_url = self._vet(probe_url, method)
        t0 = time.monotonic()
        send = self.tls_sender or pinned_tls_handshake
        try:
            if self.tls_sender is None and self.sender is not None:
                # A client given a stand-in HTTP sender (a test double) must not
                # reach the real network through the side door.
                raise RuntimeError("no TLS sender is configured for this client")
            if address is not None and address not in ips:
                # Only an address vetted for this very probe is dialled.
                raise RuntimeError(f"{address} is not one of the host's vetted addresses")
            dial = ips if address is None else [address]
            result = send(host, port, dial, self.timeout, verify, version)
            result.address = result.address or (dial[0] if dial else "")
            # With a stand-in sender nothing is dialled, so nothing is asked of
            # this host's routing table either.
            result.addresses = tuple(
                ip for ip in ips if self.tls_sender is not None or _has_route(ip)
            )
        except Exception as e:  # no TCP connection, timeout, or no direct route
            self._forget_addresses(probe_url)
            elapsed = int((time.monotonic() - t0) * 1000)
            why = self._scrub(str(e))
            self._record(RequestRecord(logged_url, method, True, None, [why[:200]], elapsed))
            if isinstance(e, TlsProbeUnsupported):
                raise
            raise RequestFailed(probe_url, why, shown=logged_url) from e
        elapsed = int((time.monotonic() - t0) * 1000)
        if result.established:
            self._record(RequestRecord(logged_url, method, True, 0, [], elapsed, answered=True))
        else:
            # A refused handshake is an answer; a version this host could not
            # offer is not (nothing reached the server's TLS stack).
            self._record(
                RequestRecord(
                    logged_url,
                    method,
                    True,
                    None,
                    [result.error or "handshake refused"],
                    elapsed,
                    answered=result.offered,
                )
            )
        return result

    def tls_group_probe(
        self, url: str, groups: Sequence[int], *, address: str | None = None
    ) -> tls_groups.GroupAnswer:
        """Ask the host and port of ``url`` which of ``groups`` (TLS
        key-exchange groups, by code point) it picks: one TLS 1.3 ClientHello
        that names them and offers a key share for none, to which a server
        answers with the group it wants or with a refusal
        (app/scanning/tls_groups.py). The connection is closed on the answer:
        no handshake is completed and nothing else is sent.

        Guarded exactly like :meth:`tls_probe`: kill switch / stop, excluded
        paths, egress policy, request budget and rate limit come first; the
        message goes only to an address vetted for this very probe
        (``address`` asks for one of them in particular); it is refused behind
        an outbound proxy, which would look the name up for itself; and it is
        written to the request log (method ``TLS-GROUPS``)."""
        if self.tls_group_sender is None and (
            self.sender is not None or self.tls_sender is not None
        ):
            # A client given a stand-in sender (a test double) must not reach
            # the real network through the side door. Nothing is sent, so
            # nothing is vetted or logged either.
            raise TlsProbeUnsupported("no TLS group sender is configured for this client")
        host = urlsplit(url).hostname or ""
        port = url_port(url)
        netloc = (f"[{host}]" if ":" in host else host) + f":{port}"
        probe_url = urlunsplit(("https", netloc, "/", "", ""))
        self._carried(TLS_GROUPS, probe_url)
        ips, logged_url = self._vet(probe_url, TLS_GROUPS)
        t0 = time.monotonic()
        try:
            if self.tls_group_sender is None and _outbound_proxy_applies(probe_url):
                raise TlsProbeUnsupported(
                    "a direct TLS exchange is not possible behind an outbound proxy"
                )
            if address is not None and address not in ips:
                # Only an address vetted for this very probe is dialled.
                raise RuntimeError(f"{address} is not one of the host's vetted addresses")
            name = host.rstrip(".")
            answer = (self.tls_group_sender or tls_groups.ask)(
                host,
                port,
                ips if address is None else [address],
                self.timeout,
                tuple(groups),
                None if _is_ip_literal(name) else name,
            )
        except Exception as e:  # no TCP connection, timeout, or no direct route
            self._forget_addresses(probe_url)
            elapsed = int((time.monotonic() - t0) * 1000)
            why = self._scrub(str(e))
            self._record(RequestRecord(logged_url, TLS_GROUPS, True, None, [why[:200]], elapsed))
            if isinstance(e, TlsProbeUnsupported):
                raise
            raise RequestFailed(probe_url, why, shown=logged_url) from e
        elapsed = int((time.monotonic() - t0) * 1000)
        named = answer.group is not None
        self._record(
            RequestRecord(
                logged_url,
                TLS_GROUPS,
                True,
                0 if named else None,
                [] if named else [(answer.detail or answer.how)[:200]],
                elapsed,
                # A refusal is an answer; bytes that are not TLS are not.
                answered=answer.answered,
            )
        )
        return answer

    def _vet_tcp(
        self, host: str, port: int, ports: frozenset[int], rate_key: str | None
    ) -> tuple[str, str, list[str]]:
        """The checks a TCP connection attempt passes before it is made: kill
        switch / stop, the egress policy — scope, window, resolved addresses,
        and the port, which must be one the plan lists (``ports``) or one the
        scan may reach anyway — then the rate limiter. Returns (the address
        to dial or "", the address as logged, why it was refused)."""
        return self._vet_port(host, port, ports, rate_key, "tcp", "TCP")

    def _vet_port(
        self,
        host: str,
        port: int | None,
        ports: frozenset[int],
        rate_key: str | None,
        scheme: str,
        method: str,
        what: str = "",
        impact: Impact | None = None,
    ) -> tuple[str, str, list[str]]:
        """What :meth:`_vet_tcp` says, for anything sent to a port of a host
        (or, with no port, to the host: an ICMP echo): a TCP connection, a
        conversation over one, a UDP query. ``what`` is what is sent, in a
        word, for the request log — never a password. ``impact`` is the class
        it is sent under where that is not the check's own: a sign-in with a
        guessed password is ``destructive``, and is refused in a scan that
        does not hold both keys whatever its plan says."""
        self._halt_guard()
        at = f"[{host}]" if ":" in host else host
        logged = f"{scheme}://{at}" + (f":{port}" if port is not None else "")
        logged += f"#{what}" if what else ""
        ips = self._addresses(host)
        ctx = self.ctx
        if ctx.allowed_ports is not None and port is not None:
            ctx = replace(ctx, allowed_ports=ctx.allowed_ports | ports)
        decision = evaluate(ctx, host, ips, self.now(), port)
        said = impact.value if impact is not None else ""
        if not decision.allowed:
            self._record(RequestRecord(logged, method, False, None, decision.reasons, impact=said))
            return "", logged, decision.reasons
        if impact in WRITES and not self.ctx.allow_destructive:
            why = "the scan does not hold the destructive authorization"
            self._record(RequestRecord(logged, method, False, None, [why], impact=said))
            return "", logged, [why]
        was = self._impact_now
        self._impact_now = impact if impact is not None else was
        try:
            self._carried(method, logged)
        except ImpactRefused as e:
            return "", logged, [str(e)]
        finally:
            self._impact_now = was
        # One clock for the whole sweep when the caller names one: a sweep of
        # a range is paced as a whole, not once per address.
        self.rate_limiter.acquire(rate_key or host, interrupt=self.halt_check)
        self._halt_guard()
        self.probes += 1
        return ips[0], logged, []

    def tcp_sweep(
        self,
        pairs: Iterable[tuple[str, int]],
        *,
        ports: frozenset[int],
        rate_key: str | None = None,
        connect_timeout: float = TCP_CONNECT_TIMEOUT,
        banner_wait: float = TCP_BANNER_WAIT,
    ) -> Iterator[TcpProbe]:
        """Try a TCP connection to each (host, port) and say how each ended,
        as it ends (not in the order asked).

        A connection is opened and closed. Where it is accepted, what the
        service says first is read for a moment; **nothing is ever sent**.
        Every attempt passes :meth:`_vet_tcp` first and is written to the
        request log (method ``TCP``): one the policy refuses is reported as
        ``TCP_REFUSED`` and the sweep goes on, since a range may hold addresses
        the project is not authorized for. A halt ends the sweep and closes
        what it had open.

        ``ports`` are the ports the plan lists for this sweep; the attempts are
        made one after another at the plan's rate and wait for their answers
        together, so a host that drops packets costs the sweep no time."""
        if self.tcp_sender is None and self.sender is not None:
            # A client given a stand-in HTTP sender (a test double) must not
            # reach the real network through the side door.
            raise RuntimeError("no TCP sender is configured for this client")
        todo = iter(pairs)
        flights: dict[socket.socket, _Flight] = {}
        selector = selectors.DefaultSelector()
        exhausted = False
        try:
            while not exhausted or flights:
                if not exhausted and len(flights) < TCP_MAX_IN_FLIGHT:
                    pair = next(todo, None)
                    if pair is None:
                        exhausted = True
                    else:
                        host, port = pair
                        address, logged, why = self._vet_tcp(host, port, ports, rate_key)
                        if not address:
                            yield TcpProbe(host, port, TCP_REFUSED, detail="; ".join(why))
                        elif self.tcp_sender is not None:
                            t0 = time.monotonic()
                            state, banner = self.tcp_sender(
                                address, port, connect_timeout, banner_wait
                            )
                            yield self._tcp_done(
                                _Flight(host, port, address, logged, t0, t0), state, banner
                            )
                        else:
                            now = time.monotonic()
                            flight = _Flight(
                                host, port, address, logged, now, now + connect_timeout
                            )
                            sock, failed = _tcp_begin(address, port)
                            if sock is None:
                                yield self._tcp_done(flight, TCP_FILTERED, b"", failed)
                            else:
                                flights[sock] = flight
                                selector.register(sock, selectors.EVENT_WRITE)
                # Wait only while there is nothing new to start.
                waiting = exhausted or len(flights) >= TCP_MAX_IN_FLIGHT
                yield from self._tcp_poll(selector, flights, banner_wait, waiting)
                if flights:
                    self._halt_guard()
        finally:
            for sock in flights:
                with contextlib.suppress(OSError):
                    sock.close()
            selector.close()

    def ssh_algorithms(
        self,
        host: str,
        port: int,
        *,
        ports: frozenset[int],
        rate_key: str | None = None,
        wait: float = SSH_WAIT,
    ) -> ssh_read.Offer:
        """Read which key-exchange methods and host-key algorithms the SSH
        server at ``host:port`` offers (app/scanning/ssh_algorithms.py): its
        identification string and its KEXINIT are read, and the connection is
        closed. Nothing is sent, so a server that waits for the client's
        identification line is not read — unless the installation has decided
        that the scanner's own line is sent to such a server
        (``RS_SCAN_SSH_IDENTIFICATION``): one line, and nothing after it. No
        key exchange is begun and no login is tried.

        One more connection to a port a sweep found open, and guarded as the
        sweep's own attempts are (:meth:`_vet_tcp`): kill switch / stop, the
        egress policy with the plan's ``ports``, the impact classes the plan
        carries, the rate limiter; only the vetted address is dialled; and it
        is written to the request log (method ``SSH``). Never raises for what
        the policy or the server does: an offer that was not read says why."""
        if self.ssh_sender is None and (self.sender is not None or self.tcp_sender is not None):
            # A client given a stand-in sender (a test double) must not reach
            # the real network through the side door.
            return ssh_read.Offer(detail="no SSH sender is configured for this client")
        address, logged, why = self._vet_tcp(host, port, ports, rate_key)
        if not address:
            return ssh_read.Offer(detail="; ".join(why)[:200])
        t0 = time.monotonic()
        offer = (self.ssh_sender or ssh_read.ask)(
            address, port, TCP_CONNECT_TIMEOUT, wait, bool(get_settings().scan_ssh_identification)
        )
        offer.address = offer.address or address
        self._record(
            RequestRecord(
                logged,
                SSH_READ,
                True,
                0 if offer.read else None,
                [] if offer.read else [(offer.detail or "not read")[:200]],
                int((time.monotonic() - t0) * 1000),
                # A server that said who it is has answered, whatever came after.
                answered=offer.read or bool(offer.software),
            )
        )
        return offer

    def _tcp_poll(
        self,
        selector: selectors.BaseSelector,
        flights: dict[socket.socket, _Flight],
        banner_wait: float,
        wait: bool,
    ) -> list[TcpProbe]:
        """What became of the attempts in flight since the last look."""
        if not flights:
            return []
        done: list[TcpProbe] = []

        def end(sock: socket.socket, state: str, banner: bytes = b"", why: str = "") -> None:
            flight = flights.pop(sock)
            with contextlib.suppress(KeyError, ValueError):
                selector.unregister(sock)
            with contextlib.suppress(OSError):
                sock.close()
            done.append(self._tcp_done(flight, state, banner, why))

        now = time.monotonic()
        timeout = max(0.0, min(f.deadline for f in flights.values()) - now) if wait else 0.0
        for key, _events in selector.select(min(timeout, 0.25)):
            sock = key.fileobj
            assert isinstance(sock, socket.socket)  # noqa: S101  (what was registered)
            flight = flights[sock]
            if not flight.connected:
                error = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if error == 0:
                    # Accepted. Now listen for a moment; say nothing.
                    flight.connected = True
                    flight.deadline = time.monotonic() + banner_wait
                    selector.modify(sock, selectors.EVENT_READ)
                elif error == errno.ECONNREFUSED:
                    end(sock, TCP_CLOSED)
                else:
                    end(sock, TCP_FILTERED, why=os.strerror(error))
            else:
                try:
                    banner = sock.recv(TCP_BANNER_BYTES)
                except OSError:
                    banner = b""
                end(sock, TCP_OPEN, banner)
        now = time.monotonic()
        for sock, flight in list(flights.items()):
            if flight.deadline <= now:
                if flight.connected:
                    end(sock, TCP_OPEN)  # it accepted and waits for the client to speak
                else:
                    end(sock, TCP_FILTERED, why="no answer")
        return done

    def _tcp_done(self, flight: _Flight, state: str, banner: bytes, why: str = "") -> TcpProbe:
        """Write one finished attempt to the request log. A refused connection
        is an answer (a host is there); silence is not."""
        elapsed = int((time.monotonic() - flight.started) * 1000)
        self._record(
            RequestRecord(
                flight.logged,
                "TCP",
                True,
                0 if state == TCP_OPEN else None,
                [] if state == TCP_OPEN else [why or state],
                elapsed,
                answered=state in (TCP_OPEN, TCP_CLOSED),
            )
        )
        return TcpProbe(flight.host, flight.port, state, banner, flight.address, why)

    def _no_side_door(self, what: str) -> None:
        if self.sender is not None or self.tcp_sender is not None:
            # A client given a stand-in sender (a test double) must not reach
            # the real network through the side door.
            raise RuntimeError(f"no {what} sender is configured for this client")

    def tcp_dialogue(
        self,
        host: str,
        port: int,
        talk: Callable[[Wire], Any],
        *,
        ports: frozenset[int],
        what: str,
        rate_key: str | None = None,
        method: str = "TCP-PROBE",
        impact: Impact | None = None,
        timeout: float = TCP_DIALOGUE_TIMEOUT,
    ) -> Dialogue:
        """One conversation with the service on a TCP port: a connection is
        opened to the vetted address, ``talk`` is handed it for ``timeout``
        seconds at most, and it is closed.

        Vetted like a connection attempt of a sweep (:meth:`_vet_port`), with
        ``impact`` where what is sent is of another class than the check's
        own. Written to the request log under ``method``, with ``what`` — the
        greeting sent, or the account a sign-in was tried as; never a
        password — after the address."""
        self._no_side_door("TCP")
        address, logged, why = self._vet_port(
            host, port, ports, rate_key, "tcp", method, what, impact
        )
        if not address:
            return Dialogue(host, port, TCP_REFUSED, detail="; ".join(why))
        said = impact.value if impact is not None else ""
        t0 = time.monotonic()
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        state, result, detail = TCP_FILTERED, None, ""
        try:
            sock.settimeout(min(TCP_CONNECT_TIMEOUT, timeout))
            try:
                sock.connect((address, port))
            except ConnectionRefusedError:
                state, detail = TCP_CLOSED, "closed"
            except OSError as e:
                detail = str(e) or "no answer"
            else:
                state = TCP_OPEN
                result = talk(Wire(sock, t0 + timeout))
        finally:
            with contextlib.suppress(OSError):
                sock.close()
        elapsed = int((time.monotonic() - t0) * 1000)
        self._record(
            RequestRecord(
                logged,
                method,
                True,
                0 if state == TCP_OPEN else None,
                [] if state == TCP_OPEN else [detail or state],
                elapsed,
                answered=state in (TCP_OPEN, TCP_CLOSED),
                impact=said,
            )
        )
        return Dialogue(host, port, state, result, detail)

    def udp_query(
        self,
        host: str,
        port: int,
        payload: bytes,
        *,
        ports: frozenset[int],
        what: str,
        rate_key: str | None = None,
        method: str = "UDP",
        impact: Impact | None = None,
        wait: float = UDP_WAIT,
    ) -> UdpProbe:
        """One datagram to a UDP port of a host, and what came back within
        ``wait`` seconds from that address and port. Vetted and logged as
        :meth:`tcp_dialogue` is. Silence is not an answer either way: a UDP
        service that does not know the query says nothing, and so does a
        filter."""
        self._no_side_door("UDP")
        address, logged, why = self._vet_port(
            host, port, ports, rate_key, "udp", method, what, impact
        )
        if not address:
            return UdpProbe(host, port, UDP_REFUSED, detail="; ".join(why))
        said = impact.value if impact is not None else ""
        t0 = time.monotonic()
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        state, reply, detail = UDP_SILENT, b"", "no answer"
        try:
            # Connected: only this address and port is heard, and the host's
            # "port unreachable" comes back as a refusal.
            sock.connect((address, port))
            sock.settimeout(wait)
            sock.send(payload)
            reply = sock.recv(UDP_REPLY_BYTES)
            state, detail = UDP_ANSWERED, ""
        except ConnectionRefusedError:
            state, detail = UDP_CLOSED, "port unreachable"
        except TimeoutError:
            pass
        except OSError as e:
            detail = str(e) or "no answer"
        finally:
            with contextlib.suppress(OSError):
                sock.close()
        elapsed = int((time.monotonic() - t0) * 1000)
        self._record(
            RequestRecord(
                logged,
                method,
                True,
                0 if state == UDP_ANSWERED else None,
                [] if state == UDP_ANSWERED else [detail],
                elapsed,
                answered=state in (UDP_ANSWERED, UDP_CLOSED),
                impact=said,
            )
        )
        return UdpProbe(host, port, state, reply, address, detail)

    def icmp_sweep(
        self, hosts: Iterable[str], *, rate_key: str | None = None, wait: float = ICMP_WAIT
    ) -> tuple[dict[str, str], str]:
        """An ICMP echo request to each host, and which of them answered:
        ({host: ``ICMP_ANSWERED`` / ``ICMP_SILENT`` / ``ICMP_REFUSED``}, why
        none was sent). Each is vetted like a connection attempt (scope,
        window, addresses; there is no port) and written to the request log
        (method ``ICMP``). Where this process may open no ICMP socket nothing
        is sent, and the second value says why. IPv4 only."""
        self._no_side_door("ICMP")
        sock, raw, why = icmp_socket()
        if sock is None:
            return {}, why
        ident = os.getpid() & 0xFFFF
        seen: dict[str, str] = {}
        sent: dict[str, tuple[str, str, float]] = {}  # address -> host, logged, when

        def drain() -> None:
            while True:
                try:
                    data, peer = sock.recvfrom(1024)
                except OSError:
                    return
                if raw:
                    data = data[(data[0] & 0x0F) * 4 :] if data else b""
                    if len(data) < 8 or int.from_bytes(data[4:6], "big") != ident:
                        continue
                # Type 0 is the echo reply; the request itself is heard on a
                # raw socket of the same host, and is not one.
                if len(data) >= 8 and data[0] == 0 and peer[0] in sent:
                    host = sent[peer[0]][0]
                    seen[host] = ICMP_ANSWERED

        try:
            for seq, host in enumerate(hosts):
                address, logged, refused = self._vet_port(
                    host, None, frozenset(), rate_key, "icmp", "ICMP"
                )
                if not address or ":" in address:
                    seen[host] = ICMP_REFUSED
                    continue
                seen[host] = ICMP_SILENT
                try:
                    sock.sendto(icmp_echo_request(ident, seq & 0xFFFF), (address, 0))
                except OSError as e:
                    self._record(RequestRecord(logged, "ICMP", True, None, [str(e)], 0))
                    continue
                sent[address] = (host, logged, time.monotonic())
                drain()
            deadline = time.monotonic() + wait
            while time.monotonic() < deadline and any(
                seen[h] == ICMP_SILENT for h, _l, _t in sent.values()
            ):
                self._halt_guard()
                time.sleep(0.05)
                drain()
        finally:
            sock.close()
            now = time.monotonic()
            for host, logged, when in sent.values():
                answered = seen.get(host) == ICMP_ANSWERED
                self._record(
                    RequestRecord(
                        logged,
                        "ICMP",
                        True,
                        0 if answered else None,
                        [] if answered else ["no answer"],
                        int((now - when) * 1000),
                        answered=answered,
                    )
                )
        return seen, ""

    @property
    def answered(self) -> bool:
        """Whether the target has answered at least one request."""
        return any(r.got_answer for r in self.records)
