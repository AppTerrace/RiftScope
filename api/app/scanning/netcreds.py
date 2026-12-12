"""Default credentials at network services: a few sign-ins, and no more.

NIST SP 800-115 §5.1 (password cracking) is about recovering passwords from
hashes a tester has obtained. This is not that, and the product does not do
that: nothing here reads a hash or guesses offline. What it does is the
narrow part a scanner can do against a live service without harm that a
person did not approve: it tries the handful of credentials a product ships
with, and says which service took one.

It runs only in a scan that holds **both keys of the destructive
authorization** and whose plan says so (``network_logins``): every attempt
is sent under the impact class ``destructive``, which the scan's client
refuses in any other scan (app/scanning/transport.py, ``_vet_port``), and
every attempt passes the egress policy for its host and port like any other
connection.

The limits, which are the point:

- a **fixed list** per service (``DEFAULTS``), never a word list, never a
  password derived from the target;
- at most ``MAX_PER_SERVICE`` attempts at one service and ``MAX_PER_ACCOUNT``
  wrong passwords for one account, so that an account that locks after three
  failures is not locked by this (Redis and SNMP have one shared secret and
  no account to lock: there the limit for a service is the only one);
- one attempt at a time, each at the plan's rate, each on a connection of its
  own;
- it stops at the first credential a service accepts, and at any sign that
  the service is counting (a throttle, a closed door, "too many");
- an account the scan itself signs in as is left alone;
- an accepted sign-in is ended at once: nothing is listed, read or written
  with it. One more sign-in with a password made up on the spot tells a
  service that checks passwords from one that takes anything.

**A password that worked is never written out** — not in the finding, the
request log or the report, nor in what a service is quoted as saying (a
service that echoes its input says it back; it is masked there before the
words are cut, ``_said``). The finding names the account, says what kind of
password it was without anything it could be rebuilt from (``Credential.rule``)
and which entry of the list it was; the list is in this file.

What is not tried, and is for a person: SSH (this build has no SSH client),
MySQL and MariaDB, SMB, RDP, VNC, databases other than PostgreSQL and Redis,
any credential that is not a published default, and anything after a
sign-in.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import struct
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

from app.enums import Confidence, Severity
from app.scanning import netprobe
from app.scanning.impact import Impact
from app.scanning.normalize import RawFinding
from app.scanning.transport import (
    TCP_OPEN,
    TCP_REFUSED,
    UDP_ANSWERED,
    UDP_REFUSED,
    ScopedHttpClient,
    Wire,
)

MAX_PER_SERVICE = 3
MAX_PER_ACCOUNT = 2
MAX_SERVICES_PER_HOST = 6
MAX_SERVICES_PER_RUN = 64

# How one attempt ended.
ACCEPTED = "accepted"
UNASKED = "unasked"  # signed in without being asked for one
REFUSED = "refused"
COUNTING = "counting"  # a throttle or a lockout showed: stop
CANNOT = "cannot"  # the service asks for something this build does not speak: stop
UNCLEAR = "unclear"  # the answer could not be read as either: stop

# What a password of the list is, said without saying it — nor anything a
# reader could rebuild it from ("the same as the account name" would be the
# password written out for an account that is named beside it).
SAME = "a default many products ship with"
EMPTY = "empty"
COMMON = "a word guessing lists start with"
VENDOR = "the one the product's own documentation shows"
ADDRESS = "an e-mail address, as anonymous FTP asks for"

MASK = "********"


@dataclass(frozen=True)
class Credential:
    account: str
    password: str = field(repr=False)
    rule: str


@dataclass(frozen=True)
class Attempt:
    state: str
    said: str = ""  # the service's answer in a few words; never a password


# The whole list. Short on purpose: see the module's text.
DEFAULTS: dict[str, tuple[Credential, ...]] = {
    "ftp": (
        Credential("anonymous", "anonymous@example.invalid", ADDRESS),
        Credential("admin", "admin", SAME),
        Credential("ftp", "ftp", SAME),
    ),
    "telnet": (
        Credential("admin", "admin", SAME),
        Credential("root", "root", SAME),
        Credential("admin", "password", COMMON),
    ),
    # Redis before version 6 has one password and no account.
    "redis": (
        Credential("default", "redis", COMMON),
        Credential("default", "password", COMMON),
        Credential("default", "foobared", VENDOR),
    ),
    "postgres": (
        Credential("postgres", "postgres", SAME),
        Credential("postgres", "password", COMMON),
    ),
    "snmp": (
        Credential("(community string)", "public", VENDOR),
        Credential("(community string)", "private", VENDOR),
    ),
}

# The services tried, by the name netscan gives one.
BY_SERVICE: dict[str, str] = {
    "FTP": "ftp",
    "Telnet": "telnet",
    "Redis": "redis",
    "PostgreSQL": "postgres",
}
SNMP_PORT = 161
# Services with one shared secret and no account to lock: the limit on wrong
# passwords for one account does not apply, the limit for a service does.
NO_ACCOUNTS = frozenset({"redis", "snmp"})
NOT_TRIED = (
    "Default credentials were tried at FTP, Telnet, Redis, PostgreSQL and SNMP services "
    "only. SSH, MySQL, SMB, remote desktop and every other service that asks for a login "
    "were not tried, and no password was guessed beyond the built-in list: that is for a "
    "person to test"
)


def described(service: str, cred: Credential) -> str:
    """A credential as a finding may show it: the account, and what the
    password is without the password."""
    entry = DEFAULTS[service].index(cred) + 1
    return (
        f"account {cred.account!r}, password {MASK} ({cred.rule}; entry {entry} of the "
        f"built-in list for {service})"
    )


def _said(data: bytes, cred: Credential, limit: int = 60, tail: int = 80) -> str:
    """The end of what a service said (its last ``tail`` bytes, ``limit``
    characters at most), as a few words of evidence. A service that echoes
    what it was typed — a Telnet login with its echo on, an error that quotes
    its input — would say the password back: it is masked before anything is
    cut, so that no piece of it is left at the cut."""
    if cred.password:
        data = data.replace(cred.password.encode(), MASK.encode())
    return netprobe._text(data[-tail:], limit)


# ── FTP (RFC 959) ────────────────────────────────────────────────────────────

_FTP_LAST = re.compile(rb"(?:^|\n)(\d{3}) [^\n]*\n?$")


def _ftp_reply(wire: Wire, cred: Credential) -> tuple[int, str]:
    got = wire.read_until(lambda data: _FTP_LAST.search(data) is not None)
    last = _FTP_LAST.search(got)
    return (int(last.group(1)) if last else 0), _said(got, cred, 80, 120)


def _ftp(wire: Wire, cred: Credential) -> Attempt:
    code, said = _ftp_reply(wire, cred)
    if code == 421:
        return Attempt(COUNTING, said)
    if code != 220:
        return Attempt(UNCLEAR, said or "no FTP greeting")
    wire.send(f"USER {cred.account}\r\n".encode())
    code, said = _ftp_reply(wire, cred)
    state = REFUSED
    if code == 230:
        state = UNASKED
    elif code == 331:
        wire.send(f"PASS {cred.password}\r\n".encode())
        code, said = _ftp_reply(wire, cred)
        state = ACCEPTED if code == 230 else REFUSED
    if code == 421 or (code == 0 and state == REFUSED):
        return Attempt(COUNTING, said or "the connection was closed")
    wire.send(b"QUIT\r\n")
    return Attempt(state, f"reply {code}")


# ── Telnet (RFC 854) ─────────────────────────────────────────────────────────

_IAC = re.compile(rb"\xff([\xfb-\xfe])(.)", re.DOTALL)
_LOGIN = re.compile(rb"(?:login|user ?name|user)\s*:\s*$", re.IGNORECASE)
_PASSWORD = re.compile(rb"password\s*:\s*$", re.IGNORECASE)
_FAILED = re.compile(rb"incorrect|invalid|fail|denied|bad password|wrong|not allowed", re.I)
_SHELL = re.compile(rb"[#$>%]\s*$")
_COUNTING = re.compile(rb"too many|locked|try again later|temporarily", re.IGNORECASE)


def _telnet_read(wire: Wire, until: Callable[[bytes], bool], wait: float = 3.0) -> bytes:
    """Text from a Telnet service, with every option it offers or asks for
    turned down (WILL -> DONT, DO -> WONT), until ``until`` or silence."""
    text = b""
    for _ in range(12):
        data = wire.read(wait)
        if not data:
            break
        answers = b"".join(
            b"\xff" + (b"\xfe" if m.group(1) in (b"\xfb", b"\xfc") else b"\xfc") + m.group(2)
            for m in _IAC.finditer(data)
        )
        if answers:
            wire.send(answers)
        text += _IAC.sub(b"", data)
        if until(text):
            break
        wait = 1.5
    return text


def _telnet(wire: Wire, cred: Credential) -> Attempt:
    asked = _telnet_read(wire, lambda t: bool(_LOGIN.search(t) or _PASSWORD.search(t)))
    if _COUNTING.search(asked):
        return Attempt(COUNTING, _said(asked, cred))
    if not _LOGIN.search(asked):
        return Attempt(CANNOT, "no login prompt this build knows")
    wire.send(cred.account.encode() + b"\r\n")
    asked = _telnet_read(wire, lambda t: bool(_PASSWORD.search(t) or _SHELL.search(t)))
    if not _PASSWORD.search(asked):
        # A prompt with no password asked for; the account's echo is not one.
        shell = _SHELL.search(asked) and not _LOGIN.search(asked)
        return Attempt(UNASKED if shell else UNCLEAR, "no password prompt")
    wire.send(cred.password.encode() + b"\r\n")
    after = _telnet_read(
        wire, lambda t: bool(_FAILED.search(t) or _LOGIN.search(t) or _SHELL.search(t))
    )
    if _COUNTING.search(after):
        return Attempt(COUNTING, _said(after, cred))
    if _FAILED.search(after) or _LOGIN.search(after) or not after.strip():
        return Attempt(REFUSED, "the login was refused")
    if _SHELL.search(after):
        return Attempt(ACCEPTED, "a prompt followed the password")
    return Attempt(UNCLEAR, "what followed the password is neither a refusal nor a prompt")


# ── Redis (RESP) ─────────────────────────────────────────────────────────────


def _redis(wire: Wire, cred: Credential) -> Attempt:
    word = cred.password.encode()
    wire.send(b"*2\r\n$4\r\nAUTH\r\n$" + str(len(word)).encode() + b"\r\n" + word + b"\r\n")
    reply = wire.read()
    lowered = reply.lower()
    if reply.startswith(b"+OK"):
        return Attempt(ACCEPTED, "+OK")
    if b"without any password" in lowered or b"no password is set" in lowered:
        return Attempt(CANNOT, "no password is set (the greeting shows that)")
    # A RESP reply is one short line: read from its start.
    said = _said(reply[:512], cred, 40, 512)
    if reply.startswith((b"-WRONGPASS", b"-ERR invalid")):
        return Attempt(REFUSED, said)
    if b"max number of clients" in lowered or not reply:
        return Attempt(COUNTING, said or "the connection was closed")
    return Attempt(UNCLEAR, said)


# ── PostgreSQL (protocol 3.0) ────────────────────────────────────────────────


class _Messages:
    """The server's messages, one at a time: a type byte, a length, a body.
    Several may arrive in one read."""

    def __init__(self, wire: Wire) -> None:
        self.wire = wire
        self._held = b""

    def next(self) -> tuple[bytes, bytes]:
        while True:
            if len(self._held) >= 5:
                size = struct.unpack("!I", self._held[1:5])[0] + 1
                if not 5 <= size <= 65536:
                    return b"", b""
                if len(self._held) >= size:
                    kind, body = self._held[:1], self._held[5:size]
                    self._held = self._held[size:]
                    return kind, body
            more = self.wire.read()
            if not more:
                return b"", b""
            self._held += more


def _pg_send(wire: Wire, kind: bytes, body: bytes) -> None:
    wire.send(kind + struct.pack("!I", len(body) + 4) + body)


def _pg_error(body: bytes) -> Attempt:
    fields = {part[:1]: part[1:].decode("latin-1") for part in body.split(b"\x00") if part}
    code = fields.get(b"C", "")
    said = f"SQLSTATE {code}"
    if code == "28P01":
        return Attempt(REFUSED, said)
    if code in ("53300", "57P03"):
        return Attempt(COUNTING, said)
    # 28000 and the rest: refused before a password was looked at (no rule
    # for this client in pg_hba.conf, an unknown role).
    return Attempt(CANNOT, said + " before a password was asked for")


def _scram(wire: Wire, server: _Messages, password: str) -> None:
    """SCRAM-SHA-256 (RFC 5802, RFC 7677) from the client's side."""
    nonce = base64.b64encode(os.urandom(18)).decode()
    bare = f"n=,r={nonce}"
    first = ("n,," + bare).encode()
    _pg_send(wire, b"p", b"SCRAM-SHA-256\x00" + struct.pack("!I", len(first)) + first)
    kind, body = server.next()
    if kind != b"R" or body[:4] != struct.pack("!I", 11):
        return
    server_first = body[4:].decode("latin-1")
    parts = dict(item.split("=", 1) for item in server_first.split(",") if "=" in item)
    try:
        salt, rounds = base64.b64decode(parts["s"]), int(parts["i"])
    except (KeyError, ValueError):
        return
    if not parts.get("r", "").startswith(nonce) or not 1 <= rounds <= 1_000_000:
        return
    salted = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, rounds)
    client_key = hmac.digest(salted, b"Client Key", "sha256")
    without_proof = f"c=biws,r={parts['r']}"
    message = f"{bare},{server_first},{without_proof}".encode()
    signature = hmac.digest(hashlib.sha256(client_key).digest(), message, "sha256")
    proof = bytes(a ^ b for a, b in zip(client_key, signature, strict=True))
    _pg_send(wire, b"p", f"{without_proof},p={base64.b64encode(proof).decode()}".encode())


def _postgres(wire: Wire, cred: Credential) -> Attempt:
    user = cred.account.encode()
    startup = struct.pack("!I", 196608) + b"user\x00" + user + b"\x00database\x00postgres\x00\x00"
    wire.send(struct.pack("!I", len(startup) + 4) + startup)
    server = _Messages(wire)
    kind, body = server.next()
    if kind == b"E":
        return _pg_error(body)
    if kind != b"R" or len(body) < 4:
        return Attempt(UNCLEAR, "no authentication request")
    method = struct.unpack("!I", body[:4])[0]
    if method == 0:
        _pg_send(wire, b"X", b"")
        return Attempt(UNASKED, "AuthenticationOk without a password")
    if method == 3:
        _pg_send(wire, b"p", cred.password.encode() + b"\x00")
    elif method == 5 and len(body) >= 8:
        inner = hashlib.md5(cred.password.encode() + user).hexdigest()  # noqa: S324
        outer = hashlib.md5(inner.encode() + body[4:8]).hexdigest()  # noqa: S324
        _pg_send(wire, b"p", b"md5" + outer.encode() + b"\x00")
    elif method == 10 and b"SCRAM-SHA-256\x00" in body:
        _scram(wire, server, cred.password)
    else:
        return Attempt(CANNOT, f"it asks for authentication method {method}")
    for _ in range(3):  # a SCRAM exchange ends with a final message, then Ok
        kind, body = server.next()
        if kind == b"R" and body[:4] == struct.pack("!I", 0):
            _pg_send(wire, b"X", b"")
            return Attempt(ACCEPTED, "AuthenticationOk")
        if kind == b"E":
            return _pg_error(body)
        if kind != b"R":
            break
    return Attempt(UNCLEAR, "no answer to the password")


_TALK: dict[str, Callable[[Wire, Credential], Attempt]] = {
    "ftp": _ftp,
    "telnet": _telnet,
    "redis": _redis,
    "postgres": _postgres,
}


# ── The run ──────────────────────────────────────────────────────────────────


@dataclass
class Tally:
    """What a run has tried so far, across its hosts."""

    services: int = 0
    attempts: int = 0
    notes: list[str] = field(default_factory=list)
    refused: int = 0

    def note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text)


def _masked(got: Attempt, cred: Credential) -> Attempt:
    """An attempt as it may be written down. What a service says back is
    kept as a few words of evidence, and a service that echoes what it was
    typed (a Telnet login with its echo on, an error that quotes its input)
    would put the password there: it is masked wherever it shows."""
    if cred.password and cred.password in got.said:
        return Attempt(got.state, got.said.replace(cred.password, MASK))
    return got


def _try(
    client: ScopedHttpClient,
    host: str,
    port: int,
    service: str,
    cred: Credential,
    ports: frozenset[int],
    rate_key: str,
    tally: Tally,
) -> Attempt | None:
    """One sign-in, as the egress policy and the scan's impact classes let
    it through; None where they did not. What the service said is masked
    (:func:`_masked`)."""
    got = _sign_in(client, host, port, service, cred, ports, rate_key, tally)
    return _masked(got, cred) if got is not None else None


def _sign_in(
    client: ScopedHttpClient,
    host: str,
    port: int,
    service: str,
    cred: Credential,
    ports: frozenset[int],
    rate_key: str,
    tally: Tally,
) -> Attempt | None:
    what = f"login={service}:{cred.account}"
    if service == "snmp":
        answer = client.udp_query(
            host,
            port,
            netprobe.snmp_get(cred.password),
            ports=ports,
            what=what,
            rate_key=rate_key,
            method="UDP-LOGIN",
            impact=Impact.DESTRUCTIVE,
        )
        if answer.state == UDP_REFUSED:
            tally.refused += 1
            return None
        tally.attempts += 1
        read = netprobe.snmp_read(answer.reply) if answer.state == UDP_ANSWERED else None
        if read is None or read[0] == 3:
            return Attempt(REFUSED, "no answer")  # an agent says nothing to a wrong one
        return Attempt(ACCEPTED, f"sysDescr: {read[1]}")
    spoke = client.tcp_dialogue(
        host,
        port,
        lambda wire: _TALK[service](wire, cred),
        ports=ports,
        what=what,
        rate_key=rate_key,
        method="TCP-LOGIN",
        impact=Impact.DESTRUCTIVE,
    )
    if spoke.state == TCP_REFUSED:
        tally.refused += 1
        return None
    tally.attempts += 1
    if spoke.state != TCP_OPEN:
        # It accepted connections a moment ago: a door closed on the scanner.
        return Attempt(COUNTING, "the service stopped accepting connections")
    return spoke.result


def _finding(
    host: str, port: int, protocol: str, name: str, service: str, cred: Credential, got: Attempt
) -> RawFinding:
    where = f"{host}:{port}"
    at = f"{f'[{host}]' if ':' in host else host}:{port}/{protocol}"
    shown = described(service, cred)
    ended = (
        "The sign-in was ended at once: nothing was listed, read or written with it."
        if service != "snmp"
        else "One object was read to show it (the system description); nothing was written, "
        "and whether this string may write was not tested."
    )
    if service == "snmp":
        return RawFinding(
            title=f"SNMP answers a default community string on {where}",
            description=(
                f"The SNMP agent on {where} answered a request that carried a community "
                "string every guessing list starts with. Whoever can reach the port can read "
                f"the host's configuration with it. {ended}"
            ),
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            cwe="CWE-1392",
            owasp_category="A07:2021",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            endpoint=at,
            param=f"udp/{port}:default-community",
            evidence=f"SNMP GET sysDescr.0 with {shown} -> {got.said}",
            remediation=(
                "Change the community strings from their defaults, or better, switch SNMP "
                "versions 1 and 2c off and use SNMPv3 with authentication and privacy."
            ),
            check="network_services.default_snmp_community",
        )
    return RawFinding(
        title=f"{name} accepts a default credential on {where} ({cred.account})",
        description=(
            f"The {name} service on {where} accepted a sign-in as {cred.account!r} with a "
            "password that products ship with and guessing lists start with. Anyone who can "
            f"reach the port can sign in as that account. {ended} The password is not "
            "written here: the evidence says which entry of the scan's fixed list it was."
        ),
        severity=Severity.CRITICAL,
        # Telnet has no code for "signed in": a prompt is read as one.
        confidence=Confidence.MEDIUM if service == "telnet" else Confidence.HIGH,
        cwe="CWE-1392",
        owasp_category="A07:2021",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        endpoint=at,
        param=f"{protocol}/{port}:default-credential:{cred.account}",
        evidence=f"{name} sign-in with {shown} -> {got.said}",
        remediation=(
            "Change the password, or remove the account if nothing uses it; restrict the "
            "port to the hosts that use the service."
        ),
        check="network_services.default_credentials",
    )


def _open_door(
    host: str, port: int, name: str, service: str, cred: Credential, got: Attempt, how: str
) -> RawFinding:
    anonymous = service == "ftp" and cred.account == "anonymous"
    return RawFinding(
        title=(
            f"Anonymous FTP on {host}:{port}"
            if anonymous
            else f"{name} signs in without a valid password on {host}:{port} ({cred.account})"
        ),
        description=(
            f"The {name} service on {host}:{port} let a client in as {cred.account!r} {how}. "
            + (
                "Anonymous FTP may be meant; what it serves, and whether it takes uploads, "
                "was not looked at. "
                if anonymous
                else "Whoever can reach the port can use the service as that account. "
            )
            + "The sign-in was ended at once: nothing was listed, read or written with it."
        ),
        severity=Severity.MEDIUM if anonymous else Severity.HIGH,
        confidence=Confidence.MEDIUM if service == "telnet" else Confidence.HIGH,
        cwe="CWE-306",
        owasp_category="A07:2021",
        cvss_vector=(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
            if anonymous
            else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"
        ),
        endpoint=f"{f'[{host}]' if ':' in host else host}:{port}/tcp",
        param=f"tcp/{port}:no-login:{cred.account}",
        evidence=f"{name} sign-in as {cred.account!r} {how} -> {got.said}",
        remediation=(
            "Switch anonymous access off unless it is meant, and then serve only what is "
            "public and take no uploads."
            if anonymous
            else "Require a password for every account, and restrict the port to the hosts "
            "that use the service."
        ),
        check="network_services.no_authentication",
    )


def try_service(
    client: ScopedHttpClient,
    host: str,
    port: int,
    name: str,
    service: str,
    *,
    ports: frozenset[int],
    rate_key: str,
    tally: Tally,
    leave_alone: frozenset[str] = frozenset(),
) -> Iterator[RawFinding]:
    """The built-in credentials at one service, within the limits this
    module states. ``name`` is the service as a finding names it; ``service``
    its key in ``DEFAULTS``."""
    protocol = "udp" if service == "snmp" else "tcp"
    at = f"{host}:{port}/{protocol}"
    wrong: dict[str, int] = {}
    for cred in DEFAULTS[service][:MAX_PER_SERVICE]:
        if cred.account.lower() in leave_alone:
            tally.note(
                f"{at}: the account {cred.account!r} is one this scan signs in as; left alone"
            )
            continue
        if service not in NO_ACCOUNTS and wrong.get(cred.account, 0) >= MAX_PER_ACCOUNT:
            continue
        got = _try(client, host, port, service, cred, ports, rate_key, tally)
        if got is None:
            tally.note(f"{at}: a sign-in was not sent (refused by the scan's own rules)")
            return
        if got.state == REFUSED:
            wrong[cred.account] = wrong.get(cred.account, 0) + 1
            continue
        if got.state == COUNTING:
            tally.note(f"{at}: stopped, the service looks to be counting attempts ({got.said})")
            return
        if got.state in (CANNOT, UNCLEAR):
            tally.note(f"{at}: default credentials not tried to the end ({got.said})")
            return
        if got.state == UNASKED:
            yield _open_door(host, port, name, service, cred, got, "without asking for a password")
            return
        if service == "snmp":
            yield _finding(host, port, protocol, name, service, cred, got)
            return
        if service == "ftp" and cred.account == "anonymous":
            # Anonymous FTP takes any password by design, and says nothing of
            # the accounts beside it: the list goes on.
            yield _open_door(host, port, name, service, cred, got, "as anonymous FTP is used")
            continue
        # Accepted. Does it check passwords at all? One sign-in with a
        # password nobody has set says.
        made_up = Credential(cred.account, secrets.token_urlsafe(12), "made up for this run")
        control = _try(client, host, port, service, made_up, ports, rate_key, tally)
        if control is not None and control.state == ACCEPTED:
            yield _open_door(
                host, port, name, service, cred, got, "with a password made up on the spot"
            )
        else:
            yield _finding(host, port, protocol, name, service, cred, got)
        return


def candidates(
    open_tcp: list[tuple[int, str]], udp_ports: tuple[int, ...]
) -> list[tuple[int, str, str]]:
    """The services of one host this module tries: (port, the service's
    name, its key), from the host's open TCP ports as (port, service name)
    and the UDP ports the plan lists."""
    found = [(port, name, BY_SERVICE[name]) for port, name in open_tcp if name in BY_SERVICE]
    if SNMP_PORT in udp_ports:
        found.append((SNMP_PORT, "SNMP", "snmp"))
    return found[:MAX_SERVICES_PER_HOST]


def attempts_bound(hosts: int) -> int:
    """The most sign-ins a run sends: for each host, each service it may
    try, the list and one made-up password."""
    return min(hosts * MAX_SERVICES_PER_HOST, MAX_SERVICES_PER_RUN) * (MAX_PER_SERVICE + 1)
