"""Which key-exchange methods and host-key algorithms an SSH server offers.

An SSH server names them itself, in the first packet after the two sides have
exchanged identification strings: SSH_MSG_KEXINIT (RFC 4253 section 7.1),
which is sent in the clear before any key is agreed. Its first two name-lists
are ``kex_algorithms`` and ``server_host_key_algorithms``. Reading them is
all this module does: no key exchange is begun, nothing is negotiated, no
login is tried.

What is sent: by default nothing. RFC 4253 section 4.2 has each side send
an identification string when the connection opens
("SSH-2.0-softwareversion"). Some servers send their KEXINIT right after
their own; others (OpenSSH among them) wait for the client's line first. A
port scan promises the person who approves it that nothing is sent, so the
server is listened to and what it says unasked is read; a server that waits
is listed as not read, with that reason.

An installation can decide otherwise (``RS_SCAN_SSH_IDENTIFICATION``,
app/config.py): then, where the KEXINIT has not come after a moment, the
scanner's identification line is sent (``IDENTIFICATION``), one line and
nothing after it, and the packet is read. Either way the connection is then
closed.

Nothing here decides where a connection goes: ``ask`` dials the address it
is given, and the scan's client gives it only an address it vetted
(``ScopedHttpClient.ssh_algorithms``, app/scanning/transport.py). What is
read goes to the report's cryptographic inventory (app/crypto_inventory.py):
it is not a finding.
"""

from __future__ import annotations

import contextlib
import socket
import time
from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from app import crypto_inventory as inventory

if TYPE_CHECKING:
    from app.scanning.transport import ScopedHttpClient

# The scanner's identification string (RFC 4253 section 4.2): it says what
# connected, as the scanner's requests do (``DEFAULT_USER_AGENT``).
IDENTIFICATION = b"SSH-2.0-RiftScope_0.1 authorized-assessment\r\n"

SSH_MSG_KEXINIT = 20
# RFC 4253 section 6.1: "All implementations MUST be able to process packets
# with an uncompressed payload length of 32768 bytes or less and a total
# packet size of 35000 bytes or less".
MAX_PACKET = 35000
# Section 4.2: an identification string is at most 255 characters, and a
# server may send other lines before it. This is the most that is read of them.
MAX_PREAMBLE = 8192
MAX_NAMES = 200  # of one name-list
MAX_NAME = 64  # RFC 4250 section 4.6.1: a name is at most 64 characters
# How long a server is listened to before the line is sent, and the most
# SSH services one run asks (a range may hold hundreds).
UNASKED_WAIT = 0.5
MAX_SERVICES = 64

# Why a server that waits for the client's line was not read.
WAITS = (
    "the server lists its algorithms only after the client's identification line, "
    "and a port scan sends nothing"
)
# The name the run keeps this part of the inventory under: the check that
# found the service.
STAGE = "network_services"


class NotSsh(ValueError):
    """What the service sent is not the opening of an SSH connection."""


@dataclass
class Offer:
    """What one SSH server listed."""

    read: bool = False
    software: str = ""  # its identification string
    key_exchange: tuple[str, ...] = ()
    host_keys: tuple[str, ...] = ()
    asked: bool = False  # whether the scanner's line was sent to get it
    address: str = ""
    detail: str = ""  # why it was not read


def _name_list(payload: bytes, at: int) -> tuple[tuple[str, ...], int]:
    """One name-list (RFC 4251 section 5): a uint32 length and that many
    bytes of comma-separated ASCII names."""
    if at + 4 > len(payload):
        raise NotSsh("a KEXINIT cut short")
    length = int.from_bytes(payload[at : at + 4], "big")
    at += 4
    if at + length > len(payload):
        raise NotSsh("a name-list longer than its packet")
    raw = payload[at : at + length]
    if any(byte < 0x21 or byte > 0x7E for byte in raw):
        raise NotSsh("a name-list that is not names")
    names = tuple(n for n in raw.decode("ascii").split(",") if n)
    if len(names) > MAX_NAMES or any(len(n) > MAX_NAME for n in names):
        raise NotSsh("a name-list longer than the protocol allows")
    return names, at + length


def parse_kexinit(payload: bytes) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """(key-exchange methods, host-key algorithms) of an SSH_MSG_KEXINIT
    payload, in the server's order of preference. All ten name-lists are
    walked, so that a packet that is not one is refused rather than read."""
    if len(payload) < 17 or payload[0] != SSH_MSG_KEXINIT:
        raise NotSsh("not an SSH_MSG_KEXINIT")
    at = 17  # the message number and a 16-byte cookie
    lists: list[tuple[str, ...]] = []
    for _ in range(10):
        names, at = _name_list(payload, at)
        lists.append(names)
    if not lists[0] or not lists[1]:
        raise NotSsh("a KEXINIT that offers no method")
    return lists[0], lists[1]


def read_opening(data: bytes) -> tuple[str, bytes | None]:
    """What a server has sent so far: (its identification string or "", the
    payload of its first packet or None while that is not whole). Raises
    ``NotSsh`` for bytes that are not an SSH opening."""
    at = 0
    while True:
        end = data.find(b"\n", at)
        if end < 0:
            if len(data) - at > 255 or len(data) > MAX_PREAMBLE:
                raise NotSsh("no identification string")
            return "", None  # the line is not whole yet
        line = data[at:end].rstrip(b"\r")
        at = end + 1
        if line.startswith(b"SSH-"):
            break
        # Section 4.2: a server may send other lines first.
        if at > MAX_PREAMBLE:
            raise NotSsh("no identification string")
    if len(line) > 255:
        raise NotSsh("an identification string longer than 255 characters")
    software = line.decode("latin-1")
    if not software.startswith(("SSH-2.0-", "SSH-1.99-")):
        raise NotSsh(f"not SSH protocol 2: {software[:40]}")
    rest = data[at:]
    if len(rest) < 5:
        return software, None
    length = int.from_bytes(rest[:4], "big")
    padding = rest[4]
    if length < 2 or length > MAX_PACKET or padding >= length:
        raise NotSsh("not an SSH packet")
    if len(rest) < 4 + length:
        return software, None
    return software, rest[5 : 4 + length - padding]


def ask(
    address: str, port: int, connect_timeout: float, wait: float, send_identification: bool
) -> Offer:
    """Open a connection to ``address:port``, read the server's
    identification string and its KEXINIT, close. With
    ``send_identification`` the scanner's own line is sent where the server
    has not sent its KEXINIT unasked within ``UNASKED_WAIT`` of its
    identification string; without it nothing is sent, and such a server is
    not read. Never raises for what a server does: an ``Offer`` that was not
    read says why."""
    try:
        sock = socket.create_connection((address, port), timeout=connect_timeout)
    except OSError as e:
        return Offer(address=address, detail=(str(e) or type(e).__name__)[:200])
    software = ""
    asked = False
    data = b""
    try:
        deadline = time.monotonic() + wait
        # When the line is due: ``UNASKED_WAIT`` after the server's own
        # identification string has come, whenever that was.
        due: float | None = None
        while True:
            software, payload = read_opening(data)
            if payload is not None:
                key_exchange, host_keys = parse_kexinit(payload)
                return Offer(True, software, key_exchange, host_keys, asked, address)
            now = time.monotonic()
            if software and due is None:
                due = min(now + UNASKED_WAIT, deadline)
            if not asked and due is not None and now >= due:
                if not send_identification:
                    return Offer(software=software, address=address, detail=WAITS)
                if now < deadline:  # not a line whose answer there is no time to read
                    sock.sendall(IDENTIFICATION)
                    asked = True
            # Before its identification has come the server has the whole
            # wait; once it has, it is listened to until the line is due.
            left = (due if due is not None and not asked else deadline) - now
            if left <= 0:
                why = "no KEXINIT in time" if software else "no identification string in time"
                return Offer(software=software, asked=asked, address=address, detail=why)
            if len(data) > MAX_PREAMBLE + MAX_PACKET:
                raise NotSsh("more than an opening")
            sock.settimeout(left)
            try:
                chunk = sock.recv(8192)
            except TimeoutError:
                continue
            if not chunk:
                return Offer(
                    software=software,
                    asked=asked,
                    address=address,
                    detail="the connection was closed before the server listed its algorithms",
                )
            data += chunk
    except NotSsh as e:
        return Offer(software=software, asked=asked, address=address, detail=str(e)[:200])
    except OSError as e:
        return Offer(
            software=software,
            asked=asked,
            address=address,
            detail=(str(e) or type(e).__name__)[:200],
        )
    finally:
        with contextlib.suppress(OSError):
            sock.close()


# ── for the services check ───────────────────────────────────────────────────


def _is_ssh(found: Any) -> bool:
    """Whether a port the sweep found open announced itself as SSH: by its
    own first words, never by the port it is on."""
    return bool(getattr(found, "known", False)) and str(getattr(found, "said", "")).startswith(
        "SSH-"
    )


def list_offers(
    client: ScopedHttpClient,
    open_ports: dict[str, list[Any]],
    ports: Iterable[int],
    rate_key: str,
    book: inventory.Notebook,
) -> None:
    """Ask each service the sweep saw announce itself as SSH for its
    algorithm lists, and write them into the run's inventory: every
    key-exchange method and host-key algorithm it offers, or that it could
    not be read. ``open_ports`` is what the sweep found, by host (anything
    with a ``port``, and the service's first words in ``said``)."""
    asked = 0
    for host in sorted(open_ports):
        for found in open_ports[host]:
            if not _is_ssh(found):
                continue
            at = f"{host}:{found.port}"
            if asked >= MAX_SERVICES:
                book.note(
                    STAGE,
                    inventory.SSH_NOT_READ,
                    at=at,
                    detail="more SSH services than one run asks",
                )
                continue
            asked += 1
            offer = client.ssh_algorithms(
                host, int(found.port), ports=frozenset(ports), rate_key=rate_key
            )
            if not offer.read:
                # A server that waits for the client's line has a sentence of
                # its own in a report; any other reason is the run's own.
                waits = offer.detail == WAITS
                book.note(
                    STAGE,
                    inventory.SSH_WAITS if waits else inventory.SSH_NOT_READ,
                    at=at,
                    detail=offer.detail,
                )
                continue
            for usage, names in (
                (inventory.SSH_KEY_EXCHANGE, offer.key_exchange),
                (inventory.SSH_HOST_KEY, offer.host_keys),
            ):
                for name in names:
                    if usage == inventory.SSH_KEY_EXCHANGE and not inventory.is_ssh_algorithm(name):
                        continue  # a marker in the list, not a method
                    book.add(
                        STAGE,
                        usage,
                        name,
                        at=at,
                        seen=inventory.SERVER_OFFERS,
                        detail=offer.software,
                    )
