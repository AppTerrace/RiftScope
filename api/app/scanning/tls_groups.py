"""Which key-exchange group a TLS 1.3 server picks, asked without a handshake.

Python's ``ssl`` module says which protocol version and cipher suite a
handshake ended on and not which group, and cannot be told to offer the
hybrid groups by name. So this module writes one message by hand and reads
one back.

RFC 8446 section 4.2.8 says of the ``key_share`` extension of a ClientHello:
"Clients MAY send an empty client_shares vector in order to request group
selection from the server, at the cost of an additional round trip (see
Section 4.1.4)." A server that supports one of the groups the ``supported_groups``
extension names answers with a HelloRetryRequest whose own ``key_share``
names the group it picked (section 4.1.4); a server that supports none
"MUST abort the handshake with a handshake_failure or an
insufficient_security alert" (section 4.1.1). Either answer is the whole
exchange: the connection is closed on it. No key share is computed, no key is
agreed, and nothing follows the ClientHello.

Asking twice, once naming only groups that hold ML-KEM and once naming only
classical ones, says both what the server picks when a client is able to do
a post-quantum key exchange and what it falls back to. Which groups each
start names is data (app/crypto_inventory.py, ``tls_offers``).

Nothing here decides where a connection goes: ``ask`` dials the address it
is given, and the scan's client gives it only an address it vetted
(``ScopedHttpClient.tls_group_probe``, app/scanning/transport.py).
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import socket
import struct
import time
from collections.abc import Sequence
from dataclasses import dataclass

# RFC 8446 section 4.1.3: the ``random`` of a ServerHello that is a
# HelloRetryRequest, "the SHA-256 of 'HelloRetryRequest'".
RETRY_RANDOM = hashlib.sha256(b"HelloRetryRequest").digest()

_HANDSHAKE, _ALERT, _CHANGE_CIPHER_SPEC = 22, 21, 20
_CLIENT_HELLO, _SERVER_HELLO = 1, 2
_EXT_SERVER_NAME, _EXT_SUPPORTED_GROUPS, _EXT_SIGNATURE_ALGORITHMS = 0, 10, 13
_EXT_SUPPORTED_VERSIONS, _EXT_KEY_SHARE = 43, 51
_TLS13 = 0x0304
# The cipher suites of TLS 1.3 (RFC 8446 appendix B.4). None of an earlier
# version is offered: a server without TLS 1.3 must refuse, not start a
# TLS 1.2 handshake this module would then have to end.
_CIPHER_SUITES = (0x1301, 0x1302, 0x1303)
# Signature schemes (RFC 8446 section 4.2.3, and the ML-DSA code points of the
# IANA TLS SignatureScheme registry): the extension is required of a client
# that expects a certificate, and a server may pick its certificate by it, so
# every common scheme is named.
_SIGNATURE_SCHEMES = (
    0x0403, 0x0503, 0x0603,  # ecdsa_secp256r1_sha256, …384r1_sha384, …521r1_sha512
    0x0807, 0x0808,  # ed25519, ed448
    0x0804, 0x0805, 0x0806,  # rsa_pss_rsae_sha256, 384, 512
    0x0809, 0x080A, 0x080B,  # rsa_pss_pss_sha256, 384, 512
    0x0401, 0x0501, 0x0601,  # rsa_pkcs1_sha256, 384, 512
    0x0904, 0x0905, 0x0906,  # mldsa44, mldsa65, mldsa87
)  # fmt: skip

# The alerts a refusal is read from (RFC 8446 section 6).
ALERT_HANDSHAKE_FAILURE = 40
ALERT_INSUFFICIENT_SECURITY = 71
ALERT_PROTOCOL_VERSION = 70
# The most that is read of an answer: a HelloRetryRequest is under 100 bytes.
MAX_ANSWER = 8192
MAX_GROUPS = 64

RETRY = "retry"  # a HelloRetryRequest naming a group: the answer asked for
SERVER_HELLO = "server_hello"  # a ServerHello with a key share (not expected: none was offered)
NO_GROUP = "no_group"  # an alert that says no group offered is supported
NO_TLS13 = "no_tls13"  # an alert or a ServerHello that says TLS 1.3 is not spoken
REFUSED = "refused"  # another alert
UNREADABLE = "unreadable"  # bytes that are not a TLS answer, or none


@dataclass
class GroupAnswer:
    """What a server said to one ClientHello with an empty key share."""

    how: str
    group: int | None = None  # the code point it named
    alert: int | None = None
    address: str = ""  # the vetted address that was dialled
    detail: str = ""

    @property
    def answered(self) -> bool:
        """Whether a TLS stack answered at all."""
        return self.how != UNREADABLE


def _vector(data: bytes, width: int) -> bytes:
    return len(data).to_bytes(width, "big") + data


def _extension(kind: int, data: bytes) -> bytes:
    return struct.pack("!H", kind) + _vector(data, 2)


def client_hello(
    server_name: str | None, groups: Sequence[int], random: bytes | None = None
) -> bytes:
    """One TLS record holding a ClientHello that offers TLS 1.3 only, names
    ``groups`` as its supported groups and sends no key share for any."""
    if not groups or len(groups) > MAX_GROUPS:
        raise ValueError("a ClientHello names between 1 and 64 groups")
    if any(not 0 <= int(group) <= 0xFFFF for group in groups):
        raise ValueError("a group is a 16-bit code point")
    random = os.urandom(32) if random is None else random
    if len(random) != 32:
        raise ValueError("the random of a ClientHello is 32 bytes")
    extensions = b""
    if server_name:
        name = server_name.encode("idna") if not server_name.isascii() else server_name.encode()
        entry = b"\x00" + _vector(name, 2)  # name_type host_name
        extensions += _extension(_EXT_SERVER_NAME, _vector(entry, 2))
    extensions += _extension(
        _EXT_SUPPORTED_GROUPS, _vector(b"".join(struct.pack("!H", int(g)) for g in groups), 2)
    )
    extensions += _extension(
        _EXT_SIGNATURE_ALGORITHMS,
        _vector(b"".join(struct.pack("!H", s) for s in _SIGNATURE_SCHEMES), 2),
    )
    extensions += _extension(_EXT_SUPPORTED_VERSIONS, _vector(struct.pack("!H", _TLS13), 1))
    # An empty client_shares vector: "to request group selection from the server".
    extensions += _extension(_EXT_KEY_SHARE, _vector(b"", 2))
    body = (
        b"\x03\x03"  # legacy_version
        + random
        # A session id, as a browser sends one (RFC 8446 appendix D.4): some
        # middleboxes drop a ClientHello without it.
        + _vector(hashlib.sha256(random).digest(), 1)
        + _vector(b"".join(struct.pack("!H", c) for c in _CIPHER_SUITES), 2)
        + _vector(b"\x00", 1)  # legacy_compression_methods: null
        + _vector(extensions, 2)
    )
    message = bytes([_CLIENT_HELLO]) + _vector(body, 3)
    return bytes([_HANDSHAKE]) + b"\x03\x01" + _vector(message, 2)


class _Short(Exception):
    """More bytes are needed before the answer can be read."""


def _take(data: bytes, at: int, count: int) -> tuple[bytes, int]:
    if at + count > len(data):
        raise _Short
    return data[at : at + count], at + count


def _server_hello(body: bytes) -> GroupAnswer:
    """Read a ServerHello's (or HelloRetryRequest's) group. Raises
    ``_Short`` on one cut off, ``ValueError`` on one that is not one."""
    at = 2  # legacy_version
    random, at = _take(body, at, 32)
    session_length, at = _take(body, at, 1)
    _session, at = _take(body, at, session_length[0])
    _cipher_and_compression, at = _take(body, at, 3)
    if at == len(body):
        # No extensions: a ServerHello of TLS 1.2 or older.
        return GroupAnswer(NO_TLS13, detail="a ServerHello of an earlier version")
    length, at = _take(body, at, 2)
    extensions, at = _take(body, at, int.from_bytes(length, "big"))
    version: int | None = None
    group: int | None = None
    spot = 0
    while spot < len(extensions):
        head, spot = _take(extensions, spot, 4)
        kind, size = struct.unpack("!HH", head)
        data, spot = _take(extensions, spot, size)
        if kind == _EXT_SUPPORTED_VERSIONS and len(data) == 2:
            version = int.from_bytes(data, "big")
        elif kind == _EXT_KEY_SHARE and len(data) >= 2:
            # A HelloRetryRequest's is the group alone; a ServerHello's is the
            # group and then a key.
            group = int.from_bytes(data[:2], "big")
    if version != _TLS13:
        return GroupAnswer(NO_TLS13, detail="a ServerHello of an earlier version")
    if group is None:
        raise ValueError("a TLS 1.3 ServerHello without a key share")
    return GroupAnswer(RETRY if random == RETRY_RANDOM else SERVER_HELLO, group=group)


def read_answer(data: bytes) -> GroupAnswer | None:
    """What the bytes a server sent back say; None while they are not yet
    enough to tell (read more). Never raises: bytes that are not a TLS answer
    are ``UNREADABLE``."""
    handshake = b""
    at = 0
    try:
        while True:
            head, at = _take(data, at, 5)
            kind, length = head[0], int.from_bytes(head[3:5], "big")
            if kind not in (_HANDSHAKE, _ALERT, _CHANGE_CIPHER_SPEC) or head[1] != 3:
                return GroupAnswer(UNREADABLE, detail="not a TLS record")
            if length > 16384 + 256:
                return GroupAnswer(UNREADABLE, detail="a record longer than TLS allows")
            fragment, at = _take(data, at, length)
            if kind == _ALERT:
                if len(fragment) != 2:
                    return GroupAnswer(UNREADABLE, detail="an alert of the wrong length")
                alert = fragment[1]
                if alert in (ALERT_HANDSHAKE_FAILURE, ALERT_INSUFFICIENT_SECURITY):
                    return GroupAnswer(NO_GROUP, alert=alert)
                if alert == ALERT_PROTOCOL_VERSION:
                    return GroupAnswer(NO_TLS13, alert=alert)
                return GroupAnswer(REFUSED, alert=alert)
            if kind == _CHANGE_CIPHER_SPEC:
                continue
            handshake += fragment
            if len(handshake) < 4:
                continue
            if handshake[0] != _SERVER_HELLO:
                return GroupAnswer(UNREADABLE, detail="not a ServerHello")
            size = int.from_bytes(handshake[1:4], "big")
            if len(handshake) < 4 + size:
                continue
            try:
                return _server_hello(handshake[4 : 4 + size])
            except (_Short, ValueError, IndexError) as e:
                return GroupAnswer(UNREADABLE, detail=str(e) or "a ServerHello cut short")
    except _Short:
        return None


def ask(
    host: str,
    port: int,
    ips: Sequence[str],
    timeout: float,
    groups: Sequence[int],
    server_name: str | None,
) -> GroupAnswer:
    """Send one ClientHello naming ``groups`` to ``host:port`` at the first of
    ``ips`` that accepts a connection, read the answer, close. Raises
    ``OSError`` when none of them accepts. ``ips`` are addresses the caller
    vetted: nothing here looks a name up."""
    hello = client_hello(server_name, groups)
    last: OSError | None = None
    for ip in ips:
        try:
            sock = socket.create_connection((ip, port), timeout=timeout)
        except OSError as e:
            last = e  # this address is unreachable; try the next vetted one
            continue
        try:
            sock.sendall(hello)
            deadline = time.monotonic() + timeout
            data = b""
            while len(data) < MAX_ANSWER:
                answer = read_answer(data)
                if answer is not None:
                    answer.address = ip
                    return answer
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                sock.settimeout(left)
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
            said = read_answer(data) if data else None
            if said is not None:
                said.address = ip
                return said
            return GroupAnswer(
                UNREADABLE,
                address=ip,
                detail="the connection was closed without an answer"
                if not data
                else "an answer cut short",
            )
        except OSError as e:
            # Reset or timed out after the ClientHello: no answer to read.
            return GroupAnswer(UNREADABLE, address=ip, detail=(str(e) or type(e).__name__)[:200])
        finally:
            with contextlib.suppress(OSError):
                sock.close()
    if last is None:
        raise OSError(f"no address to dial for {host}")
    raise last
