"""Which key-exchange group a TLS server picks, and what the TLS check writes
down for the cryptographic inventory (app/scanning/tls_groups.py,
app/scanning/tls_check.py, ``ScopedHttpClient.tls_group_probe``).

The lab is on 127.0.0.1 and started here:

- a Python ``ssl`` server with the local OpenSSL's defaults, which from
  OpenSSL 3.5 on has the hybrid group X25519MLKEM768: a **real** hybrid
  server (the tests that need it are skipped on an older OpenSSL);
- its twin with one classical group (``prime256v1``), and one that speaks
  TLS 1.2 only: real as well;
- a **scripted** socket server that answers a ClientHello with a
  HelloRetryRequest naming any group it is told to, so that a hybrid answer
  is read on every build, and so that answers no real server gives (a group
  never offered, bytes cut short, silence) are read too.
"""

from __future__ import annotations

import contextlib
import socket
import ssl
import struct
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

from app import crypto_inventory as ci
from app.enums import TestClass
from app.rbac import Role
from app.scanning import impact, tls_groups
from app.scanning.checks import CheckContext, iter_check
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import (
    TLS_GROUPS,
    EgressDenied,
    ImpactRefused,
    RequestBudgetExhausted,
    RequestFailed,
    ScanHalted,
    ScopedHttpClient,
    TlsHandshake,
    TlsProbeUnsupported,
)

from .test_scans import _ready_scannable_target
from .tls_util import https_server, make_cert, write_pem

X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024 = 0x11EC, 0x11EB, 0x11ED
X25519, SECP256R1 = 29, 23
QV = ci.QUANTUM_VULNERABLE
HYBRID_SERVER = ssl.OPENSSL_VERSION_INFO >= (3, 5)
needs_hybrid = pytest.mark.skipif(
    not HYBRID_SERVER, reason="the local OpenSSL is older than 3.5: it has no ML-KEM group"
)


@pytest.fixture
def direct(monkeypatch):
    monkeypatch.setattr("app.scanning.transport._outbound_proxy_applies", lambda url: False)


# ── the message, byte for byte ───────────────────────────────────────────────


def _extensions(hello: bytes) -> dict[int, bytes]:
    """The extensions of a ClientHello record, by type."""
    assert hello[0] == 22 and hello[5] == 1  # a handshake record holding a ClientHello
    assert int.from_bytes(hello[3:5], "big") == len(hello) - 5
    assert int.from_bytes(hello[6:9], "big") == len(hello) - 9
    at = 9 + 2 + 32
    at += 1 + hello[at]  # session id
    at += 2 + int.from_bytes(hello[at : at + 2], "big")  # cipher suites
    at += 1 + hello[at]  # compression methods
    end = at + 2 + int.from_bytes(hello[at : at + 2], "big")
    assert end == len(hello)
    at += 2
    found: dict[int, bytes] = {}
    while at < end:
        kind, size = struct.unpack("!HH", hello[at : at + 4])
        assert kind not in found
        found[kind] = hello[at + 4 : at + 4 + size]
        at += 4 + size
    return found


def test_the_client_hello_names_the_groups_and_offers_a_key_share_for_none() -> None:
    hello = tls_groups.client_hello("lab.test", [X25519MLKEM768, SECP256R1MLKEM768], b"\x07" * 32)
    extensions = _extensions(hello)
    # supported_groups: the two code points, in the order given.
    assert extensions[10] == b"\x00\x04\x11\xec\x11\xeb"
    # key_share: an empty client_shares vector (RFC 8446 section 4.2.8).
    assert extensions[51] == b"\x00\x00"
    # supported_versions: TLS 1.3 and nothing else.
    assert extensions[43] == b"\x02\x03\x04"
    assert extensions[0] == b"\x00\x0b\x00\x00\x08lab.test"
    assert 13 in extensions  # signature_algorithms: required of a client that wants a certificate
    # Only the cipher suites of TLS 1.3: a server without it must refuse.
    at = 9 + 2 + 32 + 1 + 32
    assert hello[at : at + 8] == b"\x00\x06\x13\x01\x13\x02\x13\x03"
    # No server name for an address, as a browser sends none.
    assert 0 not in _extensions(tls_groups.client_hello(None, [X25519]))
    # Two messages are not the same bytes: the random is drawn each time.
    assert tls_groups.client_hello(None, [X25519]) != tls_groups.client_hello(None, [X25519])


def test_a_client_hello_that_cannot_be_written_is_refused() -> None:
    for groups in ([], list(range(65)), [0x10000], [-1]):
        with pytest.raises(ValueError):
            tls_groups.client_hello("lab.test", groups)
    with pytest.raises(ValueError):
        tls_groups.client_hello("lab.test", [X25519], b"short")


# ── the answer, byte for byte ────────────────────────────────────────────────


def _record(kind: int, body: bytes) -> bytes:
    return bytes([kind]) + b"\x03\x03" + len(body).to_bytes(2, "big") + body


def _server_hello(
    group: int | None,
    *,
    retry: bool = True,
    version: int | None = 0x0304,
    key: bytes = b"",
) -> bytes:
    """A ServerHello handshake message: a HelloRetryRequest naming ``group``,
    or (``retry=False``) one that carries a key for it."""
    extensions = b""
    if version is not None:
        extensions += struct.pack("!HHH", 43, 2, version)
    if group is not None:
        share = struct.pack("!H", group) + (b"" if retry else len(key).to_bytes(2, "big") + key)
        extensions += struct.pack("!HH", 51, len(share)) + share
    body = (
        b"\x03\x03"
        + (tls_groups.RETRY_RANDOM if retry else b"\x05" * 32)
        + b"\x00"  # an empty session id
        + b"\x13\x02\x00"  # the cipher suite, no compression
        + (len(extensions).to_bytes(2, "big") + extensions if extensions else b"")
    )
    return b"\x02" + len(body).to_bytes(3, "big") + body


def _retry(group: int) -> bytes:
    return _record(22, _server_hello(group))


def test_a_hello_retry_request_names_the_group() -> None:
    answer = tls_groups.read_answer(_retry(SECP384R1MLKEM1024))
    assert (answer.how, answer.group, answer.answered) == (
        tls_groups.RETRY,
        SECP384R1MLKEM1024,
        True,
    )
    # What follows it on the wire (a change_cipher_spec, as OpenSSL sends) is not read.
    with_more = _retry(X25519) + _record(20, b"\x01")
    assert tls_groups.read_answer(with_more).group == X25519
    # A change_cipher_spec before it is passed over.
    assert tls_groups.read_answer(_record(20, b"\x01") + _retry(X25519)).group == X25519


def test_a_server_hello_with_a_key_share_names_its_group_too() -> None:
    hello = _record(22, _server_hello(X25519, retry=False, key=b"k" * 32))
    answer = tls_groups.read_answer(hello)
    assert (answer.how, answer.group) == (tls_groups.SERVER_HELLO, X25519)


@pytest.mark.parametrize(
    ("alert", "how"),
    [
        (40, tls_groups.NO_GROUP),  # handshake_failure
        (71, tls_groups.NO_GROUP),  # insufficient_security
        (70, tls_groups.NO_TLS13),  # protocol_version
        (80, tls_groups.REFUSED),  # internal_error
        (112, tls_groups.REFUSED),  # unrecognized_name
    ],
)
def test_an_alert_is_read_for_what_it_refuses(alert, how) -> None:
    answer = tls_groups.read_answer(_record(21, bytes([2, alert])))
    assert (answer.how, answer.alert, answer.group, answer.answered) == (how, alert, None, True)


def test_a_server_hello_of_an_earlier_version_says_tls_1_3_is_not_spoken() -> None:
    # TLS 1.2: no extensions at all, or none that says 1.3.
    for hello in (
        _server_hello(None, retry=False, version=None),
        _server_hello(X25519, version=0x0303),
    ):
        answer = tls_groups.read_answer(_record(22, hello))
        assert (answer.how, answer.group) == (tls_groups.NO_TLS13, None)


def test_an_answer_not_yet_whole_asks_for_more_and_one_in_pieces_is_put_together() -> None:
    whole = _retry(X25519MLKEM768)
    for cut in range(len(whole)):
        assert tls_groups.read_answer(whole[:cut]) is None, cut
    message = _server_hello(X25519MLKEM768)
    # The same message over three records.
    pieces = _record(22, message[:3]) + _record(22, message[3:40]) + _record(22, message[40:])
    assert tls_groups.read_answer(pieces).group == X25519MLKEM768


@pytest.mark.parametrize(
    "data",
    [
        b"HTTP/1.1 400 Bad Request\r\n\r\n",
        b"SSH-2.0-OpenSSH_9.9\r\n",
        _record(22, b"\x0b\x00\x00\x01\x00"),  # a handshake message that is not a ServerHello
        _record(21, b"\x02"),  # an alert of one byte
        _record(22, _server_hello(None)),  # TLS 1.3 and no key share
        b"\x16\x03\x03\xff\xff" + b"\x00" * 40,  # a record longer than TLS allows
        _record(22, b"\x02\x00\x00\x30" + b"\x03\x03" + b"\x00" * 32 + b"\xff" + b"\x00" * 13),
    ],
    ids=["http", "ssh", "certificate", "short-alert", "no-share", "long-record", "bad-lengths"],
)
def test_bytes_that_are_not_an_answer_are_unreadable_and_never_raise(data) -> None:
    answer = tls_groups.read_answer(data)
    assert answer is not None and answer.how == tls_groups.UNREADABLE
    assert answer.group is None and not answer.answered


# ── the lab ──────────────────────────────────────────────────────────────────


@contextlib.contextmanager
def scripted_server(answer) -> Iterator[tuple[int, list[bytes]]]:
    """A socket server on 127.0.0.1 that reads what a client sends first and
    answers with ``answer(received)`` (bytes; None: says nothing and holds
    the connection). Yields (port, what each client sent)."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    received: list[bytes] = []
    stop = threading.Event()

    def serve() -> None:
        listener.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _addr = listener.accept()
            except OSError:
                continue
            with conn:
                conn.settimeout(2)
                try:
                    data = conn.recv(4096)
                    received.append(data)
                    reply = answer(data)
                    if reply is None:
                        stop.wait(3)
                    else:
                        conn.sendall(reply)
                except OSError:
                    pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1], received
    finally:
        stop.set()
        thread.join(2)
        listener.close()


def _picks(*preferred: int):
    """A scripted TLS 1.3 server that has ``preferred`` groups: it names the
    first of them the client offers, and refuses a client that offers none."""

    def answer(hello: bytes) -> bytes:
        extensions = _extensions(hello)
        assert extensions[51] == b"\x00\x00", "the client sent a key share"
        offered = [
            int.from_bytes(extensions[10][at : at + 2], "big")
            for at in range(2, len(extensions[10]), 2)
        ]
        for group in preferred:
            if group in offered:
                return _retry(group)
        return _record(21, b"\x02\x28")  # fatal handshake_failure

    return answer


def _pem(tmp_path, names=("lab.test",), **kw):
    cert, key = make_cert(names, **kw)
    return write_pem(tmp_path, cert, key)


def test_a_scripted_server_is_asked_and_names_a_hybrid_group() -> None:
    """Scripted, not a real TLS stack: it shows the question as sent and that
    a hybrid group is read whatever the local OpenSSL has."""
    with scripted_server(_picks(SECP384R1MLKEM1024, SECP256R1)) as (port, received):
        hybrid = tls_groups.ask(
            "lab.test", port, ["127.0.0.1"], 3.0, [X25519MLKEM768, SECP384R1MLKEM1024], "lab.test"
        )
        classical = tls_groups.ask("lab.test", port, ["127.0.0.1"], 3.0, [X25519, SECP256R1], None)
        neither = tls_groups.ask("lab.test", port, ["127.0.0.1"], 3.0, [X25519], None)
    assert (hybrid.how, hybrid.group, hybrid.address) == (
        tls_groups.RETRY,
        SECP384R1MLKEM1024,
        "127.0.0.1",
    )
    assert (classical.how, classical.group) == (tls_groups.RETRY, SECP256R1)
    assert (neither.how, neither.alert) == (tls_groups.NO_GROUP, 40)
    # One message each, and nothing after the answer.
    assert len(received) == 3 and all(len(_extensions(sent)) >= 4 for sent in received)


def test_a_server_that_says_nothing_or_something_else_is_unreadable() -> None:
    with scripted_server(lambda hello: None) as (port, _received):
        began = time.monotonic()
        silent = tls_groups.ask("lab.test", port, ["127.0.0.1"], 0.5, [X25519], None)
        assert time.monotonic() - began < 2.5
    assert silent.how == tls_groups.UNREADABLE and not silent.answered
    with scripted_server(lambda hello: b"HTTP/1.1 400 Bad Request\r\n\r\n") as (port, _received):
        other = tls_groups.ask("lab.test", port, ["127.0.0.1"], 2.0, [X25519], None)
    assert (other.how, other.detail) == (tls_groups.UNREADABLE, "not a TLS record")
    with scripted_server(lambda hello: _retry(X25519)[:20]) as (port, _received):
        cut = tls_groups.ask("lab.test", port, ["127.0.0.1"], 2.0, [X25519], None)
    assert (cut.how, cut.detail) == (tls_groups.UNREADABLE, "an answer cut short")
    with scripted_server(lambda hello: b"") as (port, _received):
        closed = tls_groups.ask("lab.test", port, ["127.0.0.1"], 2.0, [X25519], None)
    assert closed.how == tls_groups.UNREADABLE and "closed without an answer" in closed.detail


def test_only_the_addresses_given_are_dialled_and_none_that_listens_is_an_error() -> None:
    with scripted_server(_picks(X25519)) as (port, received):
        # The first address has no listener; the next one is used.
        answer = tls_groups.ask("lab.test", port, ["::1", "127.0.0.1"], 3.0, [X25519], None)
        assert (answer.group, answer.address) == (X25519, "127.0.0.1")
        assert len(received) == 1
    with pytest.raises(OSError):
        tls_groups.ask("lab.test", 1, ["127.0.0.1"], 1.0, [X25519], None)
    with pytest.raises(OSError):
        tls_groups.ask("lab.test", 443, [], 1.0, [X25519], None)


@needs_hybrid
def test_a_real_server_with_a_hybrid_group_names_it(tmp_path) -> None:
    """A real TLS stack: Python's ``ssl`` on OpenSSL 3.5 or later, with its
    default groups."""
    offers = ci.tls_offers()
    with https_server(_pem(tmp_path)) as port:
        hybrid = tls_groups.ask(
            "lab.test", port, ["127.0.0.1"], 5.0, offers["post_quantum"], "lab.test"
        )
        classical = tls_groups.ask(
            "lab.test", port, ["127.0.0.1"], 5.0, offers["classical"], "lab.test"
        )
        # After both questions the server still completes an ordinary handshake.
        raw = socket.create_connection(("127.0.0.1", port), timeout=5)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        with context.wrap_socket(raw) as tls:
            assert tls.version() == "TLSv1.3"
    assert (hybrid.how, hybrid.group) == (tls_groups.RETRY, X25519MLKEM768)
    assert (classical.how, classical.group) == (tls_groups.RETRY, X25519)
    assert ci.judge({"usage": ci.TLS_KEY_EXCHANGE, "name": "", "code": hybrid.group}).status == (
        ci.HYBRID
    )


def test_a_real_classical_only_server_refuses_the_hybrid_groups(tmp_path) -> None:
    offers = ci.tls_offers()
    with https_server(_pem(tmp_path), group="prime256v1") as port:
        hybrid = tls_groups.ask(
            "lab.test", port, ["127.0.0.1"], 5.0, offers["post_quantum"], "lab.test"
        )
        classical = tls_groups.ask(
            "lab.test", port, ["127.0.0.1"], 5.0, offers["classical"], "lab.test"
        )
    assert (hybrid.how, hybrid.alert, hybrid.group) == (tls_groups.NO_GROUP, 40, None)
    assert (classical.how, classical.group) == (tls_groups.RETRY, SECP256R1)


def test_a_real_tls_1_2_only_server_says_it_does_not_speak_tls_1_3(tmp_path) -> None:
    with https_server(_pem(tmp_path), only=ssl.TLSVersion.TLSv1_2) as port:
        answer = tls_groups.ask("lab.test", port, ["127.0.0.1"], 5.0, [X25519, SECP256R1], None)
    assert (answer.how, answer.alert) == (tls_groups.NO_TLS13, 70)


# ── the scan's client: the same guards as a handshake ────────────────────────


class Groups:
    """A stand-in for the wire: what each question named, and the answer."""

    def __init__(self, *preferred: int, how: str = "") -> None:
        self.preferred = preferred
        self.how = how
        self.calls: list[tuple] = []

    def __call__(self, host, port, ips, timeout, groups, server_name):
        self.calls.append((host, port, list(ips), tuple(groups), server_name))
        if self.how:
            return tls_groups.GroupAnswer(self.how, detail="scripted")
        for group in self.preferred:
            if group in groups:
                return tls_groups.GroupAnswer(tls_groups.RETRY, group=group, address=ips[0])
        return tls_groups.GroupAnswer(tls_groups.NO_GROUP, alert=40, address=ips[0])


NOW = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)
HOST = "shop.example.test"
BASE = f"https://{HOST}/"


def _client(groups=None, **kw) -> ScopedHttpClient:
    # A stand-in for requests too, as in the TLS check's own tests: the
    # client then asks nothing of this machine's proxy settings.
    kw.setdefault("sender", lambda m, u, t, h=None, b=None: pytest.fail("an HTTP request"))
    at = kw.pop("at", NOW)
    return ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({HOST}),
            allowed_ports=frozenset({443}),
            window_start=at - timedelta(hours=1),
            window_end=at + timedelta(hours=1),
        ),
        rate_limiter=kw.pop("rate_limiter", RateLimiter(1000, sleep=lambda s: None)),
        resolver=kw.pop("resolver", lambda h: ["93.184.216.34", "93.184.216.35"]),
        now=lambda: at,
        tls_group_sender=groups,
        **kw,
    )


def test_the_probe_goes_to_the_vetted_addresses_and_is_written_to_the_request_log() -> None:
    wire = Groups(X25519MLKEM768)
    client = _client(wire)
    answer = client.tls_group_probe(BASE + "some/page?x=1", [X25519MLKEM768, 513])
    assert answer.group == X25519MLKEM768
    assert wire.calls == [
        (HOST, 443, ["93.184.216.34", "93.184.216.35"], (X25519MLKEM768, 513), HOST)
    ]
    record = client.records[-1]
    assert (record.method, record.url, record.allowed) == (
        TLS_GROUPS,
        f"https://{HOST}:443/",
        True,
    )
    assert (record.status, record.got_answer, record.reasons) == (0, True, [])
    assert client.sent == 1
    # One address in particular, when it is one of those vetted.
    client.tls_group_probe(BASE, [X25519], address="93.184.216.35")
    assert wire.calls[-1][2] == ["93.184.216.35"]
    # A refusal is an answer; it is logged without a status.
    refused = client.records[-1]
    assert (refused.status, refused.got_answer, refused.reasons) == (None, True, ["no_group"])
    # No server name for a target that is an address.
    by_address = ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"93.184.216.34"}),
            allowed_ports=frozenset({443}),
            window_start=NOW - timedelta(hours=1),
            window_end=NOW + timedelta(hours=1),
        ),
        rate_limiter=RateLimiter(1000, sleep=lambda s: None),
        sender=lambda m, u, t, h=None, b=None: pytest.fail("an HTTP request"),
        now=lambda: NOW,
        tls_group_sender=wire,
    )
    by_address.tls_group_probe("https://93.184.216.34/", [X25519])
    assert wire.calls[-1][4] is None


def test_an_answer_that_is_not_tls_is_logged_as_no_answer() -> None:
    client = _client(Groups(how=tls_groups.UNREADABLE))
    answer = client.tls_group_probe(BASE, [X25519])
    assert not answer.answered
    record = client.records[-1]
    assert (record.status, record.got_answer, record.reasons) == (None, False, ["scripted"])


def test_the_probe_is_refused_out_of_scope_outside_the_window_and_on_another_port() -> None:
    wire = Groups(X25519)
    client = _client(wire)
    for url in ("https://other.example.test/", f"https://{HOST}:8443/"):
        with pytest.raises(EgressDenied):
            client.tls_group_probe(url, [X25519])
        assert client.records[-1].allowed is False
    late = _client(wire, at=NOW)
    late.ctx = EgressContext(
        allowed_hosts=frozenset({HOST}),
        allowed_ports=frozenset({443}),
        window_start=NOW - timedelta(hours=3),
        window_end=NOW - timedelta(hours=2),
    )
    with pytest.raises(EgressDenied):
        late.tls_group_probe(BASE, [X25519])
    # A name that resolves to an address the scan may not reach.
    inside = _client(wire, resolver=lambda h: ["10.0.0.5"])
    with pytest.raises(EgressDenied):
        inside.tls_group_probe(BASE, [X25519])
    assert wire.calls == []  # nothing was sent for any of them


def test_the_probe_stops_for_a_halt_a_spent_budget_and_an_excluded_path() -> None:
    wire = Groups(X25519)
    with pytest.raises(ScanHalted):
        _client(wire, halt_check=lambda: True).tls_group_probe(BASE, [X25519])
    budgeted = _client(wire, max_requests=1)
    budgeted.tls_group_probe(BASE, [X25519])
    with pytest.raises(RequestBudgetExhausted):
        budgeted.tls_group_probe(BASE, [X25519])
    assert len(wire.calls) == 1
    with pytest.raises(EgressDenied):
        _client(wire, excluded_paths=("/",)).tls_group_probe(BASE, [X25519])
    assert len(wire.calls) == 1


def test_the_probe_waits_its_turn_at_the_rate_limiter() -> None:
    waits: list[str] = []

    class Limiter:
        def acquire(self, key, interrupt=None):
            waits.append(key)

    client = _client(Groups(X25519), rate_limiter=Limiter())
    client.tls_group_probe(BASE, [X25519])
    assert waits == [HOST]


def test_an_address_that_was_not_vetted_is_not_dialled() -> None:
    wire = Groups(X25519)
    client = _client(wire)
    with pytest.raises(RequestFailed) as failed:
        client.tls_group_probe(BASE, [X25519], address="203.0.113.9")
    assert "not one of the host's vetted addresses" in str(failed.value)
    assert wire.calls == []
    assert client.records[-1].got_answer is False


def test_the_probe_is_refused_behind_an_outbound_proxy(monkeypatch) -> None:
    dialled: list = []
    monkeypatch.setattr(tls_groups.socket, "create_connection", lambda *a, **k: dialled.append(a))
    monkeypatch.setattr("app.scanning.transport._outbound_proxy_applies", lambda url: True)
    # A client that would use the environment's proxy for requests: the
    # ClientHello cannot be pinned through it, and is not sent.
    client = _client(sender=None, allow_env_proxy=True)
    with pytest.raises(TlsProbeUnsupported):
        client.tls_group_probe(BASE, [X25519])
    assert client.records[-1].method == TLS_GROUPS and not client.records[-1].got_answer
    # A client that refuses the proxy refuses the probe as it refuses a request.
    strict = _client(sender=None)
    with pytest.raises(EgressDenied):
        strict.tls_group_probe(BASE, [X25519])
    assert dialled == []


def test_a_client_with_stand_in_senders_does_not_reach_the_network() -> None:
    """A test double for requests or handshakes, and none for this probe:
    nothing is dialled, vetted or logged."""
    for kw in (
        {"sender": lambda m, u, t, h=None, b=None: (200, {}, "")},
        {"sender": None, "tls_sender": lambda *a: TlsHandshake(False)},
    ):
        client = _client(**kw)
        with pytest.raises(TlsProbeUnsupported):
            client.tls_group_probe(BASE, [X25519])
        assert client.records == [] and client.sent == 0


def test_the_probe_is_held_to_the_impact_classes_the_plan_carries() -> None:
    wire = Groups(X25519)
    client = _client(wire)
    client.now_sending(TestClass.TLS_CERTIFICATE.value)
    client.carries = frozenset({impact.Impact.SIGNS_IN})
    with pytest.raises(ImpactRefused):
        client.tls_group_probe(BASE, [X25519])
    assert wire.calls == []
    client.carries = frozenset({impact.Impact.READS})
    assert client.tls_group_probe(BASE, [X25519]).group == X25519
    assert client.records[-1].impact == "reads"
    assert client.sent_by == {"tls_certificate": {"reads": 1}}


def test_the_tls_check_declares_what_it_sends() -> None:
    declared = impact.DECLARED[TestClass.TLS_CERTIFICATE]
    assert declared.impact == impact.Impact.READS and declared.with_keys is None
    assert "ClientHello" in declared.sends and "no handshake is completed" in declared.sends


# ── what the TLS check writes down ───────────────────────────────────────────


def _local_client(port: int, host: str = "lab.test") -> ScopedHttpClient:
    now = datetime.now(UTC)
    return ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({host}),
            allowed_ports=frozenset({port}),
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
            allow_private_ips=True,
        ),
        rate_limiter=RateLimiter(1000, sleep=lambda s: None),
        resolver=lambda h: ["127.0.0.1"],
        timeout=5.0,
    )


def _inventory(port: int, host: str = "lab.test"):
    client = _local_client(port, host)
    ctx = CheckContext()
    found = list(iter_check(TestClass.TLS_CERTIFICATE, client, f"https://{host}:{port}/", ctx))
    kept = ctx.crypto.of("tls_certificate") or {"entries": [], "not_read": []}
    return found, kept, client


def _lines(kept) -> list[tuple]:
    return [(e["usage"], e["name"], e["seen"], ci.judge(e).status) for e in kept["entries"]]


@needs_hybrid
def test_a_hybrid_server_is_listed_with_both_groups_and_its_certificate(tmp_path, direct) -> None:
    ca_cert, ca_key = make_cert(("Lab Root",), ca=True, use_rsa=True)
    cert, key = make_cert(("lab.test",), issuer=(ca_cert, ca_key))
    pem = write_pem(tmp_path, cert, key)
    chain = tmp_path / "chain.pem"
    chain.write_bytes(pem.read_bytes() + ca_cert.public_bytes(serialization.Encoding.PEM))
    with https_server(pem, chain=chain) as port:
        found, kept, client = _inventory(port)
    at = f"lab.test:{port}"
    assert _lines(kept) == [
        ("certificate_key", "EC", "server_certificate", QV),
        ("certificate_signature", "sha256WithRSAEncryption", "server_certificate", QV),
        ("certificate_key", "RSA", "chain_certificate", QV),
        ("certificate_signature", "sha256WithRSAEncryption", "chain_certificate", QV),
        ("tls_key_exchange", "X25519MLKEM768", "offered_post_quantum", ci.HYBRID),
        ("tls_key_exchange", "x25519", "offered_classical", QV),
    ]
    assert kept["not_read"] == []
    assert {e["at"] for e in kept["entries"]} == {at}
    leaf, _signed, root = kept["entries"][:3]
    assert (leaf["bits"], leaf["oid"], leaf["detail"]) == (256, "1.2.840.10045.2.1", "CN=lab.test")
    assert (root["bits"], root["detail"]) == (2048, "CN=Lab Root")
    assert kept["entries"][4]["code"] == X25519MLKEM768
    # The inventory is not a finding: what the check reports is what it reported before.
    assert [f.param for f in found] == ["untrusted-chain"]
    assert [r.method for r in client.records].count(TLS_GROUPS) == 2


def test_a_classical_only_server_is_listed_as_refusing_every_post_quantum_group(
    tmp_path, direct
) -> None:
    with https_server(_pem(tmp_path, use_rsa=True, rsa_bits=3072), group="prime256v1") as port:
        found, kept, _client_ = _inventory(port)
    assert _lines(kept) == [
        ("certificate_key", "RSA", "server_certificate", QV),
        ("certificate_signature", "sha256WithRSAEncryption", "server_certificate", QV),
        ("tls_key_exchange", "secp256r1", "offered_classical", QV),
    ]
    assert [n["what"] for n in kept["not_read"]] == [ci.NO_POST_QUANTUM_GROUP]
    # The note names what was offered, so "none" can be read for what it covers.
    assert kept["not_read"][0]["detail"].startswith("X25519MLKEM768, SecP256r1MLKEM768")
    assert [f.param for f in found] == ["untrusted-chain"]


def test_a_tls_1_2_only_server_is_listed_by_its_cipher_suite_and_the_group_as_not_read(
    tmp_path, direct
) -> None:
    with https_server(_pem(tmp_path), only=ssl.TLSVersion.TLSv1_2) as port:
        _found, kept, client = _inventory(port)
    exchange = [e for e in kept["entries"] if e["usage"] == ci.TLS_KEY_EXCHANGE]
    assert [(e["name"], e["seen"]) for e in exchange] == [("ECDHE", ci.OF_CIPHER_SUITE)]
    assert exchange[0]["cipher"].startswith("ECDHE-ECDSA-")
    assert exchange[0]["detail"].startswith("TLS 1.2, ECDHE-ECDSA-")
    assert ci.judge(exchange[0]).status == ci.QUANTUM_VULNERABLE
    assert [n["what"] for n in kept["not_read"]] == [ci.GROUP_NOT_READ_TLS12]
    # No ClientHello of TLS 1.3 was sent to a server that does not speak it.
    assert TLS_GROUPS not in [r.method for r in client.records]


def test_a_tls_1_2_server_with_rsa_key_transport_is_listed_as_that(tmp_path, direct) -> None:
    with https_server(_pem(tmp_path, use_rsa=True), ciphers="AES256-GCM-SHA384") as port:
        _found, kept, _client_ = _inventory(port)
    exchange = [e for e in kept["entries"] if e["usage"] == ci.TLS_KEY_EXCHANGE]
    assert [(e["name"], e["cipher"]) for e in exchange] == [
        ("RSA key transport", "AES256-GCM-SHA384")
    ]
    part = ci.judge(exchange[0]).parts[0]
    assert (part.row.table, part.row.family) == ("Table 4", "RSA")


def _ml_dsa_pem(tmp_path):
    """A self-signed ML-DSA-65 certificate; None where the local libraries
    cannot make one."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa

        key = mldsa.MLDSA65PrivateKey.generate()
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab.test")])
        now = datetime.now(UTC)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("lab.test")]), critical=False)
            .sign(key, None)
        )
        return write_pem(tmp_path, cert, key)
    except Exception:  # noqa: BLE001 — a build without ML-DSA
        return None


@needs_hybrid
def test_a_certificate_with_a_post_quantum_key_is_listed_by_its_identifier(
    tmp_path, direct
) -> None:
    """A key of a kind the TLS check has no length for: it is in the
    inventory all the same, found by its identifier."""
    pem = _ml_dsa_pem(tmp_path)
    if pem is None:
        pytest.skip("the local libraries cannot make an ML-DSA certificate")
    try:
        server = https_server(pem)
        port = server.__enter__()
    except ssl.SSLError:
        pytest.skip("the local OpenSSL cannot serve an ML-DSA certificate")
    try:
        _found, kept, _client_ = _inventory(port)
    finally:
        server.__exit__(None, None, None)
    assert _lines(kept)[:2] == [
        ("certificate_key", "ML-DSA-65", "server_certificate", ci.POST_QUANTUM),
        ("certificate_signature", "ML-DSA-65", "server_certificate", ci.POST_QUANTUM),
    ]
    assert kept["entries"][0]["oid"] == "2.16.840.1.101.3.4.3.18"
    assert "bits" not in kept["entries"][0]


def test_with_no_way_to_ask_the_group_is_said_not_to_have_been_asked() -> None:
    """A client that cannot send the ClientHello (here: test doubles and no
    stand-in for it; in the field: an outbound proxy)."""
    cert, _key = make_cert((HOST,), not_before=NOW - timedelta(days=1))
    der = cert.public_bytes(serialization.Encoding.DER)

    def handshake(host, port, ips, timeout, verify, version):
        if version is not None:
            return TlsHandshake(False, error="TLSV1_ALERT_PROTOCOL_VERSION")
        return TlsHandshake(True, protocol="TLSv1.3", cipher="TLS_AES_256_GCM_SHA384", cert_der=der)

    client = _client(tls_sender=handshake)
    ctx = CheckContext()
    list(iter_check(TestClass.TLS_CERTIFICATE, client, BASE, ctx))
    kept = ctx.crypto.of("tls_certificate")
    assert [e["usage"] for e in kept["entries"]] == ["certificate_key", "certificate_signature"]
    # Said once: the same reason for both questions.
    assert [n["what"] for n in kept["not_read"]] == [ci.GROUP_NOT_ASKED]
    assert "no TLS group sender" in kept["not_read"][0]["detail"]


def test_the_check_asks_with_the_groups_of_the_table_and_reads_each_answer() -> None:
    cert, _key = make_cert((HOST,), not_before=NOW - timedelta(days=1))
    der = cert.public_bytes(serialization.Encoding.DER)

    def handshake(host, port, ips, timeout, verify, version):
        if version is not None:
            return TlsHandshake(False, error="TLSV1_ALERT_PROTOCOL_VERSION")
        return TlsHandshake(
            True,
            protocol="TLSv1.3",
            cipher="TLS_AES_256_GCM_SHA384",
            cert_der=der,
            address="93.184.216.35",
        )

    def inventory(wire) -> dict:
        client = _client(wire, tls_sender=handshake)
        ctx = CheckContext()
        list(iter_check(TestClass.TLS_CERTIFICATE, client, BASE, ctx))
        return ctx.crypto.of("tls_certificate")

    wire = Groups(SECP256R1MLKEM768, 24)
    kept = inventory(wire)
    offers = ci.tls_offers()
    # Two questions, each with one start's groups, to the address the
    # handshake was made with.
    assert [call[3] for call in wire.calls] == [offers["post_quantum"], offers["classical"]]
    assert {tuple(call[2]) for call in wire.calls} == {("93.184.216.35",)}
    exchange = [e for e in kept["entries"] if e["usage"] == ci.TLS_KEY_EXCHANGE]
    assert [(e["name"], e["code"], e["seen"]) for e in exchange] == [
        ("SecP256r1MLKEM768", SECP256R1MLKEM768, ci.OFFERED_POST_QUANTUM),
        ("secp384r1", 24, ci.OFFERED_CLASSICAL),
    ]
    # A group the table has no name for is still written down, by its number.
    unknown = [e for e in inventory(Groups(0x7777))["entries"] if e["usage"] == ci.TLS_KEY_EXCHANGE]
    assert unknown == []  # never offered, so never picked
    # An answer that is no answer is "not asked", with what was seen.
    silent = inventory(Groups(how=tls_groups.UNREADABLE))
    assert [(n["what"], n["detail"]) for n in silent["not_read"]] == [
        (ci.GROUP_NOT_ASKED, "scripted")
    ]


# ── kept with the scan ───────────────────────────────────────────────────────


def _wait(client, scan_id, timeout=40.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        scan = client.get(f"/api/scans/{scan_id}").json()
        if scan["status"] in ("completed", "failed", "killed", "blocked", "cancelled"):
            return scan
        time.sleep(0.1)
    raise AssertionError(f"scan did not finish: {scan['status']}")


def test_a_scan_keeps_the_inventory_with_the_check_and_files_no_finding_for_it(
    client, make_user, login, make_project, db, tmp_path, direct
) -> None:
    cert, key = make_cert(("localhost",))
    with https_server(write_pem(tmp_path, cert, key), group="prime256v1") as port:
        target = _ready_scannable_target(db, make_project, port)
        target.base_url = f"https://localhost:{port}"
        db.commit()
        login(make_user(Role.LEAD))
        client.put(
            f"/api/targets/{target.id}/scan-settings", json={"accept_invalid_certificate": True}
        )
        body = {"checks": ["tls_certificate"], "rate_per_second": 50}
        scan = client.post(f"/api/targets/{target.id}/scans", json=body).json()
        assert client.post(f"/api/scans/{scan['id']}/approve", json={}).status_code == 200
        scan = _wait(client, scan["id"])
        assert scan["status"] == "completed", scan
        findings = client.get(f"/api/targets/{target.id}/findings").json()
    kept = scan["engines"]["tls_certificate"][ci.KEPT_UNDER]
    assert [(e["usage"], e["name"]) for e in kept["entries"]] == [
        ("certificate_key", "EC"),
        ("certificate_signature", "ecdsa-with-SHA256"),
        ("tls_key_exchange", "secp256r1"),
    ]
    assert [n["what"] for n in kept["not_read"]] == [ci.NO_POST_QUANTUM_GROUP]
    # Nothing of the inventory is a finding, of any severity.
    assert [f["title"] for f in findings] == ["TLS certificate is not trusted (self-signed)"]
    assert scan["engines"]["tls_certificate"]["complete"] is True
    assert scan["requests_made"] <= scan["plan"]["estimated_requests"]
