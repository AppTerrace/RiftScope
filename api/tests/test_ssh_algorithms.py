"""Which algorithms an SSH server offers (app/scanning/ssh_algorithms.py,
``ScopedHttpClient.ssh_algorithms``), and what the services check writes down
of them for the cryptographic inventory.

The lab is **scripted**: socket servers on 127.0.0.1 that send an
identification string and an SSH_MSG_KEXINIT packet built here, byte for byte
as RFC 4253 sections 4.2, 6 and 7.1 lay them out. No SSH daemon is installed
in the test environment, and none is needed to read a packet a server sends
in the clear. One kind of server sends its packet at once; the other waits
for the client's identification line first, as OpenSSH does.
"""

from __future__ import annotations

import os
import socket
import threading
import time
from datetime import UTC, datetime, timedelta

import pytest

from app import crypto_inventory as ci
from app.config import get_settings
from app.enums import TestClass
from app.scanning import impact, ssh_algorithms
from app.scanning.checks import CheckContext, iter_check
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.ssh_algorithms import NotSsh, Offer
from app.scanning.transport import SSH_READ, ScanHalted, ScopedHttpClient

HYBRID_BANNER = b"SSH-2.0-OpenSSH_10.2\r\n"
HYBRID_KEX = [
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "diffie-hellman-group14-sha256",
    "ext-info-s",
    "kex-strict-s-v00@openssh.com",
]
HOST_KEYS = ["rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"]
CLASSICAL_BANNER = b"SSH-2.0-dropbear_2022.83\r\n"
CLASSICAL_KEX = [
    "curve25519-sha256",
    "ecdh-sha2-nistp256",
    "diffie-hellman-group14-sha256",
    "diffie-hellman-group1-sha1",
    "kex-strict-s-v00@openssh.com",
]
CLASSICAL_HOST_KEYS = ["ssh-rsa", "ssh-dss"]


def _names(names: list[str]) -> bytes:
    raw = ",".join(names).encode()
    return len(raw).to_bytes(4, "big") + raw


def kexinit_payload(kex: list[str], host_keys: list[str]) -> bytes:
    """An SSH_MSG_KEXINIT payload (RFC 4253 section 7.1)."""
    ciphers = ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr"]
    macs = ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"]
    return (
        bytes([20])
        + os.urandom(16)  # cookie
        + _names(kex)
        + _names(host_keys)
        + _names(ciphers) * 2
        + _names(macs) * 2
        + _names(["none", "zlib@openssh.com"]) * 2
        + _names([]) * 2  # languages
        + b"\x00"  # first_kex_packet_follows
        + b"\x00\x00\x00\x00"  # reserved
    )


def packet(payload: bytes) -> bytes:
    """A binary packet without a MAC (section 6): the form of every packet
    before keys are agreed."""
    padding = 8 - ((5 + len(payload)) % 8)
    if padding < 4:
        padding += 8
    return (
        (1 + len(payload) + padding).to_bytes(4, "big")
        + bytes([padding])
        + payload
        + b"\x00" * padding
    )


class SshLab:
    """A scripted SSH server on 127.0.0.1. It sends ``banner`` (``delay``
    seconds after the connection is accepted); then its packet at once, or
    ``gap`` seconds later (``speaks_first``), or after the client's
    identification line. Whatever a client sends is recorded, per
    connection."""

    def __init__(
        self,
        banner: bytes,
        then: bytes,
        *,
        speaks_first: bool,
        delay: float = 0.0,
        gap: float = 0.0,
    ) -> None:
        self.banner, self.then, self.speaks_first = banner, then, speaks_first
        self.delay, self.gap = delay, gap
        self.received: list[bytes] = []
        self._sock = socket.socket()
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self.port = self._sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        got = b""
        sent = False
        with conn:
            try:
                time.sleep(self.delay)
                conn.sendall(self.banner)
                if self.speaks_first:
                    time.sleep(self.gap)
                    conn.sendall(self.then)
                    sent = True
                conn.settimeout(3)
                while data := conn.recv(4096):
                    got += data
                    if not sent and b"\n" in got:
                        conn.sendall(self.then)
                        sent = True
            except OSError:
                pass
        self.received.append(got)

    def close(self) -> None:
        self._sock.close()


@pytest.fixture
def lab():
    made: list[SshLab] = []

    def make(
        banner=HYBRID_BANNER,
        kex=None,
        host_keys=None,
        *,
        speaks_first=True,
        then=None,
        delay=0.0,
        gap=0.0,
    ):
        server = SshLab(
            banner,
            packet(kexinit_payload(kex or HYBRID_KEX, host_keys or HOST_KEYS))
            if then is None
            else then,
            speaks_first=speaks_first,
            delay=delay,
            gap=gap,
        )
        made.append(server)
        return server

    yield make
    for server in made:
        server.close()


def _settled(server: SshLab, connections: int = 1) -> list[bytes]:
    """What the server's clients sent, once they have gone."""
    deadline = time.time() + 5
    while len(server.received) < connections and time.time() < deadline:
        time.sleep(0.02)
    return server.received


# ── the packet ───────────────────────────────────────────────────────────────


def test_a_kexinit_gives_the_two_lists_in_the_servers_order() -> None:
    kex, host_keys = ssh_algorithms.parse_kexinit(kexinit_payload(HYBRID_KEX, HOST_KEYS))
    assert list(kex) == HYBRID_KEX and list(host_keys) == HOST_KEYS


@pytest.mark.parametrize(
    ("payload", "says"),
    [
        (b"", "not an SSH_MSG_KEXINIT"),
        (bytes([21]) + b"\x00" * 60, "not an SSH_MSG_KEXINIT"),
        (kexinit_payload(HYBRID_KEX, HOST_KEYS)[:40], "longer than its packet"),
        (bytes([20]) + b"\x00" * 16 + b"\x00\x00", "cut short"),
        (bytes([20]) + b"\x00" * 16 + _names(["a b"]) + _names(["x"]) * 9, "not names"),
        (bytes([20]) + b"\x00" * 16 + b"\x00\x00\x00\x04caf\xe9" + _names(["x"]) * 9, "not names"),
        (kexinit_payload([f"m{n}" for n in range(201)], HOST_KEYS), "longer than the protocol"),
        (kexinit_payload(["x" * 65], HOST_KEYS), "longer than the protocol allows"),
        (bytes([20]) + b"\x00" * 16 + _names([]) * 10, "offers no method"),
    ],
    ids=["empty", "newkeys", "truncated", "short", "space", "non-ascii", "many", "long", "none"],
)
def test_a_packet_that_is_not_a_kexinit_is_refused(payload, says) -> None:
    with pytest.raises(NotSsh) as refused:
        ssh_algorithms.parse_kexinit(payload)
    assert says in str(refused.value)


def test_an_opening_is_read_as_it_arrives() -> None:
    whole = HYBRID_BANNER + packet(kexinit_payload(HYBRID_KEX, HOST_KEYS))
    software, payload = ssh_algorithms.read_opening(whole)
    assert software == "SSH-2.0-OpenSSH_10.2" and payload is not None and payload[0] == 20
    # Any cut of it asks for more, and never raises.
    for cut in range(len(whole)):
        software, payload = ssh_algorithms.read_opening(whole[:cut])
        assert payload is None, cut
        assert software == ("SSH-2.0-OpenSSH_10.2" if cut >= len(HYBRID_BANNER) else "")
    # Lines before the identification string are allowed (section 4.2).
    software, payload = ssh_algorithms.read_opening(b"Authorized use only\r\n" + whole)
    assert software == "SSH-2.0-OpenSSH_10.2" and payload is not None
    # A protocol 1.99 server speaks protocol 2 as well.
    assert ssh_algorithms.read_opening(b"SSH-1.99-Cisco-1.25\n")[0] == "SSH-1.99-Cisco-1.25"


@pytest.mark.parametrize(
    ("data", "says"),
    [
        (b"SSH-1.5-OldServer\r\n", "not SSH protocol 2"),
        (b"x" * 300, "no identification string"),
        (b"HTTP/1.1 400 Bad Request\r\n" * 400, "no identification string"),
        (b"SSH-2.0-" + b"y" * 300 + b"\r\n", "longer than 255"),
        (HYBRID_BANNER + b"\xff\xff\xff\xff\x00", "not an SSH packet"),
        (HYBRID_BANNER + b"\x00\x00\x00\x01\x00", "not an SSH packet"),
        (HYBRID_BANNER + b"\x00\x00\x00\x08\x09", "not an SSH packet"),
    ],
    ids=["protocol-1", "no-line", "http", "long-line", "huge", "tiny", "padding"],
)
def test_bytes_that_are_not_an_ssh_opening_are_refused(data, says) -> None:
    with pytest.raises(NotSsh) as refused:
        ssh_algorithms.read_opening(data)
    assert says in str(refused.value)


# ── the scripted servers ─────────────────────────────────────────────────────


def test_a_server_that_speaks_first_is_read_and_nothing_is_sent(lab) -> None:
    server = lab()
    offer = ssh_algorithms.ask("127.0.0.1", server.port, 2.0, 3.0, False)
    assert offer.read and not offer.asked
    assert offer.software == "SSH-2.0-OpenSSH_10.2"
    assert list(offer.key_exchange) == HYBRID_KEX and list(offer.host_keys) == HOST_KEYS
    assert _settled(server) == [b""]


def test_a_server_that_waits_is_not_read_while_nothing_may_be_sent(lab) -> None:
    server = lab(speaks_first=False)
    began = time.monotonic()
    offer = ssh_algorithms.ask("127.0.0.1", server.port, 2.0, 3.0, False)
    assert time.monotonic() - began < 2.0  # it is not waited for to the end
    assert not offer.read and not offer.asked
    assert offer.software == "SSH-2.0-OpenSSH_10.2" and offer.detail == ssh_algorithms.WAITS
    assert _settled(server) == [b""]


def test_a_server_whose_identification_comes_late_still_has_a_moment_to_speak(lab) -> None:
    """The moment a server is given to send its KEXINIT unasked is counted
    from its identification string, not from the connection: a slow server
    that speaks first is read, and still nothing is sent to it."""
    slow = lab(delay=ssh_algorithms.UNASKED_WAIT + 0.3, gap=0.2)
    offer = ssh_algorithms.ask("127.0.0.1", slow.port, 2.0, 3.0, False)
    assert offer.read and not offer.asked, offer
    assert list(offer.key_exchange) == HYBRID_KEX
    assert _settled(slow) == [b""]


def test_with_the_line_allowed_a_server_that_waits_gets_one_line_and_is_read(lab) -> None:
    server = lab(speaks_first=False)
    offer = ssh_algorithms.ask("127.0.0.1", server.port, 2.0, 3.0, True)
    assert offer.read and offer.asked
    assert list(offer.key_exchange) == HYBRID_KEX
    # One identification line, and nothing after it.
    assert _settled(server) == [ssh_algorithms.IDENTIFICATION]
    assert ssh_algorithms.IDENTIFICATION.startswith(b"SSH-2.0-RiftScope")
    assert ssh_algorithms.IDENTIFICATION.endswith(b"\r\n")
    assert len(ssh_algorithms.IDENTIFICATION) <= 255
    # A server that speaks first is not sent the line even then.
    eager = lab()
    assert ssh_algorithms.ask("127.0.0.1", eager.port, 2.0, 3.0, True).asked is False
    assert _settled(eager) == [b""]


def test_what_is_not_ssh_or_does_not_finish_is_not_read_and_never_raises(lab) -> None:
    cases = [
        (lab(b"220 mail.lab ESMTP\r\n" * 600, then=b""), "no identification string"),
        (lab(then=b"\x00\x00\x00\x0c\x04\x15" + b"\x00" * 10), "not an SSH_MSG_KEXINIT"),
        (lab(b"SSH-1.5-Old\r\n", then=b""), "not SSH protocol 2"),
        (lab(b"", then=b"", speaks_first=False), "no identification string in time"),
    ]
    for server, says in cases:
        offer = ssh_algorithms.ask("127.0.0.1", server.port, 2.0, 1.0, True)
        assert not offer.read and says in offer.detail, (says, offer)
    # A server that waits and never answers the line.
    mute = lab(HYBRID_BANNER, then=b"", speaks_first=True)
    unanswered = ssh_algorithms.ask("127.0.0.1", mute.port, 2.0, 1.2, True)
    assert not unanswered.read and unanswered.asked and unanswered.detail == "no KEXINIT in time"
    # No listener at all.
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        closed = free.getsockname()[1]
    gone = ssh_algorithms.ask("127.0.0.1", closed, 1.0, 1.0, True)
    assert not gone.read and gone.detail


# ── the scan's client: the same guards as a sweep ────────────────────────────


class Wire:
    def __init__(self, offer: Offer | None = None) -> None:
        self.offer = offer or Offer(True, "SSH-2.0-Lab", ("curve25519-sha256",), ("ssh-ed25519",))
        self.calls: list[tuple] = []

    def __call__(self, address, port, connect_timeout, wait, send_identification):
        self.calls.append((address, port, send_identification))
        return self.offer


NOW = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)


def _client(wire=None, **kw) -> ScopedHttpClient:
    kw.setdefault("sender", lambda m, u, t, h=None, b=None: pytest.fail("an HTTP request"))
    ctx = kw.pop(
        "ctx",
        EgressContext(
            allowed_hosts=frozenset({"host.example.test"}),
            allowed_ports=frozenset({443}),
            window_start=NOW - timedelta(hours=1),
            window_end=NOW + timedelta(hours=1),
        ),
    )
    return ScopedHttpClient(
        ctx,
        rate_limiter=kw.pop("rate_limiter", RateLimiter(1000, sleep=lambda s: None)),
        resolver=kw.pop("resolver", lambda h: ["93.184.216.34"]),
        now=lambda: NOW,
        ssh_sender=wire,
        **kw,
    )


def test_the_read_goes_to_the_vetted_address_and_is_written_to_the_request_log() -> None:
    wire = Wire()
    client = _client(wire)
    offer = client.ssh_algorithms("host.example.test", 22, ports=frozenset({22}))
    assert offer.read and offer.address == "93.184.216.34"
    # The line is not sent unless the installation says so.
    assert wire.calls == [("93.184.216.34", 22, False)]
    record = client.records[-1]
    assert (record.method, record.url, record.allowed) == (
        SSH_READ,
        "tcp://host.example.test:22",
        True,
    )
    assert (record.status, record.got_answer) == (0, True)
    # Like a sweep's attempts, it is not counted against the request budget.
    assert client.sent == 0 and client.probes == 1


def test_the_installations_setting_decides_whether_the_line_is_sent(monkeypatch) -> None:
    assert get_settings().scan_ssh_identification is False
    monkeypatch.setenv("RS_SCAN_SSH_IDENTIFICATION", "true")
    get_settings.cache_clear()
    try:
        wire = Wire()
        _client(wire).ssh_algorithms("host.example.test", 22, ports=frozenset({22}))
        assert wire.calls == [("93.184.216.34", 22, True)]
    finally:
        monkeypatch.delenv("RS_SCAN_SSH_IDENTIFICATION")
        get_settings.cache_clear()


def test_a_plan_says_what_is_sent_where_the_line_is_sent(monkeypatch) -> None:
    """A port scan's plan tells the person who approves it what a connection
    sends (``planner._TCP_NOTE``: greetings to a port that names nothing,
    and no credential); an installation that sends the identification line
    has its plans say so as well. Either way it says that an SSH service is
    connected to once more, and that the estimate does not count it."""
    from app.scanning import planner

    # The one more connection an SSH service is given is said either way,
    # and that the plan's estimate does not count it.
    more = (
        "A service that announces itself as SSH is then connected to once more, to read "
        "the algorithms it offers for the report's cryptographic inventory: at most "
        f"{ssh_algorithms.MAX_SERVICES} a scan, not in the estimate."
    )
    assert planner._tcp_note() == f"{planner._TCP_NOTE} {more}"
    assert "identification line" not in planner._tcp_note()
    monkeypatch.setenv("RS_SCAN_SSH_IDENTIFICATION", "true")
    get_settings.cache_clear()
    try:
        note = planner._tcp_note()
        assert note == (
            f"{planner._TCP_NOTE} A service that announces itself as SSH and waits is sent "
            f"the scanner's identification line (RS_SCAN_SSH_IDENTIFICATION). {more}"
        )
    finally:
        monkeypatch.delenv("RS_SCAN_SSH_IDENTIFICATION")
        get_settings.cache_clear()


def test_a_server_that_was_not_read_is_logged_with_the_reason() -> None:
    waits = Offer(software="SSH-2.0-OpenSSH_9.9", detail=ssh_algorithms.WAITS)
    client = _client(Wire(waits))
    offer = client.ssh_algorithms("host.example.test", 22, ports=frozenset({22}))
    assert not offer.read
    record = client.records[-1]
    # It said who it is: an answer, though not the one asked for.
    assert (record.status, record.got_answer, record.reasons) == (
        None,
        True,
        [ssh_algorithms.WAITS],
    )
    silent = _client(Wire(Offer(detail="no identification string in time")))
    silent.ssh_algorithms("host.example.test", 22, ports=frozenset({22}))
    assert silent.records[-1].got_answer is False


def test_the_read_is_refused_out_of_scope_and_on_a_port_the_plan_does_not_list() -> None:
    wire = Wire()
    client = _client(wire)
    # Another host.
    refused = client.ssh_algorithms("other.example.test", 22, ports=frozenset({22}))
    assert not refused.read and refused.detail
    assert client.records[-1].allowed is False
    # A port neither the plan lists nor the scan may reach anyway.
    off_plan = client.ssh_algorithms("host.example.test", 2222, ports=frozenset({22}))
    assert not off_plan.read and client.records[-1].allowed is False
    # A name that resolves to an address the scan may not reach.
    inside = _client(wire, resolver=lambda h: ["10.0.0.5"])
    assert not inside.ssh_algorithms("host.example.test", 22, ports=frozenset({22})).read
    # Outside the window.
    late = _client(
        wire,
        ctx=EgressContext(
            allowed_hosts=frozenset({"host.example.test"}),
            window_start=NOW - timedelta(hours=3),
            window_end=NOW - timedelta(hours=2),
        ),
    )
    assert not late.ssh_algorithms("host.example.test", 22, ports=frozenset({22})).read
    assert wire.calls == []  # nothing was dialled for any of them


def test_the_read_stops_for_a_halt_and_is_held_to_the_impact_classes() -> None:
    wire = Wire()
    with pytest.raises(ScanHalted):
        _client(wire, halt_check=lambda: True).ssh_algorithms(
            "host.example.test", 22, ports=frozenset({22})
        )
    client = _client(wire)
    client.now_sending(TestClass.NETWORK_SERVICES.value)
    client.carries = frozenset({impact.Impact.READS})
    held = client.ssh_algorithms("host.example.test", 22, ports=frozenset({22}))
    assert not held.read and "impact class not carried" in held.detail
    assert wire.calls == []
    client.carries = frozenset({impact.Impact.PROBES})
    assert client.ssh_algorithms("host.example.test", 22, ports=frozenset({22})).read
    assert client.records[-1].impact == "probes"


def test_the_read_waits_its_turn_on_the_sweeps_clock() -> None:
    waits: list[str] = []

    class Limiter:
        def acquire(self, key, interrupt=None):
            waits.append(key)

    client = _client(Wire(), rate_limiter=Limiter())
    client.ssh_algorithms("host.example.test", 22, ports=frozenset({22}), rate_key="net:lab")
    client.ssh_algorithms("host.example.test", 22, ports=frozenset({22}))
    assert waits == ["net:lab", "host.example.test"]


def test_a_client_with_stand_in_senders_does_not_reach_the_network() -> None:
    for kw in (
        {},  # a stand-in for requests (the default of these tests)
        {"sender": None, "tcp_sender": lambda *a: ("open", b"")},
    ):
        client = _client(None, **kw)
        offer = client.ssh_algorithms("host.example.test", 22, ports=frozenset({22}))
        assert not offer.read and "no SSH sender" in offer.detail
        assert client.records == [] and client.probes == 0


def test_the_services_check_declares_what_it_sends() -> None:
    declared = impact.DECLARED[TestClass.NETWORK_SERVICES]
    assert declared.impact == impact.Impact.PROBES
    assert "SSH" in declared.sends and "RS_SCAN_SSH_IDENTIFICATION" in declared.sends


# ── what the services check writes down ──────────────────────────────────────


def _local_client(**kw) -> ScopedHttpClient:
    now = datetime.now(UTC)
    return ScopedHttpClient(
        EgressContext(
            allowed_hosts=frozenset({"127.0.0.1"}),
            allowed_ports=frozenset({80, 443}),
            window_start=now - timedelta(hours=1),
            window_end=now + timedelta(hours=1),
            allow_private_ips=True,
        ),
        rate_limiter=RateLimiter(200),
        **kw,
    )


def _services(ports: tuple[int, ...]):
    client = _local_client()
    ctx = CheckContext(ports=ports)
    found = list(iter_check(TestClass.NETWORK_SERVICES, client, "http://127.0.0.1:1/", ctx))
    return found, ctx.crypto.of("network_services"), client


def test_an_ssh_service_is_listed_with_every_method_and_host_key_it_offers(lab) -> None:
    hybrid = lab()
    classical = lab(CLASSICAL_BANNER, CLASSICAL_KEX, CLASSICAL_HOST_KEYS)
    found, kept, client = _services((hybrid.port, classical.port))
    assert kept["not_read"] == []
    by_place: dict[str, list[tuple]] = {}
    for entry in kept["entries"]:
        by_place.setdefault(entry["at"], []).append(
            (entry["usage"], entry["name"], ci.judge(entry).status)
        )
    assert by_place[f"127.0.0.1:{hybrid.port}"] == [
        ("ssh_key_exchange", "mlkem768x25519-sha256", ci.HYBRID),
        ("ssh_key_exchange", "sntrup761x25519-sha512", ci.COMBINED_UNLISTED),
        ("ssh_key_exchange", "sntrup761x25519-sha512@openssh.com", ci.COMBINED_UNLISTED),
        ("ssh_key_exchange", "curve25519-sha256", ci.QUANTUM_VULNERABLE),
        ("ssh_key_exchange", "curve25519-sha256@libssh.org", ci.QUANTUM_VULNERABLE),
        ("ssh_key_exchange", "ecdh-sha2-nistp256", ci.QUANTUM_VULNERABLE),
        ("ssh_key_exchange", "diffie-hellman-group14-sha256", ci.QUANTUM_VULNERABLE),
        # The two markers of the list (ext-info-s, strict kex) are not methods.
        ("ssh_host_key", "rsa-sha2-512", ci.QUANTUM_VULNERABLE),
        ("ssh_host_key", "rsa-sha2-256", ci.QUANTUM_VULNERABLE),
        ("ssh_host_key", "ecdsa-sha2-nistp256", ci.QUANTUM_VULNERABLE),
        ("ssh_host_key", "ssh-ed25519", ci.QUANTUM_VULNERABLE),
    ]
    assert by_place[f"127.0.0.1:{classical.port}"] == [
        ("ssh_key_exchange", "curve25519-sha256", ci.QUANTUM_VULNERABLE),
        ("ssh_key_exchange", "ecdh-sha2-nistp256", ci.QUANTUM_VULNERABLE),
        ("ssh_key_exchange", "diffie-hellman-group14-sha256", ci.QUANTUM_VULNERABLE),
        ("ssh_key_exchange", "diffie-hellman-group1-sha1", ci.BELOW_TABLE),
        ("ssh_host_key", "ssh-rsa", ci.QUANTUM_VULNERABLE),
        ("ssh_host_key", "ssh-dss", ci.NOT_LISTED),
    ]
    assert {e["detail"] for e in kept["entries"]} == {
        "SSH-2.0-OpenSSH_10.2",
        "SSH-2.0-dropbear_2022.83",
    }
    assert {e["seen"] for e in kept["entries"]} == {ci.SERVER_OFFERS}
    # The inventory is not a finding: the check reports what it reported before.
    assert [f.param for f in found] == ["tcp/open-ports"]
    # One read for each SSH service, after the sweep, in the request log.
    assert [r.method for r in client.records] == ["TCP", "TCP", "SSH", "SSH"]
    # Nothing was sent to either, on the sweep's connection or on the read's.
    assert _settled(hybrid, 2) == [b"", b""] and _settled(classical, 2) == [b"", b""]


def test_a_server_that_waits_is_listed_as_not_read_with_the_reason(lab) -> None:
    """A server that waits for the client's line has a reason of its own (a
    report says it in a sentence); any other failure is SSH_NOT_READ."""
    waits = lab(speaks_first=False)
    mute = lab(b"", then=b"", speaks_first=False)  # never says it is SSH: not asked
    broken = lab(then=b"\x00\x00\x00\x0c\x04\x15" + b"\x00" * 10)  # not a KEXINIT
    found, kept, _client_ = _services((waits.port, mute.port, broken.port))
    assert kept["entries"] == []
    # In the order the sweep heard the ports answer, which is not fixed.
    assert sorted(kept["not_read"], key=lambda n: n["what"]) == [
        {
            "what": ci.SSH_NOT_READ,
            "at": f"127.0.0.1:{broken.port}",
            "detail": "not an SSH_MSG_KEXINIT",
        },
        {
            "what": ci.SSH_WAITS,
            "at": f"127.0.0.1:{waits.port}",
            "detail": ssh_algorithms.WAITS,
        },
    ]
    assert [f.param for f in found] == ["tcp/open-ports"]
    assert _settled(waits, 2) == [b"", b""]


def test_only_a_service_that_says_it_is_ssh_is_asked(lab) -> None:
    """A port that says something else, or nothing, gets no second
    connection — whatever its number."""
    mail = lab(b"220 mail.lab ESMTP Postfix\r\n", then=b"")
    silent = lab(b"", then=b"", speaks_first=False)
    _found, kept, client = _services((mail.port, silent.port))
    assert kept is None
    assert [r.method for r in client.records] == ["TCP", "TCP"]


def test_a_run_asks_a_bounded_number_of_ssh_services() -> None:
    class Port:
        known, said = True, "SSH-2.0-Lab"

        def __init__(self, port: int) -> None:
            self.port = port

    wire = Wire()
    client = _client(
        wire,
        ctx=EgressContext(
            allowed_hosts=frozenset({"host.example.test"}),
            window_start=NOW - timedelta(hours=1),
            window_end=NOW + timedelta(hours=1),
        ),
    )
    book = ci.Notebook()
    many = {"host.example.test": [Port(2000 + n) for n in range(ssh_algorithms.MAX_SERVICES + 3)]}
    ports = frozenset(p.port for p in many["host.example.test"])
    ssh_algorithms.list_offers(client, many, ports, "host.example.test", book)
    assert len(wire.calls) == ssh_algorithms.MAX_SERVICES
    kept = book.of("network_services")
    assert [n["detail"] for n in kept["not_read"]] == ["more SSH services than one run asks"] * 3
