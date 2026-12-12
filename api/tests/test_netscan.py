"""The network scan: a host's TCP services, and the hosts of a network range.

What is tested here is, in this order: what a request may ask for (ports, a
range), what a service is taken to be from its first words, the scope a
connection attempt passes (and that nothing is ever sent down one), the
findings, and the whole flow through the API — the project's authorization,
the plan a human approves, the run, and what a later scan may say is gone.
"""

from __future__ import annotations

import ipaddress
import socket
import threading
import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from app import findings_scope
from app.enums import ProjectStatus, Severity, TargetStatus, VerificationMethod, VerificationStatus
from app.models import Target, User
from app.rbac import Role
from app.scanning import netprobe, netscan, planner
from app.scanning.cve_feed import CveHit
from app.scanning.policy import EgressContext, evaluate
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import (
    TCP_CLOSED,
    TCP_OPEN,
    TCP_REFUSED,
    ScanHalted,
    ScopedHttpClient,
)

SSH_BANNER = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n"
MYSQL_GREETING = b"\x4a\x00\x00\x00\x0a8.0.33\x00\x08\x00\x00\x00abcdefgh\x00"

# ── What a request may ask for ───────────────────────────────────────────────


def test_ports_are_a_preset_or_a_list() -> None:
    assert netscan.parse_ports(None) == netscan.COMMON_PORTS
    assert netscan.parse_ports("  ") == netscan.COMMON_PORTS
    assert netscan.parse_ports("Common") == netscan.COMMON_PORTS
    assert netscan.parse_ports("extended") == netscan.EXTENDED_PORTS
    assert netscan.parse_ports("443, 22,8000-8002,22") == (22, 443, 8000, 8001, 8002)
    assert set(netscan.COMMON_PORTS) <= set(netscan.EXTENDED_PORTS)
    assert len(netscan.EXTENDED_PORTS) <= netscan.MAX_PORTS


@pytest.mark.parametrize(
    "spec", ["0", "65536", "80-22", "ssh", "22;80", "22,,80", "1-65535", "-1", "22-", "1-3000"]
)
def test_ports_that_are_not_ports_are_refused(spec) -> None:
    with pytest.raises(netscan.InvalidPorts):
        netscan.parse_ports(spec)


def test_a_port_list_is_described_as_a_person_would_write_it() -> None:
    assert netscan.describe_ports(netscan.COMMON_PORTS).startswith("the common preset")
    assert netscan.describe_ports((22, 80, 81, 82, 443)) == "5 port(s): 22, 80-82, 443"


def test_a_range_is_ipv4_cidr_of_a_bounded_size() -> None:
    assert str(netscan.parse_network(" 10.20.30.0/24 ")) == "10.20.30.0/24"
    hosts = netscan.range_hosts(netscan.parse_network("10.20.30.0/30"))
    assert hosts == ["10.20.30.1", "10.20.30.2"]  # not the network or broadcast address
    assert netscan.range_hosts(netscan.parse_network("10.0.0.7/32")) == ["10.0.0.7"]
    assert len(netscan.range_hosts(netscan.parse_network("10.0.0.0/22"))) == 1022


@pytest.mark.parametrize(
    "raw",
    [
        "10.0.0.5",  # a host: no range was written
        "10.0.0.5/24",  # a host inside a range, not the range
        "10.0.0.0/21",  # more addresses than a range target may hold
        "0.0.0.0/0",
        "fd00::/120",
        "example.com/24",
        "",
    ],
)
def test_what_is_not_such_a_range_is_refused(raw) -> None:
    with pytest.raises(netscan.InvalidNetwork):
        netscan.parse_network(raw)


# ── What a service is, by its own first words ────────────────────────────────


@pytest.mark.parametrize(
    "banner, service, software",
    [
        (SSH_BANNER, "SSH", "openssh/8.9"),
        (b"SSH-2.0-dropbear_2019.78\r\n", "SSH", "dropbear/2019.78"),
        (b"SSH-2.0-Cisco-1.25\n", "SSH", ""),
        (MYSQL_GREETING, "MySQL / MariaDB", "mysql/8.0.33"),
        (
            b"\x5a\x00\x00\x00\x0a5.5.5-10.6.12-MariaDB-0ubuntu0.22.04.1\x00\x01\x00",
            "MySQL / MariaDB",
            "mariadb/10.6.12",
        ),
        (b"RFB 003.008\n", "VNC", ""),
        (b"\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23", "Telnet", ""),
        (b"220 (vsFTPd 3.0.3)\r\n", "FTP", "vsftpd/3.0.3"),
        (b"220 ProFTPD 1.3.5 Server (Debian)\r\n", "FTP", "proftpd/1.3.5"),
        (b"220 mail.example.com ESMTP Postfix (Ubuntu)\r\n", "SMTP", ""),
        (b"220 mx ESMTP Exim 4.94.2 Tue, 01 Jan 2030\r\n", "SMTP", "exim/4.94.2"),
        (b"+OK Dovecot ready.\r\n", "POP3", ""),
        (b"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n", "IMAP", ""),
    ],
)
def test_a_service_is_named_by_what_it_says_first(banner, service, software) -> None:
    named = netscan.identify(banner)
    assert named is not None
    assert (named.service.name, named.software) == (service, software)


@pytest.mark.parametrize(
    "banner", [b"", b"HTTP/1.1 400 Bad Request\r\n", b"220 hello\r\n", b"\x00"]
)
def test_what_says_nothing_known_is_not_named(banner) -> None:
    assert netscan.identify(banner) is None


def test_a_port_that_says_nothing_is_what_its_number_usually_carries() -> None:
    redis = netscan.read(SimpleNamespace(port=6379, banner=b""))
    assert (redis.service, redis.known) == ("Redis", False)
    assert redis.exposure is not None and redis.exposure.kind == "open-by-default"
    other = netscan.read(SimpleNamespace(port=31337, banner=b""))
    assert (other.service, other.known, other.exposure) == ("unknown service", False, None)
    # Telnet is Telnet on whatever port it speaks.
    moved = netscan.read(SimpleNamespace(port=2323, banner=b"\xff\xfb\x01\xff\xfb\x03"))
    assert (moved.service, moved.known) == ("Telnet", True)
    assert moved.exposure is not None and moved.exposure.kind == "cleartext-admin"


# ── The scope a connection attempt passes ────────────────────────────────────


def _ctx(**kw) -> EgressContext:
    now = datetime.now(UTC)
    values = {
        "allowed_hosts": frozenset({"127.0.0.1"}),
        "allowed_ports": frozenset({80, 443}),
        "window_start": now - timedelta(hours=1),
        "window_end": now + timedelta(hours=1),
        "allow_private_ips": True,
    }
    return EgressContext(**{**values, **kw})


def test_an_address_of_a_range_in_scope_is_in_scope_as_an_address() -> None:
    net = (ipaddress.ip_network("10.20.30.0/24"),)
    ctx = _ctx(allowed_hosts=frozenset(), allowed_networks=net, allowed_ports=None)
    now = datetime.now(UTC)
    assert evaluate(ctx, "10.20.30.7", ["10.20.30.7"], now, 22).allowed
    # Outside the range.
    assert not evaluate(ctx, "10.20.31.7", ["10.20.31.7"], now, 22).allowed
    # A name is not an address of the range, wherever it resolves.
    assert not evaluate(ctx, "host.example", ["10.20.30.7"], now, 22).allowed
    # What is dialled must be the address itself.
    decision = evaluate(ctx, "10.20.30.7", ["192.0.2.1"], now, 22)
    assert not decision.allowed and "outside the network range" in decision.reasons[0]
    # The project's address rules are not lifted by naming a range.
    closed = _ctx(
        allowed_hosts=frozenset(), allowed_networks=net, allowed_ports=None, allow_private_ips=False
    )
    refused = evaluate(closed, "10.20.30.7", ["10.20.30.7"], now, 22)
    assert not refused.allowed and "private address" in refused.reasons[0]


class Listener:
    """A TCP service on 127.0.0.1 that says ``banner`` and records whatever
    it is sent."""

    def __init__(self, banner: bytes = b"") -> None:
        self.banner = banner
        self.received = b""
        self.connections = 0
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
            self.connections += 1
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        with conn:
            if self.banner:
                conn.sendall(self.banner)
            conn.settimeout(3)
            try:
                while data := conn.recv(4096):
                    self.received += data
            except OSError:
                pass

    def close(self) -> None:
        self._sock.close()


def _closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def services():
    made = [Listener(SSH_BANNER), Listener()]
    yield made
    for listener in made:
        listener.close()


def _client(ctx: EgressContext | None = None, **kw) -> ScopedHttpClient:
    return ScopedHttpClient(ctx or _ctx(), rate_limiter=RateLimiter(200), **kw)


def _sweep(client, pairs, ports, **kw):
    kw = {"connect_timeout": 1.0, "banner_wait": 0.4, **kw}
    return {(p.host, p.port): p for p in client.tcp_sweep(pairs, ports=frozenset(ports), **kw)}


def test_a_sweep_says_how_each_port_answered_and_sends_nothing(services) -> None:
    ssh, silent = services
    closed = _closed_port()
    client = _client()
    seen = _sweep(
        client,
        [("127.0.0.1", ssh.port), ("127.0.0.1", silent.port), ("127.0.0.1", closed)],
        [ssh.port, silent.port, closed],
    )
    assert seen[("127.0.0.1", ssh.port)].state == TCP_OPEN
    assert seen[("127.0.0.1", ssh.port)].banner == SSH_BANNER
    assert seen[("127.0.0.1", silent.port)].state == TCP_OPEN
    assert seen[("127.0.0.1", silent.port)].banner == b""
    assert seen[("127.0.0.1", closed)].state == TCP_CLOSED
    time.sleep(0.2)
    # A connection was made to each service, and not a byte was sent down it.
    assert ssh.connections == silent.connections == 1
    assert ssh.received == silent.received == b""
    # Every attempt is in the request log; a refused connection is an answer.
    assert [(r.method, r.allowed) for r in client.records] == [("TCP", True)] * 3
    assert all(r.got_answer for r in client.records)
    assert client.answered


def test_a_port_the_plan_does_not_list_is_not_asked(services) -> None:
    ssh, silent = services
    client = _client()
    # The plan lists the SSH service's port; the other is asked for anyway.
    seen = _sweep(client, [("127.0.0.1", ssh.port), ("127.0.0.1", silent.port)], [ssh.port])
    assert seen[("127.0.0.1", ssh.port)].state == TCP_OPEN
    refused = seen[("127.0.0.1", silent.port)]
    assert refused.state == TCP_REFUSED and "not in the project scope" in refused.detail
    time.sleep(0.1)
    assert silent.connections == 0
    assert [r.allowed for r in client.records if str(silent.port) in r.url] == [False]


def test_a_host_out_of_scope_is_not_asked_and_the_sweep_goes_on(services) -> None:
    ssh, _silent = services
    client = _client()
    seen = _sweep(
        client,
        [("127.0.0.2", ssh.port), ("example.org", ssh.port), ("127.0.0.1", ssh.port)],
        [ssh.port],
    )
    assert seen[("127.0.0.2", ssh.port)].state == TCP_REFUSED
    assert seen[("example.org", ssh.port)].state == TCP_REFUSED
    assert seen[("127.0.0.1", ssh.port)].state == TCP_OPEN
    time.sleep(0.1)
    assert ssh.connections == 1


def test_the_window_and_the_address_rules_hold_for_a_sweep(services) -> None:
    ssh, _silent = services
    now = datetime.now(UTC)
    over = _client(_ctx(window_start=now - timedelta(hours=2), window_end=now - timedelta(hours=1)))
    assert _sweep(over, [("127.0.0.1", ssh.port)], [ssh.port])[("127.0.0.1", ssh.port)].state == (
        TCP_REFUSED
    )
    no_private = _client(_ctx(allow_private_ips=False))
    refused = _sweep(no_private, [("127.0.0.1", ssh.port)], [ssh.port])[("127.0.0.1", ssh.port)]
    assert refused.state == TCP_REFUSED and "loopback" in refused.detail
    time.sleep(0.1)
    assert ssh.connections == 0


def test_a_halt_ends_a_sweep(services) -> None:
    ssh, _silent = services
    asked = {"n": 0}

    def halted() -> bool:
        asked["n"] += 1
        return asked["n"] > 6

    client = _client(halt_check=halted)
    with pytest.raises(ScanHalted):
        _sweep(client, [("127.0.0.1", ssh.port)] * 50, [ssh.port])
    assert client.probes < 50


def test_connection_attempts_are_not_requests(services) -> None:
    """They have a bound of their own — hosts times ports, in the plan — and
    do not use up the budget of the web checks."""
    ssh, _silent = services
    client = _client(max_requests=2)
    seen = list(
        client.tcp_sweep(
            [("127.0.0.1", ssh.port)] * 5, ports=frozenset({ssh.port}), banner_wait=0.2
        )
    )
    assert len(seen) == 5 and client.probes == 5 and client.sent == 0


def test_a_client_with_a_stand_in_sender_does_not_reach_the_network(services) -> None:
    ssh, _silent = services

    def sender(method, url, timeout, headers=None, body=None):
        return 200, {}, ""

    client = _client(sender=sender)
    with pytest.raises(RuntimeError, match="no TCP sender"):
        _sweep(client, [("127.0.0.1", ssh.port)], [ssh.port])
    assert ssh.connections == 0
    # Given one, the sweep goes through it — after the same checks.
    asked: list[tuple[str, int]] = []

    def tcp(address, port, connect_timeout, banner_wait):
        asked.append((address, port))
        return TCP_OPEN, b"hello"

    client = _client(sender=sender, tcp_sender=tcp)
    seen = _sweep(client, [("127.0.0.1", 22), ("127.0.0.1", 23)], [22])
    assert asked == [("127.0.0.1", 22)]
    assert seen[("127.0.0.1", 22)].banner == b"hello"
    assert seen[("127.0.0.1", 23)].state == TCP_REFUSED


def test_a_sweep_of_many_filtered_ports_waits_for_them_together() -> None:
    """A host that drops packets must not cost a timeout per port."""

    def tcp(address, port, connect_timeout, banner_wait):  # never called
        raise AssertionError

    # 192.0.2.0/24 is reserved for documentation and routed nowhere; whatever
    # the sandbox does with it, forty attempts must not take forty timeouts.
    ctx = _ctx(allowed_hosts=frozenset({"192.0.2.1"}), allow_private_ips=True)
    client = ScopedHttpClient(ctx, rate_limiter=RateLimiter(500))
    started = time.monotonic()
    seen = list(
        client.tcp_sweep(
            [("192.0.2.1", port) for port in range(1000, 1040)],
            ports=frozenset(range(1000, 1040)),
            connect_timeout=1.0,
            banner_wait=0.2,
        )
    )
    assert len(seen) == 40
    assert time.monotonic() - started < 8.0
    assert not any(p.state == TCP_OPEN for p in seen)


# ── Findings ─────────────────────────────────────────────────────────────────


def _open(port: int, banner: bytes = b"") -> netscan.OpenPort:
    return netscan.read(SimpleNamespace(port=port, banner=banner))


def test_a_host_gets_an_inventory_and_a_finding_for_what_should_not_be_reachable() -> None:
    found = list(
        netscan.findings_for(
            "10.0.0.5", [_open(22, SSH_BANNER), _open(23, b"\xff\xfd\x18"), _open(6379)], 68
        )
    )
    inventory, telnet, redis = found
    assert inventory.title == "3 open TCP port(s) on 10.0.0.5"
    assert inventory.severity == Severity.INFO and inventory.endpoint == "10.0.0.5"
    assert "22/tcp  SSH — said: SSH-2.0-OpenSSH_8.9p1" in inventory.evidence
    assert "6379/tcp  Redis (by its port number)" in inventory.evidence
    assert telnet.severity == Severity.HIGH and telnet.cwe == "CWE-319"
    assert telnet.endpoint == "10.0.0.5:23/tcp" and telnet.param == "tcp/23:cleartext-admin"
    assert telnet.confidence.value == "high"  # it said so itself
    assert redis.severity == Severity.HIGH and redis.cwe == "CWE-306"
    assert redis.confidence.value == "medium"  # known by its port only
    assert "was not asked what it is" in redis.description
    assert "was not seen by this scan" in redis.description
    # SSH alone is not a finding of its own.
    assert not any("SSH" in f.title for f in found[1:])
    assert list(netscan.findings_for("10.0.0.5", [], 68)) == []


def test_a_version_a_service_names_is_matched_against_the_cve_feed() -> None:
    asked: list[str] = []

    def matcher(software: str) -> list[CveHit]:
        asked.append(software)
        return [
            CveHit(
                cve="CVE-2099-0001",
                severity=Severity.HIGH,
                cwe="CWE-787",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                summary="A made-up flaw.",
                product="openssh",
                version="8.9",
                needle="OpenSSH 8.9",
            )
        ]

    found = list(netscan.findings_for("10.0.0.5", [_open(22, SSH_BANNER)], 1, matcher))
    assert asked == ["openssh/8.9"]
    cve = found[-1]
    assert cve.cve == "CVE-2099-0001" and cve.severity == Severity.HIGH
    assert cve.endpoint == "10.0.0.5:22/tcp" and cve.param == "tcp/22:banner:openssh"
    # A banner is a claim: a distribution patches without changing it.
    assert cve.confidence.value == "low" and "installed package" in cve.description


def test_where_a_network_finding_is_can_be_read_back() -> None:
    assert netscan.endpoint("10.0.0.5", 22) == "10.0.0.5:22/tcp"
    assert netscan.host_of("10.0.0.5:22/tcp") == "10.0.0.5"
    assert netscan.host_of("10.0.0.5") == "10.0.0.5"
    assert netscan.host_of("db.example.com:5432/tcp") == "db.example.com"
    assert netscan.port_of("tcp/22:cleartext-admin") == 22
    assert netscan.port_of("tcp/5432:banner:postgresql") == 5432
    assert netscan.port_of("tcp/open-ports") is None
    assert netscan.port_of("hosts") is None


# ── Through the API ──────────────────────────────────────────────────────────


def _ready_target(db, make_project, *, type="host", base_url, hostname, port_scan=True) -> Target:
    eng = make_project(status=ProjectStatus.ACTIVE)
    eng.allow_private_ips = True  # the RoE authorizes the loopback addresses
    eng.allow_port_scan = port_scan
    db.commit()
    creator = db.query(User).first()
    target = Target(
        project_id=eng.id,
        type=type,
        label="Network test",
        base_url=base_url,
        hostname=hostname,
        verification_token="x",
        created_by=creator.id,
        verification_status=VerificationStatus.VERIFIED,
        verification_method=VerificationMethod.SIGNED_LETTER,
        verified_at=datetime.now(UTC),
        verified_by=creator.id,
        status=TargetStatus.READY,
    )
    db.add(target)
    db.commit()
    return target


def _finish(client, scan_id: str, timeout: float = 40.0) -> dict:
    r = client.post(f"/api/scans/{scan_id}/approve", json={})
    assert r.status_code == 200, r.text
    deadline = time.time() + timeout
    while time.time() < deadline:
        s = client.get(f"/api/scans/{scan_id}").json()
        if s["status"] in ("completed", "failed", "killed", "blocked", "cancelled"):
            return s
        time.sleep(0.2)
    raise AssertionError(f"scan did not finish: {s['status']}")


def _full(client, row: dict) -> dict:
    """A finding with its evidence (the list gives rows without it)."""
    r = client.get(f"/api/findings/{row['id']}")
    assert r.status_code == 200, r.text
    return r.json()


def test_a_port_scan_needs_the_projects_authorization(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _ready_target(
        db,
        make_project,
        base_url=f"http://localhost:{vuln_server}",
        hostname="localhost",
        port_scan=False,
    )
    login(make_user(Role.TESTER))
    r = client.post(f"/api/targets/{target.id}/scans", json={"port_scan": True})
    assert r.status_code == 409 and "not authorized for this project" in r.json()["detail"]
    # Without asking for one, a scan is what it always was.
    plain = client.post(f"/api/targets/{target.id}/scans", json={}).json()
    assert "network_services" not in plain["test_classes"] and "ports" not in plain["plan"]


def test_the_authorization_is_a_field_of_the_project(
    client, make_user, login, make_project
) -> None:
    eng = make_project()
    login(make_user(Role.LEAD))
    assert client.get(f"/api/projects/{eng.id}").json()["allow_port_scan"] is False
    r = client.patch(f"/api/projects/{eng.id}", json={"allow_port_scan": True})
    assert r.status_code == 200 and r.json()["allow_port_scan"] is True


def test_a_plan_with_a_port_scan_says_what_it_will_do(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _ready_target(
        db, make_project, base_url=f"http://localhost:{vuln_server}", hostname="localhost"
    )
    login(make_user(Role.TESTER))
    plain = client.post(f"/api/targets/{target.id}/scans", json={"intensity": "passive"}).json()
    r = client.post(
        f"/api/targets/{target.id}/scans", json={"intensity": "passive", "port_scan": True}
    )
    assert r.status_code == 201, r.text
    scan = r.json()
    assert scan["test_classes"][-1] == "network_services"
    assert scan["plan"]["ports"] == list(netscan.COMMON_PORTS)
    assert scan["plan"]["estimated_requests"] == plain["plan"][
        "estimated_requests"
    ] + planner.netscan_attempts(netscan.COMMON_PORTS, hosts=1, logins=False)
    # What the port scan does beyond the connection attempts is in the plan.
    assert scan["plan"]["udp_ports"] == list(netprobe.UDP_PORTS)
    assert scan["plan"]["service_probes"] is True
    assert "network_logins" not in scan["plan"] and "destructive" not in scan["plan"]["impact"]
    note = next(n for n in scan["plan"]["notes"] if n.startswith("Network services"))
    assert "the common preset" in note and "carries no credential" in note
    assert any(n.startswith("UDP services: one query each") for n in scan["plan"]["notes"])
    assert not any("DEFAULT CREDENTIALS" in n for n in scan["plan"]["notes"])
    assert "not counted against the request budget" in note
    listed = client.post(
        f"/api/targets/{target.id}/scans", json={"port_scan": True, "ports": "22,8000-8002"}
    ).json()
    assert listed["plan"]["ports"] == [22, 8000, 8001, 8002]
    bad = client.post(f"/api/targets/{target.id}/scans", json={"port_scan": True, "ports": "ssh"})
    assert bad.status_code == 422


def test_a_scan_lists_the_services_of_the_targets_host(
    client, make_user, login, make_project, db, vuln_server, services
) -> None:
    ssh, silent = services
    closed = _closed_port()
    target = _ready_target(
        db, make_project, base_url=f"http://localhost:{vuln_server}", hostname="localhost"
    )
    login(make_user(Role.TESTER))
    r = client.post(
        f"/api/targets/{target.id}/scans",
        json={
            "intensity": "passive",
            "checks": ["security_headers"],
            "port_scan": True,
            "ports": f"{ssh.port},{silent.port},{closed}",
            "rate_per_second": 50,
        },
    )
    assert r.status_code == 201, r.text
    scan = _finish(client, r.json()["id"])
    assert scan["status"] == "completed", scan
    entry = scan["engines"]["network_services"]
    # Three connection attempts, two greetings to the port that said nothing
    # (a plain request, then a PostgreSQL start-up when that got no answer),
    # one query to each UDP port, and one more connection to the service that
    # said it is SSH, to read the algorithm lists it sends unasked.
    assert entry["complete"] is True
    assert entry["requests"] == 3 + 2 + len(netprobe.UDP_PORTS) + 1
    findings = client.get(f"/api/targets/{target.id}/findings").json()
    inventory = _full(client, next(f for f in findings if f["param"] == "tcp/open-ports"))
    assert inventory["title"] == "2 open TCP port(s) on localhost"
    assert f"{ssh.port}/tcp  SSH — said: SSH-2.0-OpenSSH_8.9p1" in inventory["evidence"]
    assert f"{silent.port}/tcp  unknown service" in inventory["evidence"]
    assert str(closed) not in inventory["evidence"]
    # The web check ran as before, beside it.
    assert any("header" in f["title"].lower() for f in findings)
    time.sleep(0.2)
    # The service that named itself was sent nothing; the one that did not
    # was asked what it is, and no more.
    assert ssh.received == b""
    assert silent.received == (
        netprobe.TCP_GREETINGS[netprobe.HTTP] + netprobe.TCP_GREETINGS[netprobe.POSTGRES]
    )
    # Each attempt is in the scan's request log, under the check that made it.
    log = client.get(f"/api/scans/{scan['id']}/requests?limit=500").json()
    rows = log["items"] if isinstance(log, dict) else log
    tcp = [row for row in rows if row["method"] == "TCP"]
    assert sorted(row["url"] for row in tcp) == sorted(
        f"tcp://localhost:{p}" for p in (ssh.port, silent.port, closed)
    )


def test_an_authorization_withdrawn_before_approval_blocks_the_plan(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _ready_target(
        db, make_project, base_url=f"http://localhost:{vuln_server}", hostname="localhost"
    )
    login(make_user(Role.TESTER))
    scan = client.post(f"/api/targets/{target.id}/scans", json={"port_scan": True}).json()
    target.project.allow_port_scan = False
    db.commit()
    r = client.post(f"/api/scans/{scan['id']}/approve", json={})
    after = client.get(f"/api/scans/{scan['id']}").json()
    assert r.status_code == 409 or after["status"] == "blocked", (r.status_code, after["status"])
    assert after["status"] != "completed"


# ── A target that is a network range ─────────────────────────────────────────


def test_a_range_is_added_as_a_target_of_its_own(client, make_user, login, make_project) -> None:
    eng = make_project()
    login(make_user(Role.LEAD))
    r = client.post(
        f"/api/projects/{eng.id}/targets",
        json={"type": "network_range", "base_url": "10.20.30.0/24", "label": "Office"},
    )
    assert r.status_code == 201, r.text
    made = r.json()
    assert (made["type"], made["base_url"], made["hostname"]) == (
        "network_range",
        "10.20.30.0/24",
        "10.20.30.0/24",
    )
    again = client.post(
        f"/api/projects/{eng.id}/targets",
        json={"type": "network_range", "base_url": "10.20.30.0/24"},
    )
    assert again.status_code == 409
    for bad in ("10.20.30.7/24", "10.0.0.0/8", "https://example.com", "10.20.30.7"):
        r = client.post(
            f"/api/projects/{eng.id}/targets", json={"type": "network_range", "base_url": bad}
        )
        assert r.status_code == 422, bad
    # A range typed as a host is told what it is.
    r = client.post(
        f"/api/projects/{eng.id}/targets", json={"type": "host", "base_url": "10.9.0.0/24"}
    )
    assert r.status_code == 422


def test_ranges_can_be_pasted_like_other_targets(client, make_user, login, make_project) -> None:
    eng = make_project()
    login(make_user(Role.LEAD))
    r = client.post(
        f"/api/projects/{eng.id}/targets/bulk",
        json={
            "type": "network_range",
            "lines": ["10.1.0.0/24 Servers", "10.1.0.0/24", "10.2.0.9/24", "example.com"],
        },
    )
    assert r.status_code == 200, r.text
    rows = r.json()["rows"]
    assert [row["outcome"] for row in rows] == ["created", "duplicate", "invalid", "invalid"]
    assert rows[0]["base_url"] == "10.1.0.0/24" and rows[0]["label"] == "Servers"
    # The project does not allow private addresses yet: said when it is added.
    assert "private" in (rows[0]["warning"] or "").lower()
    mixed = client.post(
        f"/api/projects/{eng.id}/targets/bulk",
        json={"type": "host", "lines": ["10.3.0.0/24"], "dry_run": True},
    ).json()["rows"][0]
    assert mixed["outcome"] == "invalid" and "Network range" in mixed["message"]


def test_what_is_about_one_application_does_not_apply_to_a_range(
    client, make_user, login, make_project, db
) -> None:
    target = _ready_target(
        db, make_project, type="network_range", base_url="127.0.0.0/30", hostname="127.0.0.0/30"
    )
    target.verification_status = VerificationStatus.UNVERIFIED
    target.status = TargetStatus.DRAFT
    target.verification_method = None
    target.verified_at = None
    db.commit()
    login(make_user(Role.LEAD))
    for route in ("dns", "well-known"):
        r = client.post(f"/api/targets/{target.id}/verify/{route}")
        assert r.status_code == 409 and "signed authorization letter" in r.json()["detail"]
    r = client.put(
        f"/api/targets/{target.id}/auth",
        json={"kind": "header", "header_name": "Authorization", "secret": "Bearer x"},
    )
    assert r.status_code in (402, 409), r.text
    r = client.patch(f"/api/targets/{target.id}", json={"type": "host"})
    assert r.status_code == 422


def test_a_range_scan_finds_the_hosts_and_lists_their_services(
    client, make_user, login, make_project, db, services
) -> None:
    """127.0.0.0/30 holds 127.0.0.1 and 127.0.0.2. Both are there (a loopback
    address refuses what nothing listens on); the test services listen on the
    first only."""
    ssh, silent = services
    target = _ready_target(
        db, make_project, type="network_range", base_url="127.0.0.0/30", hostname="127.0.0.0/30"
    )
    login(make_user(Role.TESTER))
    r = client.post(
        f"/api/targets/{target.id}/scans",
        json={"ports": f"{ssh.port},{silent.port}", "rate_per_second": 50, "use_nuclei": True},
    )
    assert r.status_code == 201, r.text
    planned = r.json()
    # Discovery, then services — and nothing of a web scan, whatever was asked.
    assert planned["test_classes"] == ["host_discovery", "network_services"]
    assert planned["plan"]["network"] == "127.0.0.0/30"
    assert planned["plan"]["scope_hosts"] == ["127.0.0.0/30"]
    assert planned["plan"]["estimated_requests"] == 2 * (
        len(netscan.DISCOVERY_PORTS) + 1 + len(netprobe.UDP_DISCOVERY_PORTS)
    ) + planner.netscan_attempts((ssh.port, silent.port), hosts=2, logins=False)
    assert any("No web check, crawl" in n for n in planned["plan"]["notes"])
    assert planned["plan"]["icmp_discovery"] is True
    assert "network_logins" not in planned["plan"]
    scan = _finish(client, planned["id"])
    assert scan["status"] == "completed", scan
    assert scan["engines"]["network_services"]["hosts"] == ["127.0.0.1", "127.0.0.2"]
    findings = client.get(f"/api/targets/{target.id}/findings").json()
    hosts = _full(client, next(f for f in findings if f["param"] == "hosts"))
    assert hosts["title"] == "2 host(s) answer in 127.0.0.0/30"
    assert hosts["endpoint"] == "127.0.0.0/30"
    assert "127.0.0.1" in hosts["evidence"] and "127.0.0.2" in hosts["evidence"]
    inventories = [f for f in findings if f["param"] == "tcp/open-ports"]
    assert [f["endpoint"] for f in inventories] == ["127.0.0.1"]
    assert f"{ssh.port}/tcp  SSH" in _full(client, inventories[0])["evidence"]
    time.sleep(0.2)
    assert ssh.received == b""
    # Nothing outside the range was asked, and nothing was sent but connection
    # attempts, greetings, UDP queries, one more connection to the service
    # that said it is SSH (on which its algorithm lists were waited for, and
    # nothing was sent: see ``received`` above) and — where this process may
    # send one — an ICMP echo.
    log = client.get(f"/api/scans/{scan['id']}/requests?limit=500").json()
    rows = log["items"] if isinstance(log, dict) else log
    assert rows and {"TCP", "TCP-PROBE", "UDP", "SSH"} <= {row["method"] for row in rows}
    assert {row["method"] for row in rows} <= {"TCP", "TCP-PROBE", "UDP", "ICMP", "SSH"}
    assert [row["url"] for row in rows if row["method"] == "SSH"] == [f"tcp://127.0.0.1:{ssh.port}"]
    assert {row["url"].split("//")[1].rsplit(":", 1)[0] for row in rows} == {
        "127.0.0.1",
        "127.0.0.2",
    }


def test_a_range_is_not_given_a_focus_scan(client, make_user, login, make_project, db) -> None:
    """A range has no application to focus on. (It may be asked with the
    destructive authorization, for the default credentials at its services
    and nothing else: tests/test_network_testing.py.)"""
    target = _ready_target(
        db, make_project, type="network_range", base_url="127.0.0.0/30", hostname="127.0.0.0/30"
    )
    login(make_user(Role.TESTER))
    r = client.post(f"/api/targets/{target.id}/scans", json={"profile": "focus"})
    assert r.status_code == 422
    target.project.allow_port_scan = False
    db.commit()
    r = client.post(f"/api/targets/{target.id}/scans", json={})
    assert r.status_code == 409  # a range is nothing but a port scan


# ── What a later scan may say is gone ────────────────────────────────────────


def _scan(ports, *, network="", hosts=None, classes=("network_services",)):
    entry = {"available": True, "complete": True, "authenticated": False}
    if hosts is not None:
        entry["hosts"] = hosts
    plan = {"ports": list(ports), **({"network": network} if network else {})}
    return SimpleNamespace(
        test_classes=list(classes),
        engines={c: dict(entry) for c in classes},
        plan=plan,
        severity_floor="info",
        target=None,
    )


def _finding(endpoint, param, test_class="network_services"):
    return SimpleNamespace(
        test_class=test_class,
        endpoint=endpoint,
        param=param,
        severity="medium",
        engine_severity=None,
        seen_authenticated=False,
    )


def test_a_port_a_later_scan_did_not_ask_was_not_looked_at() -> None:
    telnet = _finding("10.0.0.5:23/tcp", "tcp/23:cleartext-admin")
    assert findings_scope.could_reobserve(_scan([22, 23]), telnet) is True
    assert findings_scope.could_reobserve(_scan([22, 80]), telnet) is False
    # The inventory of a host is about whatever ports were asked.
    assert findings_scope.could_reobserve(_scan([80]), _finding("10.0.0.5", "tcp/open-ports"))
    # A scan without the port scan did not look at all.
    assert not findings_scope.could_reobserve(_scan([23], classes=("security_headers",)), telnet)


def test_in_a_range_a_host_discovery_did_not_find_was_not_looked_at() -> None:
    telnet = _finding("10.0.0.5:23/tcp", "tcp/23:cleartext-admin")
    classes = ("host_discovery", "network_services")
    found = _scan([23], network="10.0.0.0/24", hosts=["10.0.0.5"], classes=classes)
    gone = _scan([23], network="10.0.0.0/24", hosts=["10.0.0.9"], classes=classes)
    assert findings_scope.could_reobserve(found, telnet) is True
    assert findings_scope.could_reobserve(gone, telnet) is False
    inventory = _finding("10.0.0.5", "tcp/open-ports")
    assert findings_scope.could_reobserve(gone, inventory) is False
    hosts = _finding("10.0.0.0/24", "hosts", "host_discovery")
    assert findings_scope.could_reobserve(gone, hosts) is True


def test_a_schedule_can_carry_a_port_scan_but_not_ports_that_are_not_ports() -> None:
    from app.scan_schemas import ScanRecipe

    assert ScanRecipe(options={"port_scan": True, "ports": "22,443"}).options["ports"] == "22,443"
    with pytest.raises(ValueError):
        ScanRecipe(options={"port_scan": True, "ports": "ssh"})


def test_a_services_check_that_is_stopped_keeps_what_it_had_found(services) -> None:
    """The ports seen open by then are filed, and the halt goes on."""
    from app.enums import TestClass
    from app.scanning import checks

    ssh, silent = services
    asked = {"n": 0}

    def halted() -> bool:
        asked["n"] += 1
        return ssh.connections >= 1 and asked["n"] > 12

    client = _client(halt_check=halted)
    ports = (ssh.port, *([_closed_port()] * 0), *range(40000, 40040), silent.port)
    ctx = checks.CheckContext(ports=tuple(ports))
    found = []
    with pytest.raises(ScanHalted):
        for f in checks.iter_check(TestClass.NETWORK_SERVICES, client, "http://127.0.0.1:1/", ctx):
            found.append(f)
    assert found and found[0].param == "tcp/open-ports"
    assert f"{ssh.port}/tcp  SSH" in found[0].evidence
    assert found[0].test_class == "network_services"


def test_a_report_gives_a_network_finding_its_own_advice() -> None:
    """Not a guide written for a web application with the same CWE."""
    from app.reporting.mitigation import mitigation_for

    [_, telnet] = list(netscan.findings_for("10.0.0.5", [_open(23, b"\xff\xfd\x18")], 1))
    as_filed = {
        "title": telnet.title,
        "severity": telnet.severity.value,
        "cwe": telnet.cwe,
        "cve": "",
        "param": telnet.param,
        "endpoint": telnet.endpoint,
        "remediation": telnet.remediation,
        "references": [],
        "engine": "baseline",
        "test_class": "network_services",
        "base_url": "10.0.0.0/24",
        "target_hostname": "10.0.0.0/24",
    }
    web_guide = {
        "title": "Use HTTPS",
        "summary": "",
        "short_term": "Redirect HTTP to HTTPS.",
        "permanent_fix": "Serve every page over TLS.",
        "code_example": "",
        "code_language": "",
        "references": [],
    }
    advice = mitigation_for(as_filed, web_guide, "en")
    assert advice["source"] == "engine"
    assert "use SSH" in advice["permanent_fix"]
    # A network finding is not re-run on its own: a scan asks the port again.
    assert advice["verify"] == []
