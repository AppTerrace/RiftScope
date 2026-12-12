"""Network testing beyond the TCP sweep (P1-7, NIST SP 800-115 §4.1 to §4.3
and §5.1): UDP queries, ICMP echo, services named by their answer to a
greeting, and default credentials at network services.

Every service a test talks to is one of ``tests/netlab.py``, started here on
127.0.0.1. Each check has its lab case and a hardened twin: it finds the
first and says nothing of the second.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from app import findings_scope, methods
from app.assets import reading
from app.enums import ProjectStatus, TargetStatus, VerificationMethod, VerificationStatus
from app.models import ScanRequest, Target, User
from app.rbac import Role
from app.scanning import checks, impact, netcreds, netprobe, netscan, planner, transport
from app.scanning.checks import CheckContext
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import (
    ICMP_ANSWERED,
    ICMP_REFUSED,
    TCP_REFUSED,
    UDP_ANSWERED,
    UDP_CLOSED,
    UDP_REFUSED,
    UDP_SILENT,
    ScopedHttpClient,
)
from tests import netlab

HOST = "127.0.0.1"
# The product's table of UDP services, as it is before a test gives it the
# lab's ports.
UDP_SERVICES = dict(netprobe.UDP_SERVICES)


def _client(*, keys: bool = False, carries=None, logins: bool = True) -> ScopedHttpClient:
    """A scan's client for the lab host, sending as the network services
    check of a plan that tries default credentials (``logins``), in a scan
    that holds both keys of the destructive authorization or does not."""
    now = datetime.now(UTC)
    ctx = EgressContext(
        allowed_hosts=frozenset({HOST}),
        allowed_ports=frozenset({80}),
        window_start=now - timedelta(hours=1),
        window_end=now + timedelta(hours=1),
        allow_private_ips=True,
        allow_destructive=keys,
    )
    client = ScopedHttpClient(ctx, rate_limiter=RateLimiter(500))
    client.declares = lambda label: impact.declared_in(label, network_logins=logins)
    client.now_sending("network_services")
    client.carries = (
        carries if carries is not None else frozenset(impact.Impact) if keys else impact.SAFE
    )
    return client


@pytest.fixture
def lab():
    """Starts services and closes them: ``lab(netlab.Ftp, {...})``."""
    made = []

    def start(kind, *args, **kw):
        made.append(kind(*args, **kw))
        return made[-1]

    yield start
    for service in made:
        service.close()


def _udp_lab(monkeypatch, lab, **services) -> dict[str, netlab.UdpService]:
    """UDP lab services by name (``dns=netlab.dns``), each asked as the
    service of that name is: the product's table of UDP services is given the
    lab's ports in place of the well-known ones."""
    well_known = {"dns": 53, "ntp": 123, "snmp": 161}
    started = {name: lab(netlab.UdpService, answer) for name, answer in services.items()}
    table = {s.port: UDP_SERVICES[well_known[name]] for name, s in started.items()}
    monkeypatch.setattr(netprobe, "UDP_SERVICES", table)
    if "snmp" in started:
        monkeypatch.setattr(netcreds, "SNMP_PORT", started["snmp"].port)
    return started


def _run(client, *, tcp=(), udp=(), logins=False) -> tuple[list, CheckContext]:
    ctx = CheckContext(
        ports=tuple(tcp), udp_ports=tuple(udp), service_probes=True, network_logins=logins
    )
    found = list(checks.check_network_services(client, f"http://{HOST}/", ctx))
    return found, ctx


def _by_check(found, check: str) -> list:
    return [f for f in found if f.check == check]


def _no_password_in(written: str) -> None:
    """Nothing a run wrote holds a password it sent. Several passwords of the
    list are also an account's name or an ordinary word ("admin",
    "password"), so this looks for the ways a password would be written, and
    for the ones that are no other word."""
    for shape in ("PASS ", "$4\r\nAUTH", "password '", 'password "', "password=", "Credential("):
        assert shape not in written, shape
    for word in ("foobared", "example.invalid", "public", "private"):
        assert word not in written, word
    for line in written.splitlines():
        if "password" in line and "sign-in with" in line:
            assert "password ******** (" in line, line


def _everything_written(found, client) -> str:
    """All a run wrote down: its findings, and its request log."""
    text = [f"{f.title}\n{f.description}\n{f.evidence}\n{f.param}\n{f.endpoint}" for f in found]
    text += [f"{r.method} {r.url} {' '.join(r.reasons)}" for r in client.records]
    return "\n".join(text)


# ── What is sent is what the protocols say ───────────────────────────────────


def test_the_queries_are_the_ones_the_protocols_define() -> None:
    """Byte for byte, worked out from the specifications and not from the
    encoders: RFC 1035 (DNS), RFC 5905 (NTP), RFC 1157/3416 (SNMP), RFC 5531
    with RFC 1833 (the portmapper), RFC 1002 (NetBIOS), DSP0136 (RMCP)."""
    udp = netprobe.UDP_SERVICES
    # Id "RS", no flags (no recursion), one question: the root, NS, IN.
    assert udp[53].payload == bytes.fromhex("5253000000010000000000000000020001")
    # LI 0, version 4, mode 3 (client); 48 bytes.
    assert udp[123].payload == b"\x23" + bytes(47)
    # A v2c GET of sysDescr.0 (1.3.6.1.2.1.1.1.0), community "public".
    assert netprobe.snmp_get("public") == bytes.fromhex(
        "302702010104067075626c6963a01a02025253020100020100300e300c06082b060102010101000500"
    )
    # A v3 message with no user, no security and the reportable flag: what
    # RFC 3414 §4 calls discovery. It carries no community string.
    discovery = udp[161].payload
    assert discovery[:5] == bytes.fromhex("303a020103") and b"public" not in discovery
    assert bytes.fromhex("040104") in discovery  # msgFlags: reportable, noAuthNoPriv
    # xid, CALL, RPC version 2, program 100000 version 2, procedure 0, no credentials.
    assert udp[111].payload == bytes.fromhex(
        "525352530000000000000002000186a000000002" + "00000000" * 5
    )
    # NBSTAT of the wildcard name: "*" and fifteen NULs, first-level encoded.
    assert udp[137].payload[12:] == b"\x20CK" + b"A" * 30 + b"\x00\x00\x21\x00\x01"
    assert udp[623].payload == bytes.fromhex("0600ff06000011be80000000")
    assert udp[11211].payload == b"RS\x00\x00\x00\x01\x00\x00version\r\n"
    # The mDNS question asks for a unicast answer; the SSDP search names no
    # third host to answer to.
    assert udp[5353].payload.endswith(b"\x05local\x00\x00\x0c\x80\x01")
    assert udp[1900].payload.startswith(b"M-SEARCH * HTTP/1.1\r\n")
    tcp = netprobe.TCP_GREETINGS
    assert tcp[netprobe.POSTGRES] == bytes.fromhex("0000000804d2162f")  # SSLRequest
    assert tcp[netprobe.MQTT][1] == len(tcp[netprobe.MQTT]) - 2  # the remaining length
    assert tcp[netprobe.REDIS] == b"PING\r\n"
    # An echo request whose checksum holds (RFC 792).
    echo = transport.icmp_echo_request(0x1234, 7)
    assert echo[:2] == b"\x08\x00" and transport._icmp_checksum(echo) == 0


def test_no_greeting_or_query_carries_a_credential() -> None:
    sent = [*netprobe.TCP_GREETINGS.values(), *(s.payload for s in netprobe.UDP_SERVICES.values())]
    words = {c.password.encode() for creds in netcreds.DEFAULTS.values() for c in creds}
    assert not [w for w in words if w and any(w in payload for payload in sent)]


# ── UDP ──────────────────────────────────────────────────────────────────────


def test_udp_services_are_found_by_their_answer(monkeypatch, lab) -> None:
    started = _udp_lab(monkeypatch, lab, dns=netlab.dns, ntp=netlab.ntp, snmp=netlab.snmp(set()))
    mute = lab(netlab.UdpService, lambda data: None)  # the hardened twin: says nothing
    monkeypatch.setitem(
        netprobe.UDP_SERVICES, mute.port, netprobe.UDP_SERVICES[started["dns"].port]
    )
    closed = netlab.closed_port(netlab.socket.SOCK_DGRAM)
    monkeypatch.setitem(netprobe.UDP_SERVICES, closed, netprobe.UDP_SERVICES[started["ntp"].port])
    ports = tuple(netprobe.UDP_SERVICES)
    client = _client()
    seen = netprobe.udp_sweep(client, [HOST], ports, HOST)
    named = {f.port: f for f in seen.found[HOST]}
    assert (
        named[started["dns"].port].service == "DNS" and "REFUSED" in named[started["dns"].port].said
    )
    assert named[started["ntp"].port].said == "NTP version 4, stratum 2"
    assert named[started["snmp"].port].service == "SNMP"
    assert "SNMPv3 report" in named[started["snmp"].port].said
    # Silence is no answer, not "closed"; the host's own refusal is neither a
    # service nor silence.
    assert mute.port not in named and closed not in named
    assert seen.silent[HOST] == [mute.port] and len(mute.received) == 1
    assert HOST in seen.answered
    # One datagram each, and each in the request log under its own name.
    assert all(len(s.received) == 1 for s in started.values())
    logged = {r.url: r for r in client.records}
    assert logged[f"udp://{HOST}:{started['snmp'].port}#query=snmpv3-discovery"].got_answer
    assert not logged[f"udp://{HOST}:{mute.port}#query=dns-root-ns"].got_answer
    assert {r.method for r in client.records} == {"UDP"}
    assert {r.impact for r in client.records} == {"probes"}


def test_a_udp_query_passes_the_same_scope_as_a_connection(monkeypatch, lab) -> None:
    started = _udp_lab(monkeypatch, lab, dns=netlab.dns)
    port = started["dns"].port
    client = _client()
    payload = netprobe.UDP_SERVICES[port].payload
    # A port the plan does not list, and a host that is not in scope.
    off_list = client.udp_query(HOST, port, payload, ports=frozenset({port + 1}), what="query=x")
    other = client.udp_query("127.0.0.9", port, payload, ports=frozenset({port}), what="query=x")
    assert off_list.state == other.state == UDP_REFUSED
    assert "not in the project scope" in off_list.detail
    assert started["dns"].received == [] and [r.allowed for r in client.records] == [False, False]
    asked = client.udp_query(HOST, port, payload, ports=frozenset({port}), what="query=x")
    assert asked.state == UDP_ANSWERED and len(started["dns"].received) == 1
    closed = netlab.closed_port(netlab.socket.SOCK_DGRAM)
    gone = client.udp_query(HOST, closed, payload, ports=frozenset({closed}), what="query=x")
    assert gone.state == UDP_CLOSED
    mute = lab(netlab.UdpService, lambda data: None)
    quiet = client.udp_query(
        HOST, mute.port, payload, ports=frozenset({mute.port}), what="q", wait=0.3
    )
    assert quiet.state == UDP_SILENT


def test_the_udp_services_of_a_host_are_filed(monkeypatch, lab) -> None:
    started = _udp_lab(monkeypatch, lab, dns=netlab.dns, snmp=netlab.snmp(set()))
    found, ctx = _run(_client(), tcp=(netlab.closed_port(),), udp=tuple(netprobe.UDP_SERVICES))
    (inventory,) = _by_check(found, "network_services.udp_services")
    assert inventory.title == f"2 UDP service(s) answer on {HOST}"
    assert f"{started['dns'].port}/udp  DNS" in inventory.evidence
    assert "does not show that nothing is there" in inventory.description
    (exposed,) = _by_check(found, "network_services.exposed_service")
    assert exposed.title == f"Management service reachable: SNMP on {HOST}:{started['snmp'].port}"
    assert exposed.endpoint == f"{HOST}:{started['snmp'].port}/udp"
    assert netscan.host_of(exposed.endpoint) == HOST
    assert netscan.udp_port_of(exposed.param) == started["snmp"].port
    assert netscan.port_of(exposed.param) is None
    # No community string was tried: the plan has no default credentials.
    assert not _by_check(found, "network_services.default_snmp_community")
    assert len(started["snmp"].received) == 1


# ── ICMP ─────────────────────────────────────────────────────────────────────


def test_an_echo_finds_a_host_where_the_process_may_send_one() -> None:
    sock, _raw, why = transport.icmp_socket()
    client = _client()
    seen, why_not = client.icmp_sweep([HOST, "127.0.0.9"], wait=1.0)
    if sock is None:
        # Not a failure of the product: the kernel lets this process open no
        # ICMP socket, and nothing was sent.
        assert seen == {} and why_not == why and client.records == []
        pytest.skip(f"this process may open no ICMP socket: {why}")
    sock.close()
    assert why_not == ""
    assert seen == {HOST: ICMP_ANSWERED, "127.0.0.9": ICMP_REFUSED}  # out of scope: not sent
    sent = [r for r in client.records if r.allowed]
    assert [(r.method, r.url, r.got_answer) for r in sent] == [("ICMP", f"icmp://{HOST}", True)]


def test_a_range_is_searched_by_echo_and_udp_and_says_so_where_it_may_not(monkeypatch) -> None:
    now = datetime.now(UTC)
    ctx = EgressContext(
        allowed_hosts=frozenset(),
        allowed_networks=(netscan.parse_network("127.0.0.0/30"),),
        allowed_ports=frozenset(),
        window_start=now - timedelta(hours=1),
        window_end=now + timedelta(hours=1),
        allow_private_ips=True,
    )
    asked = CheckContext(
        network="127.0.0.0/30", icmp_discovery=True, udp_ports=tuple(netprobe.UDP_PORTS)
    )
    # A process that may open no ICMP socket: nothing is faked, and the run says so.
    monkeypatch.setattr(transport, "icmp_socket", lambda: (None, False, "Operation not permitted"))
    client = ScopedHttpClient(ctx, rate_limiter=RateLimiter(500))
    (hosts,) = list(checks.check_host_discovery(client, "", asked))
    assert asked.discovered["live"] == ["127.0.0.1", "127.0.0.2"]
    assert "a UDP query on ports 53, 123, 161" in hosts.description
    assert "an ICMP echo" not in hosts.description
    (limit,) = asked.limits
    assert "ICMP echo was not used" in limit and "Operation not permitted" in limit
    assert "ARP is not used" in limit
    assert "ICMP" not in {r.method for r in client.records}


# ── Services named by their answer ───────────────────────────────────────────


def test_a_service_is_named_by_its_answer_wherever_it_listens(lab) -> None:
    web = lab(netlab.Http, "lab-httpd/2.4.1")
    open_redis = lab(netlab.Redis, None)
    locked_redis = lab(netlab.Redis, netlab.STRONG)
    database = lab(netlab.Postgres, {"postgres": netlab.STRONG})
    mute = lab(netlab.Ftp, {})  # it speaks first, and so is asked nothing
    ports = (web.port, open_redis.port, locked_redis.port, database.port, mute.port)
    client = _client()
    found, ctx = _run(client, tcp=ports)
    (inventory,) = _by_check(found, "network_services.open_ports")
    lines = dict(line.split("/tcp  ", 1) for line in inventory.evidence.splitlines())
    assert lines[str(web.port)] == (
        "HTTP (answered a greeting) — said: HTTP/1.0 200 OK; Server: lab-httpd/2.4.1"
    )
    assert lines[str(open_redis.port)] == "Redis (answered a greeting) — said: +PONG"
    assert lines[str(locked_redis.port)].startswith("Redis (answered a greeting) — said: -NOAUTH")
    assert lines[str(database.port)].startswith("PostgreSQL (answered a greeting)")
    assert lines[str(mute.port)].startswith("FTP — said: 220 (vsFTPd 3.0.5)")
    # The lab case: Redis that answers anyone. Its hardened twin asks for a
    # password, and is filed as reachable and no more.
    (no_login,) = _by_check(found, "network_services.no_authentication")
    assert no_login.endpoint == f"{HOST}:{open_redis.port}/tcp"
    assert no_login.title == f"Redis answers without a login on {HOST}:{open_redis.port}"
    exposed = {f.endpoint: f for f in _by_check(found, "network_services.exposed_service")}
    assert exposed[f"{HOST}:{locked_redis.port}/tcp"].title.startswith("Data store reachable")
    assert f"{HOST}:{open_redis.port}/tcp" not in exposed
    # A greeting is a probe, is logged as one, and is no login: the service
    # that named itself was sent nothing, and nobody was sent a credential.
    assert (
        mute.received == b"" and open_redis.logins == locked_redis.logins == database.logins == []
    )
    probes = [r for r in client.records if r.method == "TCP-PROBE"]
    assert probes and {r.impact for r in probes} == {"probes"}
    assert f"tcp://{HOST}:{open_redis.port}#greeting=redis" in {r.url for r in probes}
    assert (
        max(sum(1 for r in probes if f":{p}#" in r.url) for p in ports)
        <= netprobe.MAX_PROBES_PER_PORT
    )
    # What the asset inventory reads of a line is unchanged by how a service was named.
    read = {p.port: p for p in reading.open_ports(inventory.evidence)}
    assert read[open_redis.port].service == "Redis" and read[open_redis.port].known


def test_an_answer_that_names_only_its_protocol_leaves_the_port_s_name_an_assumption() -> None:
    """A Kubernetes API answers a plain HTTP request as any web server does:
    the answer says HTTP, not which service. The port's name stays, said as
    an assumption, and a finding that rests on it keeps the confidence of one."""
    silent = netscan.read(transport.TcpProbe("10.0.0.5", 6443, transport.TCP_OPEN))
    answer = netprobe.read_tcp(
        b"HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n"
    )
    assert answer is not None and answer.service == "HTTP"
    port = netscan.named(silent, answer)
    assert (port.service, port.known, port.asked) == ("Kubernetes API", False, True)
    inventory, exposed = netscan.findings_for("10.0.0.5", [port], 1)
    line = (
        "6443/tcp  Kubernetes API (by its port number) (answered a greeting) — said: HTTP/1.0 400"
    )
    assert line in inventory.evidence
    assert exposed.title == (
        "Container or cluster control port reachable: Kubernetes API on 10.0.0.5:6443"
    )
    assert exposed.confidence.value == "medium"
    assert "a protocol many services speak" in exposed.description
    (read,) = reading.open_ports(inventory.evidence)
    assert (read.service, read.known) == ("Kubernetes API", False)
    # A service that says its name in the answer is known by it.
    mongo = netprobe.read_tcp(
        b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nIt looks like you are trying to "
        b"access MongoDB over HTTP on the native driver port.\r\n"
    )
    assert mongo is not None
    by_answer = netscan.named(
        netscan.read(transport.TcpProbe("10.0.0.5", 27017, transport.TCP_OPEN)), mongo
    )
    assert (by_answer.service, by_answer.known) == ("MongoDB", True)
    # So does one that answers in its own protocol on another service's port.
    pong = netprobe.read_tcp(b"+PONG\r\n")
    assert pong is not None
    moved = netscan.named(
        netscan.read(transport.TcpProbe("10.0.0.5", 9200, transport.TCP_OPEN)), pong
    )
    assert (moved.service, moved.known) == ("Redis", True)
    assert moved.exposure is netscan.BY_NAME["Redis"].exposure


def test_a_version_a_greeting_shows_goes_to_the_cve_feed(lab) -> None:
    web = lab(netlab.Http, "nginx/1.18.0")
    asked: list[str] = []
    ctx = CheckContext(
        ports=(web.port,), service_probes=True, cve_matcher=lambda s: asked.append(s) or []
    )
    list(checks.check_network_services(_client(), f"http://{HOST}/", ctx))
    assert "nginx/1.18.0" in asked


def test_a_plan_without_greetings_sends_none(lab) -> None:
    """A plan made before plans said so: a connection, and nothing down it."""
    redis = lab(netlab.Redis, None)
    ctx = CheckContext(ports=(redis.port,))
    found = list(checks.check_network_services(_client(), f"http://{HOST}/", ctx))
    time.sleep(0.2)
    assert redis.received == b"" and [f.check for f in found] == ["network_services.open_ports"]


# ── Default credentials ──────────────────────────────────────────────────────

DEFAULT = "network_services.default_credentials"


def _logins(client) -> list:
    return [r for r in client.records if r.method in ("TCP-LOGIN", "UDP-LOGIN")]


@pytest.mark.parametrize(
    ("kind", "weak", "hardened", "service", "account"),
    [
        (netlab.Ftp, ({"admin": "admin"},), ({"admin": netlab.STRONG},), "FTP", "admin"),
        (netlab.Telnet, ({"root": "root"},), ({"root": netlab.STRONG},), "Telnet", "root"),
        (netlab.Redis, ("foobared",), (netlab.STRONG,), "Redis", "default"),
        (
            netlab.Postgres,
            ({"postgres": "postgres"}, "scram"),
            ({"postgres": netlab.STRONG}, "scram"),
            "PostgreSQL",
            "postgres",
        ),
        (
            netlab.Postgres,
            ({"postgres": "password"}, "md5"),
            ({"postgres": netlab.STRONG}, "md5"),
            "PostgreSQL",
            "postgres",
        ),
        (
            netlab.Postgres,
            ({"postgres": "postgres"}, "password"),
            ({"postgres": netlab.STRONG}, "password"),
            "PostgreSQL",
            "postgres",
        ),
    ],
)
def test_a_default_credential_is_found_and_its_hardened_twin_is_not(
    lab, kind, weak, hardened, service, account
) -> None:
    lab_case, twin = lab(kind, *weak), lab(kind, *hardened)
    client = _client(keys=True)
    found, ctx = _run(client, tcp=(lab_case.port, twin.port), logins=True)
    (finding,) = _by_check(found, DEFAULT)
    assert finding.endpoint == f"{HOST}:{lab_case.port}/tcp"
    assert finding.title == (
        f"{service} accepts a default credential on {HOST}:{lab_case.port} ({account})"
    )
    assert finding.severity.value == "critical" and finding.cwe == "CWE-1392"
    assert f"account {account!r}, password ********" in finding.evidence
    # The twin was tried, within the limits, and nothing is said of it.
    assert twin.logins and not any(ok for _account, ok in twin.logins)
    assert len(twin.logins) <= netcreds.MAX_PER_SERVICE
    per_account = {a: sum(1 for b, _ in twin.logins if b == a) for a, _ in twin.logins}
    if netcreds.BY_SERVICE[service] not in netcreds.NO_ACCOUNTS:
        assert max(per_account.values()) <= netcreds.MAX_PER_ACCOUNT
    # The lab case: it stopped at the credential that worked, then one made-up
    # password, which was refused, showed that passwords are checked.
    assert [ok for _a, ok in lab_case.logins][-2:] == [True, False]
    assert len(lab_case.logins) <= netcreds.MAX_PER_SERVICE + 1
    # No password of the list is written anywhere — the finding, the log.
    _no_password_in(_everything_written(found, client))
    # Each attempt is in the request log as what it is: a destructive sign-in,
    # named by its account.
    attempts = _logins(client)
    assert len(attempts) == len(lab_case.logins) + len(twin.logins)
    assert {r.impact for r in attempts} == {"destructive"} and {r.method for r in attempts} == {
        "TCP-LOGIN"
    }
    assert all(f"#login={netcreds.BY_SERVICE[service]}:" in r.url for r in attempts)
    assert client.sent_by["network_services"]["destructive"] == len(attempts)
    assert netcreds.NOT_TRIED in ctx.limits


def test_a_password_is_never_in_what_a_run_writes(lab) -> None:
    """Every password of every list, against services that take them all."""
    ftp = lab(netlab.Ftp, {"ftp": "ftp"})
    telnet = lab(netlab.Telnet, {"admin": "password"})
    redis = lab(netlab.Redis, "password")
    client = _client(keys=True)
    found, _ctx = _run(client, tcp=(ftp.port, telnet.port, redis.port), logins=True)
    assert len(_by_check(found, DEFAULT)) == 3
    written = _everything_written(found, client)
    _no_password_in(written)
    assert written.count("password ********") == 3
    assert "password" not in repr(netcreds.DEFAULTS["redis"][1])  # not in a log line by accident


def test_the_words_for_a_password_do_not_give_it_away() -> None:
    """A finding names the account and the entry of the list. What kind of
    password it was is said in words that neither hold it nor say how to make
    it from what is written beside it ("the same as the account name", next
    to the account's name, would be the password written out)."""
    for creds in netcreds.DEFAULTS.values():
        for cred in creds:
            assert cred.password not in cred.rule and "account" not in cred.rule, cred.rule


def test_what_a_service_says_back_is_written_without_the_password(monkeypatch, lab) -> None:
    """A device that keeps its echo on says the password back, and this one
    then says it counts attempts. The run's note quotes it, with the password
    masked before the quote is cut."""
    secret = "lab-echoed-not-a-default"
    monkeypatch.setitem(
        netcreds.DEFAULTS, "telnet", (netcreds.Credential("root", secret, netcreds.COMMON),)
    )
    telnet = lab(
        netlab.Telnet, {}, echo=True, refusal=b"Too many failed logins, try again later\r\n"
    )
    client = _client(keys=True)
    found, ctx = _run(client, tcp=(telnet.port,), logins=True)
    assert telnet.logins == [("root", False)] and not _by_check(found, DEFAULT)
    (note,) = [n for n in ctx.limits if "counting attempts" in n]
    assert f"({netcreds.MASK} Too many failed logins" in note
    written = "\n".join([_everything_written(found, client), *ctx.limits, *ctx.gaps])
    assert secret[:8] not in written


def test_without_both_keys_no_credential_is_sent(lab) -> None:
    ftp = lab(netlab.Ftp, {"admin": "admin"})
    # The plan asks for it, the scan does not hold the keys.
    client = _client(keys=False)
    found, ctx = _run(client, tcp=(ftp.port,), logins=True)
    assert not _by_check(found, DEFAULT) and ftp.logins == [] and not _logins(client)
    assert any("takes both keys of the destructive authorization" in note for note in ctx.limits)
    # Asked for directly, past the check: the client refuses it, and nothing is sent.
    before = ftp.connections
    direct = client.tcp_dialogue(
        HOST, ftp.port, lambda wire: wire.send(b"USER admin\r\n"),
        ports=frozenset({ftp.port}), what="login=ftp:admin", method="TCP-LOGIN",
        impact=impact.Impact.DESTRUCTIVE,
    )  # fmt: skip
    assert direct.state == TCP_REFUSED and "destructive authorization" in direct.detail
    assert ftp.connections == before and client.records[-1].allowed is False
    # A scan that holds the keys, under a plan that does not carry the class.
    held = _client(keys=True, carries=impact.SAFE)
    found, ctx = _run(held, tcp=(ftp.port,), logins=True)
    assert not _by_check(found, DEFAULT) and ftp.logins == []
    # …and a plan that carries the class and does not say default credentials.
    silent = _client(keys=True, logins=False)
    found, ctx = _run(silent, tcp=(ftp.port,), logins=False)
    assert not _by_check(found, DEFAULT) and ftp.logins == []


def test_a_sign_in_passes_the_scope_like_any_connection(lab) -> None:
    ftp = lab(netlab.Ftp, {"admin": "admin"})
    client = _client(keys=True)
    tally = netcreds.Tally()
    kw = {"rate_key": HOST, "tally": tally}
    off_list = list(
        netcreds.try_service(client, HOST, ftp.port, "FTP", "ftp", ports=frozenset({1}), **kw)
    )
    elsewhere = list(
        netcreds.try_service(
            client, "127.0.0.9", ftp.port, "FTP", "ftp", ports=frozenset({ftp.port}), **kw
        )
    )
    assert off_list == elsewhere == [] and ftp.connections == 0 and tally.refused == 2
    assert [r.allowed for r in client.records] == [False, False]


def test_it_stops_when_a_service_counts_attempts(lab) -> None:
    ftp = lab(netlab.Ftp, {"ftp": "ftp"}, counting=True)
    client = _client(keys=True)
    found, ctx = _run(client, tcp=(ftp.port,), logins=True)
    # One wrong password, a 421 at the next door, and no further attempt —
    # though the third entry of the list would have been let in.
    assert not _by_check(found, DEFAULT) and len(ftp.logins) == 1
    assert any("looks to be counting attempts" in note for note in ctx.limits)


def test_an_account_the_scan_signs_in_as_is_left_alone(lab) -> None:
    ftp = lab(netlab.Ftp, {"admin": "admin"})
    client = _client(keys=True)
    found = list(
        netcreds.try_service(
            client, HOST, ftp.port, "FTP", "ftp", ports=frozenset({ftp.port}),
            rate_key=HOST, tally=(tally := netcreds.Tally()), leave_alone=frozenset({"admin"}),
        )
    )  # fmt: skip
    assert found == [] and "admin" not in {account for account, _ok in ftp.logins}
    assert any("left alone" in note for note in tally.notes)


def test_a_service_that_takes_any_password_is_not_called_a_default(lab) -> None:
    anonymous = lab(netlab.Ftp, {"admin": "admin"}, anonymous=True)
    anything = lab(netlab.Ftp, {}, any_password=True)
    trusting = lab(netlab.Postgres, {}, "trust")
    found, _ctx = _run(
        _client(keys=True), tcp=(anonymous.port, anything.port, trusting.port), logins=True
    )
    doors = {f.endpoint: f for f in _by_check(found, "network_services.no_authentication")}
    assert (
        doors[f"{HOST}:{anonymous.port}/tcp"].title == f"Anonymous FTP on {HOST}:{anonymous.port}"
    )
    assert doors[f"{HOST}:{anonymous.port}/tcp"].severity.value == "medium"
    assert "a password made up on the spot" in doors[f"{HOST}:{anything.port}/tcp"].description
    assert "without asking for a password" in doors[f"{HOST}:{trusting.port}/tcp"].description
    # Anonymous FTP says nothing of the accounts beside it: the list went on.
    (default,) = _by_check(found, DEFAULT)
    assert default.endpoint == f"{HOST}:{anonymous.port}/tcp" and "(admin)" in default.title


def test_a_default_snmp_community_is_found_and_its_hardened_twin_is_not(monkeypatch, lab) -> None:
    for communities, expected in (({"public"}, 1), ({netlab.STRONG}, 0)):
        started = _udp_lab(monkeypatch, lab, snmp=netlab.snmp(communities, v3=False))
        agent = started["snmp"]
        client = _client(keys=True)
        found, _ctx = _run(client, tcp=(netlab.closed_port(),), udp=(agent.port,), logins=True)
        filed = _by_check(found, "network_services.default_snmp_community")
        assert len(filed) == expected
        attempts = _logins(client)
        assert {r.method for r in attempts} == {"UDP-LOGIN"}
        assert {r.impact for r in attempts} == {"destructive"}
        _no_password_in(_everything_written(found, client))
        if expected:
            # An agent that speaks v1/v2c only says nothing to discovery: it
            # is the community string that finds it. One object is read.
            assert "sysDescr: Lab switch, firmware 1.0" in filed[0].evidence
            assert filed[0].endpoint == f"{HOST}:{agent.port}/udp" and len(attempts) == 1
        else:
            assert len(attempts) == len(netcreds.DEFAULTS["snmp"])


# ── The plan, the scan and the report ────────────────────────────────────────


def _range_target(db, make_project, *, keys: bool) -> Target:
    project = make_project(status=ProjectStatus.ACTIVE)
    project.allow_private_ips = True
    project.allow_port_scan = True
    if keys:
        project.allow_destructive = True
        project.destructive_authorized_at = datetime.now(UTC)
    db.commit()
    creator = db.query(User).first()
    target = Target(
        project_id=project.id,
        type="network_range",
        label="Lab network",
        base_url="127.0.0.0/30",
        hostname="127.0.0.0/30",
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


def _finish(client, scan_id: str, timeout: float = 90.0) -> dict:
    r = client.post(f"/api/scans/{scan_id}/approve", json={})
    assert r.status_code == 200, r.text
    deadline = time.time() + timeout
    while time.time() < deadline:
        scan = client.get(f"/api/scans/{scan_id}").json()
        if scan["status"] in ("completed", "failed", "killed", "blocked"):
            return scan
        time.sleep(0.2)
    raise AssertionError("scan did not finish")


def test_a_scan_with_both_keys_tries_default_credentials_and_one_without_does_not(
    client, make_user, login, make_project, db, lab
) -> None:
    ftp = lab(netlab.Ftp, {"admin": "admin"})
    twin = lab(netlab.Ftp, {"admin": netlab.STRONG})
    asked = {"ports": f"{ftp.port},{twin.port}", "rate_per_second": 50}
    login(make_user(Role.TESTER))

    # Without the destructive authorization: asked for, it is refused; not
    # asked for, the plan has no sign-in and the run sends none.
    plain = _range_target(db, make_project, keys=False)
    r = client.post(f"/api/targets/{plain.id}/scans", json={**asked, "destructive": True})
    assert r.status_code == 409
    r = client.post(f"/api/targets/{plain.id}/scans", json=asked)
    assert r.status_code == 201, r.text
    planned = r.json()
    assert (
        "network_logins" not in planned["plan"] and "destructive" not in planned["plan"]["impact"]
    )
    scan = _finish(client, planned["id"])
    assert scan["status"] == "completed", scan
    assert ftp.logins == twin.logins == []

    # With both keys: the plan says so in words, carries the class, and counts it.
    keyed = _range_target(db, make_project, keys=True)
    r = client.post(f"/api/targets/{keyed.id}/scans", json={**asked, "destructive": True})
    assert r.status_code == 201, r.text
    planned = r.json()
    assert planned["plan"]["network_logins"] is True and "destructive" in planned["plan"]["impact"]
    note = next(n for n in planned["plan"]["notes"] if n.startswith("DEFAULT CREDENTIALS"))
    assert "for a person to test" in note and "is not written into the finding" in note
    # The sign-in with a made-up password after an accepted one is said too:
    # the approver reads every attempt the estimate counts.
    assert "one more with a password made up on the spot" in note
    assert planned["plan"]["estimated_requests"] == 2 * (
        len(netscan.DISCOVERY_PORTS) + 1 + len(netprobe.UDP_DISCOVERY_PORTS)
    ) + planner.netscan_attempts((ftp.port, twin.port), hosts=2, logins=True)
    scan = _finish(client, planned["id"])
    assert scan["status"] == "completed", scan
    findings = client.get(f"/api/targets/{keyed.id}/findings").json()
    (default,) = [f for f in findings if ":default-credential:" in (f["param"] or "")]
    assert default["severity"] == "critical"
    assert default["endpoint"] == f"127.0.0.1:{ftp.port}/tcp"
    full = client.get(f"/api/findings/{default['id']}").json()
    assert full["check_id"] == "network_services.default_credentials"
    assert (
        "password ********" in full["evidence"]
        and "'admin', password 'admin'" not in full["evidence"]
    )
    # What the run says it sent: sign-ins, counted under the destructive class.
    sent = impact.totals({s["key"]: s.get("sent") or {} for s in scan["timeline"]})
    db.expire_all()
    rows = list(db.query(ScanRequest).filter(ScanRequest.scan_id == scan["id"]))
    attempts = [row for row in rows if row.method in ("TCP-LOGIN", "UDP-LOGIN")]
    assert attempts and sent["destructive"] == len(attempts)
    # At the two FTP servers, and the SNMP port of each host of the range.
    at_ftp = [row for row in attempts if row.method == "TCP-LOGIN"]
    assert len(at_ftp) == len(ftp.logins) + len(twin.logins)
    assert all("#login=ftp:" in row.url for row in at_ftp)
    assert all("#login=" in row.url and "@" not in row.url for row in attempts)
    assert len(twin.logins) <= netcreds.MAX_PER_SERVICE and not any(ok for _a, ok in twin.logins)


def test_a_later_scan_that_did_not_ask_did_not_look() -> None:
    def scan(**plan):
        entry = {"available": True, "complete": True, "authenticated": False}
        return SimpleNamespace(
            test_classes=["network_services"],
            engines={"network_services": entry},
            plan={"ports": [21, 6379], **plan},
            severity_floor="info",
            target=None,
        )

    def finding(endpoint, param):
        return SimpleNamespace(
            test_class="network_services", endpoint=endpoint, param=param, severity="high",
            engine_severity=None, seen_authenticated=False,
        )  # fmt: skip

    snmp = finding("10.0.0.5:161/udp", "udp/161:management")
    assert findings_scope.could_reobserve(scan(udp_ports=[53, 161]), snmp) is True
    assert findings_scope.could_reobserve(scan(udp_ports=[53]), snmp) is False
    assert findings_scope.could_reobserve(scan(), snmp) is False
    open_redis = finding("10.0.0.5:6379/tcp", "tcp/6379:no-login")
    assert findings_scope.could_reobserve(scan(service_probes=True), open_redis) is True
    assert findings_scope.could_reobserve(scan(), open_redis) is False
    default = finding("10.0.0.5:21/tcp", "tcp/21:default-credential:admin")
    assert findings_scope.could_reobserve(scan(network_logins=True), default) is True
    assert findings_scope.could_reobserve(scan(service_probes=True), default) is False
    # Anonymous FTP, or a server that let in a password made up on the spot, is
    # found by a sign-in: a run that greeted the port and tried none did not look.
    anonymous = finding("10.0.0.5:21/tcp", "tcp/21:no-login:anonymous")
    both = scan(service_probes=True, network_logins=True)
    assert findings_scope.could_reobserve(both, anonymous) is True
    assert findings_scope.could_reobserve(scan(service_probes=True), anonymous) is False
    # The list of a host's UDP services: not looked for by a run that sent no UDP query.
    udp_inventory = finding("10.0.0.5", "udp/services")
    assert findings_scope.could_reobserve(scan(udp_ports=[53]), udp_inventory) is True
    assert findings_scope.could_reobserve(scan(), udp_inventory) is False


@pytest.mark.parametrize("lang", ["en", "id"])
def test_the_report_says_what_was_left_for_a_person(lang) -> None:
    """SP 800-115 §5.1 and §5.2: offline password cracking and exploitation
    of a network service beyond a proof are not carried out, and the report's
    statement of the attack phase says so in both report languages."""
    records = {name: 1 for name in methods.RECORDS}
    for method in methods.statement(records, lang):
        by_key = {phase["key"]: phase for phase in method["phases"]}
        attack = by_key.get("attack") or by_key["exploitation"]
        said = attack["limit"]
        words = {
            "en": ("offline", "default credential", "for a person to test"),
            "id": ("luring", "kredensial bawaan", "untuk diuji oleh orang"),
        }[lang]
        assert all(word in said for word in words), (method["id"], said)
        assert attack["state"] == methods.IN_PART  # never stated as carried out in full
    nist = next(m for m in methods.statement(records, "en") if m["id"] == "nist_sp_800_115")
    discovery = {p["key"]: p for p in nist["phases"]}["discovery"]["limit"]
    assert "UDP" in discovery and "ARP is not used" in discovery
