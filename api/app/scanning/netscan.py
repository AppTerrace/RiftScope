"""Network services: which ports of a host answer, and what answers there.

The web checks look at one application on one port. This looks at the host
around it — and, for a target that is a network range, at the hosts in it:
the SSH daemon, the database nobody meant to publish, the Telnet service left
on a switch. It is the part of a scan that is about the network rather than
the application, so it has its own two keys: the project's Rules of Engagement
must authorize a port scan (``Project.allow_port_scan``), and the scan must ask
for one. The ports are lists frozen in the plan a human approves.

What it does to a port, in the order it does it:

1. **A TCP connection is opened and closed**, and where it is accepted, what
   the service says first is read for a moment (``ScopedHttpClient.tcp_sweep``).
   Nothing is sent. A service that speaks first (SSH, FTP, SMTP, MySQL, VNC,
   Telnet…) is known by its own words.
2. In a plan that says so (``service_probes``), **a port that accepted and
   said nothing known is asked what it is**: one greeting in the protocol of
   the service that port usually carries, or a plain HTTP request
   (app/scanning/netprobe.py). A service named that way is known by its
   answer. One that answered nothing known is named by the port it is on,
   which is said as an assumption, not a fact.
3. In a plan that lists UDP ports (``udp_ports``), **one query to each**, in
   the protocol of the service on that port (DNS, NTP, SNMP and a few more).
   UDP has no connection to accept: a service is found by answering, and a
   port that says nothing is "no answer", never "closed".
4. In a scan that holds both keys of the destructive authorization, and whose
   plan says so (``network_logins``), **a short fixed list of well-known
   default credentials** is tried at the services found
   (app/scanning/netcreds.py).

What is reported:

- one inventory finding per host: the TCP ports that accepted a connection,
  and one for the UDP services that answered;
- a finding for each service that should not be reachable from where the
  scanner sits: cleartext remote access (Telnet, rsh, FTP), data stores and
  queues, remote desktop and management interfaces, container and cluster
  control ports. "Reachable from the scanner" is what was seen, and the
  finding says so: whether that is the internet or one office VLAN is for
  the reader to know;
- a service that answered a client which had sent no credentials;
- known-vulnerable versions, where a service names its version, through the
  same CVE feed the web banner check uses.

Host discovery, for a network range, is a connection attempt on a few TCP
ports that most hosts answer one way or the other (``DISCOVERY_PORTS``): a
host is there if any of them is accepted or actively refused. A plan may add
an ICMP echo and a query to a few UDP ports, where an answer or the host's
own "port unreachable" shows a host. The echo is sent only where the process
may open an ICMP socket (the kernel's unprivileged one, or a raw one); where
it may not, the run says so and goes on without. ARP is not used: it needs a
raw link-layer socket and reaches the scanner's own segment only. A host that
drops everything is not found.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace

from app.enums import Confidence, Severity
from app.scanning import netprobe
from app.scanning.cve_feed import CveHit
from app.scanning.normalize import RawFinding
from app.scanning.transport import (
    TCP_CLOSED,
    TCP_OPEN,
    TCP_REFUSED,
    ScopedHttpClient,
    TcpProbe,
)

# ── Ports ────────────────────────────────────────────────────────────────────

# The ports a host is asked on to learn whether it is there at all.
DISCOVERY_PORTS: tuple[int, ...] = (22, 80, 135, 443, 445, 3389)

# The preset a plan uses when it names none: remote access, mail, file
# sharing, directory, the common data stores and queues, management and
# container control ports, and where web applications and their consoles live.
COMMON_PORTS: tuple[int, ...] = (
    21, 22, 23, 25, 53, 79, 80, 88, 102, 110, 111, 135, 139, 143, 179, 389, 443,
    445, 465, 502, 512, 513, 514, 515, 548, 554, 587, 593, 631, 636, 873, 902,
    993, 995, 1080, 1099, 1433, 1521, 1723, 1883, 2049, 2181, 2222, 2375, 2376,
    2379, 2483, 3000, 3128, 3268, 3306, 3389, 4369, 4443, 4848, 5000, 5060, 5432,
    5601, 5672, 5800, 5900, 5984, 5985, 5986, 6000, 6379, 6443, 6667, 7001, 7474,
    8000, 8008, 8009, 8080, 8081, 8086, 8088, 8161, 8200, 8291, 8443, 8500, 8834,
    8888, 9000, 9001, 9042, 9090, 9092, 9100, 9200, 9300, 9418, 10000, 10250,
    11211, 15672, 27017, 27018, 50000, 50070, 61616,
)  # fmt: skip
# The well-known ports as well.
EXTENDED_PORTS: tuple[int, ...] = tuple(sorted({*range(1, 1025), *COMMON_PORTS}))

PRESETS: dict[str, tuple[int, ...]] = {"common": COMMON_PORTS, "extended": EXTENDED_PORTS}
DEFAULT_PRESET = "common"
# The most ports one plan may list, and the most addresses one range may hold.
MAX_PORTS = 2048
MAX_RANGE_ADDRESSES = 1024

_PORT_ITEM = re.compile(r"(\d{1,5})(?:\s*-\s*(\d{1,5}))?")


class InvalidPorts(ValueError):
    pass


def parse_ports(spec: str | None) -> tuple[int, ...]:
    """The ports a request asks for: a preset's name (``common``, ``extended``;
    nothing = ``common``) or a list of ports and ranges (``22,80,8000-8100``).
    Sorted, each once. Raises InvalidPorts."""
    text = (spec or "").strip().lower()
    if not text:
        return PRESETS[DEFAULT_PRESET]
    if text in PRESETS:
        return PRESETS[text]
    ports: set[int] = set()
    for item in text.split(","):
        m = _PORT_ITEM.fullmatch(item.strip())
        if m is None:
            raise InvalidPorts(
                f"{item.strip() or '(nothing)'!r} is not a port or a range: write a preset "
                f"({', '.join(PRESETS)}) or ports such as 22,80,8000-8100"
            )
        first, last = int(m.group(1)), int(m.group(2) or m.group(1))
        if not 1 <= first <= last <= 65535:
            raise InvalidPorts(f"{item.strip()} is not a range of ports from 1 to 65535")
        if last - first >= MAX_PORTS:
            raise InvalidPorts(f"A plan may list at most {MAX_PORTS} ports")
        ports.update(range(first, last + 1))
        if len(ports) > MAX_PORTS:
            raise InvalidPorts(f"A plan may list at most {MAX_PORTS} ports")
    return tuple(sorted(ports))


def describe_ports(ports: tuple[int, ...] | list[int]) -> str:
    """A port list as a person would write it: a preset's name where it is
    one, runs as ranges otherwise."""
    listed = tuple(ports)
    for name, preset in PRESETS.items():
        if listed == preset:
            return f"the {name} preset ({len(preset)} ports)"
    runs: list[str] = []
    start = prev = None
    for port in listed:
        if prev is not None and port == prev + 1:
            prev = port
            continue
        if start is not None:
            runs.append(str(start) if start == prev else f"{start}-{prev}")
        start = prev = port
    if start is not None:
        runs.append(str(start) if start == prev else f"{start}-{prev}")
    shown = ", ".join(runs[:12]) + (f" and {len(runs) - 12} more" if len(runs) > 12 else "")
    return f"{len(listed)} port(s): {shown}"


# ── Network ranges ───────────────────────────────────────────────────────────


class InvalidNetwork(ValueError):
    pass


def parse_network(raw: str) -> ipaddress.IPv4Network:
    """A target that is a network range, as it may be written: ``10.0.0.0/24``.
    IPv4, in CIDR form, with the network's own address (not a host inside it),
    and no larger than MAX_RANGE_ADDRESSES. Raises InvalidNetwork."""
    text = raw.strip()
    if "/" not in text:
        raise InvalidNetwork("Write a network range in CIDR form, such as 10.0.0.0/24")
    try:
        network = ipaddress.ip_network(text, strict=True)
    except ValueError as e:
        raise InvalidNetwork(f"{text} is not a network range: {e}") from e
    if not isinstance(network, ipaddress.IPv4Network):
        raise InvalidNetwork("Only IPv4 ranges can be scanned")
    if network.num_addresses > MAX_RANGE_ADDRESSES:
        smallest = 32 - (MAX_RANGE_ADDRESSES - 1).bit_length()
        raise InvalidNetwork(
            f"{text} holds {network.num_addresses} addresses; a range target may hold at most "
            f"{MAX_RANGE_ADDRESSES} (/{smallest} or longer). Add it as several ranges"
        )
    return network


def range_hosts(network: ipaddress.IPv4Network) -> list[str]:
    """The addresses of a range a host can have (its network and broadcast
    addresses are not ones, in a range that has them)."""
    return [str(a) for a in network.hosts()]


# ── What a service is ────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Exposure:
    """Why a service should not be reachable from where the scanner sits."""

    kind: str
    title: str
    severity: Severity
    cwe: str
    cvss: str
    why: str
    fix: str


_CLEARTEXT = Exposure(
    "cleartext-admin",
    "Cleartext remote access service reachable",
    Severity.HIGH,
    "CWE-319",
    "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "It carries logins and everything typed after them unencrypted, so anyone on the "
    "path between a user and this host can read and change the session.",
    "Switch the service off and use SSH (or SFTP / FTPS) in its place; where a device "
    "offers nothing else, reach it only from a management network.",
)
_DATA_STORE = Exposure(
    "data-store",
    "Data store reachable over the network",
    Severity.MEDIUM,
    "CWE-668",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "A database, cache or queue is meant to be reached by the application that uses "
    "it. Reachable more widely, it is one weak password, one missing authentication "
    "setting or one unpatched version away from the data it holds.",
    "Bind it to the application's network only, or put a firewall rule in front of it; "
    "require authentication and TLS where it supports them.",
)
_UNAUTHENTICATED_BY_DEFAULT = Exposure(
    "open-by-default",
    "Service that needs no login by default is reachable",
    Severity.HIGH,
    "CWE-306",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
    # Filed only where nothing this scan sent showed it either way: a greeting
    # that did is filed as answering without a login, or as asking for one.
    "As installed, this service answers anyone who can connect: no user name, no "
    "password. Whether authentication was switched on was not seen by this scan, so "
    "this must be checked on the host.",
    "Confirm that authentication is on, and restrict the port to the hosts that use the service.",
)
_REMOTE_DESKTOP = Exposure(
    "remote-access",
    "Remote desktop or management service reachable",
    Severity.MEDIUM,
    "CWE-668",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
    "It is a way to log in to the host itself, and a favourite of password-guessing "
    "and of exploits for the service.",
    "Reach it through a VPN or a jump host rather than directly; require network-level "
    "authentication and multi-factor login where the service has them.",
)
_FILE_SHARING = Exposure(
    "file-sharing",
    "File sharing or remote procedure service reachable",
    Severity.MEDIUM,
    "CWE-668",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
    "These services are for machines of one site to each other. Reachable from "
    "elsewhere they expose shares, user and host names, and a long history of "
    "remotely exploitable flaws.",
    "Block the port at the edge of the network it serves; switch the service off on "
    "hosts that do not share anything.",
)
_CONTROL_PLANE = Exposure(
    "control-plane",
    "Container or cluster control port reachable",
    Severity.HIGH,
    "CWE-668",
    "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H",
    "Whoever is let in here runs what they like on the host or the cluster behind it. "
    "Whether it asks for a client certificate or a token was not tested.",
    "Do not publish it beyond the machines that administer the cluster; require mutual "
    "TLS or tokens, and check that anonymous access is off.",
)


@dataclass(frozen=True)
class Service:
    name: str
    exposure: Exposure | None = None


# What is usually on a port. An assumption until the service says so itself.
BY_PORT: dict[int, Service] = {
    21: Service("FTP", _CLEARTEXT),
    22: Service("SSH"),
    23: Service("Telnet", _CLEARTEXT),
    25: Service("SMTP"),
    53: Service("DNS"),
    79: Service("Finger"),
    80: Service("HTTP"),
    88: Service("Kerberos"),
    102: Service("ISO-TSAP (Siemens S7)", _UNAUTHENTICATED_BY_DEFAULT),
    110: Service("POP3"),
    111: Service("RPC portmapper", _FILE_SHARING),
    135: Service("Microsoft RPC", _FILE_SHARING),
    139: Service("NetBIOS session", _FILE_SHARING),
    143: Service("IMAP"),
    179: Service("BGP"),
    389: Service("LDAP"),
    443: Service("HTTPS"),
    445: Service("SMB", _FILE_SHARING),
    465: Service("SMTP over TLS"),
    502: Service("Modbus", _UNAUTHENTICATED_BY_DEFAULT),
    512: Service("rexec", _CLEARTEXT),
    513: Service("rlogin", _CLEARTEXT),
    514: Service("rsh", _CLEARTEXT),
    515: Service("Printer (LPD)"),
    548: Service("Apple Filing Protocol", _FILE_SHARING),
    554: Service("RTSP"),
    587: Service("SMTP submission"),
    593: Service("Microsoft RPC over HTTP", _FILE_SHARING),
    631: Service("Printing (IPP)"),
    636: Service("LDAP over TLS"),
    873: Service("rsync", _FILE_SHARING),
    902: Service("VMware host management", _REMOTE_DESKTOP),
    993: Service("IMAP over TLS"),
    995: Service("POP3 over TLS"),
    1080: Service("SOCKS proxy"),
    1099: Service("Java RMI registry", _UNAUTHENTICATED_BY_DEFAULT),
    1433: Service("Microsoft SQL Server", _DATA_STORE),
    1521: Service("Oracle Database", _DATA_STORE),
    1723: Service("PPTP"),
    1883: Service("MQTT", _UNAUTHENTICATED_BY_DEFAULT),
    2049: Service("NFS", _FILE_SHARING),
    2181: Service("ZooKeeper", _UNAUTHENTICATED_BY_DEFAULT),
    2222: Service("SSH (alternative port)"),
    2375: Service("Docker API (no TLS)", _CONTROL_PLANE),
    2376: Service("Docker API", _CONTROL_PLANE),
    2379: Service("etcd", _CONTROL_PLANE),
    2483: Service("Oracle Database", _DATA_STORE),
    3000: Service("HTTP (application)"),
    3128: Service("HTTP proxy"),
    3268: Service("LDAP global catalog"),
    3306: Service("MySQL / MariaDB", _DATA_STORE),
    3389: Service("Remote Desktop (RDP)", _REMOTE_DESKTOP),
    4369: Service("Erlang port mapper", _DATA_STORE),
    4443: Service("HTTPS (application)"),
    4848: Service("GlassFish administration", _REMOTE_DESKTOP),
    5000: Service("HTTP (application)"),
    5060: Service("SIP"),
    5432: Service("PostgreSQL", _DATA_STORE),
    5601: Service("Kibana"),
    5672: Service("AMQP (RabbitMQ)", _DATA_STORE),
    5800: Service("VNC over HTTP", _REMOTE_DESKTOP),
    5900: Service("VNC", _REMOTE_DESKTOP),
    5984: Service("CouchDB", _DATA_STORE),
    5985: Service("Windows Remote Management", _REMOTE_DESKTOP),
    5986: Service("Windows Remote Management over TLS", _REMOTE_DESKTOP),
    6000: Service("X11", _REMOTE_DESKTOP),
    6379: Service("Redis", _UNAUTHENTICATED_BY_DEFAULT),
    6443: Service("Kubernetes API", _CONTROL_PLANE),
    6667: Service("IRC"),
    7001: Service("WebLogic"),
    7474: Service("Neo4j", _DATA_STORE),
    8000: Service("HTTP (application)"),
    8008: Service("HTTP (application)"),
    8009: Service("Apache JServ (AJP)", _UNAUTHENTICATED_BY_DEFAULT),
    8080: Service("HTTP (application)"),
    8081: Service("HTTP (application)"),
    8086: Service("InfluxDB", _DATA_STORE),
    8088: Service("HTTP (application)"),
    8161: Service("ActiveMQ console"),
    8200: Service("Vault"),
    8291: Service("MikroTik Winbox", _REMOTE_DESKTOP),
    8443: Service("HTTPS (application)"),
    8500: Service("Consul", _CONTROL_PLANE),
    8834: Service("Nessus"),
    8888: Service("HTTP (application)"),
    9000: Service("HTTP (application)"),
    9001: Service("HTTP (application)"),
    9042: Service("Cassandra", _DATA_STORE),
    9090: Service("HTTP (application)"),
    9092: Service("Kafka", _DATA_STORE),
    9100: Service("Printer (raw) or node exporter"),
    9200: Service("Elasticsearch", _UNAUTHENTICATED_BY_DEFAULT),
    9300: Service("Elasticsearch transport", _DATA_STORE),
    9418: Service("Git"),
    10000: Service("Webmin", _REMOTE_DESKTOP),
    10250: Service("Kubelet API", _CONTROL_PLANE),
    11211: Service("Memcached", _UNAUTHENTICATED_BY_DEFAULT),
    15672: Service("RabbitMQ management"),
    27017: Service("MongoDB", _UNAUTHENTICATED_BY_DEFAULT),
    27018: Service("MongoDB (shard)", _UNAUTHENTICATED_BY_DEFAULT),
    50000: Service("SAP or DB2", _DATA_STORE),
    50070: Service("Hadoop NameNode"),
    61616: Service("ActiveMQ", _DATA_STORE),
}

_MANAGEMENT = Exposure(
    "management",
    "Management service reachable",
    Severity.MEDIUM,
    "CWE-668",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
    "SNMP gives out a host's configuration, interfaces and routes to whoever knows a "
    "community string, and versions 1 and 2c send that string unencrypted.",
    "Answer it to the monitoring hosts only; use SNMPv3 with authentication and privacy, "
    "and switch versions 1 and 2c off.",
)

# A service as its answer to a greeting names it (app/scanning/netprobe.py):
# the service a port carries, wherever it was found.
BY_NAME: dict[str, Service] = {
    **{service.name: service for service in BY_PORT.values()},
    "HTTP": Service("HTTP"),
    "Memcached": Service("Memcached", _UNAUTHENTICATED_BY_DEFAULT),
    "ZooKeeper": Service("ZooKeeper", _UNAUTHENTICATED_BY_DEFAULT),
    "Elasticsearch": Service("Elasticsearch", _UNAUTHENTICATED_BY_DEFAULT),
    "PostgreSQL": Service("PostgreSQL", _DATA_STORE),
    "CouchDB": Service("CouchDB", _DATA_STORE),
    # UDP services.
    "SNMP": Service("SNMP", _MANAGEMENT),
    "RPC portmapper": Service("RPC portmapper", _FILE_SHARING),
    "NetBIOS name service": Service("NetBIOS name service", _FILE_SHARING),
    "IPMI (RMCP)": Service("IPMI (RMCP)", _REMOTE_DESKTOP),
    "SSDP (UPnP)": Service("SSDP (UPnP)", _FILE_SHARING),
    "mDNS": Service("mDNS", _FILE_SHARING),
}


@dataclass(frozen=True)
class Identified:
    """A service as its own first words name it."""

    service: Service
    # ``product/version`` as the CVE matchers read one, "" when no version.
    software: str = ""
    # The banner as text, for the evidence.
    said: str = ""


_PRINTABLE = re.compile(r"[^\x20-\x7e]+")
# A version as a banner writes one: digits and dots, up to a letter suffix.
_V = r"(\d+(?:\.\d+)+)"
_SSH = re.compile(rb"^SSH-(\d\.\d+)-(\S+)")
_OPENSSH = re.compile(r"OpenSSH[_-]" + _V, re.IGNORECASE)
_DROPBEAR = re.compile(r"dropbear[_-]" + _V, re.IGNORECASE)
_FTP_PRODUCTS = (
    ("vsftpd", re.compile(r"vsFTPd " + _V, re.IGNORECASE)),
    ("proftpd", re.compile(r"ProFTPD " + _V, re.IGNORECASE)),
    ("pure-ftpd", re.compile(r"Pure-FTPd(?: " + _V + ")?", re.IGNORECASE)),
    ("filezilla_server", re.compile(r"FileZilla Server(?: (?:version )?" + _V + ")?", re.I)),
)
_SMTP_PRODUCTS = (
    ("exim", re.compile(r"Exim " + _V, re.IGNORECASE)),
    ("postfix", re.compile(r"Postfix(?: " + _V + ")?", re.IGNORECASE)),
    ("sendmail", re.compile(r"Sendmail " + _V, re.IGNORECASE)),
)
# A MySQL greeting: a 3-byte length, a sequence number of 0, protocol 10, then
# the server's version as text up to a NUL.
_MYSQL = re.compile(rb"^.{3}\x00\x0a([0-9][0-9A-Za-z.\-+~:]{2,60})\x00", re.DOTALL)
_VNC = re.compile(rb"^RFB (\d{3})\.(\d{3})")
# Telnet opens with option negotiation: IAC (0xff) and WILL/WONT/DO/DONT.
_TELNET = re.compile(rb"^(?:\xff[\xfb-\xfe].){1,}", re.DOTALL)


def _text(banner: bytes) -> str:
    return _PRINTABLE.sub(" ", banner.decode("latin-1")).strip()[:200]


def _software(products: tuple[tuple[str, re.Pattern[str]], ...], said: str) -> str:
    for name, pattern in products:
        m = pattern.search(said)
        if m is not None:
            return f"{name}/{m.group(1)}" if m.group(1) else ""
    return ""


def identify(banner: bytes) -> Identified | None:
    """What a service is, going by what it said first; None when it said
    nothing this module knows."""
    if not banner:
        return None
    said = _text(banner)
    if _SSH.match(banner):
        software = ""
        if m := _OPENSSH.search(said):
            software = f"openssh/{m.group(1)}"
        elif m := _DROPBEAR.search(said):
            software = f"dropbear/{m.group(1)}"
        return Identified(BY_PORT[22], software, said)
    if _MYSQL.match(banner):
        version = _MYSQL.match(banner).group(1).decode("latin-1")  # type: ignore[union-attr]
        product = "mariadb" if "mariadb" in version.lower() else "mysql"
        number = re.search(_V, version.replace("5.5.5-", ""))
        return Identified(
            BY_PORT[3306], f"{product}/{number.group(1)}" if number else "", f"version {version}"
        )
    vnc = _VNC.match(banner)
    if vnc is not None:
        return Identified(BY_PORT[5900], "", f"RFB {int(vnc.group(1))}.{int(vnc.group(2))}")
    if _TELNET.match(banner):
        return Identified(BY_PORT[23], "", "(Telnet option negotiation)")
    if banner.startswith(b"220"):
        # FTP and SMTP both greet with 220; the words after it tell them apart.
        lowered = said.lower()
        if "smtp" in lowered or any(p.search(said) for _n, p in _SMTP_PRODUCTS):
            return Identified(BY_PORT[25], _software(_SMTP_PRODUCTS, said), said)
        if "ftp" in lowered or any(p.search(said) for _n, p in _FTP_PRODUCTS):
            return Identified(BY_PORT[21], _software(_FTP_PRODUCTS, said), said)
        return None
    if banner.startswith(b"+OK"):
        return Identified(BY_PORT[110], "", said)
    if banner.startswith(b"* OK"):
        return Identified(BY_PORT[143], "", said)
    return None


# ── Findings ─────────────────────────────────────────────────────────────────

_OWASP = "A05:2021"
_SEVERITY_ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
_REACH = (
    "This is what was reachable from where the scanner runs; whether that is the "
    "internet, an office network or one server VLAN decides how much it matters."
)


def endpoint(host: str, port: int, protocol: str = "tcp") -> str:
    """Where a network finding is: ``10.0.0.5:22/tcp``. Not a path and not a
    URL, so it is compared as it is written (urls.endpoint_identity)."""
    return f"{f'[{host}]' if ':' in host else host}:{port}/{protocol}"


def port_of(param: str) -> int | None:
    """The port a network finding is about (its ``param`` starts ``tcp/22``)."""
    m = re.match(r"tcp/(\d{1,5})(?:$|:)", param or "")
    return int(m.group(1)) if m else None


def udp_port_of(param: str) -> int | None:
    """The UDP port a network finding is about (its ``param`` starts ``udp/161``)."""
    m = re.match(r"udp/(\d{1,5})(?:$|:)", param or "")
    return int(m.group(1)) if m else None


def host_of(finding_endpoint: str) -> str:
    """The host a network finding is about, from its endpoint."""
    m = re.fullmatch(r"\[?([^\]]+?)\]?(?::\d{1,5}/(?:tcp|udp))?", finding_endpoint or "")
    return m.group(1) if m else ""


@dataclass
class OpenPort:
    port: int
    service: str  # the service's name
    known: bool  # by its own words (True) or by the port it is on
    said: str = ""
    software: str = ""
    exposure: Exposure | None = None
    # Known by its answer to a greeting (netprobe.py), not by its first words.
    asked: bool = False
    # What a greeting showed of logging in: netprobe.AUTH_NONE, AUTH_REQUIRED, "".
    auth: str = ""


def read(probe: TcpProbe) -> OpenPort:
    """What an accepted connection says about the port it was made to."""
    by_port = BY_PORT.get(probe.port)
    named = identify(probe.banner)
    if named is not None:
        return OpenPort(
            probe.port,
            named.service.name,
            True,
            named.said,
            named.software,
            # A Telnet daemon on port 2323 is still Telnet.
            named.service.exposure or (by_port.exposure if by_port else None),
        )
    if by_port is not None:
        return OpenPort(
            probe.port, by_port.name, False, _text(probe.banner), exposure=by_port.exposure
        )
    return OpenPort(probe.port, "unknown service", False, _text(probe.banner))


def named(found: OpenPort, answer: netprobe.Answer) -> OpenPort:
    """An open port as its answer to a greeting names it.

    An answer in a protocol many services speak (HTTP, with nothing in it
    that names one), on a port that usually carries one of them in particular
    (a Kubernetes API, Consul, etcd), does not say which it is: the port's
    name stays, as an assumption, beside what was answered — and so does the
    lower confidence of a finding that rests on the port."""
    service = BY_NAME.get(answer.service) or Service(answer.service)
    by_port = BY_PORT.get(found.port)
    # Any other answer is in the service's own protocol and names it, on
    # whatever port it listens.
    generic = answer.service == "HTTP"
    if generic and by_port is not None and by_port.exposure is not None:
        service, known = by_port, False
    else:
        known = True
    return replace(
        found,
        service=service.name,
        known=known,
        asked=True,
        said=answer.said,
        software=answer.software,
        exposure=service.exposure,
        auth=answer.auth,
    )


def _line(found: OpenPort) -> str:
    how = "" if found.known else " (by its port number)"
    how += " (answered a greeting)" if found.asked else ""
    said = f" — said: {found.said}" if found.said else ""
    return f"{found.port}/tcp  {found.service}{how}{said}"


_NO_LOGIN_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"


def _no_login(host: str, port: int, protocol: str, service: str, said: str) -> RawFinding:
    return RawFinding(
        title=f"{service} answers without a login on {host}:{port}",
        description=(
            f"The {service} service on {host}:{port}/{protocol} answered a client that had "
            f"sent no credentials ({said}). Anyone who can connect can use it as the "
            "service allows, which for a data store or a queue is to read and change what "
            "it holds. Only the greeting was sent: nothing was read from what the service "
            f"holds and nothing was written. {_REACH}"
        ),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        cwe="CWE-306",
        owasp_category=_OWASP,
        cvss_vector=_NO_LOGIN_VECTOR,
        endpoint=endpoint(host, port, protocol),
        param=f"{protocol}/{port}:no-login",
        evidence=f"{port}/{protocol}  {service} (answered a greeting) — said: {said}",
        remediation=(
            "Switch the service's authentication on, and restrict the port to the hosts "
            "that use the service."
        ),
        check="network_services.no_authentication",
    )


def _exposed(
    host: str,
    port: int,
    protocol: str,
    service: str,
    known: bool,
    line: str,
    exposure: Exposure,
    asked: bool = False,
) -> RawFinding:
    if known:
        assumed = ""
    elif asked:
        assumed = (
            " It answered a greeting in a protocol many services speak, which does not say "
            f"which one it is: {service} is what port {port} usually carries."
        )
    else:
        assumed = (
            " The service was not asked what it is, or gave no answer this scan knows: "
            f"{service} is what port {port} usually carries."
        )
    accepts = "accepts connections on" if protocol == "tcp" else "answers on UDP"
    return RawFinding(
        title=f"{exposure.title}: {service} on {host}:{port}",
        description=(f"{host} {accepts} port {port} ({service}). {exposure.why}{assumed} {_REACH}"),
        severity=exposure.severity,
        # Known by its own words, or only by where it listens.
        confidence=Confidence.HIGH if known else Confidence.MEDIUM,
        cwe=exposure.cwe,
        owasp_category=_OWASP,
        cvss_vector=exposure.cvss,
        endpoint=endpoint(host, port, protocol),
        param=f"{protocol}/{port}:{exposure.kind}",
        evidence=line,
        remediation=exposure.fix,
        check="network_services.exposed_service",
    )


def findings_for(
    host: str,
    open_ports: list[OpenPort],
    asked: int,
    cve_matcher: Callable[[str], list[CveHit]] | None = None,
) -> Iterator[RawFinding]:
    """The findings for one host: its inventory, each service that should not
    be reachable, and each version a CVE feed knows."""
    if not open_ports:
        return
    ordered = sorted(open_ports, key=lambda p: p.port)
    yield RawFinding(
        title=f"{len(ordered)} open TCP port(s) on {host}",
        description=(
            f"Of the {asked} port(s) this scan asked {host} on, these accepted a "
            f"connection. A service is named by what it said first where it said "
            f"anything, by its answer to a greeting where it was asked and answered, "
            f"and otherwise by the port it is on. {_REACH}"
        ),
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        cwe="CWE-200",
        owasp_category=_OWASP,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
        endpoint=host,
        param="tcp/open-ports",
        evidence="\n".join(_line(p) for p in ordered),
        remediation=(
            "Compare this list with what the host is meant to offer, and close or "
            "firewall what is not on it."
        ),
        check="network_services.open_ports",
    )
    for found in ordered:
        exposure = found.exposure
        if found.auth == netprobe.AUTH_NONE:
            yield _no_login(host, found.port, "tcp", found.service, found.said)
            if exposure is _UNAUTHENTICATED_BY_DEFAULT:
                exposure = None  # said above, as seen and not as a default
        elif found.auth == netprobe.AUTH_REQUIRED and exposure is _UNAUTHENTICATED_BY_DEFAULT:
            exposure = _DATA_STORE  # it asked for a login: reachable, and no more
        if exposure is not None:
            yield _exposed(
                host,
                found.port,
                "tcp",
                found.service,
                found.known,
                _line(found),
                exposure,
                asked=found.asked,
            )
        if found.software and cve_matcher is not None:
            yield from _known_vulnerable(
                host, found.port, "tcp", found.service, _line(found), cve_matcher(found.software)
            )


def _known_vulnerable(
    host: str, port: int, protocol: str, service: str, line: str, hits: list[CveHit]
) -> Iterator[RawFinding]:
    by_version: dict[tuple[str, str], list[CveHit]] = {}
    for hit in hits:
        known = by_version.setdefault((hit.product, hit.version), [])
        if hit.cve not in {h.cve for h in known}:
            known.append(hit)
    for (product, _version), listed in by_version.items():
        listed.sort(key=lambda h: -_SEVERITY_ORDER.index(h.severity))
        top = listed[0]
        cves = [h.cve for h in listed]
        yield RawFinding(
            title=f"Known-vulnerable version: {top.needle} ({top.cve}"
            + (f" and {len(cves) - 1} more)" if len(cves) > 1 else ")"),
            description=(
                f"The {service} service on {host}:{port} names "
                f"{top.needle}, which {len(cves)} known vulnerabilit"
                f"{'y affects' if len(cves) == 1 else 'ies affect'} "
                f"({', '.join(cves[:6])}{'…' if len(cves) > 6 else ''}). "
                f"The most severe: {top.summary} A distribution may have patched "
                "its package without changing the version it announces: check the "
                "installed package before treating this as confirmed."
            ),
            severity=top.severity,
            confidence=Confidence.LOW,
            cwe="CWE-1395",
            owasp_category="A06:2021",
            cvss_vector=top.cvss,
            endpoint=endpoint(host, port, protocol),
            param=f"{protocol}/{port}:banner:{product}",
            evidence=line
            + "\n"
            + "\n".join(f"{h.cve} ({h.severity.value}): {h.summary[:200]}" for h in listed[:8])
            + (f"\n… and {len(listed) - 8} more" if len(listed) > 8 else ""),
            cve=", ".join(cves),
            check="network_services.known_vulnerable_version",
        )


def _udp_line(found: netprobe.UdpFound) -> str:
    return f"{found.port}/udp  {found.service}" + (f" — said: {found.said}" if found.said else "")


def udp_findings_for(
    host: str,
    found: list[netprobe.UdpFound],
    asked: int,
    cve_matcher: Callable[[str], list[CveHit]] | None = None,
) -> Iterator[RawFinding]:
    """The findings for the UDP services of one host that answered: their
    inventory, each that should not be reachable, each that asks for no
    login, and each version a CVE feed knows."""
    if not found:
        return
    ordered = sorted(found, key=lambda f: f.port)
    yield RawFinding(
        title=f"{len(ordered)} UDP service(s) answer on {host}",
        description=(
            f"Each of the {asked} UDP port(s) this scan asked {host} on was sent one query "
            "in the protocol of the service that port carries; these answered. A port that "
            "did not answer is not on the list, and with UDP that does not show that "
            f"nothing is there: a service that did not know the query says nothing. {_REACH}"
        ),
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        cwe="CWE-200",
        owasp_category=_OWASP,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
        endpoint=host,
        param="udp/services",
        evidence="\n".join(_udp_line(f) for f in ordered),
        remediation=(
            "Compare this list with what the host is meant to offer, and close or "
            "firewall what is not on it."
        ),
        check="network_services.udp_services",
    )
    for one in ordered:
        service = BY_NAME.get(one.service)
        if one.auth == netprobe.AUTH_NONE:
            yield _no_login(host, one.port, "udp", one.service, one.said)
        elif service is not None and service.exposure is not None:
            yield _exposed(
                host, one.port, "udp", one.service, True, _udp_line(one), service.exposure
            )
        if one.software and cve_matcher is not None:
            yield from _known_vulnerable(
                host, one.port, "udp", one.service, _udp_line(one), cve_matcher(one.software)
            )


# ── The two checks ───────────────────────────────────────────────────────────


@dataclass
class Sweep:
    """What a sweep saw, by host."""

    open: dict[str, list[OpenPort]]
    # Hosts where at least one port answered (accepted or refused).
    answered: set[str]
    # Attempts the egress policy refused, and why (the first reason).
    refused: int = 0
    why_refused: str = ""


def sweep(
    client: ScopedHttpClient,
    hosts: list[str],
    ports: tuple[int, ...],
    rate_key: str,
    on_open: Callable[[str, OpenPort], None] | None = None,
    into: Sweep | None = None,
) -> Sweep:
    """Ask each host on each port. Port by port across the hosts, so that a
    sweep cut short has asked every host about the likeliest ports rather
    than one host about all of them. ``into`` is filled as the answers come:
    a caller that passes one still has what was seen when a halt ends the
    sweep with an exception."""
    seen = into if into is not None else Sweep(open={}, answered=set())
    pairs = ((host, port) for port in ports for host in hosts)
    for probe in client.tcp_sweep(pairs, ports=frozenset(ports), rate_key=rate_key):
        if probe.state == TCP_REFUSED:
            seen.refused += 1
            seen.why_refused = seen.why_refused or probe.detail
            continue
        if probe.state in (TCP_OPEN, TCP_CLOSED):
            seen.answered.add(probe.host)
        if probe.state == TCP_OPEN:
            found = read(probe)
            seen.open.setdefault(probe.host, []).append(found)
            if on_open is not None:
                on_open(probe.host, found)
    return seen


def ask(
    client: ScopedHttpClient,
    seen: Sweep,
    ports: tuple[int, ...],
    rate_key: str,
) -> list[str]:
    """Ask each open port of a sweep that did not name itself what it is
    (netprobe.greet), and put the answer in its place in ``seen``. Returns
    what a reader should know of how far that went."""
    notes: list[str] = []
    listed = frozenset(ports)
    for host, found in seen.open.items():
        quiet = [i for i, p in enumerate(found) if not p.known]
        for i in quiet[: netprobe.MAX_PROBED_PORTS_PER_HOST]:
            answer, _sent, refused = netprobe.greet(
                client, host, found[i].port, ports=listed, rate_key=rate_key
            )
            if refused:
                seen.refused += 1
            if answer is not None:
                found[i] = named(found[i], answer)
        if len(quiet) > netprobe.MAX_PROBED_PORTS_PER_HOST:
            notes.append(
                f"{host}: {len(quiet) - netprobe.MAX_PROBED_PORTS_PER_HOST} open port(s) beyond "
                f"the first {netprobe.MAX_PROBED_PORTS_PER_HOST} were not asked what they are, "
                "and are named by their port"
            )
    return notes
