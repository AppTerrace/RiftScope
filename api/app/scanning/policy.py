"""Egress policy — the scope boundary the engine cannot cross.

Every outbound request the engine makes is evaluated here first. The policy is
pure and deterministic so it can be exhaustively tested; the transport layer and
the forward proxy both consult it before a byte leaves the host.

Deny-by-default:
  - the host must be in the project's scope allowlist — or, for a target that
    is a network range, an address inside that range, written as an address —
    and, when the context names the ports in scope, so must the port;
  - the current time must be inside the authorization window;
  - any resolved IP in a private / loopback / link-local / reserved range is
    refused unless the project records that the RoE authorizes it;
  - the cloud metadata address 169.254.169.254 is refused unless the RoE
    separately authorizes it.
"""

from __future__ import annotations

import functools
import ipaddress
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import urlsplit

from app import authorization
from app.config import get_settings

# Addresses that answer for the cloud platform itself, not for anything the
# customer runs there: the metadata services (the link-local address most
# providers use, AWS's IPv6 one, and Alibaba Cloud's, which sits in shared
# address space), the endpoints that hand a container its task's credentials
# (ECS and EKS, over IPv4 and IPv6), and Azure's platform address, which is a
# public-looking address that only ever leads back into the host. Authorizing
# private addresses does not authorize these: they need the metadata grant.
METADATA_IPS = frozenset(
    {
        "169.254.169.254",
        "fd00:ec2::254",
        "100.100.100.200",
        "169.254.170.2",
        "169.254.170.23",
        "fd00:ec2::23",
        "168.63.129.16",
    }
)


@dataclass(frozen=True)
class EgressContext:
    allowed_hosts: frozenset[str]
    window_start: datetime
    window_end: datetime
    allow_private_ips: bool = False
    allow_metadata_ip: bool = False
    # When False (default) the transport permits only GET/HEAD/OPTIONS. Set True
    # only for a scan that cleared the two-key destructive authorization; scope
    # and window enforcement are unchanged either way.
    allow_destructive: bool = False
    # The TCP ports in scope on the allowed hosts: the target's own port, plus
    # 80 and 443 so the transport check can ask the same host over the other
    # scheme. Without this an external engine pointed at the scope proxy could
    # reach every service on the host (SSH, a database, an admin console).
    # None = not restricted (contexts built by hand, e.g. in tests); the runner
    # always sets it.
    allowed_ports: frozenset[int] | None = None
    # A target that is a network range (a verified CIDR): its addresses are in
    # scope as addresses. Only a literal address is matched against a range —
    # a name that resolves into one is not the range's, whoever answers for it.
    allowed_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    # From the project's authorization record (app/authorization.py). Hosts,
    # addresses and networks nothing is sent to, whatever else is in scope: a
    # name is refused as a name, and any name by the address it resolves to.
    out_of_scope: tuple[str, ...] = ()
    # The hours of the day requests may be sent in: (from, to, ISO weekdays),
    # read in ``timezone``. None: any hour inside the window.
    daily_hours: tuple[str, str, tuple[int, ...]] | None = None
    timezone: str = "UTC"
    # The hosts beside the target's own that a login may sign in at, by the
    # record: a login's settings can name fewer and never others. None: no
    # record to ask (a context built by hand, the sample project).
    sign_in_permitted: frozenset[str] | None = None
    # The sample project's scan of the installation's own practice target:
    # the installation's own networks are not denied to it (the operator's
    # listed ones still are). The gate lets the sample hold that target only.
    practice: bool = False

    def __post_init__(self) -> None:
        # One spelling per host: lower-case, no trailing dot. ``evaluate`` reads
        # the requested host the same way, so "Example.com." and "example.com"
        # are the same name on both sides of the comparison.
        object.__setattr__(
            self, "allowed_hosts", frozenset(normalize_host(h) for h in self.allowed_hosts)
        )


def scope_ports(base_url: str) -> frozenset[int]:
    """The ports of a target's host a scan may reach: the target's own, plus
    80 and 443 so the transport check can ask the same host over the other
    scheme. Nothing else on the host is reachable — by the built-in client or
    through the scope proxy — and a Nuclei template that names another port is
    not handed over (nuclei_screen.py)."""
    parts = urlsplit(base_url)
    own_port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    return frozenset({own_port, 80, 443})


def normalize_host(host: str) -> str:
    """A hostname as the policy compares it: lower-case, without the root dot."""
    return host.strip().lower().rstrip(".")


def in_networks(
    host: str, networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
) -> bool:
    """Whether ``host`` is a literal address inside one of ``networks``."""
    if not networks:
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(address.version == net.version and address in net for net in networks)


@dataclass(frozen=True)
class EgressDecision:
    allowed: bool
    reasons: list[str] = field(default_factory=list)


@functools.lru_cache(maxsize=8)
def _denied_networks(raw: str) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """The operator's deny list, parsed: the networks it names, without what
    ``auto`` stands for (:func:`denied_networks` adds that). An entry that is
    no network refuses every address: a list that cannot be read must not be
    read as empty."""
    out = []
    for part in raw.split(","):
        part = part.strip()
        if not part or part.lower() in ("auto", "none"):
            continue
        try:
            out.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            return (ipaddress.ip_network("0.0.0.0/0"), ipaddress.ip_network("::/0"))
    return tuple(out)


def _asks_for_own(raw: str) -> bool:
    return any(part.strip().lower() == "auto" for part in raw.split(","))


def denied_networks(
    raw: str | None = None, *, own: bool = True
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """The networks no scan of this installation reaches
    (``RS_SCAN_DENIED_NETWORKS``): the ones the operator listed and, where
    the setting says ``auto``, the installation's own. ``own=False`` leaves
    the installation's own out: the sample project's practice target is a
    service of the installation and is scanned there."""
    if raw is None:
        raw = get_settings().scan_denied_networks
    listed = _denied_networks(raw)
    if own and _asks_for_own(raw):
        from app.scanning import own_networks

        return (*listed, *(n for n in own_networks.own() if n not in listed))
    return listed


def _denied_here(ip: str, *, own: bool = True) -> bool:
    """Whether ``ip`` is on the installation's deny list: above every
    project's own switches."""
    networks = denied_networks(own=own)
    if not networks:
        return False
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        address = mapped
    return any(address.version == net.version and address in net for net in networks)


def ip_category(ip: str) -> str | None:
    """Return the blocking category for an IP, or None if it is a public address."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "unresolvable address"
    # An IPv4 address written as IPv6 (::ffff:a.b.c.d) reaches the same host, so
    # it is judged as that IPv4 address — otherwise the mapped form of the
    # metadata address would pass as merely "link-local" or "private".
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    if str(addr) in METADATA_IPS:
        return "metadata"
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link-local"
    if addr.is_private:  # covers RFC 1918 and unique-local IPv6
        return "private"
    if getattr(addr, "is_site_local", False):
        # fec0::/10 was the IPv6 private range before unique-local addresses
        # replaced it. It is deprecated, not public: hosts that still route it
        # route it inside a site.
        return "private"
    if addr.is_reserved or addr.is_multicast or addr.is_unspecified:
        return "reserved"
    if not addr.is_global:
        # Not routable on the public internet either: shared address space
        # (100.64.0.0/10, carrier-grade NAT) and the like.
        return "private"
    return None


def evaluate(
    ctx: EgressContext,
    host: str,
    resolved_ips: list[str],
    now: datetime,
    port: int | None = None,
) -> EgressDecision:
    """Decide one connection. ``port`` is the TCP port about to be opened; the
    transport and the proxy always pass it."""
    reasons: list[str] = []
    host_l = normalize_host(host)

    by_name = host_l in ctx.allowed_hosts
    if not by_name and not in_networks(host_l, ctx.allowed_networks):
        reasons.append(f"{host} is not in the project scope")
    elif not by_name:
        # In scope as an address of the range: what is dialled must be that
        # address, not something a resolver made of it.
        for ip in resolved_ips:
            if not in_networks(ip, ctx.allowed_networks):
                reasons.append(f"{ip} is outside the network range in scope")
    if ctx.allowed_ports is not None and port is not None and port not in ctx.allowed_ports:
        reasons.append(f"port {port} on {host} is not in the project scope")
    if not (ctx.window_start <= now < ctx.window_end):
        reasons.append("outside the authorization window")
    elif ctx.daily_hours is not None and not authorization.within_hours(
        {"from": ctx.daily_hours[0], "to": ctx.daily_hours[1], "days": list(ctx.daily_hours[2])},
        ctx.timezone,
        now,
    ):
        reasons.append("outside the hours of the day the authorization allows")
    if ctx.out_of_scope:
        for name in (host_l, *resolved_ips):
            entry = authorization.host_denied(list(ctx.out_of_scope), name)
            if entry:
                reasons.append(f"{name} is out of scope by the project's authorization ({entry})")
    if not resolved_ips:
        reasons.append(f"{host} did not resolve to any address")

    for ip in resolved_ips:
        category = ip_category(ip)
        if _denied_here(ip, own=not ctx.practice):
            reasons.append(
                f"{ip} is on this installation's list of addresses no scan may reach "
                "(RS_SCAN_DENIED_NETWORKS): no project can allow it"
            )
        elif category == "metadata" and not ctx.allow_metadata_ip:
            reasons.append(f"cloud metadata address {ip} is blocked (RoE does not authorize it)")
        elif (
            category in ("private", "loopback", "link-local", "reserved")
            and not ctx.allow_private_ips
        ):
            reasons.append(f"{category} address {ip} is blocked (RoE does not authorize it)")
        elif category == "unresolvable address":
            reasons.append(f"{ip} is not a valid address")

    # De-duplicate while preserving order.
    seen: dict[str, None] = {}
    for r in reasons:
        seen.setdefault(r, None)
    return EgressDecision(allowed=not seen, reasons=list(seen))
