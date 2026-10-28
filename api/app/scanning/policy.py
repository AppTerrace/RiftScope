"""Egress policy — the scope boundary the engine cannot cross.

Every outbound request the engine makes is evaluated here first. The policy is
pure and deterministic so it can be exhaustively tested; the transport layer and
the forward proxy both consult it before a byte leaves the host.

Deny-by-default:
  - the host must be in the engagement's scope allowlist;
  - the current time must be inside the authorization window;
  - any resolved IP in a private / loopback / link-local / reserved range is
    refused unless the engagement records that the RoE authorizes it;
  - the cloud metadata address 169.254.169.254 is refused unless the RoE
    separately authorizes it.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime

METADATA_IPS = frozenset({"169.254.169.254", "fd00:ec2::254"})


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


@dataclass(frozen=True)
class EgressDecision:
    allowed: bool
    reasons: list[str] = field(default_factory=list)


def _ip_category(ip: str) -> str | None:
    """Return the blocking category for an IP, or None if it is a public address."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "unresolvable address"
    if ip in METADATA_IPS or (addr.version == 4 and str(addr) == "169.254.169.254"):
        return "metadata"
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link-local"
    if addr.is_private:  # covers RFC 1918 and unique-local IPv6
        return "private"
    if addr.is_reserved or addr.is_multicast or addr.is_unspecified:
        return "reserved"
    return None


def evaluate(
    ctx: EgressContext, host: str, resolved_ips: list[str], now: datetime
) -> EgressDecision:
    reasons: list[str] = []
    host_l = host.lower().rstrip(".")

    if host_l not in ctx.allowed_hosts:
        reasons.append(f"{host} is not in the engagement scope")
    if not (ctx.window_start <= now < ctx.window_end):
        reasons.append("outside the authorization window")
    if not resolved_ips:
        reasons.append(f"{host} did not resolve to any address")

    for ip in resolved_ips:
        category = _ip_category(ip)
        if category == "metadata" and not ctx.allow_metadata_ip:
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
