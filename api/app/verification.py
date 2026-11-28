"""Ownership verification.

Three deterministic methods prove a tester is allowed to assess a target:

  - dns_txt:       a TXT record at _riftscope.<hostname> contains the token.
  - well_known:    GET <origin>/.well-known/riftscope-challenge.txt == token.
  - signed_letter: a signed authorization letter is uploaded, then a Lead or
                   Admin reviews and approves it.

The DNS resolver and HTTP fetcher are injected so this is deterministic and
testable without network access. None of this sends traffic to the target's
application surface; it reads a DNS record or a single static challenge file the
owner places, which is itself a proof of control.
"""

from __future__ import annotations

import ipaddress
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import urlsplit

from app.enums import VerificationMethod
from app.scanning.policy import _denied_here as denied_here
from app.scanning.policy import ip_category

TOKEN_PREFIX = "riftscope-site-verification="  # noqa: S105  (public challenge marker, not a secret)
DNS_LABEL = "_riftscope"
WELL_KNOWN_PATH = "/.well-known/riftscope-challenge.txt"


def new_token() -> str:
    return TOKEN_PREFIX + secrets.token_urlsafe(24)


def dns_record_name(hostname: str) -> str:
    return f"{DNS_LABEL}.{hostname}"


def well_known_url(base_url: str) -> str:
    parts = urlsplit(base_url)
    return f"{parts.scheme}://{parts.netloc}{WELL_KNOWN_PATH}"


@dataclass
class CheckResult:
    ok: bool
    detail: str


class DnsResolver(Protocol):
    def txt_records(self, name: str) -> list[str]: ...


@dataclass(frozen=True)
class FetchPolicy:
    """Which normally-refused addresses the target's project authorizes.

    Mirrors the scan engine's egress rule: private, loopback, link-local and
    reserved addresses need the RoE to authorize internal testing, and the
    cloud metadata address needs its own, separate authorization.
    """

    allow_private_ips: bool = False
    allow_metadata_ip: bool = False


class HttpFetcher(Protocol):
    def get_text(self, url: str, policy: FetchPolicy) -> tuple[int, str]: ...


class DnspythonResolver:
    def txt_records(self, name: str) -> list[str]:
        import dns.resolver  # imported lazily so tests need no network stack

        try:
            answers = dns.resolver.resolve(name, "TXT", lifetime=5.0)
        except Exception:
            return []
        out: list[str] = []
        for rdata in answers:
            # TXT values arrive as one or more quoted strings; join and strip quotes.
            out.append(b"".join(rdata.strings).decode("utf-8", "replace"))
        return out


# What a failed fetch reports. Deliberately fixed strings: the text reaches the
# caller, and a raw network error ("connection refused", "certificate for
# 10.0.0.5", a timeout on one port but not another) would turn the check into a
# probe of whatever the API server can reach.
FETCH_FAILED = "the request did not complete"
FETCH_UNRESOLVED = "the host name did not resolve"
FETCH_REFUSED = (
    "the host resolves to a private, loopback, link-local, reserved or cloud-metadata "
    "address, which this project's Rules of Engagement do not authorize"
)
FETCH_TIMEOUT = 5.0
MAX_CHALLENGE_CHARS = 4096

_PRIVATE_CATEGORIES = frozenset({"private", "loopback", "link-local", "reserved"})

Resolver = Callable[[str], list[str]]
# Shaped like :func:`app.scanning.transport.pinned_send`.
PinnedSender = Callable[..., tuple[int, dict[str, str], str]]


def address_allowed(ip: str, policy: FetchPolicy) -> bool:
    try:
        addr = ipaddress.ip_address(ip.split("%", 1)[0])  # drop an IPv6 zone id
    except ValueError:
        return False
    # ::ffff:169.254.169.254 is the metadata service spelled as IPv6; judge the
    # IPv4 address it stands for.
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    if denied_here(str(addr)):
        return False  # the installation's own list, above a project's switches
    category = ip_category(str(addr))
    if category is None and not addr.is_global:
        # Not publicly routable though no named range matched (e.g. the
        # 100.64.0.0/10 shared space some clouds serve metadata from).
        category = "private"
    if category is None:
        return True
    if category == "metadata":
        return policy.allow_metadata_ip
    if category in _PRIVATE_CATEGORIES:
        return policy.allow_private_ips
    return False  # not an address at all


class HttpxFetcher:
    """Fetches the challenge file under the same address rules as a scan.

    A target is only a URL someone typed, so before it is verified it may name
    anything the API server can reach: ``http://169.254.169.254``, an internal
    admin panel, a public name that resolves inward. The host is therefore
    resolved first, every address is checked against the project's policy, and
    the request is sent to exactly those vetted addresses (no second lookup that
    a rebinding name could answer differently). Redirects are not followed and
    the body is capped by the transport.
    """

    def __init__(self, resolver: Resolver | None = None, sender: PinnedSender | None = None):
        # Injectable so the policy can be tested without a network.
        self._resolver = resolver
        self._sender = sender

    def get_text(self, url: str, policy: FetchPolicy) -> tuple[int, str]:
        from app.scanning import transport  # lazy: pulls in the HTTP stack

        resolve = self._resolver or transport._resolve
        send = self._sender or transport.pinned_send
        host = urlsplit(url).hostname or ""
        ips = resolve(host) if host else []
        if not ips:
            return 0, FETCH_UNRESOLVED
        # One refused address refuses the request: a name that answers with both
        # a public and an internal address must not get the benefit of the doubt.
        if not all(address_allowed(ip, policy) for ip in ips):
            return 0, FETCH_REFUSED
        try:
            # No redirects: the challenge must live at the exact path on the origin.
            status, _headers, text = send("GET", url, FETCH_TIMEOUT, None, None, ips=ips)
        except Exception:  # any transport failure reads the same to the caller
            return 0, FETCH_FAILED
        return status, text[:MAX_CHALLENGE_CHARS]


def check_dns_txt(hostname: str, token: str, resolver: DnsResolver) -> CheckResult:
    name = dns_record_name(hostname)
    records = resolver.txt_records(name)
    if any(token in r for r in records):
        return CheckResult(True, f"Found matching TXT record at {name}")
    if records:
        return CheckResult(False, f"{name} has TXT records but none contain the token")
    return CheckResult(False, f"No TXT record found at {name}")


def check_well_known(
    base_url: str, token: str, fetcher: HttpFetcher, policy: FetchPolicy | None = None
) -> CheckResult:
    url = well_known_url(base_url)
    status, body = fetcher.get_text(url, policy or FetchPolicy())
    if status == 0:
        return CheckResult(False, f"Could not fetch {url}: {body}")
    if status != 200:
        return CheckResult(False, f"{url} returned HTTP {status}")
    if token in body.strip():
        return CheckResult(True, f"Challenge file at {url} matches")
    return CheckResult(False, f"{url} did not contain the token")


# Default implementations; tests swap these out.
default_resolver: DnsResolver = DnspythonResolver()
default_fetcher: HttpFetcher = HttpxFetcher()


def proven_again(target: Any) -> CheckResult | None:
    """Ask once more for the proof a target was verified by, where it is one
    that can be asked for again: its DNS record, or its challenge file. None
    for a target verified by a signed letter (a person reviewed it, and it
    covers the project's window), and for one never verified by a check.

    Ownership was proven once, when the target was verified, and scans then
    followed the name wherever it led for as long as the project ran. A name
    changes hands and a record is taken down: whoever approves a scan now
    learns of it (app/scanning/approval.py)."""
    method = getattr(target, "verification_method", None)
    token = getattr(target, "verification_token", "") or ""
    if not token or method not in (VerificationMethod.DNS_TXT, VerificationMethod.WELL_KNOWN):
        return None
    if method == VerificationMethod.DNS_TXT:
        return check_dns_txt(target.hostname, token, default_resolver)
    project = target.project
    return check_well_known(
        target.base_url,
        token,
        default_fetcher,
        FetchPolicy(
            allow_private_ips=bool(getattr(project, "allow_private_ips", False)),
            allow_metadata_ip=bool(getattr(project, "allow_metadata_ip", False)),
        ),
    )
