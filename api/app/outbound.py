"""Guarded outbound HTTP for integrations (webhooks, issue trackers).

These requests go to a URL an administrator typed in, not to a scan target, so
the scan egress policy (scope, authorization window) does not apply — but the
server-side-request-forgery risk does: without a guard, a webhook URL could
point the API at its own cloud metadata service or at an internal admin panel.

Every request is therefore vetted first:
  - ``https`` only, unless ``RS_NOTIFY_ALLOW_HTTP=true``;
  - no credentials in the URL;
  - the host is resolved, and *every* address it resolves to must be public —
    private, loopback, link-local, reserved and cloud-metadata addresses are
    refused (``scanning.policy.ip_category``) unless
    ``RS_NOTIFY_ALLOW_PRIVATE=true``;
  - the connection then goes to exactly the vetted address
    (``scanning.transport.pinned_send``), so a second DNS answer cannot swap in
    an internal one;
  - redirects are never followed (a 3xx is returned to the caller as it is).

Behind an outbound HTTP proxy the proxy resolves the name itself, so the pin
cannot bind there; see the note in ``scanning/transport.py``.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from urllib.parse import urlsplit

from app.config import get_settings
from app.scanning import transport
from app.scanning.policy import ip_category

USER_AGENT = "RiftScope/0.1 (+notifications)"

# (method, url, headers, body, timeout) -> (status, response headers, body text).
# The shape tests inject a fake with; production uses :func:`send`.
HttpSender = Callable[
    [str, str, dict[str, str], bytes | None, float], tuple[int, dict[str, str], str]
]


class OutboundBlocked(Exception):
    """The URL failed the SSRF guard; nothing was sent."""


def address_category(ip: str) -> str | None:
    """Why this address is not an acceptable destination, or None if it is public."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "unresolvable address"
    # An IPv4-mapped IPv6 address reaches the IPv4 host; judge it as that.
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    category = ip_category(str(addr))
    if category is None and not addr.is_global:
        # Shared address space (100.64.0.0/10) and the like: not private by the
        # letter, but not the public internet either.
        category = "non-public"
    return category


def vet_url(
    url: str,
    *,
    resolver: Callable[[str], list[str]] | None = None,
    allow_http: bool | None = None,
    allow_private: bool | None = None,
) -> list[str]:
    """Check ``url`` against the guard; return the addresses to connect to.

    Raises :class:`OutboundBlocked` with a reason an admin can act on."""
    settings = get_settings()
    allow_http = settings.notify_allow_http if allow_http is None else allow_http
    allow_private = settings.notify_allow_private if allow_private is None else allow_private
    try:
        parts = urlsplit(url)
        port = parts.port  # raises ValueError for a non-numeric or out-of-range port
    except ValueError as e:
        raise OutboundBlocked(f"not a valid URL ({e})") from e
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise OutboundBlocked("the URL must start with https://")
    if scheme == "http" and not allow_http:
        raise OutboundBlocked("plain http is not allowed (set RS_NOTIFY_ALLOW_HTTP=true to permit)")
    if parts.username is not None or parts.password is not None:
        raise OutboundBlocked("the URL must not contain a username or password")
    host = parts.hostname or ""
    if not host:
        raise OutboundBlocked("the URL has no host")
    if port == 0:
        raise OutboundBlocked("port 0 is not valid")

    ips = (resolver or transport._resolve)(host)
    if not ips:
        raise OutboundBlocked(f"{host} did not resolve to any address")
    if not allow_private:
        for ip in ips:
            category = address_category(ip)
            if category is not None:
                raise OutboundBlocked(
                    f"{host} resolves to a {category} address ({ip}), which is refused "
                    "(set RS_NOTIFY_ALLOW_PRIVATE=true to permit internal destinations)"
                )
    return ips


def send(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout: float,
    *,
    resolver: Callable[[str], list[str]] | None = None,
) -> tuple[int, dict[str, str], str]:
    """Vet ``url`` and send one request to the vetted address. No redirects.

    Raises :class:`OutboundBlocked` (guard) or an ``httpx`` error (network)."""
    ips = vet_url(url, resolver=resolver)
    return transport.pinned_send(
        method, url, timeout, headers, body, ips=ips, user_agent=USER_AGENT
    )
