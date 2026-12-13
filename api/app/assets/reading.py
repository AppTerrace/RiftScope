"""How the stored shapes are read: one small function a shape.

Each takes what a column holds — or does not: a scan made before the column
existed holds None, and a document somebody else's code wrote may hold
anything — and gives back plain values, or nothing. None of them asks the
database, and none raises on a shape it does not know.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from app.scanning import netscan
from app.scanning.crawl import path_template

# One line of a host's inventory, as ``netscan._line`` writes it:
# ``22/tcp  SSH — said: SSH-2.0-OpenSSH_8.9`` or
# ``8080/tcp  HTTP (by its port number)`` or
# ``6379/tcp  Redis (answered a greeting) — said: +PONG``. What the service
# said is the target's own text and is not read.
_PORT_LINE = re.compile(
    r"^(?P<port>\d{1,5})/tcp  (?P<service>.+?)"
    r"(?P<assumed> \(by its port number\))?(?: \(answered a greeting\))?(?: — said: .*)?$"
)
# A placeholder of a catalog function's path: ``/orders/{orderId}``.
_PLACEHOLDER = re.compile(r"\{[^{}/]+\}")
_DEFAULT_PORT = {"http": 80, "https": 443, "ws": 80, "wss": 443}


@dataclass(frozen=True)
class PortLine:
    port: int
    service: str
    # Named by its own first words (True) or by the port it is on.
    known: bool


def open_ports(evidence: str | None) -> list[PortLine]:
    """The ports a host's inventory finding lists."""
    found: list[PortLine] = []
    for line in (evidence or "").splitlines():
        m = _PORT_LINE.match(line.strip())
        if m is None:
            continue
        port = int(m.group("port"))
        if 1 <= port <= 65535:
            found.append(
                PortLine(port, m.group("service").strip()[:80], m.group("assumed") is None)
            )
    return found


def host_key(host: str) -> str:
    return f"host:{host.lower()}"


def port_key(host: str, port: int) -> str:
    """``port:10.0.0.5:22/tcp`` — written as a network finding's endpoint is."""
    return f"port:{netscan.endpoint(host.lower(), port)}"


def function_key(method: str, path: str) -> str:
    return f"function:{method.upper()} {path}"


def folded(path: str) -> str:
    """A path as places are kept by: ``/orders/17`` and ``/orders/{orderId}``
    are both ``/orders/{n}``."""
    return path_template(_PLACEHOLDER.sub("{n}", path or "/")) or "/"


def origin(url: str) -> tuple[str, str, int] | None:
    """``(scheme, host, port)`` of an address, the port a scheme implies
    filled in; None for what is not an address with a host."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    if not host or not parts.scheme:
        return None
    return parts.scheme.lower(), host, port or _DEFAULT_PORT.get(parts.scheme.lower(), 0)


def same_origin(url: str, base_url: str) -> bool:
    a, b = origin(url), origin(base_url)
    return a is not None and a == b


def base_path(base_url: str) -> str:
    """The path a target's address carries, without a slash at its end:
    ``""`` for ``https://shop.example``, ``/v2`` for ``…/v2/``."""
    try:
        return urlsplit(base_url).path.rstrip("/")
    except ValueError:
        return ""


def network_of(base_url: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """A network range target's range; None where the address is not one."""
    try:
        return ipaddress.ip_network(base_url.strip(), strict=False)
    except ValueError:
        return None


def in_network(host: str, network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    try:
        return ipaddress.ip_address(host) in network
    except ValueError:
        return False


def tcp_address(url: str) -> tuple[str, int] | None:
    """The host and port of a connection attempt as the request log writes
    it (``tcp://10.0.0.5:22``, ``tcp://[::1]:22``)."""
    m = re.fullmatch(r"tcp://\[?([^\]]+?)\]?:(\d{1,5})", url or "")
    return (m.group(1).lower(), int(m.group(2))) if m else None


def pages(site_map: Any) -> Iterator[dict[str, Any]]:
    """The pages of a stored site map: ``{"url", "path", "status"}``."""
    listed = site_map.get("pages") if isinstance(site_map, dict) else None
    for page in listed if isinstance(listed, list) else []:
        if not isinstance(page, dict):
            continue
        url, path = page.get("url"), page.get("path")
        if isinstance(url, str) and isinstance(path, str) and url and path:
            status = page.get("status")
            yield {"url": url, "path": path, "status": status if isinstance(status, int) else None}


def calls(seen_api: Any) -> Iterator[tuple[str, str]]:
    """The calls of a stored recording: ``(method, address)``."""
    log = seen_api.get("log") if isinstance(seen_api, dict) else None
    entries = log.get("entries") if isinstance(log, dict) else None
    for entry in entries if isinstance(entries, list) else []:
        request = entry.get("request") if isinstance(entry, dict) else None
        if not isinstance(request, dict):
            continue
        method, url = request.get("method"), request.get("url")
        if isinstance(method, str) and isinstance(url, str) and method and url:
            yield method.upper(), url


def place_shapes(places: Any) -> list[dict[str, Any]]:
    """The places of a stored document, in the order they are stored in —
    which is the order of the ledger's marks, so none is left out here."""
    listed = places.get("places") if isinstance(places, dict) else None
    return list(listed) if isinstance(listed, list) else []


def text(value: Any, most: int = 400) -> str:
    return value[:most] if isinstance(value, str) else ""
