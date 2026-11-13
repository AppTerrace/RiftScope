"""Base-URL validation for targets. Targets must be concrete http(s) origins."""

import contextlib
import ipaddress
import re
from urllib.parse import urlsplit


class InvalidTargetUrl(ValueError):
    pass


# Letters, digits, hyphens and dots (underscores too: some real hosts carry them).
_HOSTNAME = re.compile(r"[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*\.?")


_DEFAULT_PORTS = {"http": 80, "https": 443}


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def normalize_base_url(raw: str) -> tuple[str, str]:
    """Return (normalized_base_url, hostname) or raise InvalidTargetUrl."""
    raw = raw.strip()
    if not raw:
        raise InvalidTargetUrl("Enter a base URL")
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https"):
        raise InvalidTargetUrl("Base URL must start with http:// or https://")
    if not parts.hostname:
        raise InvalidTargetUrl("Base URL must include a hostname")
    if not _is_ip(parts.hostname) and not _HOSTNAME.fullmatch(parts.hostname):
        raise InvalidTargetUrl(f"{parts.hostname} is not a valid hostname or IP address")
    if parts.hostname in ("localhost",) or parts.hostname.endswith(".localhost"):
        raise InvalidTargetUrl("localhost is not a valid target")
    try:
        port = parts.port
    except ValueError as e:
        raise InvalidTargetUrl("Port must be a number from 1 to 65535") from e
    # Rebuild without query/fragment; keep an explicit non-default port and path.
    # A port that is the scheme's own says nothing: with it kept, the same
    # origin written both ways would be two targets, each with its own findings.
    # IPv6 literals need their brackets back once they're in a URL.
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    netloc = f"{host}:{port}" if port and port != _DEFAULT_PORTS[parts.scheme] else host
    path = parts.path.rstrip("/")
    normalized = f"{parts.scheme}://{netloc}{path}"
    return normalized, parts.hostname


def parse_target_entry(raw: str, default_scheme: str = "https") -> tuple[str, str]:
    """A pasted target: a full URL, or a bare IP / hostname / host:port, which gets
    ``default_scheme``. Returns (normalized_base_url, hostname)."""
    raw = raw.strip()
    if "://" not in raw:
        # A bare IPv6 address is all colons; bracket it so none reads as a port.
        with contextlib.suppress(ValueError):
            raw = f"[{ipaddress.IPv6Address(raw)}]"
        raw = f"{default_scheme}://{raw}"
    return normalize_base_url(raw)


def same_target_url(stored: str) -> str:
    """A stored base URL in the form :func:`normalize_base_url` gives one now,
    for telling whether a new target is one that already exists. A target
    saved before the default port was dropped may still carry it; anything
    that does not parse (a mobile app's ``android://`` address) is itself."""
    try:
        return normalize_base_url(stored)[0]
    except InvalidTargetUrl:
        return stored


_PERCENT_ESCAPE = re.compile(r"%[0-9A-Fa-f]{2}")


def endpoint_identity(endpoint: str, *, keep_query: bool = True) -> str:
    """The form of a finding's endpoint that says *which place* it is — the one
    function that decides whether two endpoints are the same place.

    A page is the same page whichever way a link to it was written: with a
    session id in the path (``/shop;jsessionid=…``, new on every visit), with
    or without the closing slash, with ``%2F`` or ``%2f``. Told apart, each
    spelling is a finding of its own, filed again on every scan. The endpoint
    a finding shows stays as it was observed; this is only what it is compared
    by. An endpoint that is not a path or a URL (``(non-existent path)``, a
    file inside an app) is compared as it is.

    ``keep_query`` False gives the path alone (a page a scan visited)."""
    if not endpoint:
        return "/"
    try:
        parts = urlsplit(endpoint)
    except ValueError:
        return endpoint
    if not endpoint.startswith("/") and not (parts.scheme and parts.netloc):
        return endpoint
    # ;params belong to one path segment each (RFC 3986 §3.3).
    path = "/".join(segment.split(";", 1)[0] for segment in parts.path.split("/"))
    path = _PERCENT_ESCAPE.sub(lambda m: m.group(0).lower(), path)
    path = path.rstrip("/") or "/"
    return f"{path}?{parts.query}" if keep_query and parts.query else path
