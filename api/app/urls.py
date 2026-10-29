"""Base-URL validation for targets. Targets must be concrete http(s) origins."""

import contextlib
import ipaddress
import re
from urllib.parse import urlsplit


class InvalidTargetUrl(ValueError):
    pass


# Letters, digits, hyphens and dots (underscores too: some real hosts carry them).
_HOSTNAME = re.compile(r"[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*\.?")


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
    # IPv6 literals need their brackets back once they're in a URL.
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    netloc = f"{host}:{port}" if port else host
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
