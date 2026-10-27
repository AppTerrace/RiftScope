"""Base-URL validation for targets. Targets must be concrete http(s) origins."""

from urllib.parse import urlsplit


class InvalidTargetUrl(ValueError):
    pass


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
    if parts.hostname in ("localhost",) or parts.hostname.endswith(".localhost"):
        raise InvalidTargetUrl("localhost is not a valid target")
    # Rebuild without query/fragment; keep an explicit non-default port and path.
    netloc = parts.hostname
    if parts.port:
        netloc = f"{parts.hostname}:{parts.port}"
    path = parts.path.rstrip("/")
    normalized = f"{parts.scheme}://{netloc}{path}"
    return normalized, parts.hostname
