"""The address a probe carries, and telling one of ours from anything else.

A token is 20 random hex characters and 12 more that sign them with a key
derived from the installation's secret. The listener is reachable by whoever
can reach it; it writes down a request only when the token in it is one this
installation made, so a stranger cannot fill the table by asking for paths.

Where a DNS zone is configured (``RS_OAST_DNS_ZONE``, app/oast/dns.py) the
address is written with a name of its own — ``http://<token>.<zone>/c/<token>``
— which resolves to the listener: whoever fetches it looks the name up first,
and the lookup is heard even when the fetch never leaves the target's network.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import secrets
from urllib.parse import urlsplit

from app.config import get_settings

RANDOM_CHARS = 20
SIGNATURE_CHARS = 12
PATH_PREFIX = "/c/"
# Anywhere in what was asked for: an application that fetches the address may
# add to it (a file name, a query).
_TOKEN_IN = re.compile(rf"/c/([0-9a-f]{{{RANDOM_CHARS + SIGNATURE_CHARS}}})(?![0-9a-f])")
_TOKEN_LABEL = re.compile(rf"^[0-9a-f]{{{RANDOM_CHARS + SIGNATURE_CHARS}}}$")
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
# A domain name of two labels or more, short enough for a token before it.
_ZONE = re.compile(rf"^(?=.{{1,150}}$){_LABEL}(?:\.{_LABEL})+$")


def _key() -> bytes:
    secret = get_settings().secret_key.encode("utf-8")
    return hmac.new(secret, b"riftscope-oast-v1", hashlib.sha256).digest()


def _sign(random_part: str) -> str:
    return hmac.new(_key(), random_part.encode("ascii"), hashlib.sha256).hexdigest()[
        :SIGNATURE_CHARS
    ]


def mint() -> str:
    random_part = secrets.token_hex(RANDOM_CHARS // 2)
    return random_part + _sign(random_part)


def is_ours(token: str) -> bool:
    if len(token) != RANDOM_CHARS + SIGNATURE_CHARS:
        return False
    random_part, signature = token[:RANDOM_CHARS], token[RANDOM_CHARS:]
    return hmac.compare_digest(_sign(random_part), signature)


def token_in(path: str) -> str | None:
    """The token in a request's path, when there is one and it is ours."""
    found = _TOKEN_IN.search(path)
    if found is None or not is_ours(found.group(1)):
        return None
    return found.group(1)


def token_in_name(name: str, zone: str) -> str | None:
    """The token in a name that was looked up, when the name is under
    ``zone``, one of its labels is a token and the token is ours. Any label:
    a resolver may be asked for ``www.<token>.<zone>``. Names are compared
    without regard to case — some resolvers mix it on purpose."""
    name, zone = name.lower().rstrip("."), zone.lower().rstrip(".")
    if not zone or not name.endswith("." + zone):
        return None
    for label in name[: -len(zone) - 1].split(".")[-4:]:
        if _TOKEN_LABEL.match(label) and is_ours(label):
            return label
    return None


def public_url() -> str:
    """The listener's address as targets are to use it ("" = none is
    configured, or what is configured is not an http(s) address)."""
    url = get_settings().oast_public_url.strip().rstrip("/")
    if not url:
        return ""
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return ""
    return url


def dns_answer() -> str:
    """The IPv4 address names under the zone resolve to ("" = none, or what
    is configured is not one)."""
    raw = get_settings().oast_dns_answer.strip()
    try:
        return str(ipaddress.IPv4Address(raw)) if raw else ""
    except ValueError:
        return ""


def dns_zone() -> str:
    """The zone callback names are made under ("" = callbacks by DNS are not
    configured: no zone, a zone that is not a domain name, or no address for
    its names to resolve to)."""
    zone = get_settings().oast_dns_zone.strip().strip(".").lower()
    if not zone or not _ZONE.match(zone) or not dns_answer():
        return ""
    return zone


def url_for(token: str, base: str | None = None, zone: str = "") -> str:
    """The address to hand a target for ``token``: at the listener's own
    address, or — with a ``zone`` — at the token's own name under it, on the
    scheme and port of the listener's address."""
    base = base if base is not None else public_url()
    if zone:
        try:
            parts = urlsplit(base)
            port = f":{parts.port}" if parts.port else ""
            if parts.scheme in ("http", "https"):
                return f"{parts.scheme}://{token}.{zone}{port}{PATH_PREFIX}{token}"
        except ValueError:
            pass
    return f"{base}{PATH_PREFIX}{token}"
