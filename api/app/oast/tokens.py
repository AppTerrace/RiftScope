"""The address a probe carries, and telling one of ours from anything else.

A token is 20 random hex characters and 12 more that sign them with a key
derived from the installation's secret. The listener is reachable by whoever
can reach it; it writes down a request only when the token in it is one this
installation made, so a stranger cannot fill the table by asking for paths.
"""

from __future__ import annotations

import hashlib
import hmac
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


def url_for(token: str, base: str | None = None) -> str:
    return f"{base if base is not None else public_url()}{PATH_PREFIX}{token}"
