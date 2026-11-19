"""Time-based one-time passwords (RFC 6238), for a login that asks for one.

A target whose sign-in has a second factor can be scanned with a session only
if the scanner can produce the code: its owner enrols the scanner like any
authenticator app and gives it the shared secret. This is the arithmetic —
HMAC-SHA1 over the count of 30-second steps since 1970, cut to six or eight
digits — and nothing else.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import struct
import time
from urllib.parse import parse_qs, urlsplit

PERIOD = 30
DIGITS = (6, 8)


def normalize_secret(value: str) -> str:
    """The shared secret as upper-case base32 without spaces or padding.

    Accepts what an enrolment screen shows: the base32 key, grouped or not, or
    the whole ``otpauth://`` address behind the QR code. Raises ``ValueError``
    when it is neither."""
    value = (value or "").strip()
    if value.lower().startswith("otpauth://"):
        try:
            given = parse_qs(urlsplit(value).query).get("secret", [""])[0]
        except ValueError:
            given = ""
        value = given
    cleaned = "".join(value.split()).replace("-", "").rstrip("=").upper()
    if not cleaned:
        raise ValueError("a one-time-code secret is required (the base32 key of the enrolment)")
    try:
        key = _key(cleaned)
    except (binascii.Error, ValueError) as e:
        raise ValueError(
            "the one-time-code secret is not base32 (letters A-Z and digits 2-7)"
        ) from e
    if len(key) < 10:
        raise ValueError("the one-time-code secret is too short to be one")
    return cleaned


def _key(secret: str) -> bytes:
    return base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)


def counter(at: float | None = None) -> int:
    return int((time.time() if at is None else at) // PERIOD)


def code(secret: str, at: float | None = None, digits: int = 6) -> str:
    """The code for the 30-second step that ``at`` (now, by default) falls in."""
    digest = hmac.new(_key(secret), struct.pack(">Q", counter(at)), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(number % (10**digits)).zfill(digits)


def seconds_left(at: float | None = None) -> float:
    """How long the current step still lasts."""
    now = time.time() if at is None else at
    return PERIOD - (now % PERIOD)
