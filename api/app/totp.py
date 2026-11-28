"""Codes from an authenticator app (RFC 6238), as the second factor of a
person's own sign-in to RiftScope.

HMAC-SHA1 over the count of 30-second steps since 1970, cut to six digits:
what every authenticator app makes from the secret it was given. A code is
taken for the step it was made in and the step on either side (a phone's
clock a little off, a code typed as the step turned), and only for a step
later than the last one taken (:func:`match`): the caller keeps that step, so
a code seen over a shoulder cannot be used again.

The scanner signs in to targets with the same arithmetic
(app/scanning/totp.py); this module is the sign-in's own, so the two can
change apart.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote, urlencode

PERIOD = 30
DIGITS = 6
# Steps either side of now a code is taken for.
WINDOW = 1
# What an authenticator app names the entry.
ISSUER = "RiftScope"
# 160 bits, the length RFC 4226 recommends.
SECRET_BYTES = 20


def new_secret() -> str:
    """A new shared secret: base32, upper case, no padding (32 characters)."""
    return base64.b32encode(secrets.token_bytes(SECRET_BYTES)).decode("ascii").rstrip("=")


def _key(secret: str) -> bytes:
    return base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)


def step_at(at: float | None = None) -> int:
    """The 30-second step that ``at`` (now, by default) falls in."""
    return int((time.time() if at is None else at) // PERIOD)


def code_for(secret: str, step: int) -> str:
    """The six-digit code of ``step``."""
    digest = hmac.new(_key(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(number % (10**DIGITS)).zfill(DIGITS)


def clean(code: str) -> str:
    """A code as typed, without the spaces an app shows in the middle."""
    return "".join((code or "").split())


def looks_like_code(code: str) -> bool:
    value = clean(code)
    return len(value) == DIGITS and value.isascii() and value.isdigit()


def match(secret: str, code: str, after_step: int | None, at: float | None = None) -> int | None:
    """The step ``code`` belongs to, among now's and the steps either side,
    if that step is later than ``after_step``; otherwise None.

    Every step of the window is compared, so how long the answer takes does
    not say which one matched."""
    value = clean(code)
    if not looks_like_code(value):
        return None
    now = step_at(at)
    found: int | None = None
    for step in range(now - WINDOW, now + WINDOW + 1):
        same = hmac.compare_digest(code_for(secret, step), value)
        if same and found is None and (after_step is None or step > after_step):
            found = step
    return found


def provisioning_uri(secret: str, account: str, issuer: str = ISSUER) -> str:
    """The ``otpauth://`` address an authenticator app takes (what a QR code
    of the enrolment holds)."""
    label = quote(f"{issuer}:{account}", safe="")
    query = urlencode(
        {
            "secret": secret,
            "issuer": issuer,
            "algorithm": "SHA1",
            "digits": DIGITS,
            "period": PERIOD,
        }
    )
    return f"otpauth://totp/{label}?{query}"


def grouped(secret: str) -> str:
    """The secret in groups of four, for typing it into a phone."""
    return " ".join(secret[i : i + 4] for i in range(0, len(secret), 4))
