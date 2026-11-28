"""HTTP Digest authentication (RFC 7616, and RFC 2617 before it), computed
here with the standard library.

A target that asks for Digest credentials answers 401 with a challenge
(``WWW-Authenticate: Digest realm=…, nonce=…``). The answer to it is a hash
over the user name, the password, the challenge's nonce, a counter, a nonce of
the client's own, the method and the address — never the password itself. A
challenge is good for many requests: each later one is answered in advance
with the counter one higher, until the target says the nonce is stale and
hands out a new one.

What is supported: the algorithms ``MD5``, ``SHA-256`` and ``SHA-512-256``
and their ``-sess`` forms, ``qop=auth`` and a challenge without ``qop`` (RFC
2069), a hashed user name (``userhash=true``) and ``opaque``. What is not:
``qop=auth-int`` alone (a hash over the body; a challenge that offers
``auth`` beside it is answered with ``auth``) and ``Proxy-Authenticate``.

SHA-512-256 is SHA-512/256 of FIPS 180-4, as the RFC's text says. The RFC's
own example for it (section 3.9.2) was computed otherwise and cannot be
reproduced by any implementation that follows the text (its erratum 4897);
the MD5 and SHA-256 examples of section 3.9.1 and the example of RFC 2617 are
held by tests/test_sign_in_digest.py.
"""

from __future__ import annotations

import hashlib
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

# The challenge's name for an algorithm -> hashlib's.
_ALGORITHMS = {"MD5": "md5", "SHA-256": "sha256", "SHA-512-256": "sha512_256"}

# One ``name=value`` of a challenge: a token, or a quoted string with
# backslash escapes.
_PARAM = re.compile(r'([A-Za-z0-9_-]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^\s,]+))')
_SCHEME = re.compile(r"(?:^|,)\s*([A-Za-z][A-Za-z0-9_-]*)(?=\s+[A-Za-z0-9_-]+\s*=|\s*(?:,|$))")
# What of a challenge is repeated in a request header: printable ASCII with no
# quote and no backslash in it, so nothing of it can end the quoted string.
_REPEATABLE = re.compile(r"^[\x20-\x21\x23-\x5b\x5d-\x7e]{0,1024}$")


@dataclass(frozen=True)
class Challenge:
    """One Digest challenge, as far as an answer needs it."""

    realm: str
    nonce: str
    algorithm: str = "MD5"  # as the challenge names it, upper-cased
    qop: str = ""  # "auth", or "" for a challenge that names none
    opaque: str = ""
    userhash: bool = False
    stale: bool = False

    @property
    def hash_name(self) -> str:
        return _ALGORITHMS[self.algorithm.removesuffix("-SESS")]

    @property
    def per_session(self) -> bool:
        return self.algorithm.endswith("-SESS")


def challenges(header: str) -> list[Challenge]:
    """The Digest challenges of a ``WWW-Authenticate`` header value that can
    be answered here, the strongest algorithm first. A header may hold
    several challenges, of several schemes; whatever is not Digest, or is
    Digest of a kind this module does not compute, is left out."""
    found: list[Challenge] = []
    # Repeated headers arrive folded with commas (or, kept apart, with
    # newlines): each scheme name starts a challenge of its own.
    text = (header or "").replace("\n", ", ")
    starts = [(m.start(1), m.group(1)) for m in _SCHEME.finditer(text)]
    for index, (at, scheme) in enumerate(starts):
        end = starts[index + 1][0] if index + 1 < len(starts) else len(text)
        if scheme.lower() != "digest":
            continue
        params = {
            m.group(1).lower(): (
                re.sub(r"\\(.)", r"\1", m.group(2)) if m.group(2) is not None else m.group(3)
            )
            for m in _PARAM.finditer(text[at + len(scheme) : end])
        }
        algorithm = (params.get("algorithm") or "MD5").upper()
        offered = {q.strip().lower() for q in (params.get("qop") or "").split(",") if q.strip()}
        if algorithm.removesuffix("-SESS") not in _ALGORITHMS:
            continue
        if offered and "auth" not in offered:
            continue  # auth-int alone: a hash over the body, not computed here
        realm, nonce = params.get("realm", ""), params.get("nonce", "")
        opaque = params.get("opaque", "")
        if not nonce or not all(_REPEATABLE.match(v) for v in (realm, nonce, opaque)):
            continue
        found.append(
            Challenge(
                realm=realm,
                nonce=nonce,
                algorithm=algorithm,
                qop="auth" if offered else "",
                opaque=opaque,
                userhash=(params.get("userhash") or "").lower() == "true",
                stale=(params.get("stale") or "").lower() == "true",
            )
        )
    order = {"SHA-512-256": 0, "SHA-256": 1, "MD5": 2}
    return sorted(found, key=lambda c: order[c.algorithm.removesuffix("-SESS")])


def _quoted(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def answer(
    challenge: Challenge,
    username: str,
    password: str,
    method: str,
    uri: str,
    *,
    nc: int = 1,
    cnonce: str,
) -> str:
    """The ``Authorization`` header value that answers ``challenge`` for one
    request: ``method`` and ``uri`` (the path with its query, as it is on the
    request line), the ``nc``-th request made with this nonce."""

    def digest(text: str) -> str:
        return hashlib.new(challenge.hash_name, text.encode("utf-8")).hexdigest()

    a1 = digest(f"{username}:{challenge.realm}:{password}")
    if challenge.per_session:
        a1 = digest(f"{a1}:{challenge.nonce}:{cnonce}")
    a2 = digest(f"{method.upper()}:{uri}")
    count = f"{nc:08x}"
    if challenge.qop:
        response = digest(f"{a1}:{challenge.nonce}:{count}:{cnonce}:{challenge.qop}:{a2}")
    else:
        response = digest(f"{a1}:{challenge.nonce}:{a2}")
    named = digest(f"{username}:{challenge.realm}") if challenge.userhash else username
    parts = [
        f"username={_quoted(named)}",
        f"realm={_quoted(challenge.realm)}",
        f"nonce={_quoted(challenge.nonce)}",
        f"uri={_quoted(uri)}",
        f"response={_quoted(response)}",
    ]
    if challenge.algorithm != "MD5" or challenge.qop:
        # (Left out only for the oldest form, MD5 without qop, whose servers
        # may not know the parameter.)
        parts.append(f"algorithm={challenge.algorithm}")
    if challenge.opaque:
        parts.append(f"opaque={_quoted(challenge.opaque)}")
    if challenge.qop:
        parts += [f"qop={challenge.qop}", f"nc={count}", f"cnonce={_quoted(cnonce)}"]
    if challenge.userhash:
        parts.append("userhash=true")
    return "Digest " + ", ".join(parts)


def request_uri(url: str) -> str:
    """What a request line holds of ``url``: its path and its query."""
    parts = urlsplit(url)
    return (parts.path or "/") + (f"?{parts.query}" if parts.query else "")


class DigestAuth:
    """One account's Digest credentials through a run: the challenge it was
    last handed, and how many requests it has answered with it."""

    def __init__(
        self,
        username: str,
        password: str,
        *,
        make_cnonce: Callable[[], str] = lambda: secrets.token_hex(16),
    ) -> None:
        self.username = username
        self.password = password
        self._make_cnonce = make_cnonce
        self._challenge: Challenge | None = None
        self._count = 0
        # Whether the target ever asked for these credentials, and whether an
        # answer made with them was taken (not answered 401 again).
        self.asked = False
        self.accepted = False

    @property
    def ready(self) -> bool:
        """Whether a challenge is held that a request can be answered with."""
        return self._challenge is not None

    def header(self, method: str, url: str) -> str | None:
        """The ``Authorization`` value for a request, or None while the
        target has handed out no challenge yet."""
        if self._challenge is None:
            return None
        self._count += 1
        return answer(
            self._challenge,
            self.username,
            self.password,
            method,
            request_uri(url),
            nc=self._count,
            cnonce=self._make_cnonce(),
        )

    def take(self, www_authenticate: str, *, answered: bool) -> bool:
        """Take the challenge of a 401. ``answered`` says whether the request
        it answers carried a Digest answer already. True when the request is
        worth sending again: it carried none, or the nonce it was made with
        has gone stale or been replaced. False when the target turned an
        answer to this very nonce down — the credentials are not taken — or
        offers nothing this module computes."""
        offered = challenges(www_authenticate)
        if not offered:
            return False
        new = offered[0]
        self.asked = True
        old = self._challenge
        fresh = old is None or new.nonce != old.nonce or new.stale
        if answered and not fresh:
            self.accepted = False
            return False
        self._challenge, self._count = new, 0
        return True

    def taken(self) -> None:
        """A request that carried an answer was not turned away with 401."""
        self.accepted = True
