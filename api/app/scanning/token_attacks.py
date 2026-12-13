"""A token the server did not sign, sent to see whether it is taken.

``api_attacks._forged_token`` sends the scan's own token with a random
signature and with none. A backend can check a signature and still be made
to check it against a key its caller chose. This is the rest of what a
tester tries on a JSON Web Token — part of the class *API access control*,
both keys, in a scan scoped to approved functions whose session is a bearer
token of that kind:

  - **algorithm confusion**: a token signed with a key pair (RS256, ES256),
    where the target publishes the public half (a JWKS at one of the usual
    places on its own host), is re-signed HS256 with that public key as the
    shared secret — in the spellings a library is handed it in;
  - **kid**: a token whose ``kid`` names a file with known content
    (``/dev/null``: nothing), signed with an empty secret. Nothing else is
    written into ``kid``: no query, no command;
  - **an embedded key**: a token that carries its own public key (``jwk``)
    and is signed with the private half the run made for it;
  - **a key address**: a token whose ``jku`` and ``x5u`` name an address of
    the callback listener. The listener serves no key — it answers two bytes
    to everyone — so this shows only that the server fetches what a token
    names, and is filed as a lead;
  - **expired**: the scan's token with ``exp`` in the past, where the run
    knows a key to sign it with;
  - **another account**: the claims that name the account, written as a
    further account's token has them, signed with a key the run knows.

Every forgery is sent to one function the scan's own session is served and a
caller without a token is refused. It holds when the function answers it as
it answers the real token — and does not answer the same token with random
bytes for a signature. A status code is never the proof: the answers are
compared (``api_attacks._same_answer``). The last test is judged by the
other account's own answer: the forged token is served what that account is
served, and the scan's own token is not.

Where that control is answered too, the forgery shows no key: the changed
header alone switched the signature check off, which is filed as that,
once. And where a token signed with an empty secret is answered whatever
its ``kid`` names, the key is empty, not read from a path: filed as that
where the API's own tokens are signed another way (where they are signed
with nothing, the session check says so).

Nothing is written by any of this: every request is a GET. A token that is
taken says what the scan's own says — but for the last test, which says what
another of the target's own accounts says, and reads one answer of it. What
that answer held is compared and not kept.

A finding names the function and the header fields of the token. It holds no
token, no key and no claim's value.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from app.enums import Confidence, DestructiveClass, Severity
from app.scanning import api_attacks, attacks, exchanges, session_checks
from app.scanning.access_matrix import Account
from app.scanning.api_attacks import ApiFunction
from app.scanning.normalize import RawFinding
from app.scanning.transport import (
    MAX_BODY_BYTES,
    EgressDenied,
    NonDestructiveViolation,
    RequestFailed,
    ScopedHttpClient,
    ScopedResponse,
)

_ACCESS = DestructiveClass.API_ACCESS_CONTROL
_READS = "GET"

# ── Bounds ───────────────────────────────────────────────────────────────────

# Functions looked at for one that needs the token, where the class has not
# found it already: with the session, and without.
MAX_GUARDED_LOOKED = 3
# Where a target's public keys are asked for, and how much of an answer is read.
KEY_PLACES = ("/.well-known/jwks.json", "/jwks.json", "/.well-known/openid-configuration")
MAX_KEY_DOCUMENTS = 4
KEY_DOCUMENT_BYTES = 64 * 1024
# Spellings of a public key that are tried as the shared secret.
MAX_KEY_SPELLINGS = 4
# Paths written into ``kid`` that name a file holding nothing.
KID_PATHS = ("../../../../../../../../dev/null", "/dev/null")
# Functions the changed token is compared at, and what one of them takes:
# the other account's answer, the scan's own, the forged token's — and the
# lists that say whose an object is.
MAX_CLAIM_READS = 3
CLAIM_REQUESTS = 5

REQUEST_BOUND = (
    MAX_GUARDED_LOOKED * 2  # the function that needs the token
    + 1  # the token with a random signature
    + MAX_KEY_DOCUMENTS
    + MAX_KEY_SPELLINGS
    + 1  # algorithm confusion, and its control
    + len(KID_PATHS)
    + 2  # kid, and its two controls
    + 2  # the embedded key, and its control
    + 2  # jku and x5u
    + 1  # expired
    + MAX_CLAIM_READS * CLAIM_REQUESTS
)

# Whose the callback addresses of this test are (app/oast/session.py).
OOB_OWNER = "token attacks"

# Claims that say which account a token is for, or what it may do.
ACCOUNT_CLAIMS = ("sub", "user", "id", "role", "user_id", "uid", "username", "email")

_CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
_HIGH = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
_MEDIUM = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"

_HASHES: dict[str, Any] = {"256": hashes.SHA256, "384": hashes.SHA384, "512": hashes.SHA512}
_DIGESTS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
_CURVES: dict[str, Any] = {"P-256": ec.SECP256R1, "P-384": ec.SECP384R1, "P-521": ec.SECP521R1}


# ── Making a token ───────────────────────────────────────────────────────────


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _part(value: Mapping[str, Any]) -> str:
    return _b64(json.dumps(value, separators=(",", ":")).encode())


def _hs(header: Mapping[str, Any], claims: Mapping[str, Any], secret: bytes) -> str:
    """A token signed with a shared secret, by the algorithm its header names."""
    digest = _DIGESTS.get(str(header.get("alg")), hashlib.sha256)
    signing_input = f"{_part(header)}.{_part(claims)}"
    return f"{signing_input}.{_b64(hmac.new(secret, signing_input.encode(), digest).digest())}"


def _rs(header: Mapping[str, Any], claims: Mapping[str, Any], key: rsa.RSAPrivateKey) -> str:
    signing_input = f"{_part(header)}.{_part(claims)}"
    signature = key.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{signing_input}.{_b64(signature)}"


def _with_secret(secret: bytes) -> Callable[[Mapping[str, Any], Mapping[str, Any]], str]:
    return lambda header, claims: _hs(header, claims, secret)


def _unvouched(header: Mapping[str, Any], claims: Mapping[str, Any], size: int = 32) -> str:
    """The same token with random bytes where its signature goes: what every
    forgery here is compared with."""
    return f"{_part(header)}.{_part(claims)}.{_b64(secrets.token_bytes(max(size, 16)))}"


@dataclass(frozen=True)
class Signer:
    """A way this run learned to sign a token the target takes."""

    how: str  # in a sentence: "re-signed HS256 with the target's public key"
    header: Mapping[str, Any]
    sign: Callable[[Mapping[str, Any], Mapping[str, Any]], str]

    def token(self, claims: Mapping[str, Any]) -> str:
        return self.sign(self.header, claims)


# ── The target's public keys ─────────────────────────────────────────────────


def _number(value: Any) -> int | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return int.from_bytes(_unb64(value), "big")
    except (ValueError, binascii.Error):
        return None


def public_key(jwk: Any) -> Any:
    """The public key a JWK states (RSA, or an elliptic curve of the three
    usual ones), or None."""
    if not isinstance(jwk, dict):
        return None
    try:
        if jwk.get("kty") == "RSA":
            n, e = _number(jwk.get("n")), _number(jwk.get("e"))
            if n is None or e is None:
                return None
            return rsa.RSAPublicNumbers(e, n).public_key()
        if jwk.get("kty") == "EC" and jwk.get("crv") in _CURVES:
            x, y = _number(jwk.get("x")), _number(jwk.get("y"))
            if x is None or y is None:
                return None
            return ec.EllipticCurvePublicNumbers(x, y, _CURVES[jwk["crv"]]()).public_key()
    except (ValueError, TypeError):
        return None
    return None


def verifies(key: Any, token: str, algorithm: str) -> bool:
    """Whether ``token`` is signed with the private half of ``key``. Worked
    out here; nothing is sent."""
    signing_input, _, signature = token.rpartition(".")
    digest = _HASHES.get(algorithm[2:])
    try:
        given = _unb64(signature)
    except (ValueError, binascii.Error):
        return False
    if digest is None:
        return False
    try:
        if algorithm.startswith("RS") and isinstance(key, rsa.RSAPublicKey):
            key.verify(given, signing_input.encode(), padding.PKCS1v15(), digest())
        elif algorithm.startswith("PS") and isinstance(key, rsa.RSAPublicKey):
            pss = padding.PSS(padding.MGF1(digest()), digest().digest_size)
            key.verify(given, signing_input.encode(), pss, digest())
        elif algorithm.startswith("ES") and isinstance(key, ec.EllipticCurvePublicKey):
            half = len(given) // 2
            r, s = int.from_bytes(given[:half], "big"), int.from_bytes(given[half:], "big")
            key.verify(encode_dss_signature(r, s), signing_input.encode(), ec.ECDSA(digest()))
        else:
            return False
    except (InvalidSignature, ValueError):
        return False
    return True


def spellings(key: Any) -> list[tuple[str, bytes]]:
    """A public key as the bytes a library is handed it in: the file a server
    keeps (PEM), that text without its last line break, the older PEM of an
    RSA key, and the key's bytes themselves (DER)."""
    info = serialization.PublicFormat.SubjectPublicKeyInfo
    pem = key.public_bytes(serialization.Encoding.PEM, info)
    out = [("its PEM file", pem), ("its PEM text without the last line break", pem.rstrip(b"\n"))]
    if isinstance(key, rsa.RSAPublicKey):
        out.append(
            (
                "its PEM file in the older RSA form",
                key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.PKCS1),
            )
        )
    out.append(("its DER bytes", key.public_bytes(serialization.Encoding.DER, info)))
    return out[:MAX_KEY_SPELLINGS]


def _ask(
    client: ScopedHttpClient,
    url: str,
    account: Account | None = None,
    *,
    token: str = "",
    max_body: int = 0,
) -> ScopedResponse | None:
    """One GET: as the scan's own account, as ``account``, or — with
    ``token`` — as nobody but for that token. None when it was refused or
    went unanswered; a halt and a spent budget are not caught."""
    read = max_body or MAX_BODY_BYTES
    try:
        if token:
            headers = {"Authorization": f"Bearer {token}"}
            return client.request(_READS, url, headers, max_body=read, anonymous=True)
        if account is None:
            return client.request(_READS, url, max_body=read, anonymous=True)
        if account.own:
            return client.request(_READS, url, max_body=read)
        return client.request(_READS, url, max_body=read, session=account.session)
    except (EgressDenied, RequestFailed, NonDestructiveViolation):
        return None


def published_keys(client: ScopedHttpClient, base_url: str, header: Mapping[str, Any]) -> list[Any]:
    """The JWKs the target publishes on its own host: at the usual places,
    where its OpenID configuration says, and where the token's own ``jku``
    says — each asked by GET with no session, a bounded number of them."""
    origin = urlsplit(base_url)
    places = [urljoin(base_url, path) for path in KEY_PLACES]
    named = header.get("jku")
    if isinstance(named, str) and named:
        places.insert(0, named)
    keys: list[Any] = []
    asked = 0
    seen: set[str] = set()
    while places and asked < MAX_KEY_DOCUMENTS:
        url = places.pop(0)
        parts = urlsplit(url)
        if (parts.scheme, parts.netloc) != (origin.scheme, origin.netloc) or url in seen:
            continue  # only the target's own host is asked
        seen.add(url)
        asked += 1
        doc = api_attacks._json(_ask(client, url, max_body=KEY_DOCUMENT_BYTES))
        if not isinstance(doc, dict):
            continue
        listed = doc.get("keys")
        if isinstance(listed, list):
            keys.extend(k for k in listed[:8] if isinstance(k, dict))
            if keys:
                break
        elif isinstance(doc.get("jwks_uri"), str):
            places.insert(0, urljoin(url, doc["jwks_uri"]))
    return keys


# ── What is said ─────────────────────────────────────────────────────────────


def _say(client: ScopedHttpClient, text: str) -> None:
    attacks.state_of(client).note(_ACCESS, text)


def _finding(
    fn: ApiFunction,
    title: str,
    description: str,
    param: str,
    seen: str,
    mine: ScopedResponse,
    got: ScopedResponse,
    *,
    severity: Severity = Severity.CRITICAL,
    confidence: Confidence = Confidence.HIGH,
    cvss: str = _CRITICAL,
    cwe: str = "CWE-347",
    remediation: str = "",
) -> RawFinding:
    return RawFinding(
        title=title,
        description=description,
        severity=severity,
        confidence=confidence,
        cwe=cwe,
        owasp_category="A07:2021" if cwe == "CWE-613" else "A02:2021",
        cvss_vector=cvss,
        endpoint=fn.path,
        param=param,
        evidence=(
            f"GET {fn.path} with the scan's token -> HTTP {mine.status}; with no token -> "
            f"refused; with the same token and random bytes for a signature -> refused\n{seen}"
        ),
        remediation=remediation,
        test_class=_ACCESS.value,
        proof=exchanges.proof(got, "the forged token, answered")
        + exchanges.compared(mine, "the same function with the scan's own token"),
        check="api_access_control.token_expired_accepted"
        if cwe == "CWE-613"
        else "api_access_control.token_forged",
    )


_PIN = (
    "Verify every token with the one algorithm and the one key the server issues with, "
    "both taken from the server's own configuration. Nothing a token says of itself — its "
    "alg, kid, jwk, jku or x5u — may choose how it is verified."
)


@dataclass
class _At:
    """Where the forgeries are sent, and what the real token is served there."""

    client: ScopedHttpClient
    fn: ApiFunction
    url: str
    mine: ScopedResponse
    # Whether a changed header was seen to switch the signature check off:
    # filed once, and the attacks that header would make "hold" are not sent.
    unchecked: bool = False

    def served(self, token: str) -> ScopedResponse | None:
        """The answer to ``token`` where it is the answer the real one gets."""
        attacks.state_of(self.client).ran(_ACCESS, "forged_token")
        resp = _ask(self.client, self.url, token=token)
        if resp is None or not api_attacks._same_answer(resp, self.mine):
            return None
        return resp


def _any_signature(
    at: _At, forged_header: Mapping[str, Any], got: ScopedResponse, what: str, field: str
) -> tuple[RawFinding | None, Signer | None]:
    """The token with its header changed (``what``) was answered with random
    bytes for a signature — where the same claims under the scan's own header
    with random bytes were refused. The header decides whether a signature is
    checked at all. Filed once a run."""
    if at.unchecked:
        return None, None
    at.unchecked = True
    size = 256 if str(forged_header.get("alg") or "")[:2] in ("RS", "PS") else 32
    signer = Signer(
        f"with its header changed ({what}) and random bytes for a signature",
        dict(forged_header),
        lambda h, c: _unvouched(h, c, size),
    )
    return (
        _finding(
            at.fn,
            "API accepts a token with any signature once its header is changed",
            (
                f"{at.fn.path} refuses the scan's own token with random bytes for a signature. "
                f"It answered the same token with its header changed — {what} — and random "
                "bytes for a signature exactly as it answers the token the API issued. What a "
                "token's header says decides whether its signature is checked at all: anyone "
                "can call the API as any account and with any role by writing such a header. "
                "The forged token said what the scan's own says."
            ),
            f"{field} (any signature)",
            (
                f"the token's header changed ({what}), random bytes for a signature -> HTTP "
                f"{got.status} and the same answer"
            ),
            at.mine,
            got,
            remediation=_PIN,
        ),
        signer,
    )


def _empty_secret(
    at: _At, algorithm: str, claims: Mapping[str, Any], got: ScopedResponse
) -> tuple[RawFinding, Signer]:
    """A token re-signed HS256 with an empty secret was answered whatever its
    kid named, and the API's own tokens are not signed that way: the server
    also takes HMAC signatures, made with a secret that is empty."""
    header = {"alg": "HS256", "typ": "JWT"}
    return (
        _finding(
            at.fn,
            "API accepts a token signed with an empty secret",
            (
                f"The API signs its own tokens with {algorithm}. {at.fn.path} answered the "
                "scan's token with its header changed to HS256 and an HMAC made with an "
                "empty secret exactly as it answers the token the API issued — whatever its "
                "kid named — and refused the same header with random bytes for a signature. "
                "The server also takes an HMAC made with an empty secret: anyone signs tokens "
                "the API accepts, for any account and with any role. The forged token said "
                "what the scan's own says."
            ),
            "alg (empty secret)",
            (
                "the token's header changed to HS256, signed with an empty secret -> HTTP "
                f"{got.status} and the same answer, with a kid that names an empty file and "
                "with one that names nothing; the same header with random bytes for a "
                "signature -> refused"
            ),
            at.mine,
            got,
            remediation=_PIN,
        ),
        Signer("signed HS256 with an empty secret", header, _with_secret(b"")),
    )


def _guarded(
    client: ScopedHttpClient, base_url: str, functions: Sequence[ApiFunction]
) -> _At | None:
    """A function the scan's session is served and a caller with no token is
    not: the one the class already found (``_forged_token``), else the first
    of a few that are looked at."""
    state = attacks.state_of(client)
    found = {key[0] for key in state.done.get("forged token", ())}
    reads = [f for f in functions if f.method == _READS]
    known = [f for f in reads if f.path in found]
    for fn in (known or reads)[:MAX_GUARDED_LOOKED]:
        if not known and api_attacks._left_alone(client, base_url, fn, _ACCESS):
            continue
        url = fn.url(base_url)
        mine = attacks._send(client, _READS, url)
        if not api_attacks._holds_something(mine) or mine is None:
            continue
        nobody = _ask(client, url)
        if nobody is None or api_attacks._same_answer(nobody, mine):
            continue
        if 200 <= nobody.status < 300 and api_attacks._holds_something(nobody):
            continue  # answered to everyone, differently: the token is not what guards it
        return _At(client, fn, url, mine)
    return None


# ── The attacks ──────────────────────────────────────────────────────────────


def _confusion(
    at: _At, base_url: str, header: Mapping[str, Any], claims: Mapping[str, Any], token: str
) -> tuple[RawFinding | None, Signer | None]:
    """The token re-signed HS256 with the target's own public key."""
    algorithm = str(header.get("alg") or "")
    if algorithm[:2] not in ("RS", "PS", "ES"):
        return None, None
    jwks = published_keys(at.client, base_url, header)
    if not jwks:
        _say(
            at.client,
            "token: algorithm confusion was not tried — the target publishes no public key "
            "at the usual places of its own host",
        )
        return None, None
    wanted = header.get("kid")
    ordered = sorted(jwks, key=lambda k: k.get("kid") != wanted)
    key = next(
        (pk for jwk in ordered if (pk := public_key(jwk)) and verifies(pk, token, algorithm)),
        None,
    )
    if key is None:
        _say(
            at.client,
            "token: algorithm confusion was not tried — none of the keys the target "
            "publishes is the one its token is signed with",
        )
        return None, None
    forged_header = {"alg": "HS256", "typ": "JWT"}
    if isinstance(wanted, str):
        forged_header["kid"] = wanted
    for spelled, secret in spellings(key):
        got = at.served(_hs(forged_header, claims, secret))
        if got is None:
            continue
        control = at.served(_unvouched(forged_header, claims))
        if control is not None:
            # Not algorithm confusion: no key was needed.
            return _any_signature(at, forged_header, control, "it names HS256", "alg")
        signer = Signer(
            "re-signed HS256 with the target's public key",
            forged_header,
            _with_secret(secret),
        )
        return (
            _finding(
                at.fn,
                "API accepts a token re-signed with its own public key (algorithm confusion)",
                (
                    f"The API signs its tokens with a key pair ({algorithm}) and publishes "
                    f"the public half. {at.fn.path} answered a token whose header says HS256 "
                    "and whose signature is an HMAC made with that public key as the secret, "
                    "exactly as it answers the token the API issued. The server lets the "
                    "token name the algorithm, and hands its verifier the public key either "
                    "way — so the key everyone may read signs tokens the API accepts, for any "
                    "account and any role. The forged token said what the scan's own says."
                ),
                "alg",
                (
                    f"the token's header changed to HS256, signed with the published public "
                    f"key ({spelled}) as the secret -> HTTP {got.status} and the same answer; "
                    "the same header with random bytes for a signature -> refused"
                ),
                at.mine,
                got,
                remediation=_PIN,
            ),
            signer,
        )
    return None, None


def _kid(
    at: _At, header: Mapping[str, Any], claims: Mapping[str, Any], own_secret: str | None
) -> tuple[RawFinding | None, Signer | None]:
    """A token whose ``kid`` names a file that holds nothing, signed with
    nothing. ``own_secret`` is the well-known secret the API's own token is
    signed with, where it is one."""
    for path in KID_PATHS:
        forged_header = {"alg": "HS256", "typ": "JWT", "kid": path}
        got = at.served(_hs(forged_header, claims, b""))
        if got is None:
            continue
        control = at.served(_unvouched(forged_header, claims))
        if control is not None:
            # Not a key read from a path: no key was needed.
            what = f'it names HS256 and the kid "{path}"'
            return _any_signature(at, forged_header, control, what, "kid")
        nowhere = {**forged_header, "kid": f"riftscope-{secrets.token_hex(6)}"}
        empty = at.served(_hs(nowhere, claims, b""))
        if empty is not None:
            # The key is empty whatever the kid names: not read from a path.
            if own_secret == "":
                _say(
                    at.client,
                    "token: a token signed with an empty secret is answered whatever its kid "
                    "names — the API's own tokens are signed so, which the session check "
                    "reports",
                )
                return None, None
            return _empty_secret(at, str(header.get("alg") or "?"), claims, empty)
        signer = Signer(
            "signed with an empty secret, its kid naming an empty file",
            forged_header,
            _with_secret(b""),
        )
        return (
            _finding(
                at.fn,
                "API reads a token's signing key from a path the token names (kid)",
                (
                    f"{at.fn.path} answered a token whose header names its key by a path "
                    "that leads out of the key store to a file holding nothing (/dev/null), "
                    "signed with an empty secret — exactly as it answers the token the API "
                    "issued. The same token with a kid that names nothing is refused: the "
                    "server opens the file the token names and verifies with what is in it. "
                    "Whoever writes the token chooses the key, and so signs tokens for any "
                    "account and any role. The forged token said what the scan's own says."
                ),
                "kid",
                (
                    f'the token\'s header changed to HS256 with "kid": "{path}", signed with '
                    f"an empty secret -> HTTP {got.status} and the same answer; the same "
                    "header with random bytes for a signature -> refused; the same signature "
                    "with a kid that names no file -> refused"
                ),
                at.mine,
                got,
                remediation=(
                    "Look a token's kid up in a fixed list of the server's own keys and "
                    "refuse one that is not on it. Never build a file path, a query or an "
                    "address from it. " + _PIN
                ),
            ),
            signer,
        )
    return None, None


def _own_key() -> tuple[rsa.RSAPrivateKey, dict[str, str]]:
    """A key pair of this run's own, and its public half as a JWK."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = key.public_key().public_numbers()

    def b64(number: int) -> str:
        return _b64(number.to_bytes((number.bit_length() + 7) // 8, "big"))

    kid = f"riftscope-{secrets.token_hex(4)}"
    return key, {"kty": "RSA", "kid": kid, "use": "sig", "n": b64(numbers.n), "e": b64(numbers.e)}


def _embedded(
    at: _At, claims: Mapping[str, Any], key: rsa.RSAPrivateKey, jwk: Mapping[str, str]
) -> tuple[RawFinding | None, Signer | None]:
    """A token that carries the public key it is to be verified with."""
    forged_header = {"alg": "RS256", "typ": "JWT", "kid": jwk["kid"], "jwk": dict(jwk)}
    got = at.served(_rs(forged_header, claims, key))
    if got is None:
        return None, None
    control = at.served(_unvouched(forged_header, claims, 256))
    if control is not None:
        # Not a key taken from the token: no key was needed.
        what = "it carries a key of its own (jwk)"
        return _any_signature(at, forged_header, control, what, "jwk")
    signer = Signer(
        "signed with a key of the scan's own, carried in the token's jwk header",
        forged_header,
        lambda h, c: _rs(h, c, key),
    )
    return (
        _finding(
            at.fn,
            "API accepts a token signed with a key the token itself carries (jwk)",
            (
                f"{at.fn.path} answered a token signed with a key pair this scan made a "
                "moment before, whose public half the token carries in its own header "
                "(jwk) — exactly as it answers the token the API issued. The same token "
                "with random bytes for a signature is refused: the server verifies each "
                "token with the key that token brings. Anyone signs tokens the API accepts, "
                "for any account and any role. The forged token said what the scan's own says."
            ),
            "jwk",
            (
                "the token re-signed RS256 with a key made for this test, its public half "
                f"in the header's jwk -> HTTP {got.status} and the same answer; the same "
                "header with random bytes for a signature -> refused"
            ),
            at.mine,
            got,
            remediation=_PIN,
        ),
        signer,
    )


def _key_address(
    at: _At, claims: Mapping[str, Any], key: rsa.RSAPrivateKey, jwk: Mapping[str, str], oob: Any
) -> RawFinding | None:
    """A token whose ``jku`` or ``x5u`` names an address of the callback
    listener. Heard there, the server fetches the keys a token names. The
    listener serves none, so that the token is then taken is not shown."""
    if oob is None or not oob.listening():
        _say(
            at.client,
            "token: a key address (jku, x5u) was not tried — no callback listener is "
            "there to hear the fetch",
        )
        return None
    sent: list[ScopedResponse | None] = []
    for field in ("jku", "x5u"):
        planted = oob.plant(
            at.fn.path, field, f'a token whose "{field}" is {{url}}', owner=OOB_OWNER
        )
        forged_header = {"alg": "RS256", "typ": "JWT", "kid": jwk["kid"], field: planted.url}
        sent.append(_ask(at.client, at.url, token=_rs(forged_header, claims, key)))
    oob.wait()
    heard = oob.heard(OOB_OWNER)
    if not heard:
        return None
    fields = sorted({planted.param for planted, _hits in heard})
    answered = next((r for r in sent if r is not None), None)
    return RawFinding(
        title="API fetches a token's signing keys from an address the token names",
        description=(
            f"A token sent to {at.fn.path} named, in its header ({', '.join(fields)}), an "
            "address of RiftScope's callback listener as the place its keys are published "
            "— and a request for that address arrived. The server fetches whatever address "
            "a token names before it has verified anything. Where it then verifies with "
            "what is served there, whoever serves a key set signs tokens the API accepts; "
            "and the fetch itself reaches addresses only the server can reach. This is a "
            "lead: the listener serves no keys, so that a token signed with one is taken "
            "was not shown."
        ),
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        cwe="CWE-347",
        owasp_category="A02:2021",
        cvss_vector=_HIGH,
        endpoint=at.fn.path,
        param=fields[0],
        evidence=(
            f"GET {at.fn.path} with a token whose header names a callback address in "
            f"{', '.join(fields)} -> the listener received "
            f"{sum(len(hits) for _p, hits in heard)} request(s) for it"
        ),
        remediation=(
            "Do not fetch keys from an address a token names. Keep the issuer's key "
            "address in the server's own configuration, and refuse a token whose jku or "
            "x5u is not exactly that. " + _PIN
        ),
        test_class=_ACCESS.value,
        proof=exchanges.proof(answered, "the token that named the callback address")
        if answered is not None
        else [],
        check="api_access_control.token_key_address",
    )


def _expired(at: _At, signer: Signer, claims: Mapping[str, Any]) -> RawFinding | None:
    """The scan's token saying it expired an hour ago, signed so that the
    target takes it."""
    exp = claims.get("exp")
    if isinstance(exp, bool) or not isinstance(exp, int | float):
        _say(
            at.client,
            "token: an expired token was not tried — the target's token states no expiry "
            "to begin with, which the session check reports",
        )
        return None
    now = int(time.time())
    past: dict[str, Any] = {**claims, "exp": now - 3600}
    for name in ("iat", "nbf"):
        stated = claims.get(name)
        if isinstance(stated, int | float) and not isinstance(stated, bool) and stated > now - 7200:
            past[name] = now - 7200
    got = at.served(signer.token(past))
    if got is None:
        return None
    return _finding(
        at.fn,
        "API accepts a token that says it has expired",
        (
            f"{at.fn.path} answered a token whose exp claim lies an hour in the past — "
            f"{signer.how} — exactly as it answers the token the API issued. The server "
            "checks who signed a token and not until when it is good: a token that leaks "
            "from a log, a backup or a stolen device stays good for as long as the signing "
            "key does, and a session cannot be ended by letting it run out."
        ),
        "exp",
        (
            f"the token with exp set an hour into the past, {signer.how} -> HTTP "
            f"{got.status} and the same answer"
        ),
        at.mine,
        got,
        severity=Severity.MEDIUM,
        cvss=_MEDIUM,
        cwe="CWE-613",
        remediation=(
            "Check exp (and nbf) on every token, with a few seconds of leeway at most, in "
            "the same place the signature is checked, and refuse a token without one."
        ),
    )


def _as_another(
    at: _At,
    base_url: str,
    functions: Sequence[ApiFunction],
    accounts: Sequence[Account],
    signer: Signer,
    claims: Mapping[str, Any],
) -> RawFinding | None:
    """The scan's token with the claims that name its account written as a
    further account's token has them: served what that account is served, and
    the scan's own token is not."""
    from app.scanning import api_objects

    client = at.client
    me = next((a for a in accounts if a.own), None)
    others = []
    for account in sorted(accounts, key=lambda a: a.rank):
        held = account.session.bearer_token() if account.session is not None else ""
        read = session_checks.read_token(held) if held and not account.own else None
        if read is not None:
            others.append((account, read[1]))
    if me is None or not others:
        _say(
            client,
            "token: a changed account claim was not tried — the target has no further "
            "account whose session is a token of the same kind (add one under Login)",
        )
        return None
    places = {(f.method, f.path): f for f in functions}
    reads = [f for f in functions if f.method == _READS]
    plain = [f for f in reads if not f.placeholders]
    named = [f for f in reads if f.placeholders and api_objects._split(f.path)]
    for other, theirs_say in others[:1]:
        changed = {
            name: theirs_say[name]
            for name in ACCOUNT_CLAIMS
            if name in claims and name in theirs_say and theirs_say[name] != claims[name]
        }
        if not changed:
            _say(
                client,
                f"token: the tokens of '{me.label}' and '{other.label}' name their account "
                "by no claim this test changes — not tried",
            )
            continue
        forged = signer.token({**claims, **changed})
        tried = 0
        for fn in [*plain, *named]:
            if tried >= MAX_CLAIM_READS:
                break
            if api_attacks._left_alone(client, base_url, fn, _ACCESS):
                continue
            # Counted before its lists are read: a function whose lists show
            # no object of the other account has cost requests all the same.
            tried += 1
            if fn.placeholders:
                split = api_objects._split(fn.path)
                found = api_objects._objects_of(client, base_url, places, fn.path, other, [me])
                if split is None or not found:
                    continue
                url = fn.url(base_url, {split[1]: found[0][0]})
            else:
                url = fn.url(base_url)
            theirs = _ask(client, url, other)
            if not api_attacks._holds_something(theirs) or theirs is None:
                continue
            mine = _ask(client, url, me)
            if mine is None or api_attacks._same_answer(mine, theirs):
                continue  # served to the scan's own token too: says nothing of the claim
            got = _ask(client, url, token=forged)
            if got is None or not api_attacks._same_answer(got, theirs):
                continue
            names = ", ".join(sorted(changed))
            return RawFinding(
                title="Token with a changed account claim is served another account's data",
                description=(
                    f"The scan's own token ('{me.label}'), with the claim(s) that name its "
                    f"account ({names}) written as the token of '{other.label}' has them and "
                    f"{signer.how}, was sent to {fn.path}. It was answered with what "
                    f"'{other.label}' is answered there — and the scan's own token is not. "
                    "Whoever can sign a token the API accepts is any account they name: "
                    "this is what the weakness in how tokens are verified is worth. What "
                    "the answer held was compared and not kept."
                ),
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                cwe="CWE-347",
                owasp_category="A01:2021",
                cvss_vector=_CRITICAL,
                endpoint=fn.path,
                param="claims",
                evidence=(
                    f"GET {fn.path} as '{other.label}' -> HTTP {theirs.status}; as "
                    f"'{me.label}' -> HTTP {mine.status}, another answer\n"
                    f"the token of '{me.label}' with {names} changed, {signer.how} -> HTTP "
                    f"{got.status}, the answer '{other.label}' is given\n"
                    f"fields of that answer: "
                    f"{api_attacks._names(api_attacks._fields(api_attacks._json(got)))}"
                ),
                remediation=_PIN
                + " Then have everyone sign in again: tokens made this way are still in use.",
                test_class=_ACCESS.value,
                proof=exchanges.proof(got, f"the changed token, answered as '{other.label}' is")
                + exchanges.compared(mine, f"the same function with the token of '{me.label}'"),
                check="api_access_control.token_claim_changed",
            )
    return None


# ── The class's entry ────────────────────────────────────────────────────────


def check(
    client: ScopedHttpClient,
    base_url: str,
    functions: Sequence[ApiFunction],
    accounts: Sequence[Account] = (),
    *,
    oob: Any = None,
) -> Iterator[RawFinding]:
    """The token attacks of one run. ``accounts`` are the run's accounts with
    a session (the scan's own among them); ``oob`` its callback session, or
    None. Every request is a GET through the scan's client."""
    auth = getattr(client, "auth", None)
    token = auth.bearer_token() if auth is not None else ""
    read = session_checks.read_token(token) if token else None
    if read is None:
        return  # not a session this is about: the plan says so
    header, claims, signature = read
    algorithm = str(header.get("alg") or "")
    if algorithm.lower() == "none" or not signature:
        return  # nothing to forge: it is not signed, and the session check says so
    state = attacks.state_of(client)
    if not state.claim(_ACCESS, ("token",), 1, "token attacks"):
        return
    at = _guarded(client, base_url, functions)
    if at is None:
        _say(
            client,
            "token: no approved function was found that the scan's token is served and a "
            "caller without one is refused — the token attacks were not sent",
        )
        return
    if at.served(_unvouched(header, claims, len(signature) * 3 // 4)) is not None:
        _say(
            client,
            "token: the scan's token is answered with random bytes for a signature — "
            "nothing verifies it, and the finer attacks say nothing more",
        )
        return

    signers: list[Signer] = []
    secret = session_checks.signed_with(token, algorithm)
    if secret is not None:
        signers.append(
            Signer(
                "signed with the well-known secret the target's own tokens are signed with",
                header,
                _with_secret(secret.encode()),
            )
        )
    finding, signer = _confusion(at, base_url, header, claims, token)
    if finding is not None:
        yield finding
    if signer is not None:
        signers.append(signer)
    # Where a token that names HS256 is taken whatever its signature, a kid
    # would "hold" for no reason of its own: it is not sent.
    finding, signer = (None, None) if at.unchecked else _kid(at, header, claims, secret)
    if finding is not None:
        yield finding
    if signer is not None:
        signers.append(signer)
    key, jwk = _own_key()
    finding, signer = _embedded(at, claims, key, jwk)
    if finding is not None:
        yield finding
    if signer is not None:
        signers.append(signer)
    heard = _key_address(at, claims, key, jwk, oob)
    if heard is not None:
        yield heard

    if not signers:
        _say(
            client,
            "token: an expired token and a changed account claim were not tried — the run "
            "learned no key the target takes a token signed with",
        )
        return
    expired = _expired(at, signers[0], claims)
    if expired is not None:
        yield expired
    other = _as_another(at, base_url, functions, accounts, signers[0], claims)
    if other is not None:
        yield other
