"""An API whose sessions are JSON Web Tokens, for the tests of the token
attacks (app/scanning/token_attacks.py).

It signs its tokens with a key pair (RS256) and publishes the public half —
or, set so, with a shared secret. How it verifies a token is set on
:class:`Api`, one weakness at a time, and beside each there is the backend
that does it properly (every switch off):

  - ``confused``: a token that names HS256 is verified with the public key
    as the shared secret, in the spelling ``confused`` names;
  - ``kid_is_a_path``: a token that names HS256 and a ``kid`` is verified
    with what the file at that path holds;
  - ``trusts_jwk``: a token that carries a ``jwk`` is verified with it;
  - ``fetches_keys``: a ``jku`` or ``x5u`` is "fetched" before anything is
    verified (the address is written down; nothing is sent anywhere);
  - ``checks_expiry`` off: ``exp`` is not looked at;
  - ``checks_signature`` off: nothing is verified at all;
  - ``unchecked``: a token whose header says so (``HS256``: it names that
    algorithm; ``jwk``: it carries a key) is taken whatever its signature;
  - ``empty_hs256``: a token that names HS256 is verified with an empty
    secret, beside the key pair its own tokens are signed with.

``account_claim`` names the claim the account is read from: ``sub``, or one
of this backend's own that no attack writes.

``/api/me`` and ``/api/notes`` answer for the account the token names;
``/api/notes/{id}`` only its owner.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.server
import json
import posixpath
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PUBLIC = KEY.public_key()
KID = "key-2026"
USERS = {
    1: {"id": 1, "name": "ana", "email": "ana@shop.example", "role": "customer"},
    2: {"id": 2, "name": "ben", "email": "ben@shop.example", "role": "customer"},
}
NOTES = {
    11: {"id": 11, "owner": "ana", "text": "ana's first note"},
    12: {"id": 12, "owner": "ben", "text": "ben's first note"},
}


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _public(spelling: str) -> bytes:
    info = serialization.PublicFormat.SubjectPublicKeyInfo
    pem = PUBLIC.public_bytes(serialization.Encoding.PEM, info)
    return {
        "pem": pem,
        "pem_stripped": pem.rstrip(b"\n"),
        "pkcs1": PUBLIC.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.PKCS1),
        "der": PUBLIC.public_bytes(serialization.Encoding.DER, info),
    }[spelling]


def jwks() -> dict:
    numbers = PUBLIC.public_numbers()

    def b64(number: int) -> str:
        return _b64(number.to_bytes((number.bit_length() + 7) // 8, "big"))

    return {
        "keys": [
            {"kty": "RSA", "kid": "key-2020", "use": "sig", "n": b64(numbers.n + 2), "e": "AQAB"},
            {"kty": "RSA", "kid": KID, "use": "sig", "n": b64(numbers.n), "e": b64(numbers.e)},
        ]
    }


@dataclass
class Api:
    """How this instance verifies a token, and what it was sent."""

    # None = a key pair (RS256); else the shared secret its tokens are signed
    # with ("" = an empty one).
    secret: str | None = None
    publishes: bool = True
    # Where its keys are published: the usual place, or one only its OpenID
    # configuration names.
    keys_at: str = "/.well-known/jwks.json"
    confused: str = ""
    kid_is_a_path: bool = False
    trusts_jwk: bool = False
    fetches_keys: bool = False
    checks_expiry: bool = True
    checks_signature: bool = True
    unchecked: str = ""
    empty_hs256: bool = False
    states_expiry: bool = True
    # The claim the account is read from: "sub", or one of this backend's
    # own that no attack writes ("acct").
    account_claim: str = "sub"
    port: int = 0
    requests: list[tuple[str, str]] = field(default_factory=list)
    tokens_seen: list[str] = field(default_factory=list)
    fetched: list[str] = field(default_factory=list)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def token_for(self, user_id: int, **claims: object) -> str:
        """A token as this backend issues it."""
        user = USERS[user_id]
        now = int(time.time())
        said = {"sub": str(user_id), "user": user["name"], "role": user["role"], "iat": now}
        if self.account_claim != "sub":
            said[self.account_claim] = str(user_id)
        if self.states_expiry:
            said["exp"] = now + 3600
        said.update(claims)
        alg = "RS256" if self.secret is None else "HS256"
        head = _b64(json.dumps({"alg": alg, "typ": "JWT", "kid": KID}).encode())
        body = _b64(json.dumps(said).encode())
        signing_input = f"{head}.{body}".encode()
        if self.secret is not None:
            signature = hmac.new(self.secret.encode(), signing_input, hashlib.sha256).digest()
        else:
            signature = KEY.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        return f"{head}.{body}.{_b64(signature)}"


def _rsa_verifies(key, signing_input: bytes, signature: bytes) -> bool:
    try:
        key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
    except (InvalidSignature, ValueError):
        return False
    return True


def _hmac_verifies(secret: bytes, signing_input: bytes, signature: bytes) -> bool:
    return hmac.compare_digest(hmac.new(secret, signing_input, hashlib.sha256).digest(), signature)


def _verified(api: Api, token: str) -> dict | None:
    """The claims of a token this backend takes, or None."""
    try:
        head, body, sig = token.split(".")
        header, claims = json.loads(_unb64(head)), json.loads(_unb64(body))
        signature = _unb64(sig)
    except (ValueError, TypeError):
        return None
    if not isinstance(header, dict) or not isinstance(claims, dict):
        return None
    signing_input = f"{head}.{body}".encode()
    alg = header.get("alg")
    for name in ("jku", "x5u"):
        if api.fetches_keys and isinstance(header.get(name), str):
            api.fetched.append(header[name])  # "fetched": written down, nothing sent
    taken = not api.checks_signature
    if api.secret is not None:
        taken = taken or (
            alg == "HS256" and _hmac_verifies(api.secret.encode(), signing_input, signature)
        )
    else:
        taken = taken or (alg == "RS256" and _rsa_verifies(PUBLIC, signing_input, signature))
    if not taken and api.unchecked == "HS256" and alg == "HS256":
        taken = True  # its header names HS256: nothing is verified
    if not taken and api.unchecked == "jwk" and isinstance(header.get("jwk"), dict):
        taken = True  # it carries a key: nothing is verified
    if not taken and api.empty_hs256 and alg == "HS256":
        taken = _hmac_verifies(b"", signing_input, signature)
    if not taken and api.confused and alg == "HS256":
        taken = _hmac_verifies(_public(api.confused), signing_input, signature)
    if not taken and api.kid_is_a_path and alg == "HS256" and isinstance(header.get("kid"), str):
        # The key is "read" from keys/<kid>: /dev/null holds nothing, and no
        # other file a kid could name is there.
        path = posixpath.normpath(posixpath.join("/srv/app/keys", header["kid"]))
        if path == "/dev/null":
            taken = _hmac_verifies(b"", signing_input, signature)
    if not taken and api.trusts_jwk and alg == "RS256" and isinstance(header.get("jwk"), dict):
        jwk = header["jwk"]
        try:
            carried = rsa.RSAPublicNumbers(
                int.from_bytes(_unb64(jwk["e"]), "big"), int.from_bytes(_unb64(jwk["n"]), "big")
            ).public_key()
        except (KeyError, ValueError, TypeError):
            carried = None
        taken = carried is not None and _rsa_verifies(carried, signing_input, signature)
    if not taken:
        return None
    exp = claims.get("exp")
    if api.checks_expiry and isinstance(exp, int | float) and exp < time.time():
        return None
    return claims


def _handler(api: Api) -> type[http.server.BaseHTTPRequestHandler]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:  # silence
            pass

        def _answer(self, status: int, doc: object) -> None:
            data = json.dumps(doc).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _caller(self) -> dict | None:
            scheme, _, token = self.headers.get("Authorization", "").partition(" ")
            if scheme.lower() != "bearer" or not token:
                return None
            api.tokens_seen.append(token)
            claims = _verified(api, token)
            if claims is None:
                return None
            try:
                return USERS.get(int(claims.get(api.account_claim, 0)))
            except (TypeError, ValueError):
                return None

        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            api.requests.append(("GET", path))
            if path == api.keys_at and api.publishes and api.secret is None:
                return self._answer(200, jwks())
            if path == "/.well-known/openid-configuration" and api.publishes and api.secret is None:
                return self._answer(200, {"issuer": api.url, "jwks_uri": api.url + api.keys_at})
            if path == "/api/ping":
                return self._answer(200, {"status": "up"})
            user = self._caller()
            if user is None:
                return self._answer(401, {"error": "sign in"})
            if path == "/api/me":
                return self._answer(200, user)
            if path == "/api/notes":
                return self._answer(200, [n for n in NOTES.values() if n["owner"] == user["name"]])
            if path.startswith("/api/notes/"):
                number = path.rsplit("/", 1)[1]
                note = NOTES.get(int(number) if number.isdigit() else 0)
                if note is None or note["owner"] != user["name"]:
                    return self._answer(404, {"error": "no such note"})
                return self._answer(200, note)
            return self._answer(404, {"error": "no such function"})

    return Handler


@contextmanager
def serving(api: Api | None = None) -> Iterator[Api]:
    api = api or Api()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _handler(api))
    api.port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield api
    finally:
        server.shutdown()
        server.server_close()
