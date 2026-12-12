"""Signing abstraction, and the forms a signature travels in.

The running RiftScope only ever *verifies* (with a public key). Signing happens
vendor-side when packing a bundle or issuing a license, and the private key
should live in a KMS/HSM — never in the app. `Signer` abstracts that: LocalSigner
for development and self-managed keys, KmsSigner for a KMS/HSM binding where the
key never leaves the device.

Which scheme a key signs with is read from the key (``app/offline/schemes.py``).
A signature reaches a reader in one of three forms, and each says which scheme
it is of (docs/adr/0030-crypto-agility.md):

- **bare**: the 64 bytes of an Ed25519 signature, and nothing else. What every
  build has always read, and what a vendor key's own Ed25519 signature still is.
- **``riftsig/1``**: an Ed25519 signature with the certificate of the role key
  that made it (docs/adr/0024). It names no scheme; it means Ed25519.
- **``riftsig/2``**: one signature or several over the same bytes, each naming
  its scheme (``alg``) and carrying its key's certificate when it has one::

      {"format":"riftsig/2","signatures":[
        {"alg":"ed25519","signature":"<base64>","certificate":{…}},
        {"alg":"ml-dsa-65","signature":"<base64>"}]}

  This is how a second scheme sits beside the first: two signatures under two
  keys, each checked on its own. No composite key or signature is defined.

A ``.sig`` file of an archive holds one of the three. A document that is JSON
with its signature beside it (a license, the catalog, a revocation list) keeps
its ``signature`` field for the Ed25519 signature, which is what a build from
before envelopes reads, and gains a ``riftsig`` field holding the ``riftsig/2``
envelope when there is more to say than that one signature.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from abc import ABC, abstractmethod
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from cryptography.hazmat.primitives import serialization

from app.offline import schemes


def key_id(public_key_pem: bytes) -> str:
    """A short, stable fingerprint of a public key, for display and matching."""
    return hashlib.sha256(public_key_pem).hexdigest()[:16]


SIGNATURE_FORMAT = "riftsig/1"
SIGNATURE_FORMAT_V2 = "riftsig/2"
SIGNATURE_BYTES = 64  # an Ed25519 signature
# The field of a JSON document that holds a ``riftsig/2`` envelope beside the
# document's own ``signature``.
WRAPPER_FIELD = "riftsig"
# Signatures in one envelope: one per scheme, and no build knows more schemes
# than this.
MAX_SIGNATURES = 4


@dataclass(frozen=True)
class Part:
    """One signature as it travels: the scheme it says it is of, the
    signature, and the certificate of the role key that made it (None for a
    key that is trusted as it is)."""

    alg: str
    signature: bytes
    certificate: object = None


def _canon(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def envelope(parts: Sequence[Part]) -> dict:
    """The ``riftsig/2`` envelope of some signatures over the same bytes."""
    out = []
    for part in parts:
        entry: dict[str, Any] = {
            "alg": part.alg,
            "signature": base64.b64encode(part.signature).decode("ascii"),
        }
        if part.certificate is not None:
            entry["certificate"] = part.certificate
        out.append(entry)
    return {"format": SIGNATURE_FORMAT_V2, "signatures": out}


def _only_default(parts: Sequence[Part]) -> Part | None:
    """The one Ed25519 signature, when that is all there is: the case every
    earlier form already covers."""
    if len(parts) == 1 and parts[0].alg == schemes.DEFAULT:
        return parts[0]
    return None


def seal(parts: Sequence[Part]) -> bytes:
    """What goes in a ``.sig`` file. One Ed25519 signature is written as it
    always was: bare for a key that is trusted as it is, in a ``riftsig/1``
    envelope with its certificate for a role key, so a build from before
    schemes had identifiers reads it. Anything else, a signature of another
    scheme or more than one signature, is a ``riftsig/2`` envelope."""
    only = _only_default(parts)
    if only is None:
        return _canon(envelope(parts))
    if only.certificate is None:
        return only.signature
    return _canon(
        {
            "format": SIGNATURE_FORMAT,
            "signature": base64.b64encode(only.signature).decode("ascii"),
            "certificate": only.certificate,
        }
    )


def wrapper_fields(parts: Sequence[Part]) -> dict:
    """The signature fields of a JSON document that carries its signature
    beside its payload (a license, the catalog, a revocation list).

    ``signature`` and ``certificate`` are the Ed25519 signature's, where there
    is one: what a build from before envelopes reads. ``riftsig`` is added
    when the signatures are more than that one."""
    fields: dict[str, Any] = {}
    default = next((p for p in parts if p.alg == schemes.DEFAULT), None)
    if default is not None:
        fields["signature"] = base64.b64encode(default.signature).decode("ascii")
        if default.certificate is not None:
            fields["certificate"] = default.certificate
    if _only_default(parts) is None:
        fields[WRAPPER_FIELD] = envelope(parts)
    return fields


class Signer(ABC):
    # The certificate a root key issued for this key, when it is a role key
    # (app/offline/hierarchy.py). None for a key that is trusted as it is.
    certificate: dict | None = None

    @abstractmethod
    def sign(self, data: bytes) -> bytes: ...

    @abstractmethod
    def public_key_pem(self) -> bytes: ...

    def key_id(self) -> str:
        return key_id(self.public_key_pem())

    @property
    def scheme(self) -> str:
        """The scheme this key signs with, read from the key."""
        return schemes.scheme_of(self.public_key_pem())

    def signs_with(self) -> tuple[str, ...]:
        """The schemes this signer makes a signature of, in the order it
        writes them."""
        return (self.scheme,)

    def for_scheme(self, scheme: str) -> Signer | None:
        """The signer of that scheme among what this one signs with."""
        return self if self.scheme == scheme else None

    def signatures(self, data: bytes) -> list[Part]:
        """Every signature this signer makes over ``data``, each with its
        scheme and its certificate."""
        return [Part(self.scheme, self.sign(data), self.certificate)]

    def seal(self, data: bytes) -> bytes:
        """What goes in a ``.sig`` file (``seal`` of this module)."""
        return seal(self.signatures(data))


class SignatureRefused(Exception):
    """A signature was not accepted. ``code`` says why: ``signature`` (no
    trusted key made it), ``revoked``, ``role``, ``certificate``, or
    ``scheme`` (it is of a scheme this build does not know, or the
    installation's configuration requires a scheme it has no signature of).
    ``reason`` completes a sentence that starts with what was signed ("… was
    signed with key X, which the vendor revoked")."""

    def __init__(self, code: str, reason: str) -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason


UNREADABLE = "has a signature that cannot be read"


def open_signature(signature: bytes, certificate: object = None) -> list[Part]:
    """The signatures a ``.sig`` file holds, each with its scheme.

    The 64 bytes of a bare signature, and a ``riftsig/1`` envelope, are
    Ed25519: that is what they always were. ``certificate`` is the one a
    document's wrapper carries beside a bare signature. A ``riftsig/2``
    envelope says the scheme of each of its signatures; whether this build
    knows that scheme is for the caller to judge, since only it knows what
    to say. Raises SignatureRefused for what cannot be read.

    Length tells a bare signature from an envelope, not the first byte: one
    bare signature in 256 starts with the brace a JSON envelope starts with."""
    if len(signature) == SIGNATURE_BYTES or not signature.startswith(b"{"):
        return [Part(schemes.DEFAULT, signature, certificate)]
    unreadable = SignatureRefused("signature", UNREADABLE)
    try:
        opened = json.loads(signature.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise unreadable from e
    if not isinstance(opened, dict):
        raise unreadable
    fmt = opened.get("format")
    if fmt == SIGNATURE_FORMAT:
        try:
            raw = base64.b64decode(opened.get("signature") or "", validate=True)
        except (binascii.Error, ValueError, TypeError) as e:
            raise unreadable from e
        return [Part(schemes.DEFAULT, raw, opened.get("certificate"))]
    if fmt != SIGNATURE_FORMAT_V2:
        if isinstance(fmt, str) and fmt.startswith("riftsig/"):
            raise SignatureRefused(
                "signature",
                f"is signed in a newer form ({fmt}) than this RiftScope reads; upgrade "
                "RiftScope first",
            )
        raise unreadable
    entries = opened.get("signatures")
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_SIGNATURES:
        raise unreadable
    parts: list[Part] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise unreadable
        alg, encoded = entry.get("alg"), entry.get("signature")
        if not isinstance(alg, str) or not alg or len(alg) > 32 or not isinstance(encoded, str):
            raise unreadable
        try:
            raw = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError) as e:
            raise unreadable from e
        if any(p.alg == alg for p in parts):
            # One signature per scheme: which of two would count is not
            # something a reader should have to decide.
            raise SignatureRefused("signature", f"has more than one {alg} signature")
        parts.append(Part(alg, raw, entry.get("certificate")))
    return parts


def sealed_in(wrapper: dict) -> bytes:
    """The signatures of a JSON document that carries them beside its payload,
    as the bytes a ``.sig`` file would hold: the ``riftsig`` envelope where the
    document has one, otherwise its ``signature``. Raises ValueError when
    neither is there in a form that can be read."""
    held = wrapper.get(WRAPPER_FIELD)
    if held is not None:
        if not isinstance(held, dict):
            raise ValueError("riftsig is not an object")
        try:
            return _canon(held)
        except (TypeError, ValueError, RecursionError) as e:
            raise ValueError("riftsig cannot be read") from e
    signature = wrapper.get("signature")
    if not isinstance(signature, str):
        raise ValueError("no signature")
    try:
        return base64.b64decode(signature, validate=True)
    except binascii.Error as e:
        raise ValueError("signature is not base64") from e


class Check(Protocol):
    """Decides whether a signature is one to accept, and answers with the id
    of the key that made it. Raises SignatureRefused. ``certificate`` and
    ``hint`` are what the signed document's wrapper says of its key, when it
    has a wrapper; nothing is believed of them until it verifies."""

    def __call__(
        self,
        data: bytes,
        signature: bytes,
        certificate: object = None,
        hint: str | None = None,
    ) -> str: ...


class LocalSigner(Signer):
    """Signs with an in-process private key of a registered scheme. For
    development, CI, and self-hosted deployments that manage their own key
    material."""

    def __init__(self, private_key: Any) -> None:
        if schemes.of_private_key(private_key) is None:
            raise ValueError(
                f"Not a private key of a scheme RiftScope signs with ({', '.join(schemes.known())})"
            )
        self._key = private_key

    @classmethod
    def generate(cls, scheme: str = schemes.DEFAULT) -> LocalSigner:
        return cls(schemes.get(scheme).generate())

    @classmethod
    def from_pem(cls, pem: bytes, password: bytes | None = None) -> LocalSigner:
        return cls(serialization.load_pem_private_key(pem, password=password))

    def private_key_pem(self, password: bytes | None = None) -> bytes:
        enc = (
            serialization.BestAvailableEncryption(password)
            if password
            else serialization.NoEncryption()
        )
        pem: bytes = self._key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc
        )
        return pem

    def public_key_pem(self) -> bytes:
        pem: bytes = self._key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return pem

    def sign(self, data: bytes) -> bytes:
        signature: bytes = self._key.sign(data)
        return signature


class KmsSigner(Signer):
    """Signs via an external KMS/HSM: the private key never leaves the device.

    `sign_fn` is the binding to the KMS "sign" operation — AWS KMS, GCP KMS,
    Azure Key Vault, or a PKCS#11 HSM — and `public_key_pem` is fetched once from
    the KMS. This keeps the bundle packer and license issuer HSM-backed without
    the app ever holding private key material.
    """

    def __init__(self, sign_fn: Callable[[bytes], bytes], public_key_pem: bytes) -> None:
        self._sign_fn = sign_fn
        self._pub = public_key_pem

    def sign(self, data: bytes) -> bytes:
        return self._sign_fn(data)

    def public_key_pem(self) -> bytes:
        return self._pub


class MultiSigner(Signer):
    """Several keys of different schemes signing the same bytes: what the
    vendor signs with while a document is to carry more than one signature
    (Ed25519 and ML-DSA-65 side by side). Each key keeps its own certificate.

    Where one key has to stand for all of them (a document's ``key_id``, the
    ``signature`` field a build from before envelopes reads) it is the
    Ed25519 key when there is one, otherwise the first."""

    def __init__(self, signers: Sequence[Signer]) -> None:
        if not signers:
            raise ValueError("No signing key")
        if len(signers) > MAX_SIGNATURES:
            raise ValueError(f"At most {MAX_SIGNATURES} signing keys")
        seen = [s.scheme for s in signers]
        if len(set(seen)) != len(seen):
            raise ValueError("One signing key per scheme: two of these are of the same scheme")
        self._signers = list(signers)
        self._first = next((s for s in signers if s.scheme == schemes.DEFAULT), signers[0])
        self.certificate = self._first.certificate

    def public_key_pem(self) -> bytes:
        return self._first.public_key_pem()

    def sign(self, data: bytes) -> bytes:
        return self._first.sign(data)

    def signs_with(self) -> tuple[str, ...]:
        return tuple(s.scheme for s in self._signers)

    def for_scheme(self, scheme: str) -> Signer | None:
        return next((s for s in self._signers if s.scheme == scheme), None)

    def signatures(self, data: bytes) -> list[Part]:
        return [part for signer in self._signers for part in signer.signatures(data)]


def verify(public_key_pem: bytes, data: bytes, signature: bytes) -> bool:
    """True iff `signature` is that key's signature over `data`. How it is
    checked follows from the key: an Ed25519 key checks an Ed25519 signature,
    an ML-DSA-65 key an ML-DSA-65 one (app/offline/schemes.py)."""
    return schemes.verify(public_key_pem, data, signature)


def verify_sealed(public_key_pem: bytes, data: bytes, sealed: bytes) -> bool:
    """True iff what a ``.sig`` file holds includes that key's own signature
    over `data`: the bare signature, or the signature of the key's scheme in
    an envelope. For a caller that holds one public key and no trust store
    (the vendor's tools, a test). Certificates are not looked at here."""
    try:
        scheme = schemes.scheme_of(public_key_pem)
        parts = open_signature(sealed)
    except (ValueError, SignatureRefused):
        return False
    return any(
        part.alg == scheme and schemes.verify(public_key_pem, data, part.signature, scheme)
        for part in parts
    )
