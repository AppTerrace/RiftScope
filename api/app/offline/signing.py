"""Ed25519 signing abstraction.

The running RiftScope only ever *verifies* (with a public key). Signing happens
vendor-side when packing a bundle or issuing a license, and the private key
should live in a KMS/HSM — never in the app. `Signer` abstracts that: LocalSigner
for development and self-managed keys, KmsSigner for a KMS/HSM binding where the
key never leaves the device.
"""

from __future__ import annotations

import base64
import hashlib
import json
from abc import ABC, abstractmethod
from collections.abc import Callable
from typing import Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def key_id(public_key_pem: bytes) -> str:
    """A short, stable fingerprint of a public key, for display and matching."""
    return hashlib.sha256(public_key_pem).hexdigest()[:16]


SIGNATURE_FORMAT = "riftsig/1"
SIGNATURE_BYTES = 64  # an Ed25519 signature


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

    def seal(self, data: bytes) -> bytes:
        """What goes in a ``.sig`` file. The bare signature for a key that is
        trusted as it is, which is what every build has always read. A role
        key's signature travels with its certificate, in an envelope."""
        signature = self.sign(data)
        if self.certificate is None:
            return signature
        return json.dumps(
            {
                "format": SIGNATURE_FORMAT,
                "signature": base64.b64encode(signature).decode("ascii"),
                "certificate": self.certificate,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")


class SignatureRefused(Exception):
    """A signature was not accepted. ``code`` says why: ``signature`` (no
    trusted key made it), ``revoked``, ``role``, or ``certificate``. ``reason``
    completes a sentence that starts with what was signed ("… was signed
    with key X, which the vendor revoked")."""

    def __init__(self, code: str, reason: str) -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason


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
    """Signs with an in-process Ed25519 private key. For development, CI, and
    self-hosted deployments that manage their own key material."""

    def __init__(self, private_key: Ed25519PrivateKey) -> None:
        self._key = private_key

    @classmethod
    def generate(cls) -> LocalSigner:
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_pem(cls, pem: bytes, password: bytes | None = None) -> LocalSigner:
        key = serialization.load_pem_private_key(pem, password=password)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("Not an Ed25519 private key")
        return cls(key)

    def private_key_pem(self, password: bytes | None = None) -> bytes:
        enc = (
            serialization.BestAvailableEncryption(password)
            if password
            else serialization.NoEncryption()
        )
        return self._key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc
        )

    def public_key_pem(self) -> bytes:
        return self._key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def sign(self, data: bytes) -> bytes:
        return self._key.sign(data)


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


def verify(public_key_pem: bytes, data: bytes, signature: bytes) -> bool:
    """True iff `signature` is a valid Ed25519 signature over `data`."""
    try:
        pub = serialization.load_pem_public_key(public_key_pem)
        if not isinstance(pub, Ed25519PublicKey):
            return False
        pub.verify(signature, data)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
