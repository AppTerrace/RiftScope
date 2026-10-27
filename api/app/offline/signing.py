"""Ed25519 signing abstraction.

The running RiftScope only ever *verifies* (with a public key). Signing happens
vendor-side when packing a bundle or issuing a license, and the private key
should live in a KMS/HSM — never in the app. `Signer` abstracts that: LocalSigner
for development and self-managed keys, KmsSigner for a KMS/HSM binding where the
key never leaves the device.
"""

from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from collections.abc import Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def key_id(public_key_pem: bytes) -> str:
    """A short, stable fingerprint of a public key, for display and matching."""
    return hashlib.sha256(public_key_pem).hexdigest()[:16]


class Signer(ABC):
    @abstractmethod
    def sign(self, data: bytes) -> bytes: ...

    @abstractmethod
    def public_key_pem(self) -> bytes: ...

    def key_id(self) -> str:
        return key_id(self.public_key_pem())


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
