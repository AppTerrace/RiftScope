"""The signature schemes this build knows (docs/adr/0030-crypto-agility.md).

A scheme is an identifier, the kind of key it takes, and how a signature
under such a key is checked. Everything that verifies a signature in this
product asks here: which scheme a key is of is read from the key itself, and
which scheme a signature is of travels with the signature
(``app/offline/signing.py``, the ``riftsig/2`` envelope).

Two are built in:

``ed25519``
    Ed25519 (RFC 8032). What every license, bundle, package, catalog,
    certificate and revocation list was signed with before schemes had
    identifiers, and what a signature that names no scheme means.

``ml-dsa-65``
    ML-DSA-65 (FIPS 204), a module-lattice signature. A signature is 3309
    bytes and a public key 1952 (FIPS 204, Table 2). It is the library's
    implementation (``cryptography``, ``hazmat.primitives.asymmetric.mldsa``)
    over the OpenSSL the library is built with; this module adds no
    arithmetic of its own. Signatures are made and checked with the empty
    context string, which is the library's default.

Which schemes a document *must* be signed with is configuration
(``RS_SIGNATURE_SCHEMES``), not this module: here is only what can be
checked at all. A second scheme beside the first is one more entry below.

This module imports nothing of the product, so the vendor's tools and the
Update Server's copy can use it as it stands.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

ED25519 = "ed25519"
ML_DSA_65 = "ml-dsa-65"
# What a signature means that names no scheme: a bare signature in a ``.sig``
# file, a ``riftsig/1`` envelope, the ``signature`` field of a license.
DEFAULT = ED25519

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")


class UnknownScheme(ValueError):
    """An identifier that is not in the registry."""


@dataclass(frozen=True)
class Scheme:
    id: str
    # As a person reads it, with where it is specified.
    title: str
    public_key_type: type
    private_key_type: type
    # A signature's length in bytes: every scheme here has one length.
    signature_bytes: int
    generate: Callable[[], Any]
    # (public key, signature, data) -> the signature is that key's, of that data.
    verify: Callable[[Any, bytes, bytes], bool]


def _library_verify(key: Any, signature: bytes, data: bytes) -> bool:
    """Both built-in key types check a signature the same way."""
    try:
        key.verify(signature, data)
    except InvalidSignature:
        return False
    return True


_REGISTRY: dict[str, Scheme] = {}


def register(scheme: Scheme) -> None:
    """Add a scheme. An identifier is taken once, and so is a kind of key:
    a key's scheme is read from the key, so two schemes cannot share one."""
    if not _ID_RE.fullmatch(scheme.id):
        raise ValueError(f"not a scheme identifier: {scheme.id!r}")
    if scheme.id in _REGISTRY:
        raise ValueError(f"scheme {scheme.id} is already registered")
    if any(s.public_key_type is scheme.public_key_type for s in _REGISTRY.values()):
        raise ValueError(f"a scheme for {scheme.public_key_type.__name__} is already registered")
    _REGISTRY[scheme.id] = scheme


register(
    Scheme(
        id=ED25519,
        title="Ed25519 (RFC 8032)",
        public_key_type=ed25519.Ed25519PublicKey,
        private_key_type=ed25519.Ed25519PrivateKey,
        signature_bytes=64,
        generate=ed25519.Ed25519PrivateKey.generate,
        verify=_library_verify,
    )
)
register(
    Scheme(
        id=ML_DSA_65,
        title="ML-DSA-65 (FIPS 204)",
        public_key_type=mldsa.MLDSA65PublicKey,
        private_key_type=mldsa.MLDSA65PrivateKey,
        signature_bytes=3309,
        generate=mldsa.MLDSA65PrivateKey.generate,
        verify=_library_verify,
    )
)


def known() -> tuple[str, ...]:
    """The identifiers of the registered schemes, in the order they were added."""
    return tuple(_REGISTRY)


def is_known(scheme_id: object) -> bool:
    return isinstance(scheme_id, str) and scheme_id in _REGISTRY


def get(scheme_id: str) -> Scheme:
    try:
        return _REGISTRY[scheme_id]
    except (KeyError, TypeError):
        raise UnknownScheme(
            f"{scheme_id!r} is not a signature scheme this RiftScope knows "
            f"(it knows: {', '.join(known())})"
        ) from None


def of_public_key(key: object) -> Scheme | None:
    """The scheme a public key object is of; None when no scheme takes it."""
    return next((s for s in _REGISTRY.values() if isinstance(key, s.public_key_type)), None)


def of_private_key(key: object) -> Scheme | None:
    return next((s for s in _REGISTRY.values() if isinstance(key, s.private_key_type)), None)


@lru_cache(maxsize=128)
def _loaded(public_key_pem: bytes) -> tuple[str, Any, bytes]:
    """(scheme id, key object, the PEM as the library writes it)."""
    try:
        key = serialization.load_pem_public_key(public_key_pem)
    except UnsupportedAlgorithm as e:
        raise ValueError(f"a key this build's cryptography library cannot read: {e}") from e
    scheme = of_public_key(key)
    if scheme is None:
        raise ValueError(
            f"not a public key of a scheme this RiftScope knows ({', '.join(known())})"
        )
    pem = key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return scheme.id, key, pem


def read_public_key(public_key_pem: bytes) -> tuple[str, bytes]:
    """(the scheme a PEM public key is of, the key as the library writes it,
    so its id does not depend on how the PEM was pasted). The scheme is read
    from the key, not from anything said about it. Raises ValueError for
    anything that is not a public key of a registered scheme."""
    try:
        scheme_id, _, pem = _loaded(bytes(public_key_pem))
    except TypeError as e:
        raise ValueError("not a public key") from e
    if scheme_id not in _REGISTRY:  # registered when it was loaded, not now
        _loaded.cache_clear()
        raise ValueError(
            f"not a public key of a scheme this RiftScope knows ({', '.join(known())})"
        )
    return scheme_id, pem


def scheme_of(public_key_pem: bytes) -> str:
    return read_public_key(public_key_pem)[0]


def verify(public_key_pem: bytes, data: bytes, signature: bytes, scheme: str | None = None) -> bool:
    """True iff ``signature`` is that key's signature over ``data``.

    ``scheme`` is what the signature says it is. A signature that names one
    scheme is never checked under a key of another: the key decides how a
    signature is checked, and the name has to agree with it. A name that is
    not in the registry is False here; a reader that wants to say why asks
    ``is_known`` first."""
    try:
        scheme_id, key, _ = _loaded(bytes(public_key_pem))
    except (ValueError, TypeError):
        return False
    found = _REGISTRY.get(scheme_id)
    if found is None or (scheme is not None and scheme != scheme_id):
        return False
    if len(signature) != found.signature_bytes:
        return False
    try:
        return bool(found.verify(key, bytes(signature), bytes(data)))
    except (ValueError, TypeError, UnsupportedAlgorithm):
        return False


def parse_required(text: str) -> tuple[str, ...]:
    """The schemes a setting such as ``RS_SIGNATURE_SCHEMES`` lists, in its
    order, each once. Raises ValueError with what to change: a name that is
    not registered must stop the installation from believing it is checking
    signatures of that kind."""
    names = [part.strip().lower() for part in text.replace(";", ",").split(",") if part.strip()]
    if not names:
        raise ValueError(f"it names no signature scheme; name one or more of: {', '.join(known())}")
    out: list[str] = []
    for name in names:
        if name not in _REGISTRY:
            raise ValueError(
                f"it names {name!r}, which is not a signature scheme this RiftScope knows "
                f"(it knows: {', '.join(known())})"
            )
        if name not in out:
            out.append(name)
    return tuple(out)
