"""This installation's signing key.

One Ed25519 key signs what the installation vouches for: the checkpoints of
its audit log (app/audit_checkpoints.py) and the manifest of a released
report (app/reporting/manifest.py). Each signed statement names what it is,
so one cannot be passed off as the other.

The key's seed is derived from the application secret (``RS_SECRET_KEY``)
with HKDF-SHA-256 under a label of its own. It exists in memory only and is
not in the database. It is as well kept as that secret is: whoever holds the
secret holds this key. Its fingerprint is what an operator writes down
outside the installation.

Every statement names how it was signed, in its ``alg`` field, inside what is
signed: ``<scheme>/v1``, where the scheme is one of the registry's
(app/offline/schemes.py) and ``v1`` says the signature is over the
statement's UTF-8 text exactly as it is kept. Verification reads that name
and goes through the registry: a statement that names a scheme this build
does not know, or none, is refused with a reason, and a statement is never
checked under a key of another scheme than the one it names. Today the key
is Ed25519 and every statement says ``ed25519/v1``; a key of another scheme
would need only ``signer`` to change (docs/adr/0030-crypto-agility.md).
"""

from __future__ import annotations

import base64
import hashlib
import json

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app import keys
from app.offline import schemes, signing

# What statements signed here name: this key's scheme, and the form below.
ALG = "ed25519/v1"
# How the signature relates to the statement. v1: over its UTF-8 text.
_FORM = "v1"
# A fixed, non-secret label: the key derived here is for signing only, and is
# not the key that encrypts stored secrets (app/crypto.py).
_INFO = b"riftscope.installation-signing.v1"


def signer() -> signing.LocalSigner:
    secret = keys.session_secret().encode("utf-8")
    seed = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_INFO).derive(secret)
    return signing.LocalSigner(Ed25519PrivateKey.from_private_bytes(seed))


def fingerprint(public_key_pem: bytes | str) -> str:
    """SHA-256 (hex) of a public key's raw bytes (32 for Ed25519); '' if it
    is not a key that has a raw form."""
    pem = public_key_pem.encode() if isinstance(public_key_pem, str) else public_key_pem
    try:
        key = serialization.load_pem_public_key(pem)
        raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    except (ValueError, TypeError):
        return ""
    return hashlib.sha256(raw).hexdigest()


def sign(statement: str) -> tuple[str, str, str]:
    """Sign ``statement`` as written. Returns the signature (base64), the
    public key (PEM) and its fingerprint."""
    key = signer()
    pem = key.public_key_pem().decode()
    signature = base64.b64encode(key.sign(statement.encode())).decode("ascii")
    return signature, pem, fingerprint(pem)


def known_algs() -> tuple[str, ...]:
    """The names a statement may give for its signature."""
    return tuple(f"{name}/{_FORM}" for name in schemes.known())


def scheme_of(alg: object) -> str | None:
    """The registered scheme an identifier such as ``ed25519/v1`` stands
    for; None for a name this build does not know."""
    if not isinstance(alg, str):
        return None
    name, slash, form = alg.partition("/")
    if not slash or form != _FORM or not schemes.is_known(name):
        return None
    return name


def named_alg(statement: str) -> object:
    """What a statement says it was signed with; None where it says nothing
    (it is not JSON, not an object, or has no ``alg``)."""
    try:
        said = json.loads(statement)
    except ValueError:
        return None
    return said.get("alg") if isinstance(said, dict) else None


NOT_OF_STATEMENT = "its signature is not of its statement."


def problem(statement: str, signature: str, public_key_pem: str) -> str:
    """Why ``signature`` is not accepted as the signature of ``statement``
    under ``public_key_pem``; "" when it holds. A sentence about "it"."""
    alg = named_alg(statement)
    if alg is None:
        return (
            "its statement names no signature algorithm: every statement RiftScope signs names one."
        )
    scheme = scheme_of(alg)
    if scheme is None:
        return (
            f"its statement names a signature algorithm this RiftScope does not know "
            f"({str(alg)[:40]}; it knows {', '.join(known_algs())}). Upgrade RiftScope first."
        )
    try:
        raw = base64.b64decode(signature, validate=True)
    except ValueError:
        return NOT_OF_STATEMENT
    if not schemes.verify(public_key_pem.encode(), statement.encode(), raw, scheme):
        return NOT_OF_STATEMENT
    return ""


def holds(statement: str, signature: str, public_key_pem: str) -> bool:
    """``signature`` is of ``statement``, under ``public_key_pem``, by the
    scheme the statement names."""
    return not problem(statement, signature, public_key_pem)
