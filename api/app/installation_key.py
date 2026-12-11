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
"""

from __future__ import annotations

import base64
import hashlib

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.config import get_settings
from app.offline import signing

ALG = "ed25519/v1"
# A fixed, non-secret label: the key derived here is for signing only, and is
# not the key that encrypts stored secrets (app/crypto.py).
_INFO = b"riftscope.installation-signing.v1"


def signer() -> signing.LocalSigner:
    secret = get_settings().secret_key.encode("utf-8")
    seed = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_INFO).derive(secret)
    return signing.LocalSigner(Ed25519PrivateKey.from_private_bytes(seed))


def fingerprint(public_key_pem: bytes | str) -> str:
    """SHA-256 (hex) of a public key's 32 raw bytes; '' if it is not an
    Ed25519 public key."""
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


def holds(statement: str, signature: str, public_key_pem: str) -> bool:
    """``signature`` is of ``statement``, under ``public_key_pem``."""
    try:
        raw = base64.b64decode(signature, validate=True)
    except ValueError:
        return False
    return signing.verify(public_key_pem.encode(), statement.encode(), raw)
