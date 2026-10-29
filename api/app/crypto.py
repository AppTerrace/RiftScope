"""Symmetric encryption for secrets stored at rest (target scan credentials).

Target auth secrets — a bearer token, a session cookie, an API key, a login
password — are encrypted before they touch the database and only decrypted in
the worker that performs the login. The key is derived from the application
``secret_key`` (the same value that already protects sessions) via HKDF, so no
new secret has to be provisioned; rotating ``RS_SECRET_KEY`` rotates this key
too (and, like sessions, invalidates anything encrypted under the old one).

Fernet gives us authenticated encryption (AES-128-CBC + HMAC-SHA256) with a
versioned token format, so a tampered or truncated ciphertext fails closed.
"""

from __future__ import annotations

import base64
import json
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.config import get_settings

# A fixed, non-secret context label so the derived key is specific to this use
# and can't be confused with a key derived for some other purpose later.
_INFO = b"riftscope.target-auth.v1"


class SecretDecryptError(Exception):
    """Raised when a stored secret cannot be decrypted (wrong/rotated key or
    tampered ciphertext)."""


def _fernet() -> Fernet:
    secret = get_settings().secret_key.encode("utf-8")
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_INFO)
    key = base64.urlsafe_b64encode(hkdf.derive(secret))
    return Fernet(key)


def encrypt_bytes(plaintext: bytes) -> bytes:
    return _fernet().encrypt(plaintext)


def decrypt_bytes(token: bytes) -> bytes:
    try:
        return _fernet().decrypt(token)
    except InvalidToken as e:
        raise SecretDecryptError("stored secret could not be decrypted") from e


def encrypt_json(value: dict[str, Any]) -> bytes:
    """Encrypt a JSON-serialisable mapping of secret fields."""
    return encrypt_bytes(json.dumps(value, separators=(",", ":")).encode("utf-8"))


def decrypt_json(token: bytes | None) -> dict[str, Any]:
    """Decrypt a mapping written by :func:`encrypt_json`; ``{}`` for no secret."""
    if not token:
        return {}
    data = json.loads(decrypt_bytes(bytes(token)).decode("utf-8"))
    return data if isinstance(data, dict) else {}
