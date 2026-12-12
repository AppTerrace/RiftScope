"""Symmetric encryption for the secrets stored in the database.

A target's sign-in secret, a notification channel's, a tracker's token, the
model's API key, a second factor's seed: each is encrypted before it touches
the database. The key is the installation's data key (app/keys.py): its own
secret, ``RS_DATA_KEY``, or, where that is not set, one derived from
``RS_SECRET_KEY`` as before the two were separate.

Fernet gives authenticated encryption (AES-128-CBC + HMAC-SHA256) with a
versioned token format, so a tampered or truncated ciphertext fails closed.

What is stored names the key it was encrypted under::

    rsk1.<key identifier>.<Fernet token>

so that a changed key can be told from a damaged ciphertext, and what still
depends on an earlier key can be counted and written again
(``python -m app.keys status`` and ``rotate``). A ciphertext from before
keys had identifiers is a bare Fernet token; it is tried against every key
this process holds.

``rsk1`` is also the name of the form: Fernet, as above. The reader goes by
it. A value that begins ``rsk2.`` (or any other number) was written by a
version of RiftScope that seals secrets another way; it is refused with that
said, not tried as a Fernet token and reported as damaged. (A Fernet token
is base64 of a text that begins with the byte 0x80, so it begins with "g":
no earlier, unnamed value can be mistaken for a later form.)
"""

from __future__ import annotations

import json
import re
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from app import keys

_ENVELOPE = b"rsk1"
# The same shape under another number: a form this version does not write.
_OTHER_FORM = re.compile(rb"(rsk[0-9]{1,3})\.")
# A ciphertext that names no key (written before keys had identifiers).
UNNAMED = ""


class SecretDecryptError(Exception):
    """Raised when a stored secret cannot be decrypted (a key this process
    does not hold, or a tampered ciphertext)."""


def form_of(token: bytes) -> str:
    """The form ``token`` says it is in: ``rsk1`` for what this version
    writes, another ``rsk<n>`` for one it does not read, "" for a value that
    names none (a bare Fernet token from before keys had identifiers)."""
    found = _OTHER_FORM.match(bytes(token))
    return found.group(1).decode("ascii") if found else ""


def key_of(token: bytes) -> str:
    """The identifier of the key ``token`` says it was encrypted under;
    ``UNNAMED`` for a ciphertext that names none."""
    return _split(bytes(token))[0]


def _split(token: bytes) -> tuple[str, bytes]:
    if token.startswith(_ENVELOPE + b"."):
        _, _, rest = token.partition(b".")
        named, dot, body = rest.partition(b".")
        if dot and named:
            return named.decode("ascii", "replace"), body
    return UNNAMED, token


def encrypt_bytes(plaintext: bytes) -> bytes:
    key = keys.data_key()
    sealed = Fernet(key.material).encrypt(plaintext)
    return _ENVELOPE + b"." + key.id.encode("ascii") + b"." + sealed


def decrypt_bytes(token: bytes) -> bytes:
    form = form_of(token)
    if form not in ("", _ENVELOPE.decode("ascii")):
        raise SecretDecryptError(
            f"stored secret is in a form ({form}) this version of RiftScope does not read: "
            "a later version wrote it. Upgrade RiftScope to that version or a later one"
        )
    named, body = _split(bytes(token))
    held = keys.data_keys()
    if named != UNNAMED:
        held = [k for k in held if k.id == named]
    for key in held:
        try:
            return Fernet(key.material).decrypt(body)
        except InvalidToken:
            continue
    raise SecretDecryptError("stored secret could not be decrypted")


def is_current(token: bytes) -> bool:
    """Whether ``token`` is encrypted under the key in use."""
    held = keys.data_keys()
    return bool(held) and key_of(token) == held[0].id


def encrypt_json(value: dict[str, Any]) -> bytes:
    """Encrypt a JSON-serialisable mapping of secret fields."""
    return encrypt_bytes(json.dumps(value, separators=(",", ":")).encode("utf-8"))


def decrypt_json(token: bytes | None) -> dict[str, Any]:
    """Decrypt a mapping written by :func:`encrypt_json`; ``{}`` for no secret."""
    if not token:
        return {}
    data = json.loads(decrypt_bytes(bytes(token)).decode("utf-8"))
    return data if isinstance(data, dict) else {}
