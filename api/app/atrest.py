"""Evidence and backups, encrypted under the data key.

app/crypto.py keeps the small secrets (a target's sign-in, a channel's token)
as Fernet tokens. What is encrypted here is of another size and kind: the proof
of a finding, a screenshot, an attached file, an authorization document, a
stored report, and the backup of all of it. It is encrypted with AES-256-GCM
under a key derived from the data key (``RS_DATA_KEY``, app/keys.py), one
derived key per use, and every encrypted value names the data key it is under.

Three shapes
------------
Bytes (a column of bytes)::

    RSE1 | key identifier (12 ASCII) | nonce (12) | ciphertext and tag

Text (a column of text), the same in printable form::

    rse1.<key identifier>.<base64url of nonce, ciphertext and tag>

A stream (a backup file), in pieces of at most a mebibyte, so that neither
side holds the whole file in memory::

    RSB1 | key identifier (12 ASCII) | nonce prefix (7)
    then, per piece:  length (4, big-endian) | ciphertext and tag

A piece's nonce is the prefix, the piece's number, and one byte that is 1 on
the last piece and 0 before it. A file cut short therefore ends on a piece
that is not marked last, or in the middle of one, and is refused; pieces
cannot be reordered, dropped or taken from another file.

What is not encrypted reads as it is
------------------------------------
A value stored before this existed has no header. ``decrypt_bytes`` and
``decrypt_text`` return such a value unchanged, so an installation reads its
earlier rows while they are being written again (``python -m app.keys
rotate``), and a run of that command that stops half way leaves everything
readable.

A value that has the header and does not open under any key this process
holds is returned unchanged too: it is an encrypted value whose key is missing
here, or an earlier stored text that merely begins like an encrypted one, and
the two cannot be told apart without the key. ``state_of_text`` and
``state_of_bytes`` call it unreadable, and the command that counts stored
values says how many there are.

The number in a header is the form
----------------------------------
``RSE1``, ``rse1.`` and ``RSB1`` each end in the number of the form: HKDF
(SHA-256) from the data key, AES-256-GCM. The readers go by it. A backup
that begins ``RSB2`` is refused as written by a later version, not as "not
a backup". A stored value that begins ``RSE2`` or ``rse2.`` and names a key
the way an encrypted value does is counted as unreadable and left as it is:
it is never taken for a plain value and encrypted a second time.

The backup command
------------------
``python -m app.atrest encrypt`` and ``python -m app.atrest decrypt`` copy standard
input to standard output through ``encrypt_stream`` and ``decrypt_stream``
(deploy/backup.sh, deploy/restore.sh). ``python -m app.atrest key`` prints the
identifier of the data key in use.
"""

from __future__ import annotations

import base64
import json
import os
import re
import struct
import sys
from typing import Any, BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy import LargeBinary, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.types import TypeDecorator

from app import keys

BYTES_MAGIC = b"RSE1"
TEXT_MAGIC = "rse1."
STREAM_MAGIC = b"RSB1"
NONCE = 12
_ID = keys.ID_CHARS
_BYTES_HEADER = len(BYTES_MAGIC) + _ID
_TAG = 16

_EVIDENCE_INFO = b"riftscope.evidence.v1"
_BACKUP_INFO = b"riftscope.backup.v1"

PIECE = 1024 * 1024
_STREAM_PREFIX = 7
_MAX_PIECE = PIECE + _TAG

# The three headers under a number other than this version's: the mark of a
# form a later version writes. (A key identifier is keys.ID_CHARS, twelve,
# hexadecimal characters.)
_LATER_BYTES = re.compile(rb"RSE[02-9][0-9a-f]{12}")
_LATER_TEXT = re.compile(r"rse[02-9]\.[0-9a-f]{12}\.")
_LATER_STREAM = re.compile(rb"RSB[02-9]")

# What ``state`` says of a stored value.
PLAIN, CURRENT, EARLIER, UNREADABLE = "plain", "current", "earlier", "unreadable"


class AtRestError(ValueError):
    """An encrypted stream that does not open: another key, cut short, or changed."""


def _derived(key: keys.Key, info: bytes) -> AESGCM:
    material = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(key.material)
    return AESGCM(material)


def _held(identifier: str) -> keys.Key | None:
    return next((k for k in keys.data_keys() if k.id == identifier), None)


# ── Bytes ───────────────────────────────────────────────────────────────────


def encrypt_bytes(plain: bytes) -> bytes:
    key = keys.data_key()
    header = BYTES_MAGIC + key.id.encode("ascii")
    nonce = os.urandom(NONCE)
    return header + nonce + _derived(key, _EVIDENCE_INFO).encrypt(nonce, plain, header)


def _split_bytes(stored: bytes) -> tuple[str, bytes, bytes, bytes] | None:
    """(key identifier, header, nonce, ciphertext) of a value that has the
    shape of an encrypted one; None for anything else."""
    if len(stored) < _BYTES_HEADER + NONCE + _TAG or not stored.startswith(BYTES_MAGIC):
        return None
    header = stored[:_BYTES_HEADER]
    try:
        identifier = header[len(BYTES_MAGIC) :].decode("ascii")
    except UnicodeDecodeError:
        return None
    body = stored[_BYTES_HEADER:]
    return identifier, header, body[:NONCE], body[NONCE:]


def _open(parts: tuple[str, bytes, bytes, bytes]) -> bytes | None:
    identifier, header, nonce, ciphertext = parts
    key = _held(identifier)
    if key is None:
        return None
    try:
        return _derived(key, _EVIDENCE_INFO).decrypt(nonce, ciphertext, header)
    except InvalidTag:
        return None


def decrypt_bytes(stored: bytes) -> bytes:
    """What was encrypted; a value that is not encrypted, unchanged."""
    parts = _split_bytes(stored)
    if parts is None:
        return stored
    plain = _open(parts)
    return stored if plain is None else plain


def later_form(stored: bytes | str) -> str:
    """The header of a stored value in a form a later version writes
    (``RSE2``, ``rse2``); "" for anything else."""
    if isinstance(stored, str):
        return stored[:4] if _LATER_TEXT.match(stored) else ""
    return stored[:4].decode("ascii") if _LATER_BYTES.match(stored) else ""


def state_of_bytes(stored: bytes) -> str:
    parts = _split_bytes(stored)
    if parts is None:
        return UNREADABLE if later_form(stored) else PLAIN
    if _open(parts) is None:
        # Sealed under a key this process lacks, or a stored file that only
        # begins like an encrypted one. A key identifier is twelve hexadecimal
        # characters: anything else was never written here.
        return UNREADABLE if _is_identifier(parts[0]) else PLAIN
    return CURRENT if parts[0] == keys.data_key().id else EARLIER


def _is_identifier(value: str) -> bool:
    return len(value) == _ID and all(c in "0123456789abcdef" for c in value)


# ── Text ────────────────────────────────────────────────────────────────────


def encrypt_text(plain: str) -> str:
    key = keys.data_key()
    header = (TEXT_MAGIC + key.id + ".").encode("ascii")
    nonce = os.urandom(NONCE)
    encrypted = _derived(key, _EVIDENCE_INFO).encrypt(nonce, plain.encode("utf-8"), header)
    return header.decode("ascii") + base64.urlsafe_b64encode(nonce + encrypted).decode("ascii")


def _split_text(stored: str) -> tuple[str, bytes, bytes, bytes] | None:
    if not stored.startswith(TEXT_MAGIC):
        return None
    identifier, dot, body = stored[len(TEXT_MAGIC) :].partition(".")
    if not dot or not _is_identifier(identifier):
        return None
    try:
        raw = base64.b64decode(body.encode("ascii"), altchars=b"-_", validate=True)
    except (ValueError, UnicodeEncodeError):
        return None
    if len(raw) < NONCE + _TAG:
        return None
    header = (TEXT_MAGIC + identifier + ".").encode("ascii")
    return identifier, header, raw[:NONCE], raw[NONCE:]


def decrypt_text(stored: str) -> str:
    """What was encrypted; a value that is not encrypted, unchanged."""
    parts = _split_text(stored)
    if parts is None:
        return stored
    plain = _open(parts)
    if plain is None:
        return stored
    return plain.decode("utf-8")


def state_of_text(stored: str) -> str:
    parts = _split_text(stored)
    if parts is None:
        return UNREADABLE if later_form(stored) else PLAIN
    if _open(parts) is None:
        return UNREADABLE
    return CURRENT if parts[0] == keys.data_key().id else EARLIER


# ── A stream ────────────────────────────────────────────────────────────────


def _piece_nonce(prefix: bytes, number: int, last: bool) -> bytes:
    return prefix + struct.pack(">I", number) + (b"\x01" if last else b"\x00")


def _read_exactly(source: BinaryIO, size: int) -> bytes:
    """Up to ``size`` bytes: fewer only at the end of the source. (A pipe
    hands over what it has, which is often less than was asked for.)"""
    parts: list[bytes] = []
    left = size
    while left:
        part = source.read(left)
        if not part:
            break
        parts.append(part)
        left -= len(part)
    return b"".join(parts)


def encrypt_stream(source: BinaryIO, sink: BinaryIO) -> int:
    """Seal everything ``source`` gives into ``sink``. Returns the number of
    plain bytes read."""
    key = keys.data_key()
    cipher = _derived(key, _BACKUP_INFO)
    prefix = os.urandom(_STREAM_PREFIX)
    header = STREAM_MAGIC + key.id.encode("ascii") + prefix
    sink.write(header)
    total = 0
    number = 0
    piece = _read_exactly(source, PIECE)
    while True:
        following = _read_exactly(source, PIECE) if len(piece) == PIECE else b""
        last = not following
        encrypted = cipher.encrypt(_piece_nonce(prefix, number, last), piece, header)
        sink.write(struct.pack(">I", len(encrypted)) + encrypted)
        total += len(piece)
        if last:
            break
        piece = following
        number += 1
        if number >= 2**32 - 1:
            raise AtRestError("too large to encrypt as one stream")
    sink.flush()
    return total


def decrypt_stream(source: BinaryIO, sink: BinaryIO) -> int:
    """Open an encrypted stream into ``sink``. Raises AtRestError, having written
    only pieces that were whole and unchanged, where the stream is not one,
    is under a key this process lacks, was cut short or was changed."""
    header = _read_exactly(source, len(STREAM_MAGIC) + _ID + _STREAM_PREFIX)
    if _LATER_STREAM.match(header):
        raise AtRestError(
            f"this file is in a form ({header[:4].decode('ascii')}) this version of RiftScope "
            f"does not read: a later version wrote it (this one reads "
            f"{STREAM_MAGIC.decode('ascii')}). Restore it with that version or a later one"
        )
    if len(header) < len(STREAM_MAGIC) + _ID + _STREAM_PREFIX or not header.startswith(
        STREAM_MAGIC
    ):
        raise AtRestError("this is not an encrypted RiftScope backup file")
    identifier = header[len(STREAM_MAGIC) : len(STREAM_MAGIC) + _ID].decode("ascii", "replace")
    key = _held(identifier)
    if key is None:
        raise AtRestError(
            f"this file is encrypted under the data key {identifier}, which this installation "
            "does not hold. Set RS_DATA_KEY to that key, or list it in RS_DATA_KEY_PREVIOUS"
        )
    cipher = _derived(key, _BACKUP_INFO)
    prefix = header[-_STREAM_PREFIX:]
    total = 0
    number = 0
    while True:
        size_bytes = _read_exactly(source, 4)
        if len(size_bytes) < 4:
            raise AtRestError("the file ends before its last piece: it was cut short")
        (size,) = struct.unpack(">I", size_bytes)
        if size < _TAG or size > _MAX_PIECE:
            raise AtRestError("the file is damaged (a piece of impossible size)")
        encrypted = _read_exactly(source, size)
        if len(encrypted) < size:
            raise AtRestError("the file ends in the middle of a piece: it was cut short")
        # Whether this is the last piece is not written down: it is the
        # piece that opens with the last-piece nonce. A full-size piece is
        # tried as an inner one first.
        plain: bytes | None = None
        last = False
        for candidate in (False, True) if size == _MAX_PIECE else (True, False):
            try:
                plain = cipher.decrypt(_piece_nonce(prefix, number, candidate), encrypted, header)
            except InvalidTag:
                continue
            last = candidate
            break
        if plain is None:
            raise AtRestError("the file was changed or damaged (a piece does not open)")
        sink.write(plain)
        total += len(plain)
        if last:
            if source.read(1):
                raise AtRestError("the file has data after its last piece")
            break
        number += 1
    sink.flush()
    return total


def stream_key(header: bytes) -> str | None:
    """The identifier of the data key an encrypted stream names; None where the
    bytes do not begin one."""
    if len(header) < len(STREAM_MAGIC) + _ID or not header.startswith(STREAM_MAGIC):
        return None
    identifier = header[len(STREAM_MAGIC) : len(STREAM_MAGIC) + _ID].decode("ascii", "replace")
    return identifier if _is_identifier(identifier) else None


# ── Column types ────────────────────────────────────────────────────────────
#
# A model that declares a column with one of these stores it encrypted and
# reads it back plain: the code that uses the model does not change. What a
# query sends to the database to compare with such a column is encrypted too,
# and differently each time, so such a column cannot be searched or compared
# in SQL; nothing does (tests/test_atrest_columns.py holds the list).


class EncryptedBytes(TypeDecorator[bytes]):
    impl = LargeBinary
    cache_ok = True

    def process_bind_param(self, value: bytes | None, dialect: Any) -> bytes | None:
        return None if value is None else encrypt_bytes(bytes(value))

    def process_result_value(self, value: bytes | None, dialect: Any) -> bytes | None:
        return None if value is None else decrypt_bytes(bytes(value))


class EncryptedText(TypeDecorator[str]):
    impl = Text
    cache_ok = True

    def process_bind_param(self, value: str | None, dialect: Any) -> str | None:
        return None if value is None else encrypt_text(value)

    def process_result_value(self, value: str | None, dialect: Any) -> str | None:
        return None if value is None else decrypt_text(value)


class EncryptedJSON(TypeDecorator[Any]):
    """A JSON list, stored as one encrypted JSON string. A value stored
    before this (a list) reads as it is. One that does not open under any key
    held reads as an empty list: what reads these columns goes through a list
    of pairs, and a string in its place would fail the page that shows the
    finding. The body beside it then reads as stored, its digest no longer
    matches, and the system check counts the value as unreadable."""

    impl = JSONB
    cache_ok = True

    def process_bind_param(self, value: Any, dialect: Any) -> Any:
        if value is None:
            return None
        return encrypt_text(json.dumps(value, ensure_ascii=False, separators=(",", ":")))

    def process_result_value(self, value: Any, dialect: Any) -> Any:
        if not isinstance(value, str):
            return value
        parts = _split_text(value)
        if parts is None:
            return [] if later_form(value) else value
        plain = _open(parts)
        return [] if plain is None else json.loads(plain)


def state_of_json(stored: Any) -> str:
    return state_of_text(stored) if isinstance(stored, str) else PLAIN


USAGE = (
    "usage: python -m app.atrest encrypt|decrypt|key\n"
    "       (encrypt and decrypt: standard input to standard output)"
)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args not in (["encrypt"], ["decrypt"], ["key"]):
        print(USAGE, file=sys.stderr)
        return 2
    try:
        if args == ["key"]:
            print(keys.data_key().id)
        elif args == ["encrypt"]:
            encrypt_stream(sys.stdin.buffer, sys.stdout.buffer)
        else:
            decrypt_stream(sys.stdin.buffer, sys.stdout.buffer)
    except (AtRestError, keys.NotHeld) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
