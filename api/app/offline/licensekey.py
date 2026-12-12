"""License keys and offline activation requests: a license as text.

A **license key** is a signed license document (canonical payload, Ed25519
signature, key id) packed into one string of grouped characters, so it can be
sent in an email or a ticket and pasted into RiftScope. Nothing new is signed:
the key carries the same signature over the same payload bytes, and RiftScope
verifies it exactly as it verifies a ``.riftlicense`` file, fully offline.

The prefix and the version byte are the form's identifier, and the form fixes
the scheme: ``RSK1`` version 1 is one Ed25519 signature of 64 bytes, and has
no room for a scheme's name, a second signature or a certificate. A key
therefore cannot meet an installation that requires another scheme
(``RS_SIGNATURE_SCHEMES``); such a license travels as a file. A form that
could would be a new prefix (docs/adr/0030-crypto-agility.md, open points).

An **activation request** is what an installation that cannot reach the Update
Server sends to the vendor to have its license bound to it. It is not signed
(an installation holds no key); its checksum catches a mistyped one.

The format is part of the licensing contract (``docs/licensing.md`` §8). This
module and the Update Server's ``riftdefs/licensekey.py`` are the same code.

    text  = PREFIX "-" (groups of five Crockford base32 characters, joined by "-")
    bytes = VERSION (1 byte, 1) | body | CRC-32 of VERSION and body (4 bytes, big-endian)
    RSK1 (license key):          body = key id (8 bytes) | signature (64) | deflate(payload)
    RSR1 (activation request):   body = deflate(canonical request JSON)

Deflate is raw (wbits -15) with the preset dictionary ``ZDICT``, which makes a
key about 300 characters instead of 700. The dictionary is fixed for version 1:
changing it is a new prefix.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import zlib
from datetime import date
from typing import Any

KEY_PREFIX = "RSK1"
REQUEST_PREFIX = "RSR1"
VERSION = 1
REQUEST_FORMAT = "riftactivation-request/1"
# A key or request much longer than this is not one.
MAX_TEXT = 8192
# What a key's payload may inflate to (a license file is at most 64 KB).
MAX_PAYLOAD = 64 * 1024
_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_DECODE = {c: i for i, c in enumerate(_ALPHABET)} | {"O": 0, "I": 1, "L": 1}
_KEY_ID = re.compile(r"^[0-9a-f]{16}$")
_INSTANCE = re.compile(r"^rsi_[0-9a-f]{32}$")
_SIGNATURE_BYTES = 64

ZDICT = (
    b'{"activation":"required","add_ons":["mobile"],"edition":"enterprise","professional",'
    b'"standard","expires_at":"20","format":"riftlicense/2","grace_days":14,"instance":"rsi_",'
    b'"issued_at":"20","license_id":"RS-","limits":{"active_targets":,"concurrent_scans":,'
    b'"organizations":,"seats":},"modules":["focus","mobile","reporting","scanning"],"org":"",'
    b'"target_cap":,"term":"subscription","perpetual","trial","engagement","updates":{"channels":'
    b'["early","internal","stable"],"max_instances":,"packages":["apk-rules","cve-db",'
    b'"nuclei-templates","probe-lists","remediation-kb","taxonomy","web-rules"],"tier":"until":"20'
    b'"engine":"format":"riftactivation-request/1","requested_at":"20'
)


class LicenseKeyError(ValueError):
    """Text that is not a license key or activation request, said plainly."""


# ── Crockford base32 ─────────────────────────────────────────────────────────


def _b32encode(data: bytes) -> str:
    bits = int.from_bytes(data, "big") if data else 0
    nbits = len(data) * 8
    chars = -(-nbits // 5)
    bits <<= chars * 5 - nbits
    return "".join(_ALPHABET[(bits >> (5 * (chars - 1 - i))) & 31] for i in range(chars))


def _b32decode(text: str) -> bytes:
    value = 0
    for c in text:
        digit = _DECODE.get(c)
        if digit is None:
            raise LicenseKeyError(f"‘{c}’ is not a character a key can contain")
        value = (value << 5) | digit
    nbytes = len(text) * 5 // 8
    return (value >> (len(text) * 5 - nbytes * 8)).to_bytes(nbytes, "big")


# ── Framing ──────────────────────────────────────────────────────────────────


def _deflate(data: bytes) -> bytes:
    c = zlib.compressobj(9, zlib.DEFLATED, -15, 9, zlib.Z_DEFAULT_STRATEGY, ZDICT)
    return c.compress(data) + c.flush()


def _inflate(data: bytes) -> bytes:
    d = zlib.decompressobj(-15, ZDICT)
    try:
        out = d.decompress(data, MAX_PAYLOAD)
    except zlib.error as e:
        raise LicenseKeyError("The key is damaged: its contents do not unpack") from e
    if d.unconsumed_tail or not d.eof:
        raise LicenseKeyError("The key is damaged or too large")
    return out


def _wrap(prefix: str, body: bytes) -> str:
    framed = bytes([VERSION]) + body
    framed += zlib.crc32(framed).to_bytes(4, "big")
    text = _b32encode(framed)
    return prefix + "-" + "-".join(text[i : i + 5] for i in range(0, len(text), 5))


def _unwrap(prefix: str, text: str, what: str) -> bytes:
    if not isinstance(text, str) or len(text) > MAX_TEXT:
        raise LicenseKeyError(f"This is not {what}")
    compact = re.sub(r"[\s\-]", "", text).upper()
    if not compact.startswith(prefix):
        # The same letters under another number: a form this version does
        # not read, which is not the same as "not a key".
        if compact[:3] == prefix[:3] and compact[3:4].isdigit():
            raise LicenseKeyError(
                f"This {compact[:4]} key is of a newer kind (this RiftScope reads {prefix}); "
                "upgrade RiftScope first"
            )
        raise LicenseKeyError(f"This is not {what}: it should start with {prefix}-")
    framed = _b32decode(compact[len(prefix) :])
    if len(framed) < 6:
        raise LicenseKeyError(f"This is not {what}: it is too short")
    body, crc = framed[:-4], framed[-4:]
    if zlib.crc32(body).to_bytes(4, "big") != crc:
        raise LicenseKeyError(
            f"The {what.removeprefix('a ').removeprefix('an ')} is incomplete or mistyped; "
            "paste the whole of it"
        )
    if body[0] != VERSION:
        raise LicenseKeyError(f"This {prefix} key is of a newer kind; upgrade RiftScope first")
    return body[1:]


# ── License keys ─────────────────────────────────────────────────────────────


def encode_license(document: bytes) -> str:
    """A license key for a ``.riftlicense`` document ({payload, signature, key_id})."""
    try:
        wrapper = json.loads(document.decode("utf-8"))
        payload = wrapper["payload"]
        if "signature" not in wrapper and "riftsig" in wrapper:
            raise LicenseKeyError(
                "This license has no Ed25519 signature, and a license key carries that one "
                "kind only. Send it as a file"
            )
        signature = base64.b64decode(wrapper["signature"], validate=True)
        key_id = wrapper["key_id"]
    except LicenseKeyError:
        raise
    except (UnicodeDecodeError, ValueError, KeyError, TypeError, binascii.Error) as e:
        raise LicenseKeyError("This is not a license document") from e
    if not isinstance(payload, str) or len(signature) != _SIGNATURE_BYTES:
        raise LicenseKeyError("This is not a license document")
    # A key has room for one Ed25519 signature and no more. A license that
    # carries others (``riftsig``) loses them here: where the installation
    # requires a second scheme, the license goes as a file.
    if not isinstance(key_id, str) or not _KEY_ID.fullmatch(key_id):
        raise LicenseKeyError("This license's key id cannot be written into a key")
    body = bytes.fromhex(key_id) + signature + _deflate(payload.encode("utf-8"))
    return _wrap(KEY_PREFIX, body)


def decode_license(text: str) -> bytes:
    """The ``.riftlicense`` document a license key holds. Its signature is not
    checked here: install or verify the result as a license file."""
    body = _unwrap(KEY_PREFIX, text, "a license key")
    if len(body) <= 8 + _SIGNATURE_BYTES:
        raise LicenseKeyError("This is not a license key: it is too short")
    key_id, signature = body[:8].hex(), body[8 : 8 + _SIGNATURE_BYTES]
    try:
        payload = _inflate(body[8 + _SIGNATURE_BYTES :]).decode("utf-8")
    except UnicodeDecodeError as e:
        raise LicenseKeyError("The key is damaged: its contents are not text") from e
    wrapper = {
        "payload": payload,
        "signature": base64.b64encode(signature).decode("ascii"),
        "key_id": key_id,
    }
    return json.dumps(wrapper, indent=2).encode("utf-8")


def is_license_key(text: str) -> bool:
    """Whether ``text`` sets out to be a license key, of this form or of a
    later one (``RSK2-…``, which ``decode_license`` refuses by name)."""
    if not isinstance(text, str):
        return False
    start = text.lstrip().upper()[: len(KEY_PREFIX)]
    return start[:3] == KEY_PREFIX[:3] and start[3:4].isdigit()


# ── Activation requests ──────────────────────────────────────────────────────


def _canonical(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def encode_request(
    *, license_id: str, instance: str, org: str, engine: str, requested_at: date
) -> str:
    """An installation's activation request, to send to the vendor."""
    request = {
        "format": REQUEST_FORMAT,
        "license_id": license_id,
        "instance": instance,
        "org": org,
        "engine": engine,
        "requested_at": requested_at.isoformat(),
    }
    _check_request(request)
    return _wrap(REQUEST_PREFIX, _deflate(_canonical(request)))


def _text(value: object, max_len: int, field: str) -> str:
    if not isinstance(value, str) or not value or len(value) > max_len or "\x00" in value:
        raise LicenseKeyError(f"The activation request's {field} is not valid")
    return value


def _check_request(request: dict[str, Any]) -> dict[str, Any]:
    if request.get("format") != REQUEST_FORMAT:
        raise LicenseKeyError("This is not an activation request RiftScope made")
    out = {
        "license_id": _text(request.get("license_id"), 100, "license id"),
        "instance": _text(request.get("instance"), 40, "installation id"),
        "org": _text(request.get("org"), 200, "organization"),
        "engine": _text(request.get("engine"), 40, "version"),
        "requested_at": _text(request.get("requested_at"), 10, "date"),
    }
    if not _INSTANCE.fullmatch(out["instance"]):
        raise LicenseKeyError("The activation request's installation id is not valid")
    try:
        date.fromisoformat(out["requested_at"])
    except ValueError as e:
        raise LicenseKeyError("The activation request's date is not valid") from e
    return out


def decode_request(text: str) -> dict[str, str]:
    """The fields of an activation request: license_id, instance, org, engine,
    requested_at."""
    raw = _inflate(_unwrap(REQUEST_PREFIX, text, "an activation request"))
    try:
        request = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise LicenseKeyError("The activation request is damaged") from e
    if not isinstance(request, dict):
        raise LicenseKeyError("The activation request is damaged")
    return _check_request(request)
