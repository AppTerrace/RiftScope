"""How an APK is signed, and with what certificate.

Two places hold signatures:

  - **v1 (JAR signing)** — ``META-INF/*.RSA|DSA|EC``, a PKCS#7 block per signer;
  - **v2 / v3 (APK Signature Scheme)** — the *APK Signing Block*, which sits in
    the file just before the ZIP central directory.

Nothing is verified here: the question is which schemes are present and what
the signing certificate looks like (a debug certificate, a weak hash, a short
key), not whether the signature is valid. The platform decides that at install.
"""

from __future__ import annotations

import hashlib
import struct
import warnings
from dataclasses import dataclass, field
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding, pkcs7

from app.apk.container import ApkArchive, Incomplete

_MAGIC = b"APK Sig Block 42"
_V2_ID = 0x7109871A
_V3_ID = 0xF05368C0
_V31_ID = 0x1B93AD61
MAX_SIGNING_BLOCK = 32 * 1024 * 1024
_SCHEME_IDS = frozenset({_V2_ID, _V3_ID, _V31_ID})
MAX_BLOCK_PAIRS = 100_000
MAX_V1_BLOCK = 1024 * 1024
MAX_CERTIFICATES = 16
_V1_SUFFIXES = (".RSA", ".DSA", ".EC")


@dataclass
class Certificate:
    subject: str
    issuer: str
    sha256: str
    not_before: str
    not_after: str
    signature_hash: str  # "sha256", "sha1", "md5", …; "" when unknown
    key_type: str  # "RSA", "EC", "DSA", …
    key_bits: int
    debug: bool
    # The certificate's own algorithm identifiers, for the cryptographic
    # inventory (app/crypto_inventory.py): its key's, and the algorithm it is
    # signed with by name and identifier. "" where one could not be read, and
    # in an analysis kept before these were recorded.
    key_oid: str = ""
    signature_algorithm: str = ""
    signature_algorithm_oid: str = ""

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class SigningInfo:
    v1: bool = False
    v2: bool = False
    v3: bool = False
    certificates: list[Certificate] = field(default_factory=list)
    # Why part of this could not be read ("" = everything was).
    detail: str = ""
    # There is an APK Signing Block and it could not be walked: which schemes
    # signed the app is then not known, and "none" would be a guess.
    block_unreadable: bool = False

    @property
    def signed(self) -> bool:
        return self.v1 or self.v2 or self.v3

    @property
    def schemes(self) -> list[str]:
        return [name for name, on in (("v1", self.v1), ("v2", self.v2), ("v3", self.v3)) if on]


def _identifier(cert: x509.Certificate, which: str) -> tuple[str, str]:
    """(dotted identifier, the library's name for it or "") of one of a
    certificate's algorithm identifiers; ("", "") where it cannot be read."""
    try:
        oid = getattr(cert, which)
        name = str(getattr(oid, "_name", "") or "")
        return str(oid.dotted_string), "" if name == "Unknown OID" else name
    except Exception:  # noqa: BLE001 — whatever the parser makes of an odd certificate
        return "", ""


def _describe(cert: x509.Certificate) -> Certificate:
    subject = cert.subject.rfc4514_string()
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        key_type, bits = "RSA", key.key_size
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key_type, bits = "EC", key.curve.key_size
    elif isinstance(key, dsa.DSAPublicKey):
        key_type, bits = "DSA", key.key_size
    else:
        key_type, bits = type(key).__name__.replace("PublicKey", ""), 0
    try:
        algorithm = cert.signature_hash_algorithm
        signature_hash = algorithm.name if algorithm is not None else ""
    except Exception:  # noqa: BLE001 — an algorithm the library does not know
        signature_hash = ""
    key_oid, _key_name = _identifier(cert, "public_key_algorithm_oid")
    signature_oid, signature_name = _identifier(cert, "signature_algorithm_oid")
    der = cert.public_bytes(Encoding.DER)
    return Certificate(
        subject=subject[:300],
        issuer=cert.issuer.rfc4514_string()[:300],
        sha256=hashlib.sha256(der).hexdigest(),
        not_before=cert.not_valid_before_utc.date().isoformat(),
        not_after=cert.not_valid_after_utc.date().isoformat(),
        signature_hash=signature_hash,
        key_type=key_type,
        key_bits=bits,
        # What the Android build tools name the certificate of a debug keystore.
        debug="CN=Android Debug" in subject,
        key_oid=key_oid,
        signature_algorithm=signature_name or signature_oid,
        signature_algorithm_oid=signature_oid,
    )


def _add(info: SigningInfo, cert: x509.Certificate) -> None:
    described = _describe(cert)
    if len(info.certificates) < MAX_CERTIFICATES and all(
        c.sha256 != described.sha256 for c in info.certificates
    ):
        info.certificates.append(described)


def _read_v1(apk: ApkArchive, info: SigningInfo) -> None:
    blocks = [
        n
        for n in apk.names
        if n.upper().startswith("META-INF/")
        and n.upper().endswith(_V1_SUFFIXES)
        and "/" not in n[9:]
    ]
    info.v1 = bool(blocks)
    for name in blocks[:4]:
        try:
            block = apk.read(name, MAX_V1_BLOCK)
            with warnings.catch_warnings():
                # Old signers wrote BER; the library reads it and warns each time.
                warnings.simplefilter("ignore")
                certs = pkcs7.load_der_pkcs7_certificates(block)
            for cert in certs:
                _add(info, cert)
        except Incomplete as e:
            info.detail = info.detail or str(e)
        except Exception as e:  # noqa: BLE001 — a malformed signature block
            info.detail = info.detail or f"{name} could not be parsed ({type(e).__name__})"


def _sequence(data: bytes) -> list[bytes]:
    """The members of a sequence of uint32-length-prefixed values."""
    out: list[bytes] = []
    pos = 0
    while pos + 4 <= len(data) and len(out) < 64:
        (n,) = struct.unpack_from("<I", data, pos)
        pos += 4
        if n > len(data) - pos:
            break
        out.append(data[pos : pos + n])
        pos += n
    return out


class _BlockDamaged(Exception):
    """There is an APK Signing Block, and it cannot be walked."""


def _signing_block(apk: ApkArchive) -> dict[int, bytes]:
    """The id → value pairs of the APK Signing Block that name a signature
    scheme; empty when the archive has no such block. Raises
    :class:`_BlockDamaged` when it has one that cannot be read: that is not
    the same as an app nobody signed."""
    cd = apk.central_directory_offset
    if cd < 32:
        return {}
    with open(apk.path, "rb") as fh:
        fh.seek(cd - 24)
        tail = fh.read(24)
        if len(tail) != 24 or tail[8:] != _MAGIC:
            return {}
        (size,) = struct.unpack_from("<Q", tail, 0)
        # ``size`` counts everything after the leading size field.
        if size < 24 or size > MAX_SIGNING_BLOCK or size + 8 > cd:
            raise _BlockDamaged("its size is not one the file can hold")
        fh.seek(cd - size)
        body = fh.read(size - 24)
    pairs: dict[int, bytes] = {}
    pos = 0
    # Other pairs (padding, a store's stamp, source stamps) may come first and
    # in any number; only the scheme blocks are kept.
    for _ in range(MAX_BLOCK_PAIRS):
        if pos + 12 > len(body):
            break
        (n,) = struct.unpack_from("<Q", body, pos)
        if n < 4 or n > len(body) - pos - 8:
            raise _BlockDamaged("a length in it runs past its end")
        (key,) = struct.unpack_from("<I", body, pos + 8)
        if key in _SCHEME_IDS:
            pairs.setdefault(key, body[pos + 12 : pos + 8 + n])
        pos += 8 + n
    else:
        raise _BlockDamaged(f"it holds more than {MAX_BLOCK_PAIRS:,} entries")
    return pairs


def _read_block_certificates(value: bytes, info: SigningInfo) -> None:
    """Certificates out of a v2 or v3 scheme block: signers → signer → signed
    data → (digests, certificates, …)."""
    outer = _sequence(value)
    if not outer:
        return
    for signer in _sequence(outer[0]):
        fields = _sequence(signer)
        if not fields:
            continue
        signed_data = _sequence(fields[0])
        if len(signed_data) < 2:
            continue
        for der in _sequence(signed_data[1]):
            try:
                _add(info, x509.load_der_x509_certificate(der))
            except Exception as e:  # noqa: BLE001 — not a certificate
                info.detail = (
                    info.detail or f"a certificate could not be parsed ({type(e).__name__})"
                )


def read(apk: ApkArchive) -> SigningInfo:
    info = SigningInfo()
    _read_v1(apk, info)
    try:
        pairs = _signing_block(apk)
    except OSError as e:
        pairs = {}
        info.detail = info.detail or f"the signing block could not be read ({type(e).__name__})"
    except _BlockDamaged as e:
        pairs = {}
        info.block_unreadable = True
        info.detail = info.detail or f"the APK Signing Block could not be read: {e}"
    info.v2 = _V2_ID in pairs
    info.v3 = _V3_ID in pairs or _V31_ID in pairs
    for key in (_V3_ID, _V31_ID, _V2_ID):
        if key in pairs:
            before = len(info.certificates)
            _read_block_certificates(pairs[key], info)
            if len(info.certificates) == before and not _names_known_signer(pairs[key], info):
                # A scheme block that names no certificate that could be read
                # is a damaged one: who signed the app is then not known, and
                # the check must not pass for having found nothing wrong.
                info.detail = info.detail or (
                    "the APK signature scheme block names no certificate that could be read"
                )
    return info


def _names_known_signer(value: bytes, info: SigningInfo) -> bool:
    """Did the block's certificates parse, and only repeat ones already read
    (from the v1 signature, or another scheme's block)?"""
    probe = SigningInfo()
    _read_block_certificates(value, probe)
    return bool(probe.certificates) and not probe.detail
