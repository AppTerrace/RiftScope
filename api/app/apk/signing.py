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

    @property
    def signed(self) -> bool:
        return self.v1 or self.v2 or self.v3

    @property
    def schemes(self) -> list[str]:
        return [name for name, on in (("v1", self.v1), ("v2", self.v2), ("v3", self.v3)) if on]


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


def _signing_block(apk: ApkArchive) -> dict[int, bytes]:
    """The id → value pairs of the APK Signing Block; empty when there is none."""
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
            return {}
        fh.seek(cd - size)
        body = fh.read(size - 24)
    pairs: dict[int, bytes] = {}
    pos = 0
    while pos + 12 <= len(body) and len(pairs) < 64:
        (n,) = struct.unpack_from("<Q", body, pos)
        if n < 4 or n > len(body) - pos - 8:
            break
        (key,) = struct.unpack_from("<I", body, pos + 8)
        pairs.setdefault(key, body[pos + 12 : pos + 8 + n])
        pos += 8 + n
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
    info.v2 = _V2_ID in pairs
    info.v3 = _V3_ID in pairs or _V31_ID in pairs
    for key in (_V3_ID, _V31_ID, _V2_ID):
        if key in pairs:
            _read_block_certificates(pairs[key], info)
    return info
