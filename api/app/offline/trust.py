"""Which vendor keys this installation trusts to sign licenses and bundles.

Three sources, in this order:

1. **Keys built into the build** — ``api/vendor-keys/*.pem``, shipped with the
   code and so with the image. When there is one, these are the only trust
   roots: configuration cannot add to or replace them, in any environment. A
   release image is closed this way, so an installation cannot be pointed at a
   key of its own and sign itself a license.
2. **Configured keys** — ``RS_VENDOR_PUBLIC_KEY``, one PEM block or several (to
   rotate: old and new side by side). Used only when nothing is built in, as
   in a build from source.
3. **The development key** — its private half is in the repository, so anyone
   can sign with it. Trusted only when asked for (``RS_TRUST_DEV_VENDOR_KEY``),
   only in a development environment, and never beside built-in keys.

With no key at all nothing verifies: no license installs, no bundle imports,
and the install runs as Community. That is the state of a fresh build from
source, not an error.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from app.config import DEV_VENDOR_PUBLIC_KEY, Settings, get_settings
from app.offline import signing

# api/vendor-keys, beside the app package.
BUILT_IN_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "vendor-keys")
)
MAX_KEYS = 8
_BLOCK = re.compile(r"-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----", re.S)

BUILT_IN = "built_in"
CONFIGURED = "configured"
DEVELOPMENT = "development"


@dataclass(frozen=True)
class TrustedKey:
    pem: bytes  # as the library writes it, so its id does not depend on how it was pasted
    key_id: str
    source: str  # built_in | configured | development


def _keys(text: str, source: str) -> list[TrustedKey]:
    """The Ed25519 public keys in some PEM text. Anything else in it is ignored."""
    out: list[TrustedKey] = []
    for block in _BLOCK.findall(text):
        try:
            key = serialization.load_pem_public_key(block.encode("ascii"))
        except (ValueError, UnicodeEncodeError):
            continue
        if not isinstance(key, Ed25519PublicKey):
            continue
        pem = key.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        if all(k.pem != pem for k in out):
            out.append(TrustedKey(pem, signing.key_id(pem), source))
    return out


_DEV = _keys(DEV_VENDOR_PUBLIC_KEY, DEVELOPMENT)[0]


def built_in() -> list[TrustedKey]:
    try:
        names = sorted(n for n in os.listdir(BUILT_IN_DIR) if n.endswith(".pem"))
    except OSError:
        return []
    out: list[TrustedKey] = []
    for name in names[:MAX_KEYS]:
        try:
            with open(os.path.join(BUILT_IN_DIR, name), encoding="ascii") as fh:
                found = _keys(fh.read(64 * 1024), BUILT_IN)
        except (OSError, UnicodeDecodeError):
            continue
        out.extend(k for k in found if all(k.pem != o.pem for o in out))
    # The development key is never a built-in one: its private half is public.
    return [k for k in out if k.pem != _DEV.pem]


def trusted(settings: Settings | None = None) -> list[TrustedKey]:
    """The keys a license or bundle may be signed with, here and now."""
    s = settings or get_settings()
    pinned = built_in()
    if pinned:
        return pinned
    keys = [k for k in _keys(s.vendor_public_key, CONFIGURED) if k.pem != _DEV.pem][:MAX_KEYS]
    if s.is_development and (s.trust_dev_vendor_key or _DEV.pem in _configured_pems(s)):
        keys.append(_DEV)
    return keys


def _configured_pems(s: Settings) -> set[bytes]:
    return {k.pem for k in _keys(s.vendor_public_key, CONFIGURED)}


def problem(settings: Settings | None = None) -> str | None:
    """Why this configuration must not start (None = it may). Outside
    development the development key is refused outright, not quietly ignored:
    whoever set it believes licenses are being checked against it."""
    s = settings or get_settings()
    if s.vendor_public_key.strip() and not _keys(s.vendor_public_key, CONFIGURED):
        # A placeholder, or a key cut short when it was pasted: said at start,
        # not discovered when the license will not install.
        return "RS_VENDOR_PUBLIC_KEY holds no Ed25519 public key (a full PEM block is needed)"
    if s.is_development:
        return None
    if s.trust_dev_vendor_key:
        return "RS_TRUST_DEV_VENDOR_KEY is for development only; unset it"
    if _DEV.pem in _configured_pems(s):
        return (
            "RS_VENDOR_PUBLIC_KEY is the development key, whose private half is public; "
            "set it to the vendor's key, or leave it unset to run as Community"
        )
    return None


def ordered(keys: list[TrustedKey], hint: str | None) -> list[TrustedKey]:
    """The keys, the one a document names first."""
    return sorted(keys, key=lambda k: k.key_id != hint)


def dev_key_trusted(settings: Settings | None = None) -> bool:
    return any(k.source == DEVELOPMENT for k in trusted(settings))
