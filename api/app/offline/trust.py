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

A key may be of any signature scheme this build knows
(``app/offline/schemes.py``): Ed25519, ML-DSA-65. Which scheme a key is of is
read from the key. Which schemes a document must be signed with is
``RS_SIGNATURE_SCHEMES`` (docs/adr/0030-crypto-agility.md); a scheme it
requires and no trusted key is of is one nothing can be verified under, and
``scheme_gaps`` says so.
"""

from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass

from app.config import DEV_VENDOR_PUBLIC_KEY, Settings, get_settings
from app.offline import schemes, signing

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
    # The signature scheme the key is of (app/offline/schemes.py), read from
    # the key itself.
    scheme: str = schemes.DEFAULT


def _keys(text: str, source: str) -> list[TrustedKey]:
    """The public keys in some PEM text that are of a signature scheme this
    build knows. Anything else in it is ignored."""
    out: list[TrustedKey] = []
    for block in _BLOCK.findall(text):
        try:
            scheme, pem = schemes.read_public_key(block.encode("ascii"))
        except (ValueError, UnicodeEncodeError):
            continue
        if all(k.pem != pem for k in out):
            out.append(TrustedKey(pem, signing.key_id(pem), source, scheme))
    return out


def _kinds() -> str:
    """The kinds of key this build reads, for a message."""
    return " or ".join(schemes.get(name).title for name in schemes.known())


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
    try:
        schemes.parse_required(s.signature_schemes)
    except ValueError as e:
        # A scheme nobody can check, required: every license and bundle would
        # be refused, or, read loosely, none of that kind would be asked for.
        return f"RS_SIGNATURE_SCHEMES cannot be used: {e}"
    if s.vendor_public_key.strip() and not _keys(s.vendor_public_key, CONFIGURED):
        # A placeholder, or a key cut short when it was pasted: said at start,
        # not discovered when the license will not install.
        return (
            f"RS_VENDOR_PUBLIC_KEY holds no public key RiftScope verifies with ({_kinds()}); "
            "a full PEM block is needed"
        )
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


def required_schemes(settings: Settings | None = None) -> tuple[str, ...]:
    """The schemes a document must carry a valid signature of, each from a
    trusted key (``RS_SIGNATURE_SCHEMES``). Raises ValueError for a setting
    that names none or names one this build does not know; the API does not
    start with such a setting (``problem``)."""
    return schemes.parse_required((settings or get_settings()).signature_schemes)


def scheme_gaps(settings: Settings | None = None) -> list[str]:
    """The required schemes no trusted key is of. While there is one, nothing
    verifies: every document lacks a signature the configuration asks for.
    Empty where no key is trusted at all, which is its own state (Community)."""
    s = settings or get_settings()
    keys = trusted(s)
    if not keys:
        return []
    try:
        required = required_schemes(s)
    except ValueError:
        return []
    return [name for name in required if all(k.scheme != name for k in keys)]


def ordered(keys: list[TrustedKey], hint: str | None) -> list[TrustedKey]:
    """The keys, the one a document names first."""
    return sorted(keys, key=lambda k: k.key_id != hint)


def dev_key_trusted(settings: Settings | None = None) -> bool:
    return any(k.source == DEVELOPMENT for k in trusted(settings))


# ── A release ────────────────────────────────────────────────────────────────

# The command-line tools that sign licenses and bundles (api/tools). They are
# the vendor's; an image that is released does not carry them.
SIGNING_TOOLS_DIR = os.path.normpath(os.path.join(BUILT_IN_DIR, "..", "tools"))


def release_problems(
    keys_dir: str | None = None, tools_dir: str | None = None
) -> tuple[list[str], list[TrustedKey]]:
    """Why this tree must not be built into a released image, and the keys
    such an image would trust. No problems: it may be.

    A released image is closed (see the top of this module): it carries the
    vendor's public key, so no configuration can point it at another, and it
    leaves out the tools that sign. Checked when the image is built with
    ``RS_RELEASE=1`` (deploy/Dockerfile.api), so that a release without its
    trust anchor is a build that fails and not an image that runs as
    Community, or under whatever key its operator sets."""
    keys_dir = keys_dir or BUILT_IN_DIR
    tools_dir = tools_dir or SIGNING_TOOLS_DIR
    problems: list[str] = []
    try:
        names = sorted(n for n in os.listdir(keys_dir) if n.endswith(".pem"))
    except OSError:
        names = []
    keys: list[TrustedKey] = []
    if not names:
        problems.append(
            f"no vendor public key: put the vendor's public key ({_kinds()}) in {keys_dir} "
            "as a .pem file before building a release"
        )
    if len(names) > MAX_KEYS:
        problems.append(f"{len(names)} key files; at most {MAX_KEYS} are read")
    for name in names[:MAX_KEYS]:
        try:
            with open(os.path.join(keys_dir, name), encoding="ascii") as fh:
                text = fh.read(64 * 1024)
        except (OSError, UnicodeDecodeError):
            problems.append(f"{name} cannot be read as text")
            continue
        if "PRIVATE KEY" in text:
            problems.append(f"{name} holds a private key: only public keys belong in an image")
            continue
        found = _keys(text, BUILT_IN)
        if not found:
            problems.append(f"{name} holds no public key RiftScope verifies with ({_kinds()})")
        if any(k.pem == _DEV.pem for k in found):
            problems.append(
                f"{name} is the development key, whose private half is in the repository"
            )
        keys.extend(k for k in found if k.pem != _DEV.pem and all(k.pem != o.pem for o in keys))
    if os.path.exists(tools_dir):
        problems.append(
            f"the signing tools are in the tree ({tools_dir}): remove them from the build "
            "context of a release"
        )
    return problems, keys


def main(argv: list[str] | None = None) -> int:
    """``python -m app.offline.trust release-check``: 0 and the ids of the
    keys a release of this tree would trust, or 1 and why it must not be
    released."""
    args = sys.argv[1:] if argv is None else argv
    if args != ["release-check"]:
        print("usage: python -m app.offline.trust release-check", file=sys.stderr)
        return 2
    problems, keys = release_problems()
    if problems:
        for line in problems:
            print(f"release check: {line}", file=sys.stderr)
        return 1
    print("release check: this build trusts " + ", ".join(k.key_id for k in keys))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
