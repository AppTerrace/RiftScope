"""The key hierarchy, and what the vendor has revoked (docs/adr/0024).

A **root** is a vendor key this installation trusts as it is
(``app/offline/trust.py``): built into a release, or named in configuration by
whoever built from source. A root may sign anything, which is how every
license and bundle was signed before this module and why they still verify.

A **role key** is a key a root has endorsed for one or more roles: licenses,
bundles, packages, the catalog of the Update Server, release files. Its
certificate travels with what it signs, so an installation needs no new build
to meet a new role key, and a role key is accepted for its roles only: the
key that signs definitions on a server cannot sign a license.

A **revocation list** is a document a root signs: the ids of keys that are no
longer to be believed, and of licenses the vendor has withdrawn. It arrives
inside a bundle (or as a file of its own) and is kept in the offline data
directory as it was signed. Lists only add: what one list revokes stays
revoked here whatever a later list says.

Three limits are worth knowing before relying on this:

- the lists live in the installation's own data directory. Whoever can delete
  files there can make the installation forget them until the next bundle
  brings the current list again; a bundle's expiry bounds how long an old
  bundle stays a way to avoid that;
- a root revokes a root. With every root revoked nothing verifies: the
  installation runs as Community until it is rebuilt with a new key;
- a list is applied unless a list of a lower number had already revoked the
  key that signed it. Two roots that revoke each other leave the lower number
  standing.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import json
import logging
import os
import re
import sys
import tempfile
import threading
from dataclasses import dataclass, field
from datetime import date

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from app.config import Settings, get_settings
from app.offline import signing, trust
from app.offline.signing import SignatureRefused

log = logging.getLogger("riftscope.trust")

LICENSE = "license"
BUNDLE = "bundle"
PACKAGE = "package"
CATALOG = "catalog"
RELEASE = "release"
ROLES = (LICENSE, BUNDLE, PACKAGE, CATALOG, RELEASE)

CERT_FORMAT = "riftcert/1"
LIST_FORMAT = "riftrevocations/1"
# The manifest field a bundle carries the vendor's current list in.
BUNDLE_FIELD = "trust_revocations"

MAX_CERT_BYTES = 4096
MAX_LIST_BYTES = 256 * 1024
MAX_REVOKED = 2000
MAX_REASON = 300
# Role keys remembered from the certificates seen here. A certificate that
# comes with a signature is read whether or not it is remembered.
MAX_ROLE_KEYS = 64

_STORE = "trust"
_LISTS = "revocations"
_CERTS = "certificates"
_KEY_ID_RE = re.compile(r"^[0-9a-f]{16}$")
_LICENSE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_FILE_RE = re.compile(r"^[0-9a-f-]{1,64}\.json$")


def _canon(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _signed_bytes(fmt: str, body: bytes) -> bytes:
    """What a root signs for a certificate or a list: the document, after a
    line naming its kind, so that a signature made for one kind of document is
    never one for another."""
    return b"riftscope:" + fmt.encode("ascii") + b"\n" + body


def _iso(value: object) -> date:
    if not isinstance(value, str) or len(value) != 10:
        raise ValueError("not an ISO date")
    return date.fromisoformat(value)


# ── Certificates ─────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class RoleKey:
    pem: bytes
    key_id: str
    roles: frozenset[str]
    issued_at: date
    not_after: date | None
    root_key_id: str
    document: dict = field(compare=False, hash=False, repr=False)


def normal_pem(public_key_pem: bytes) -> bytes:
    """An Ed25519 public key as the library writes it, so its id does not
    depend on how the PEM was pasted. Raises ValueError for anything else."""
    key = serialization.load_pem_public_key(public_key_pem)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("not an Ed25519 public key")
    return key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def issue_certificate(
    root: signing.Signer,
    public_key_pem: bytes,
    roles: list[str] | tuple[str, ...],
    *,
    issued_at: date | None = None,
    not_after: date | None = None,
) -> dict:
    """Vendor-side: a root's certificate for a role key."""
    pem = normal_pem(public_key_pem)
    wanted = sorted(set(roles))
    if not wanted or any(r not in ROLES for r in wanted):
        raise ValueError(f"A role key needs one or more of: {', '.join(ROLES)}")
    issued = issued_at or date.today()
    if not_after is not None and not_after < issued:
        raise ValueError("The certificate would end before it starts")
    body: dict = {
        "format": CERT_FORMAT,
        "key_id": signing.key_id(pem),
        "public_key": pem.decode("ascii"),
        "roles": wanted,
        "issued_at": issued.isoformat(),
    }
    if not_after is not None:
        body["not_after"] = not_after.isoformat()
    text = _canon(body)
    return {
        "certificate": text.decode("utf-8"),
        "signature": base64.b64encode(root.sign(_signed_bytes(CERT_FORMAT, text))).decode("ascii"),
        "key_id": root.key_id(),
    }


def _root_signed(
    fmt: str, text: object, signature: object, hint: object, roots: list[trust.TrustedKey]
) -> tuple[bytes, str] | None:
    """(the signed document, the id of the root that signed it), or None."""
    if not isinstance(text, str) or not isinstance(signature, str):
        return None
    try:
        sig = base64.b64decode(signature, validate=True)
    except (binascii.Error, ValueError):
        return None
    body = text.encode("utf-8")
    for root in trust.ordered(roots, hint if isinstance(hint, str) else None):
        if signing.verify(root.pem, _signed_bytes(fmt, body), sig):
            return body, root.key_id
    return None


def read_certificate(document: object, roots: list[trust.TrustedKey]) -> RoleKey:
    """The role key a certificate names, once a root's signature on it
    verifies. Raises SignatureRefused."""
    bad = SignatureRefused("certificate", "came with a key certificate that cannot be read")
    if not isinstance(document, dict):
        raise bad
    text = document.get("certificate")
    if not isinstance(text, str) or len(text) > MAX_CERT_BYTES:
        raise bad
    signed = _root_signed(
        CERT_FORMAT, text, document.get("signature"), document.get("key_id"), roots
    )
    if signed is None:
        raise SignatureRefused(
            "certificate",
            "was signed with a key whose certificate no trusted vendor key has signed",
        )
    body, root_id = signed
    try:
        cert = json.loads(body)
        if not isinstance(cert, dict):
            raise ValueError("not an object")
        fmt = cert.get("format")
        if fmt != CERT_FORMAT:
            if isinstance(fmt, str) and fmt.startswith("riftcert/"):
                raise SignatureRefused(
                    "certificate",
                    f"came with a key certificate in a newer form ({fmt}) than this RiftScope "
                    "reads; upgrade RiftScope first",
                )
            raise ValueError("not a certificate")
        public = cert.get("public_key")
        if not isinstance(public, str):
            raise ValueError("no public key")
        pem = normal_pem(public.encode("ascii"))
        if cert.get("key_id") != signing.key_id(pem):
            raise ValueError("key id does not match the key")
        roles = cert.get("roles")
        if (
            not isinstance(roles, list)
            or not roles
            or len(roles) > 16
            or not all(isinstance(r, str) and len(r) <= 32 for r in roles)
        ):
            raise ValueError("no roles")
        issued = _iso(cert.get("issued_at"))
        not_after = None if cert.get("not_after") is None else _iso(cert["not_after"])
    except SignatureRefused:
        raise
    except (ValueError, TypeError, RecursionError, UnicodeError) as e:
        raise bad from e
    return RoleKey(
        pem=pem,
        key_id=signing.key_id(pem),
        # A role this build does not know is kept and matches nothing here.
        roles=frozenset(roles),
        issued_at=issued,
        not_after=not_after,
        root_key_id=root_id,
        document={
            "certificate": text,
            "signature": document.get("signature"),
            "key_id": root_id,
        },
    )


# ── Revocation lists ─────────────────────────────────────────────────────────


@dataclass(frozen=True)
class RevocationList:
    sequence: int
    issued_at: date
    signed_by: str  # the root's key id
    keys: dict[str, str]  # key id -> reason
    licenses: dict[str, str]  # license id -> reason
    raw: bytes  # the signed file, as it is kept

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.raw).hexdigest()


class RevocationListError(Exception):
    """A revocation list was not taken; the message says why."""


def issue_revocations(
    root: signing.Signer,
    sequence: int,
    *,
    keys: dict[str, str] | None = None,
    licenses: dict[str, str] | None = None,
    issued_at: date | None = None,
) -> bytes:
    """Vendor-side: a signed revocation list, as the file a bundle carries.
    ``keys`` and ``licenses`` map an id to the reason it is revoked. A list
    names everything revoked so far: an installation that sees only the newest
    list must learn all of it."""
    keys, licenses = dict(keys or {}), dict(licenses or {})
    if sequence < 1:
        raise ValueError("A revocation list's number starts at 1")
    if len(keys) + len(licenses) > MAX_REVOKED:
        raise ValueError(f"A revocation list holds at most {MAX_REVOKED} entries")
    for key_id in keys:
        if not _KEY_ID_RE.fullmatch(key_id):
            raise ValueError(f"Not a key id: {key_id}")
    for license_id in licenses:
        if not _LICENSE_ID_RE.fullmatch(license_id):
            raise ValueError(f"Not a license id: {license_id}")
    body = {
        "format": LIST_FORMAT,
        "sequence": sequence,
        "issued_at": (issued_at or date.today()).isoformat(),
        "keys": [{"key_id": k, "reason": keys[k][:MAX_REASON]} for k in sorted(keys)],
        "licenses": [
            {"license_id": i, "reason": licenses[i][:MAX_REASON]} for i in sorted(licenses)
        ],
    }
    text = _canon(body)
    wrapper = {
        "list": text.decode("utf-8"),
        "signature": base64.b64encode(root.sign(_signed_bytes(LIST_FORMAT, text))).decode("ascii"),
        "key_id": root.key_id(),
    }
    return _canon(wrapper)


def _entries(raw: object, id_field: str, pattern: re.Pattern[str]) -> dict[str, str]:
    if not isinstance(raw, list):
        raise ValueError("not a list")
    out: dict[str, str] = {}
    for entry in raw:
        if not isinstance(entry, dict):
            raise ValueError("malformed entry")
        ident, reason = entry.get(id_field), entry.get("reason", "")
        if not isinstance(ident, str) or not pattern.fullmatch(ident):
            raise ValueError("malformed id")
        if not isinstance(reason, str):
            raise ValueError("malformed reason")
        out[ident] = reason[:MAX_REASON]
    return out


def read_revocations(raw: bytes | dict, roots: list[trust.TrustedKey]) -> RevocationList:
    """A revocation list, once a root's signature on it verifies. ``raw`` is
    the signed file, or the same wrapper as a bundle's manifest holds it.
    Raises RevocationListError."""
    unreadable = RevocationListError("The revocation list cannot be read")
    if isinstance(raw, dict):
        wrapper: object = raw
        try:
            raw = _canon(raw)
        except (TypeError, ValueError) as e:
            raise unreadable from e
    else:
        if len(raw) > MAX_LIST_BYTES:
            raise RevocationListError("The revocation list is too large")
        try:
            wrapper = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError) as e:
            raise unreadable from e
    if len(raw) > MAX_LIST_BYTES:
        raise RevocationListError("The revocation list is too large")
    if not isinstance(wrapper, dict):
        raise unreadable
    signed = _root_signed(
        LIST_FORMAT, wrapper.get("list"), wrapper.get("signature"), wrapper.get("key_id"), roots
    )
    if signed is None:
        raise RevocationListError(
            "The revocation list is not signed by a vendor key this installation trusts. Only "
            "a root key revokes; a role key does not"
        )
    body, root_id = signed
    try:
        doc = json.loads(body)
        if not isinstance(doc, dict):
            raise ValueError("not an object")
        fmt = doc.get("format")
        if fmt != LIST_FORMAT:
            if isinstance(fmt, str) and fmt.startswith("riftrevocations/"):
                raise RevocationListError(
                    f"The revocation list is in a newer form ({fmt}) than this RiftScope reads; "
                    "upgrade RiftScope first"
                )
            raise ValueError("not a revocation list")
        sequence = doc.get("sequence")
        if not isinstance(sequence, int) or isinstance(sequence, bool) or not 1 <= sequence < 10**8:
            raise ValueError("no number")
        issued = _iso(doc.get("issued_at"))
        keys = _entries(doc.get("keys", []), "key_id", _KEY_ID_RE)
        licenses = _entries(doc.get("licenses", []), "license_id", _LICENSE_ID_RE)
        if len(keys) + len(licenses) > MAX_REVOKED:
            raise ValueError("too many entries")
    except RevocationListError:
        raise
    except (ValueError, TypeError, RecursionError) as e:
        raise unreadable from e
    return RevocationList(sequence, issued, root_id, keys, licenses, raw)


# ── What this installation knows ─────────────────────────────────────────────


@dataclass(frozen=True)
class Revoked:
    reason: str
    sequence: int  # the list that said so
    issued_at: date

    def why(self) -> str:
        said = f" ({self.reason})" if self.reason else ""
        return f"on {self.issued_at.isoformat()}{said}"


@dataclass(frozen=True)
class State:
    roots: tuple[trust.TrustedKey, ...]
    revoked_keys: dict[str, Revoked]
    revoked_licenses: dict[str, Revoked]
    role_keys: dict[str, RoleKey]
    sequence: int  # the highest list applied; 0 when none
    lists: tuple[RevocationList, ...]  # those applied, lowest number first

    def usable_roots(self) -> list[trust.TrustedKey]:
        return [r for r in self.roots if r.key_id not in self.revoked_keys]


def store_dir(settings: Settings | None = None) -> str:
    return os.path.join((settings or get_settings()).offline_data_dir, _STORE)


def _files(directory: str) -> list[tuple[str, int, int]]:
    try:
        names = sorted(n for n in os.listdir(directory) if _FILE_RE.fullmatch(n))
    except OSError:
        return []
    out = []
    for name in names:
        try:
            st = os.stat(os.path.join(directory, name))
        except OSError:
            continue
        out.append((name, st.st_size, st.st_mtime_ns))
    return out


def _read(path: str, cap: int) -> bytes | None:
    try:
        if os.path.getsize(path) > cap:
            return None
        with open(path, "rb") as fh:
            return fh.read(cap)
    except OSError:
        return None


def _apply(lists: list[RevocationList]) -> tuple[dict, dict, list[RevocationList]]:
    """Fold lists together, lowest number first. A list signed by a key that a
    list before it revoked is left out."""
    keys: dict[str, Revoked] = {}
    licenses: dict[str, Revoked] = {}
    applied: list[RevocationList] = []
    for lst in sorted(lists, key=lambda x: (x.sequence, x.digest)):
        if lst.signed_by in keys and keys[lst.signed_by].sequence < lst.sequence:
            continue
        for key_id, reason in lst.keys.items():
            keys.setdefault(key_id, Revoked(reason, lst.sequence, lst.issued_at))
        for license_id, reason in lst.licenses.items():
            licenses.setdefault(license_id, Revoked(reason, lst.sequence, lst.issued_at))
        applied.append(lst)
    return keys, licenses, applied


_cache_lock = threading.Lock()
_cache: tuple[tuple, State] | None = None


def state(settings: Settings | None = None) -> State:
    """What is trusted and what is revoked, read from the roots and from the
    signed files in the offline data directory. Every stored file is verified
    again when it is read: a file nobody signed changes nothing."""
    global _cache
    s = settings or get_settings()
    roots = trust.trusted(s)
    base = store_dir(s)
    lists_dir, certs_dir = os.path.join(base, _LISTS), os.path.join(base, _CERTS)
    stamp = (
        base,
        tuple(r.key_id for r in roots),
        tuple(_files(lists_dir)),
        tuple(_files(certs_dir)),
    )
    with _cache_lock:
        if _cache is not None and _cache[0] == stamp:
            return _cache[1]
    lists: list[RevocationList] = []
    for name, _, _ in stamp[2]:
        raw = _read(os.path.join(lists_dir, name), MAX_LIST_BYTES)
        if raw is None:
            continue
        try:
            lists.append(read_revocations(raw, roots))
        except RevocationListError:
            log.warning("ignored %s: it does not verify against a trusted vendor key", name)
    revoked_keys, revoked_licenses, applied = _apply(lists)
    role_keys: dict[str, RoleKey] = {}
    for name, _, _ in stamp[3]:
        raw = _read(os.path.join(certs_dir, name), MAX_CERT_BYTES * 2)
        if raw is None:
            continue
        try:
            key = read_certificate(json.loads(raw.decode("utf-8")), roots)
        except (SignatureRefused, ValueError, UnicodeDecodeError, RecursionError):
            continue
        role_keys[key.key_id] = key
    built = State(
        roots=tuple(roots),
        revoked_keys=revoked_keys,
        revoked_licenses=revoked_licenses,
        role_keys=role_keys,
        sequence=max((lst.sequence for lst in applied), default=0),
        lists=tuple(applied),
    )
    with _cache_lock:
        _cache = (stamp, built)
    return built


def forget() -> None:
    """Drop what this process read from the data directory (tests)."""
    global _cache
    with _cache_lock:
        _cache = None


def _write(directory: str, name: str, data: bytes) -> None:
    os.makedirs(directory, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".new-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, os.path.join(directory, name))
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


@dataclass(frozen=True)
class Taken:
    """What taking a list changed here."""

    sequence: int
    signed_by: str
    keys: list[str]  # key ids revoked by it and not before
    licenses: list[str]  # license ids withdrawn by it and not before

    @property
    def changed(self) -> bool:
        return bool(self.keys or self.licenses)


def take_revocations(raw: bytes | dict, settings: Settings | None = None) -> Taken:
    """Verify a revocation list and keep it. Raises RevocationListError when it
    is not a list a trusted root signed, when a list seen before had revoked
    the key that signed it, or when it cannot be stored (a revocation that is
    not kept would be forgotten at the next restart)."""
    s = settings or get_settings()
    before = state(s)
    if not before.roots:
        raise RevocationListError("This installation trusts no vendor key")
    lst = read_revocations(raw, list(before.roots))
    earlier = before.revoked_keys.get(lst.signed_by)
    if earlier is not None and earlier.sequence < lst.sequence:
        raise RevocationListError(
            f"The revocation list was signed with key {lst.signed_by}, which the vendor "
            f"revoked {earlier.why()}"
        )
    name = f"{lst.sequence:08d}-{lst.digest[:16]}.json"
    path = os.path.join(store_dir(s), _LISTS, name)
    if not os.path.exists(path):
        try:
            _write(os.path.dirname(path), name, lst.raw)
        except OSError as e:
            raise RevocationListError(
                f"The revocation list could not be stored under {store_dir(s)}: {e.strerror}"
            ) from e
    after = state(s)
    return Taken(
        sequence=lst.sequence,
        signed_by=lst.signed_by,
        keys=sorted(set(after.revoked_keys) - set(before.revoked_keys)),
        licenses=sorted(set(after.revoked_licenses) - set(before.revoked_licenses)),
    )


def _remember(key: RoleKey, st: State, settings: Settings) -> None:
    """Keep a verified certificate, so that a signature that travels without
    one (a license pasted as a key, a delta's manifest) still finds its key."""
    known = st.role_keys.get(key.key_id)
    if known is not None and known.issued_at >= key.issued_at:
        return
    if known is None and len(st.role_keys) >= MAX_ROLE_KEYS:
        return
    try:
        _write(
            os.path.join(store_dir(settings), _CERTS), f"{key.key_id}.json", _canon(key.document)
        )
    except OSError:
        log.warning("could not store the certificate of role key %s", key.key_id)


def key_revoked(key_id: str, settings: Settings | None = None) -> Revoked | None:
    return state(settings).revoked_keys.get(key_id)


def license_revoked(license_id: str, settings: Settings | None = None) -> Revoked | None:
    return state(settings).revoked_licenses.get(license_id)


# ── Verifying ────────────────────────────────────────────────────────────────


def open_signature(signature: bytes, certificate: object) -> tuple[bytes, object]:
    """(the bare signature, the certificate that came with it or None). A
    ``.sig`` file holds either the 64 bytes of an Ed25519 signature or an
    envelope with the signature and the signing key's certificate. Length
    tells them apart, not the first byte: one bare signature in 256 starts
    with the brace a JSON envelope starts with."""
    if len(signature) == signing.SIGNATURE_BYTES or not signature.startswith(b"{"):
        return signature, certificate
    unreadable = SignatureRefused("signature", "has a signature that cannot be read")
    try:
        envelope = json.loads(signature.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise unreadable from e
    if not isinstance(envelope, dict):
        raise unreadable
    fmt = envelope.get("format")
    if fmt != signing.SIGNATURE_FORMAT:
        if isinstance(fmt, str) and fmt.startswith("riftsig/"):
            raise SignatureRefused(
                "signature",
                f"is signed in a newer form ({fmt}) than this RiftScope reads; upgrade "
                "RiftScope first",
            )
        raise unreadable
    try:
        raw = base64.b64decode(envelope.get("signature") or "", validate=True)
    except (binascii.Error, ValueError, TypeError) as e:
        raise unreadable from e
    return raw, envelope.get("certificate")


def _usable(st: State, key: RoleKey, role: str, at: date | None) -> None:
    said = st.revoked_keys.get(key.key_id)
    if said is not None:
        raise SignatureRefused(
            "revoked", f"was signed with key {key.key_id}, which the vendor revoked {said.why()}"
        )
    root_said = st.revoked_keys.get(key.root_key_id)
    if root_said is not None:
        raise SignatureRefused(
            "revoked",
            f"was signed with key {key.key_id}, endorsed by vendor key {key.root_key_id}, "
            f"which the vendor revoked {root_said.why()}",
        )
    if role not in key.roles:
        raise SignatureRefused(
            "role",
            f"was signed with key {key.key_id}, which the vendor endorsed for "
            f"{', '.join(sorted(key.roles))} and not for {role}",
        )
    if at is not None and key.not_after is not None and at > key.not_after:
        raise SignatureRefused(
            "certificate",
            f"was signed with key {key.key_id}, whose certificate ended on "
            f"{key.not_after.isoformat()}",
        )


NO_ROOT = "cannot be verified: this installation trusts no vendor key"
NOT_TRUSTED = "has a signature that does not verify against a trusted vendor key"


def verify(
    role: str,
    data: bytes,
    signature: bytes,
    *,
    certificate: object = None,
    hint: str | None = None,
    at: date | None = None,
    settings: Settings | None = None,
) -> str:
    """Whether ``signature`` over ``data`` is one this installation accepts for
    ``role``; the id of the key that made it. Raises SignatureRefused.

    A root's signature is accepted for every role. A role key's is accepted
    when a root that is not revoked endorsed it for this role and the key
    itself is not revoked. ``at`` is the day a new document is being taken:
    then a certificate past its end is refused too. Leave it out for a
    document already installed, which a certificate's end does not undo.
    """
    s = settings or get_settings()
    st = state(s)
    if not st.roots:
        raise SignatureRefused("signature", NO_ROOT)
    sig, cert = open_signature(signature, certificate)
    if cert is not None:
        key = read_certificate(cert, list(st.roots))
        if not signing.verify(key.pem, data, sig):
            # A license re-encoded as a key keeps no certificate; one that
            # came with the wrong certificate is not a root's either.
            raise SignatureRefused("signature", NOT_TRUSTED)
        _usable(st, key, role, at)
        _remember(key, st, s)
        return key.key_id
    for root in trust.ordered(list(st.roots), hint):
        if signing.verify(root.pem, data, sig):
            said = st.revoked_keys.get(root.key_id)
            if said is not None:
                raise SignatureRefused(
                    "revoked",
                    f"was signed with vendor key {root.key_id}, which the vendor revoked "
                    f"{said.why()}",
                )
            return root.key_id
    for key in sorted(st.role_keys.values(), key=lambda k: k.key_id != hint):
        if signing.verify(key.pem, data, sig):
            _usable(st, key, role, at)
            return key.key_id
    raise SignatureRefused("signature", NOT_TRUSTED)


def checker(role: str, at: date | None = None, settings: Settings | None = None) -> signing.Check:
    """``verify`` for one role, in the shape the readers of signed documents
    take (app/offline/bundle.py, package.py, license.py)."""

    def check(
        data: bytes, signature: bytes, certificate: object = None, hint: str | None = None
    ) -> str:
        return verify(
            role, data, signature, certificate=certificate, hint=hint, at=at, settings=settings
        )

    return check


def accepts(role: str, data: bytes, signature: bytes, *, hint: str | None = None) -> bool:
    try:
        verify(role, data, signature, hint=hint)
    except SignatureRefused:
        return False
    return True


# ── For the operator ─────────────────────────────────────────────────────────


def main(argv: list[str] | None = None) -> int:
    """``python -m app.offline.hierarchy status`` prints what is trusted and
    revoked here; ``… take <file>`` takes a revocation list the vendor sent as
    a file of its own; ``… key <id>`` ends 1 when that key is revoked (asked
    before an image file signed with it is loaded)."""
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["take"] and len(args) == 2:
        try:
            with open(args[1], "rb") as fh:
                taken = take_revocations(fh.read(MAX_LIST_BYTES + 1))
        except (OSError, RevocationListError) as e:
            print(f"not taken: {e}", file=sys.stderr)
            return 1
        print(
            f"revocation list {taken.sequence} taken: {len(taken.keys)} key(s) and "
            f"{len(taken.licenses)} license(s) newly revoked"
        )
        return 0
    if args[:1] == ["key"] and len(args) == 2:
        said = key_revoked(args[1])
        if said is not None:
            print(f"{args[1]}: revoked {said.why()}")
            return 1
        print(f"{args[1]}: not revoked by any list this installation has seen")
        return 0
    if args in ([], ["status"]):
        st = state()
        for root in st.roots:
            said = st.revoked_keys.get(root.key_id)
            print(
                f"root {root.key_id} ({root.source})" + (f": REVOKED {said.why()}" if said else "")
            )
        for key in st.role_keys.values():
            said = st.revoked_keys.get(key.key_id)
            print(
                f"role key {key.key_id} for {', '.join(sorted(key.roles))}, endorsed by "
                f"{key.root_key_id}" + (f": REVOKED {said.why()}" if said else "")
            )
        print(
            f"revocation list: {st.sequence or 'none seen'}; {len(st.revoked_keys)} key(s) and "
            f"{len(st.revoked_licenses)} license(s) revoked"
        )
        return 0
    print("usage: python -m app.offline.hierarchy [status | take <file> | key <key-id>]")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
