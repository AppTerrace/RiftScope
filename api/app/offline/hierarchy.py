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

**Schemes.** A key is of one signature scheme (``app/offline/schemes.py``),
read from the key itself. A root endorses role keys of its own scheme only:
an Ed25519 root does not vouch for an ML-DSA-65 key, or the second scheme
would be worth no more than the first. Which schemes a document must be
signed with is ``RS_SIGNATURE_SCHEMES``; with two, a document needs a valid
signature of each, from a root or a role key of that scheme
(docs/adr/0030-crypto-agility.md).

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

from app.config import Settings, get_settings
from app.offline import schemes, signing, trust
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

# A certificate's signed text: the role key's PEM and a few short fields. An
# ML-DSA-65 public key is 1,952 bytes (FIPS 204, Table 2): 1,974 as
# SubjectPublicKeyInfo, 2,632 characters of base64 on 42 lines, 2,727 as a PEM
# block, and 2,769 once each line break is two characters inside a JSON
# string. The fields around it (format, key id, roles, two dates) are under
# 250. 4,096 holds that, as it held an Ed25519 key's 113-character block.
MAX_CERT_BYTES = 4096
# The certificate as it is kept on disk: the signed text once more escaped as
# a JSON string (one more character for each quote and backslash of its own:
# under 100 more), the root's signature in base64 (an ML-DSA-65 signature is
# 3,309 bytes, 4,412 characters), the root's key id and the scheme's name.
# 3,100 + 4,412 + 100 is under 8,192, which is what was already read.
MAX_CERT_FILE_BYTES = 2 * MAX_CERT_BYTES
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
    # The signature scheme the key is of, read from the key. It is also its
    # root's: a root endorses keys of its own scheme only.
    scheme: str = schemes.DEFAULT


def normal_pem(public_key_pem: bytes) -> bytes:
    """A public key of a scheme this build knows, as the library writes it,
    so its id does not depend on how the PEM was pasted. Raises ValueError
    for anything else."""
    return schemes.read_public_key(public_key_pem)[1]


def issue_certificate(
    root: signing.Signer,
    public_key_pem: bytes,
    roles: list[str] | tuple[str, ...],
    *,
    issued_at: date | None = None,
    not_after: date | None = None,
) -> dict:
    """Vendor-side: a root's certificate for a role key. The root signs with
    its key of the role key's scheme; it has to hold one."""
    scheme, pem = schemes.read_public_key(public_key_pem)
    signer = root.for_scheme(scheme)
    if signer is None:
        raise ValueError(
            f"A root endorses keys of its own scheme: this is a {scheme} key, and the root "
            f"key given is not a {scheme} root"
        )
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
    document = {
        "certificate": text.decode("utf-8"),
        "signature": base64.b64encode(signer.sign(_signed_bytes(CERT_FORMAT, text))).decode(
            "ascii"
        ),
        "key_id": signer.key_id(),
    }
    if scheme != schemes.DEFAULT:
        # The scheme of the root's signature travels with it. Ed25519 is what
        # a certificate that names none means, and is written as it always was.
        document["alg"] = scheme
    return document


def _root_signed(
    fmt: str,
    text: object,
    signature: object,
    hint: object,
    roots: list[trust.TrustedKey],
    scheme: str = schemes.DEFAULT,
) -> tuple[bytes, str] | None:
    """(the signed document, the id of the root that signed it), or None.
    Only roots of ``scheme``, the scheme the signature says it is of, are
    asked."""
    if not isinstance(text, str) or not isinstance(signature, str):
        return None
    try:
        sig = base64.b64decode(signature, validate=True)
    except (binascii.Error, ValueError):
        return None
    body = text.encode("utf-8")
    of_scheme = [r for r in roots if r.scheme == scheme]
    for root in trust.ordered(of_scheme, hint if isinstance(hint, str) else None):
        if schemes.verify(root.pem, _signed_bytes(fmt, body), sig, scheme):
            return body, root.key_id
    return None


def _unknown_scheme(alg: object) -> SignatureRefused:
    return SignatureRefused(
        "scheme",
        f"carries a signature of a scheme this RiftScope does not know ({str(alg)[:40]}); it "
        f"knows {', '.join(schemes.known())}. Upgrade RiftScope first",
    )


def read_certificate(document: object, roots: list[trust.TrustedKey]) -> RoleKey:
    """The role key a certificate names, once a root's signature on it
    verifies. Raises SignatureRefused."""
    bad = SignatureRefused("certificate", "came with a key certificate that cannot be read")
    if not isinstance(document, dict):
        raise bad
    text = document.get("certificate")
    if not isinstance(text, str) or len(text) > MAX_CERT_BYTES:
        raise bad
    alg = document.get("alg", schemes.DEFAULT)
    if not schemes.is_known(alg):
        raise _unknown_scheme(alg)
    signed = _root_signed(
        CERT_FORMAT, text, document.get("signature"), document.get("key_id"), roots, alg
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
        scheme, pem = schemes.read_public_key(public.encode("ascii"))
        if cert.get("key_id") != signing.key_id(pem):
            raise ValueError("key id does not match the key")
        if scheme != alg:
            # No endorsement across schemes: the key would be believed on the
            # strength of a signature of another kind.
            raise SignatureRefused(
                "certificate",
                f"came with a certificate in which a {alg} vendor key endorses a {scheme} "
                "key; a vendor key endorses keys of its own scheme only",
            )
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
            **({"alg": alg} if alg != schemes.DEFAULT else {}),
        },
        scheme=scheme,
    )


# ── Revocation lists ─────────────────────────────────────────────────────────


@dataclass(frozen=True)
class RevocationList:
    sequence: int
    issued_at: date
    signed_by: str  # the root's key id (of several, the first required scheme's)
    keys: dict[str, str]  # key id -> reason
    licenses: dict[str, str]  # license id -> reason
    raw: bytes  # the signed file, as it is kept
    # Every root whose signature on it verified: scheme -> key id.
    signers: dict[str, str] = field(default_factory=dict, compare=False, hash=False)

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
    # A list carries no certificate: it is a root's to sign, and a reader
    # holds its signatures against roots only.
    parts = [
        signing.Part(part.alg, part.signature)
        for part in root.signatures(_signed_bytes(LIST_FORMAT, text))
    ]
    # One Ed25519 root: ``signature``, as every list so far. A root of another
    # scheme, or one of each: the ``riftsig`` envelope says which is which.
    wrapper = {
        "list": text.decode("utf-8"),
        "key_id": root.key_id(),
        **signing.wrapper_fields(parts),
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


def _list_signers(wrapper: dict, body: bytes, roots: list[trust.TrustedKey]) -> dict[str, str]:
    """The roots whose signatures on a list verify: scheme -> key id. A list
    is a root's to sign, so a signature's certificate counts for nothing. A
    signature of a scheme no root here is of cannot be judged and is left
    out; one that a root of its scheme should have made and did not is a
    list that was changed. Raises RevocationListError."""
    not_signed = RevocationListError(
        "The revocation list is not signed by a vendor key this installation trusts. Only "
        "a root key revokes; a role key does not"
    )
    try:
        parts = signing.open_signature(signing.sealed_in(wrapper))
    except ValueError as e:
        raise not_signed from e
    except SignatureRefused as e:
        if "newer form" in e.reason:
            raise RevocationListError(f"The revocation list {e.reason}") from e
        raise not_signed from e
    signed = _signed_bytes(LIST_FORMAT, body)
    hint = wrapper.get("key_id")
    for part in parts:
        if not schemes.is_known(part.alg):
            raise RevocationListError(f"The revocation list {_unknown_scheme(part.alg).reason}")
    out: dict[str, str] = {}
    for part in parts:
        of_scheme = [r for r in roots if r.scheme == part.alg]
        if not of_scheme:
            continue
        for root in trust.ordered(of_scheme, hint if isinstance(hint, str) else None):
            if schemes.verify(root.pem, signed, part.signature, part.alg):
                out[part.alg] = root.key_id
                break
        else:
            raise not_signed
    if not out:
        raise not_signed
    return out


def read_revocations(
    raw: bytes | dict,
    roots: list[trust.TrustedKey],
    required: tuple[str, ...] | None = None,
) -> RevocationList:
    """A revocation list, once a root's signature on it verifies. ``raw`` is
    the signed file, or the same wrapper as a bundle's manifest holds it.

    ``required`` is the schemes the list must be signed with, by a root of
    each: what the configuration asks of a list that is being taken
    (``take_revocations``). None asks for one root's signature of any scheme
    this build knows: a list this installation already keeps is read that
    way, so that asking for more in configuration later never gives back
    what a list took away. Raises RevocationListError."""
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
    text = wrapper.get("list")
    if not isinstance(text, str):
        raise RevocationListError(
            "The revocation list is not signed by a vendor key this installation trusts. Only "
            "a root key revokes; a role key does not"
        )
    body = text.encode("utf-8")
    signers = _list_signers(wrapper, body, roots)
    if required is not None:
        missing = [name for name in required if name not in signers]
        if missing:
            raise RevocationListError(
                f"The revocation list has no {' and no '.join(missing)} signature of a vendor "
                f"key this installation trusts, and this installation requires one "
                f"(RS_SIGNATURE_SCHEMES is {','.join(required)})"
            )
    order = [*(required or ()), *signers]
    root_id = next(signers[name] for name in order if name in signers)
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
    return RevocationList(sequence, issued, root_id, keys, licenses, raw, signers)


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
        # Left out when every root that signed it had been revoked before it.
        signers = set(lst.signers.values()) or {lst.signed_by}
        if all(k in keys and keys[k].sequence < lst.sequence for k in signers):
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
        raw = _read(os.path.join(certs_dir, name), MAX_CERT_FILE_BYTES)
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
    try:
        required = _required(s)
    except SignatureRefused as e:
        raise RevocationListError(f"The revocation list {e.reason}") from e
    lst = read_revocations(raw, list(before.roots), required)
    # A signature the configuration asks for counts only from a root that no
    # earlier list had revoked.
    for scheme in required:
        earlier = before.revoked_keys.get(lst.signers[scheme])
        if earlier is not None and earlier.sequence < lst.sequence:
            raise RevocationListError(
                f"The revocation list was signed with key {lst.signers[scheme]}, which the "
                f"vendor revoked {earlier.why()}"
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
    """(the bare Ed25519 signature, the certificate that came with it or
    None) of a ``.sig`` file that holds one Ed25519 signature, bare or in a
    ``riftsig/1`` envelope. Kept for callers that read only that; what reads
    every form is ``signing.open_signature``. Raises SignatureRefused, also
    for an envelope that holds anything else."""
    parts = signing.open_signature(signature, certificate)
    if len(parts) != 1 or parts[0].alg != schemes.DEFAULT:
        raise SignatureRefused("signature", signing.UNREADABLE)
    return parts[0].signature, parts[0].certificate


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


def _required(settings: Settings) -> tuple[str, ...]:
    """The schemes ``RS_SIGNATURE_SCHEMES`` requires. The API does not start
    with a setting that cannot be read (``trust.problem``); a tool or a test
    that got this far with one is refused here, with the same words."""
    try:
        return trust.required_schemes(settings)
    except ValueError as e:
        raise SignatureRefused(
            "scheme", f"cannot be verified: RS_SIGNATURE_SCHEMES cannot be used: {e}"
        ) from e


def _not_trusted(scheme: str, plain: bool) -> SignatureRefused:
    """No trusted key of ``scheme`` made the signature. Said as it always
    was while Ed25519 is all there is to speak of."""
    if plain:
        return SignatureRefused("signature", NOT_TRUSTED)
    return SignatureRefused(
        "signature",
        f"has {_a(scheme)} signature that does not verify against a trusted vendor key",
    )


def _a(scheme: str) -> str:
    return f"an {scheme}" if scheme[:1] in "aeiou" else f"a {scheme}"


def _verify_part(
    st: State,
    s: Settings,
    role: str,
    data: bytes,
    part: signing.Part,
    hint: str | None,
    at: date | None,
    plain: bool,
) -> str:
    """One signature against the keys of its scheme: a root, or a role key a
    root of that scheme endorsed for ``role``. The id of the key that made
    it. Raises SignatureRefused."""
    scheme = part.alg
    if part.certificate is not None:
        key = read_certificate(part.certificate, list(st.roots))
        if key.scheme != scheme or not schemes.verify(key.pem, data, part.signature, scheme):
            # A license re-encoded as a key keeps no certificate; one that
            # came with the wrong certificate is not a root's either.
            raise _not_trusted(scheme, plain)
        _usable(st, key, role, at)
        _remember(key, st, s)
        return key.key_id
    for root in trust.ordered([r for r in st.roots if r.scheme == scheme], hint):
        if schemes.verify(root.pem, data, part.signature, scheme):
            said = st.revoked_keys.get(root.key_id)
            if said is not None:
                raise SignatureRefused(
                    "revoked",
                    f"was signed with vendor key {root.key_id}, which the vendor revoked "
                    f"{said.why()}",
                )
            return root.key_id
    seen = [k for k in st.role_keys.values() if k.scheme == scheme]
    for key in sorted(seen, key=lambda k: k.key_id != hint):
        if schemes.verify(key.pem, data, part.signature, scheme):
            _usable(st, key, role, at)
            return key.key_id
    raise _not_trusted(scheme, plain)


@dataclass(frozen=True)
class Accepted:
    """A signed document this installation accepts."""

    # The key that stands for the document where one id is kept (a license
    # record, an imported bundle): the signer of the first required scheme.
    key_id: str
    # Every signature that was verified: scheme -> the id of its key.
    signers: dict[str, str]


def verify_all(
    role: str,
    data: bytes,
    signature: bytes,
    *,
    certificate: object = None,
    hint: str | None = None,
    at: date | None = None,
    settings: Settings | None = None,
) -> Accepted:
    """Whether what was signed over ``data`` is accepted here for ``role``,
    and by which keys. Raises SignatureRefused.

    ``signature`` is what a ``.sig`` file holds: a bare Ed25519 signature, a
    ``riftsig/1`` envelope, or a ``riftsig/2`` envelope with one signature
    per scheme (``signing.open_signature``). The rule:

    - every scheme ``RS_SIGNATURE_SCHEMES`` lists must have a signature that
      verifies under a key of that scheme which is trusted for ``role`` and
      not revoked: a root, or a role key a root of the same scheme endorsed;
    - a signature of a scheme this build does not know refuses the document:
      it cannot be told what it would have said;
    - a signature of a scheme that is known and not required is verified when
      a trusted key of that scheme exists, and then has to hold; without such
      a key it is passed over. It never stands in for a required one.

    With the default setting (``ed25519``) this is what every release has
    done. ``at`` is the day a new document is being taken: then a certificate
    past its end is refused too. Leave it out for a document already
    installed, which a certificate's end does not undo.
    """
    s = settings or get_settings()
    st = state(s)
    if not st.roots:
        raise SignatureRefused("signature", NO_ROOT)
    required = _required(s)
    parts = signing.open_signature(signature, certificate)
    for part in parts:
        if not schemes.is_known(part.alg):
            raise _unknown_scheme(part.alg)
    # Ed25519 alone, asked for and given: the words every release has used.
    plain = required == (schemes.DEFAULT,) and [p.alg for p in parts] == [schemes.DEFAULT]
    signers: dict[str, str] = {}
    for part in parts:
        if part.alg not in required and all(r.scheme != part.alg for r in st.roots):
            continue
        signers[part.alg] = _verify_part(st, s, role, data, part, hint, at, plain)
    missing = [name for name in required if name not in signers]
    if missing:
        raise _missing(missing, required, signers, st)
    return Accepted(signers[required[0]], signers)


def _missing(
    missing: list[str], required: tuple[str, ...], signers: dict[str, str], st: State
) -> SignatureRefused:
    """Why a document that lacks a required scheme's signature is refused,
    said so that whoever reads it knows which of three things to change."""
    setting = f"RS_SIGNATURE_SCHEMES is {','.join(required)}"
    lacks = " and no ".join(missing)
    keyless = [name for name in missing if all(r.scheme != name for r in st.roots)]
    has = ", ".join(f"a valid {name} signature (key {key})" for name, key in signers.items())
    if has:
        reason = (
            f"has {has} and no {lacks} signature. It is refused only because this "
            f"installation's configuration now requires more than it was signed with "
            f"({setting}): ask the vendor for one signed with each of these schemes, or "
            "change the setting"
        )
    else:
        reason = f"has no {lacks} signature, which this installation requires ({setting})"
    if keyless:
        reason += (
            f". This installation also trusts no {' and no '.join(keyless)} vendor key, so "
            "nothing can meet that setting here"
        )
    return SignatureRefused("scheme", reason)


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
    """``verify_all``, answering with the one key id a record keeps: the
    signer of the first required scheme. Raises SignatureRefused."""
    return verify_all(
        role, data, signature, certificate=certificate, hint=hint, at=at, settings=settings
    ).key_id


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
                f"root {root.key_id} ({root.source}, {root.scheme})"
                + (f": REVOKED {said.why()}" if said else "")
            )
        for key in st.role_keys.values():
            said = st.revoked_keys.get(key.key_id)
            print(
                f"role key {key.key_id} ({key.scheme}) for {', '.join(sorted(key.roles))}, "
                f"endorsed by {key.root_key_id}" + (f": REVOKED {said.why()}" if said else "")
            )
        try:
            print(f"signatures required: {', '.join(trust.required_schemes())}")
        except ValueError as e:
            print(f"signatures required: RS_SIGNATURE_SCHEMES cannot be used: {e}")
        for scheme in trust.scheme_gaps():
            print(f"no trusted vendor key is of the required scheme {scheme}: nothing verifies")
        print(
            f"revocation list: {st.sequence or 'none seen'}; {len(st.revoked_keys)} key(s) and "
            f"{len(st.revoked_licenses)} license(s) revoked"
        )
        return 0
    print("usage: python -m app.offline.hierarchy [status | take <file> | key <key-id>]")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
