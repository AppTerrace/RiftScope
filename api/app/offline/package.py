"""Definition packages, and the v2 bundle that carries them air-gapped.

The Update Server publishes definitions as **packages** (``.riftdef``), one per
content domain (``cve-db``, ``web-rules``, ``probe-lists``, ``apk-rules``,
``nuclei-templates`` …), each versioned on its own. A **v2 bundle**
(``riftbundle/2``) is a signed index naming the license it was built for and
the releases the vendor has withdrawn, followed by the packages themselves.

Both are laid out like the v1 content bundle (``offline/bundle.py``), so the
same rules apply and the same code enforces them: a gzipped tar whose first two
entries are a canonical JSON document and its signature (``.sig``: a bare
Ed25519 signature or an envelope, app/offline/signing.py); nothing else
is read until that signature verifies; after it, only the files the signed
document lists are extracted, each held to its declared size and hash.

    bundle:   index.json, index.sig, packages/<file>.riftdef …
    package:  manifest.json, manifest.sig, content/<path> …
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import shutil
import tarfile
import tempfile
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, datetime

from app.offline import signing
from app.offline.bundle import (
    _FRAMING_SLACK,
    _PER_MEMBER_SLACK,
    _SHA256_RE,
    MAX_CONTENT_ENTRIES,
    MAX_MANIFEST_BYTES,
    MAX_SIGNATURE_BYTES,
    REVOCATIONS,
    BundleError,
    ContentTampered,
    InvalidBundle,
    SchemaIncompatible,
    _BoundedReader,
    _extract_listed,
    _member_name,
    _read_small,
    _safe_content_path,
    check_expiry,
    signed_by,
)

BUNDLE_FORMAT = "riftbundle/2"
PACKAGE_FORMAT = "riftdef/1"
# The definitions schema this engine reads (a package's ``schema`` list).
API_VERSION = "defs.riftscope/v1"
MAX_PACKAGES = 64

_PACKAGE_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{1,40}$")
_RELEASE_VERSION_RE = re.compile(r"^\d{4}\.\d{2}\.\d{2}\.\d{1,4}$")
_ENGINE_VERSION_RE = re.compile(r"^\d{1,4}(?:\.\d{1,6}){0,3}$")
_PACKAGE_FILE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,120}\.riftdef$")
_LICENSE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")


def version_key(version: str) -> tuple[int, ...]:
    """Numeric groups, padded to four, so 1.3 and 1.3.0 compare equal."""
    nums = tuple(int(x) for x in re.findall(r"\d+", version))[:4] or (0,)
    return nums + (0,) * (4 - len(nums))


def engine_supports(engine: str, min_engine: str, max_engine: str | None = None) -> bool:
    e = version_key(engine)
    if version_key(min_engine) > e:
        return False
    return not (max_engine and e > version_key(max_engine))


def bundle_format(path: str) -> str:
    """``"v1"`` or ``"v2"``, from the name of the archive's first entry. Nothing
    is trusted yet: this only decides which verifier reads the file."""
    try:
        with gzip.open(path, "rb") as gz:
            reader = _BoundedReader(gz, MAX_MANIFEST_BYTES + _FRAMING_SLACK)
            with tarfile.open(fileobj=reader, mode="r|") as tar:  # type: ignore[call-overload]
                member = tar.next()
                name = _member_name(member) if member is not None else None
    except BundleError:
        raise
    except (tarfile.TarError, OSError, EOFError, zlib.error) as e:
        raise InvalidBundle(f"Not a readable bundle archive: {e}") from e
    if name == "manifest.json":
        return "v1"
    if name == "index.json":
        return "v2"
    raise InvalidBundle(
        "Not a RiftScope bundle: it must start with its manifest (v1) or its index (v2)"
    )


def _is_int(value: object, minimum: int = 0) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= minimum


def _is_date(value: object) -> bool:
    try:
        date.fromisoformat(value if isinstance(value, str) else "")
    except ValueError:
        return False
    return True


def check_package_manifest(manifest: object) -> dict[str, dict]:
    """Validate the shape of a (signature-verified) package manifest and return
    its file entries keyed by path."""
    if not isinstance(manifest, dict):
        raise InvalidBundle("Package manifest is not a JSON object")
    fmt = manifest.get("format")
    if fmt != PACKAGE_FORMAT:
        if isinstance(fmt, str) and fmt.startswith("riftdef/"):
            raise SchemaIncompatible(
                f"Package format {fmt} is newer than supported ({PACKAGE_FORMAT}); "
                "upgrade RiftScope first"
            )
        raise InvalidBundle("Not a definition package manifest")
    name = manifest.get("package")
    if not isinstance(name, str) or not _PACKAGE_NAME_RE.match(name):
        raise InvalidBundle("Package manifest has no valid package name")
    version = manifest.get("version")
    if not isinstance(version, str) or not _RELEASE_VERSION_RE.match(version):
        raise InvalidBundle(f"Package {name} has no valid version")
    if not _is_int(manifest.get("sequence"), 1):
        raise InvalidBundle(f"Package {name} has no valid sequence")
    if not _is_date(manifest.get("released_at")):
        raise InvalidBundle(f"Package {name} has no valid released_at date")
    min_engine = manifest.get("min_engine")
    if not isinstance(min_engine, str) or not _ENGINE_VERSION_RE.match(min_engine):
        raise InvalidBundle(f"Package {name} has no valid min_engine")
    max_engine = manifest.get("max_engine")
    if max_engine is not None and (
        not isinstance(max_engine, str) or not _ENGINE_VERSION_RE.match(max_engine)
    ):
        raise InvalidBundle(f"Package {name} has no valid max_engine")
    schema = manifest.get("schema", [])
    if not isinstance(schema, list) or not all(isinstance(x, str) for x in schema):
        raise InvalidBundle(f"Package {name} has no valid schema list")
    if not isinstance(manifest.get("entitlement", {}), dict):
        raise InvalidBundle(f"Package {name} has no valid entitlement")
    if not isinstance(manifest.get("counts", {}), dict):
        raise InvalidBundle(f"Package {name} counts are not an object")
    key_id = manifest.get("key_id")
    if not isinstance(key_id, str) or not key_id or len(key_id) > 32:
        raise InvalidBundle(f"Package {name} has no valid key_id")
    files = manifest.get("files")
    if not isinstance(files, list) or not files or len(files) > MAX_CONTENT_ENTRIES:
        raise InvalidBundle(f"Package {name} has no valid file list")
    entries: dict[str, dict] = {}
    for f in files:
        if not isinstance(f, dict):
            raise InvalidBundle(f"Package {name} lists a malformed file")
        path, size, digest = f.get("path"), f.get("size"), f.get("sha256")
        if not isinstance(path, str) or not _safe_content_path(path) or path in entries:
            raise InvalidBundle(f"Package {name} lists an unsafe or repeated path")
        if not _is_int(size):
            raise InvalidBundle(f"Package {name} has no valid size for {path}")
        if not isinstance(digest, str) or not _SHA256_RE.match(digest):
            raise InvalidBundle(f"Package {name} has no valid sha256 for {path}")
        entries[path] = f
    return entries


def check_index(index: object) -> dict[str, dict]:
    """Validate the shape of a (signature-verified) bundle index and return the
    packages it lists, keyed by file name."""
    if not isinstance(index, dict):
        raise InvalidBundle("Bundle index is not a JSON object")
    fmt = index.get("format")
    if fmt != BUNDLE_FORMAT:
        if isinstance(fmt, str) and fmt.startswith("riftbundle/"):
            raise SchemaIncompatible(
                f"Bundle format {fmt} is newer than supported ({BUNDLE_FORMAT}); "
                "upgrade RiftScope first"
            )
        raise InvalidBundle("Not a v2 bundle index")
    license_id = index.get("license_id")
    if not isinstance(license_id, str) or not _LICENSE_ID_RE.match(license_id):
        raise InvalidBundle("Bundle index names no valid license")
    created = index.get("created_at")
    try:
        datetime.fromisoformat(created if isinstance(created, str) else "")
    except ValueError as e:
        raise InvalidBundle("Bundle index has no valid created_at") from e
    key_id = index.get("key_id")
    if not isinstance(key_id, str) or not key_id or len(key_id) > 32:
        raise InvalidBundle("Bundle index has no valid key_id")
    packages = index.get("packages")
    # No package at all is a bundle that only withdraws releases: when the
    # vendor's one release of a package is withdrawn, there is nothing to send
    # in its place, and the revocation still has to arrive.
    if not isinstance(packages, list) or len(packages) > MAX_PACKAGES:
        raise InvalidBundle("Bundle index has no valid package list")
    listed: dict[str, dict] = {}
    names: set[str] = set()
    for p in packages:
        if not isinstance(p, dict):
            raise InvalidBundle("Bundle index lists a malformed package")
        file, name = p.get("file"), p.get("package")
        if not isinstance(file, str) or not _PACKAGE_FILE_RE.match(file) or file in listed:
            raise InvalidBundle("Bundle index lists an unsafe or repeated file name")
        if not isinstance(name, str) or not _PACKAGE_NAME_RE.match(name) or name in names:
            raise InvalidBundle("Bundle index lists an invalid or repeated package")
        version = p.get("version")
        if not isinstance(version, str) or not _RELEASE_VERSION_RE.match(version):
            raise InvalidBundle(f"Bundle index has no valid version for {name}")
        if not _is_int(p.get("sequence"), 1):
            raise InvalidBundle(f"Bundle index has no valid sequence for {name}")
        if not _is_int(p.get("size")):
            raise InvalidBundle(f"Bundle index has no valid size for {file}")
        digest = p.get("sha256")
        if not isinstance(digest, str) or not _SHA256_RE.match(digest):
            raise InvalidBundle(f"Bundle index has no valid sha256 for {file}")
        names.add(name)
        listed[file] = p
    revocations = index.get("revocations", [])
    if not isinstance(revocations, list) or len(revocations) > MAX_CONTENT_ENTRIES:
        raise InvalidBundle("Bundle index has no valid revocation list")
    for r in revocations:
        if (
            not isinstance(r, dict)
            or not isinstance(r.get("package"), str)
            or not _PACKAGE_NAME_RE.match(r["package"])
            or not _is_int(r.get("sequence"), 1)
            or not isinstance(r.get("reason", ""), str)
        ):
            raise InvalidBundle("Bundle index lists a malformed revocation")
    # The vendor's list of revoked keys and withdrawn licenses
    # (app/offline/hierarchy.py). A bundle may carry that and nothing else.
    trust_list = index.get(REVOCATIONS)
    if trust_list is not None and not isinstance(trust_list, dict):
        raise InvalidBundle("Bundle index carries a revocation list that cannot be read")
    if not packages and not revocations and trust_list is None:
        raise InvalidBundle("Bundle index lists no package and no revocation")
    return listed


@dataclass
class Verified:
    """A signed document and the files it lists, extracted under ``content_dir``."""

    document: dict
    content_dir: str
    _root: str
    signed_by: str = ""  # the id of the key whose signature verified

    def close(self) -> None:
        # An empty root is a directory the caller owns (``_verify_dir``).
        if self._root:
            shutil.rmtree(self._root, ignore_errors=True)

    def __enter__(self) -> Verified:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def _verify(
    path: str,
    public_key_pem: bytes | signing.Check,
    *,
    document: str,
    prefix: str,
    check: Callable[[object], dict[str, dict]],
    what: str,
    today: date | None = None,
) -> Verified:
    """Verify a signed archive (see the module docstring) and extract what its
    signed document lists. Raises BundleError on any failure."""
    caps = {f"{document}.json": MAX_MANIFEST_BYTES, f"{document}.sig": MAX_SIGNATURE_BYTES}
    root = tempfile.mkdtemp(prefix="riftdef-")
    content_dir = os.path.join(root, prefix)
    try:
        os.makedirs(content_dir)
        with gzip.open(path, "rb") as gz:
            reader = _BoundedReader(gz, MAX_MANIFEST_BYTES + MAX_SIGNATURE_BYTES + _FRAMING_SLACK)
            with tarfile.open(fileobj=reader, mode="r|") as tar:  # type: ignore[call-overload]
                head: dict[str, bytes] = {}
                for _ in range(2):
                    member = tar.next()
                    name = _member_name(member) if member is not None else None
                    if member is None or name not in caps or name in head:
                        raise InvalidBundle(
                            f"{what} is missing its {document} or signature (they must be "
                            "the first two entries of the archive)"
                        )
                    head[name] = _read_small(tar, member, caps[name], name)
                body, sig = head[f"{document}.json"], head[f"{document}.sig"]
                signer_id = signed_by(public_key_pem, body, sig, what)
                try:
                    doc = json.loads(body)
                except (json.JSONDecodeError, ValueError, RecursionError) as e:
                    raise InvalidBundle(f"{what} {document} is not valid JSON") from e
                entries = check(doc)
                if document == "index":
                    made = datetime.fromisoformat(doc["created_at"]).date()
                    check_expiry(doc, made, today, what)
                declared = sum(int(c["size"]) for c in entries.values())
                reader.allow(declared + (len(entries) + 16) * _PER_MEMBER_SLACK + _FRAMING_SLACK)
                _extract_listed(tar, entries, content_dir, prefix)
    except BundleError:
        shutil.rmtree(root, ignore_errors=True)
        raise
    except (tarfile.TarError, OSError, EOFError, zlib.error) as e:
        shutil.rmtree(root, ignore_errors=True)
        raise InvalidBundle(f"Not a readable {what.lower()} archive: {e}") from e
    except BaseException:
        shutil.rmtree(root, ignore_errors=True)
        raise
    return Verified(document=doc, content_dir=content_dir, _root=root, signed_by=signer_id)


def verify_bundle(
    path: str, public_key_pem: bytes | signing.Check, today: date | None = None
) -> Verified:
    """Verify a v2 bundle's index and extract the packages it lists, each held
    to its size and hash. A bundle past its ``not_after`` is refused before
    anything is extracted (``today`` is the day that is judged against). The
    packages are not verified yet: each carries its own signature
    (``verify_package``)."""
    return _verify(
        path,
        public_key_pem,
        document="index",
        prefix="packages",
        check=check_index,
        what="Bundle",
        today=today,
    )


def verify_package(path: str, public_key_pem: bytes | signing.Check) -> Verified:
    """Verify one definition package and extract its content. ``path`` is the
    ``.riftdef`` file, or a directory a delta reconstructed
    (``offline/delta.py``): the same signature and the same per-file checks
    either way."""
    if os.path.isdir(path):
        return _verify_dir(path, public_key_pem)
    return _verify(
        path,
        public_key_pem,
        document="manifest",
        prefix="content",
        check=check_package_manifest,
        what="Package",
    )


def _verify_dir(path: str, public_key_pem: bytes | signing.Check) -> Verified:
    """Verify a package laid out as files — ``manifest.json``,
    ``manifest.sig`` and ``content/<path>`` — as applying a delta leaves one.
    Exactly the checks the archive verifier makes: the signature over the
    manifest bytes, then each listed file against its declared size and hash
    — and, since nothing was unpacked here, that no other file is there.
    The ``Verified`` does not own the directory: the caller made it and
    cleans it up."""

    def _small(name: str, cap: int) -> bytes:
        full = os.path.join(path, name)
        try:
            if os.path.getsize(full) > cap:
                raise InvalidBundle(f"Package {name} is larger than {cap} bytes")
            with open(full, "rb") as fh:
                return fh.read(cap)
        except OSError as e:
            raise InvalidBundle(f"Package holds no readable {name}") from e

    body = _small("manifest.json", MAX_MANIFEST_BYTES)
    sig = _small("manifest.sig", MAX_SIGNATURE_BYTES)
    signer_id = signed_by(public_key_pem, body, sig, "Package")
    try:
        doc = json.loads(body)
    except (json.JSONDecodeError, ValueError, RecursionError) as e:
        raise InvalidBundle("Package manifest is not valid JSON") from e
    entries = check_package_manifest(doc)
    content_dir = os.path.join(path, "content")
    for rel, entry in entries.items():
        full = os.path.join(content_dir, *rel.split("/"))
        digest = hashlib.sha256()
        size = 0
        try:
            with open(full, "rb") as fh:
                while chunk := fh.read(1024 * 1024):
                    digest.update(chunk)
                    size += len(chunk)
        except OSError as e:
            raise ContentTampered(f"Package is missing content file {rel}") from e
        if size != entry["size"] or digest.hexdigest() != entry["sha256"]:
            raise ContentTampered(f"Content hash mismatch for {rel}")
    # An archive is unpacked file by listed file; a directory is whatever was
    # put there. A file the manifest does not list is one the signature does
    # not cover, and whatever reads the directory next would read it too.
    for root, dirs, files in os.walk(content_dir):
        for name in sorted([*dirs, *files]):
            full = os.path.join(root, name)
            rel = os.path.relpath(full, content_dir).replace(os.sep, "/")
            if os.path.islink(full) or (name in files and rel not in entries):
                raise ContentTampered(f"Package holds {rel}, which its manifest does not list")
    return Verified(document=doc, content_dir=content_dir, _root="", signed_by=signer_id)
