"""Content bundle: pack vendor-side, verify & import air-gapped.

A bundle carries the offline feeds — NVD CVE data, Nuclei templates, CWE/OWASP
mappings — in a dated, versioned, signed tar.gz (Ed25519, and whichever other
schemes the vendor signs with: app/offline/signing.py). Import verifies the
signature over the manifest before anything is extracted, then extracts only the
files the manifest lists (checking each one's size and hash), and checks the
schema version and that the bundle is not a downgrade, all with no network access.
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
from dataclasses import dataclass
from datetime import date

from app.offline import signing

SCHEMA_VERSION = 1
KINDS = ("nvd_cve", "nuclei_templates", "cwe_owasp")

# The manifest written beside imported content (see offline/service.py).
INSTALLED_MANIFEST = "_manifest.json"

# Read before the signature is known to be good, so kept small.
MAX_MANIFEST_BYTES = 1024 * 1024
# What a ``.sig`` file may hold (app/offline/signing.py). It was 4,096 while
# the largest thing in it was one Ed25519 signature with its role key's
# certificate (616 bytes as measured). A ``riftsig/2`` envelope may hold one
# signature for each scheme this build knows, each with a certificate:
#
#   ML-DSA-65 (FIPS 204, Table 2: signature 3,309 bytes, public key 1,952)
#     signature in base64                                    4,412
#     its certificate, at the cap a certificate is held to
#     (hierarchy.MAX_CERT_FILE_BYTES; 7,513 as measured)     8,192
#   Ed25519
#     signature in base64                                       88
#     its certificate (476 as measured), allowed              1,024
#   field names and punctuation of two entries and the envelope 200
#                                                            ------
#                                                            13,916
#
# 14 KiB (14,336) holds that and nothing much larger. A third scheme will
# need this sum made again.
MAX_SIGNATURE_BYTES = 14 * 1024
MAX_CONTENT_ENTRIES = 10_000
_HEAD_CAPS = {"manifest.json": MAX_MANIFEST_BYTES, "manifest.sig": MAX_SIGNATURE_BYTES}
# Allowance for tar framing: headers, block padding, the stream reader's
# read-ahead and the end-of-archive blocks.
_FRAMING_SLACK = 64 * 1024
_PER_MEMBER_SLACK = 4096
_COPY_CHUNK = 256 * 1024

# A bundle version names a directory under the offline data dir.
_BUNDLE_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class BundleError(Exception):
    pass


class InvalidBundle(BundleError):
    pass


class BadSignature(BundleError):
    pass


class ContentTampered(BundleError):
    pass


class DowngradeError(BundleError):
    pass


class RevokedOrMisused(BadSignature):
    """The signature is a real one, made with a key the vendor has revoked or
    with a key that was not endorsed to sign this kind of document."""


class BundleExpired(BundleError):
    """The bundle's signed last day of use has passed."""


class SchemaIncompatible(BundleError):
    pass


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canon(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _ver_key(version: str) -> tuple[int, ...]:
    """Order versions like 2026.10.27 or 1.4.0 by their numeric groups."""
    return tuple(int(x) for x in re.findall(r"\d+", version)) or (0,)


def _count(kind: str, data: bytes) -> int:
    if kind in ("nvd_cve", "cwe_owasp"):
        try:
            obj = json.loads(data)
        except (json.JSONDecodeError, ValueError):
            return 1
        if isinstance(obj, list):
            return len(obj)
        if isinstance(obj, dict):
            for key in ("vulnerabilities", "CVE_Items", "items", "mappings"):
                if isinstance(obj.get(key), list):
                    return len(obj[key])
            return len(obj)
    return 1


# The manifest fields this module added after the first release. A build from
# before them reads past both, so a bundle that carries them still installs there.
NOT_AFTER = "not_after"  # the last day the bundle may be imported (ISO date)
REVOCATIONS = "trust_revocations"  # the vendor's signed revocation list


def signed_by(
    key: bytes | signing.Check, body: bytes, signature: bytes, what: str = "Bundle"
) -> str:
    """The id of the key that signed ``body``, or BadSignature. ``key`` is one
    public key (PEM): then the signature must be that key's own, bare or as
    the signature of the key's scheme in an envelope. Or it is a check that
    knows every key the installation trusts, the role keys a root endorsed,
    what the vendor has revoked and which schemes the installation requires
    (app/offline/hierarchy.py)."""
    if isinstance(key, bytes):
        if not signing.verify_sealed(key, body, signature):
            raise BadSignature(f"{what} signature does not verify against the trusted key")
        return signing.key_id(key)
    try:
        return key(body, signature)
    except signing.SignatureRefused as e:
        if e.code == "signature":
            raise BadSignature(f"{what} {e.reason}") from e
        raise RevokedOrMisused(f"{what} {e.reason}") from e


def check_expiry(document: dict, made: date, today: date | None, what: str = "Bundle") -> None:
    """Hold a signed document to its ``not_after``, when it has one."""
    raw = document.get(NOT_AFTER)
    if raw is None:
        return
    try:
        if not isinstance(raw, str) or len(raw) != 10:
            raise ValueError
        last = date.fromisoformat(raw)
    except ValueError as e:
        raise InvalidBundle(f"{what} has no valid not_after date") from e
    if last < made:
        raise InvalidBundle(f"{what} would have expired before it was made")
    if (today or date.today()) > last:
        raise BundleExpired(
            f"{what} expired on {last.isoformat()}: the vendor made it to be imported no "
            "later than that day. Ask for a current one"
        )


def pack(
    inputs: dict[str, str],
    bundle_version: str,
    signer: signing.Signer,
    out_path: str,
    created_at: str | None = None,
    *,
    not_after: str | None = None,
    revocations: dict | None = None,
) -> dict:
    """Pack `{kind: source_file}` into a signed bundle at out_path. Returns the manifest.

    ``not_after`` is the last day (ISO date) the bundle may be imported;
    ``revocations`` is the vendor's current signed revocation list
    (``hierarchy.issue_revocations``, parsed), carried to the installation."""
    created = created_at or date.today().isoformat()
    if not_after is not None and date.fromisoformat(not_after) < date.fromisoformat(created):
        raise InvalidBundle("The bundle would expire before it is made")
    if not _BUNDLE_VERSION_RE.match(bundle_version):
        raise InvalidBundle(
            "Bundle version must be 1-64 letters, digits, dots, dashes or underscores"
        )
    with tempfile.TemporaryDirectory() as d:
        content_dir = os.path.join(d, "content")
        os.makedirs(content_dir)
        contents: list[dict[str, object]] = []
        counts: dict[str, int] = {}
        for kind, src in inputs.items():
            if kind not in KINDS:
                raise InvalidBundle(f"Unknown content kind: {kind}")
            name = os.path.basename(src)
            if any(c["path"] == name for c in contents) or not _safe_content_path(name):
                raise InvalidBundle(f"Content file name is unusable or repeated: {name}")
            with open(src, "rb") as fh:
                data = fh.read()
            with open(os.path.join(content_dir, name), "wb") as fh:
                fh.write(data)
            contents.append(
                {"path": name, "kind": kind, "sha256": _sha256(data), "size": len(data)}
            )
            if kind == "nvd_cve":
                # The matcher reads RiftScope's own shape (scanning/cve_feed.py),
                # not NVD's: a raw download would install and then match nothing.
                from app.scanning import cve_feed

                usable, total = cve_feed.usable_entries(data)
                if total and not usable:
                    raise InvalidBundle(
                        f"{os.path.basename(src)} holds {total} entries, none in the "
                        "normalised CVE format (is it a raw NVD download?). See the "
                        "format at the top of app/scanning/cve_feed.py."
                    )
            counts[kind] = _count(kind, data)

        manifest = {
            "schema_version": SCHEMA_VERSION,
            "bundle_version": bundle_version,
            "created_at": created,
            "key_id": signer.key_id(),
            "contents": sorted(contents, key=lambda c: str(c["path"])),
            "counts": counts,
        }
        if not_after is not None:
            manifest[NOT_AFTER] = not_after
        if revocations is not None:
            manifest[REVOCATIONS] = revocations
        manifest_bytes = _canon(manifest)
        signature = signer.seal(manifest_bytes)
        with open(os.path.join(d, "manifest.json"), "wb") as fh:
            fh.write(manifest_bytes)
        with open(os.path.join(d, "manifest.sig"), "wb") as fh:
            fh.write(signature)

        # The manifest and its signature go first: verify() reads them, checks the
        # signature, and only then looks at the rest of the archive.
        with tarfile.open(out_path, "w:gz") as tar:
            tar.add(os.path.join(d, "manifest.json"), arcname="manifest.json")
            tar.add(os.path.join(d, "manifest.sig"), arcname="manifest.sig")
            tar.add(content_dir, arcname="content")
    return manifest


@dataclass
class VerifiedBundle:
    manifest: dict
    content_dir: str
    _root: str
    signed_by: str = ""  # the id of the key whose signature verified

    @property
    def bundle_version(self) -> str:
        return self.manifest["bundle_version"]

    def close(self) -> None:
        shutil.rmtree(self._root, ignore_errors=True)

    def __enter__(self) -> VerifiedBundle:
        return self

    def __exit__(self, *exc) -> None:
        self.close()


class _BoundedReader:
    """The decompressed archive stream, with a ceiling on how much may be read.

    Nothing in a bundle is trusted until its manifest signature verifies, so the
    reader starts with room for the manifest and signature only. Once the signed
    manifest says how large the content is, the ceiling is raised to exactly that
    (plus tar framing). A gzip bomb, an oversized header or a padded archive hits
    the ceiling instead of filling memory or disk.
    """

    def __init__(self, raw: gzip.GzipFile, limit: int) -> None:
        self._raw = raw
        self._limit = limit
        self._consumed = 0

    def allow(self, more: int) -> None:
        self._limit = self._consumed + more

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            size = _COPY_CHUNK
        data = self._raw.read(size)
        self._consumed += len(data)
        if self._consumed > self._limit:
            raise InvalidBundle("Bundle archive is larger than its manifest declares")
        return data


def _member_name(member: tarfile.TarInfo) -> str | None:
    """A member's archive name as a normalised relative POSIX path, or None when
    it is absolute or climbs out of the archive root."""
    name = member.name
    if not name or name.startswith("/") or "\\" in name or "\x00" in name:
        return None
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts or ".." in parts:
        return None
    return "/".join(parts)


def _read_small(tar: tarfile.TarFile, member: tarfile.TarInfo, cap: int, what: str) -> bytes:
    if not member.isreg():
        raise InvalidBundle(f"Bundle {what} is not a regular file")
    if member.size > cap:
        raise InvalidBundle(f"Bundle {what} is larger than {cap} bytes")
    fh = tar.extractfile(member)
    if fh is None:
        raise InvalidBundle(f"Bundle {what} is not readable")
    return fh.read(cap)


def _safe_content_path(path: object) -> bool:
    if not isinstance(path, str) or not path or len(path) > 512:
        return False
    if path.startswith("/") or "\\" in path or "\x00" in path:
        return False
    if any(p in ("", ".", "..") for p in path.split("/")):
        return False
    # _manifest.json is written beside the content on import; a bundle may not supply it.
    return path != INSTALLED_MANIFEST


def check_manifest(manifest: object) -> dict[str, dict]:
    """Validate the shape of a (signature-verified) manifest and return its
    content entries keyed by path. Raises InvalidBundle / SchemaIncompatible."""
    if not isinstance(manifest, dict):
        raise InvalidBundle("Bundle manifest is not a JSON object")
    schema = manifest.get("schema_version")
    if not isinstance(schema, int) or isinstance(schema, bool) or schema < 1:
        raise InvalidBundle("Bundle manifest has no valid schema_version")
    if schema > SCHEMA_VERSION:
        raise SchemaIncompatible(
            f"Bundle schema {schema} is newer than supported "
            f"({SCHEMA_VERSION}); upgrade RiftScope first"
        )
    version = manifest.get("bundle_version")
    if not isinstance(version, str) or not _BUNDLE_VERSION_RE.match(version):
        raise InvalidBundle("Bundle manifest has no valid bundle_version")
    created = manifest.get("created_at")
    try:
        date.fromisoformat(created if isinstance(created, str) else "")
    except ValueError as e:
        raise InvalidBundle("Bundle manifest has no valid created_at date") from e
    key_id = manifest.get("key_id")
    if not isinstance(key_id, str) or not key_id or len(key_id) > 32:
        raise InvalidBundle("Bundle manifest has no valid key_id")
    if not isinstance(manifest.get("counts", {}), dict):
        raise InvalidBundle("Bundle manifest counts are not an object")
    if not isinstance(manifest.get(REVOCATIONS, {}), dict):
        raise InvalidBundle("Bundle manifest carries a revocation list that cannot be read")
    contents = manifest.get("contents")
    if not isinstance(contents, list) or len(contents) > MAX_CONTENT_ENTRIES:
        raise InvalidBundle("Bundle manifest has no valid contents list")
    entries: dict[str, dict] = {}
    for c in contents:
        if not isinstance(c, dict):
            raise InvalidBundle("Bundle manifest lists a malformed content entry")
        path, size, digest = c.get("path"), c.get("size"), c.get("sha256")
        if not isinstance(path, str) or not _safe_content_path(path) or path in entries:
            raise InvalidBundle("Bundle manifest lists an unsafe or repeated content path")
        if c.get("kind") not in KINDS:
            raise InvalidBundle(f"Bundle manifest lists an unknown content kind for {path}")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise InvalidBundle(f"Bundle manifest has no valid size for {path}")
        if not isinstance(digest, str) or not _SHA256_RE.match(digest):
            raise InvalidBundle(f"Bundle manifest has no valid sha256 for {path}")
        entries[path] = c
    return entries


def _extract_listed(
    tar: tarfile.TarFile, entries: dict[str, dict], content_dir: str, prefix: str = "content"
) -> None:
    """Write the manifest-listed members under content_dir, checking each one's
    declared size and hash as it is read. Anything else in the archive — a file
    the manifest does not list, a link, a device — rejects the whole bundle.
    ``prefix`` is the archive directory the listed files live in."""
    allowed_dirs = {prefix}
    for path in entries:
        parents = path.split("/")[:-1]
        for i in range(1, len(parents) + 1):
            allowed_dirs.add(f"{prefix}/" + "/".join(parents[:i]))
    seen: set[str] = set()
    while (member := tar.next()) is not None:
        name = _member_name(member)
        if name is None:
            raise ContentTampered("Bundle contains a member with an unsafe path")
        if member.isdir():
            if name in allowed_dirs:
                continue
            raise ContentTampered(f"Bundle contains a directory its manifest does not list: {name}")
        if not member.isreg():
            raise ContentTampered(f"Bundle contains a link or special file: {name}")
        rel = name[len(prefix) + 1 :] if name.startswith(f"{prefix}/") else ""
        entry = entries.get(rel)
        if entry is None:
            raise ContentTampered(f"Bundle contains a file its manifest does not list: {name}")
        if rel in seen:
            raise ContentTampered(f"Bundle contains {rel} more than once")
        seen.add(rel)
        if member.size != entry["size"]:
            raise ContentTampered(f"Content size mismatch for {rel}")
        src = tar.extractfile(member)
        if src is None:
            raise ContentTampered(f"Bundle content file {rel} is not readable")
        dest = os.path.join(content_dir, *rel.split("/"))
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        digest = hashlib.sha256()
        remaining = member.size
        with open(dest, "xb") as out:
            while remaining > 0:
                chunk = src.read(min(_COPY_CHUNK, remaining))
                if not chunk:
                    break
                digest.update(chunk)
                out.write(chunk)
                remaining -= len(chunk)
        if remaining or digest.hexdigest() != entry["sha256"]:
            raise ContentTampered(f"Content hash mismatch for {rel}")
    missing = sorted(set(entries) - seen)
    if missing:
        raise ContentTampered(f"Bundle is missing content file {missing[0]}")


def verify(
    bundle_path: str,
    public_key_pem: bytes | signing.Check,
    installed_version: str | None = None,
    today: date | None = None,
) -> VerifiedBundle:
    """Verify a bundle's signature, hashes, schema, expiry and version. Raises
    BundleError on any failure; otherwise returns the extracted, verified content.

    ``public_key_pem`` is one public key, or a check that knows all the
    installation trusts (``signed_by``). ``today`` is the day a bundle's
    ``not_after`` is judged against; the running service passes the later of
    the clock and the latest day it has seen, as it does for a license.

    The order matters: only the manifest and its signature are read (each with a
    small size cap) before the signature is checked, and nothing reaches disk
    until then. After that, only the files the signed manifest lists are
    extracted, each held to its declared size and hash, so the returned
    content_dir contains exactly what the vendor signed.
    """
    root = tempfile.mkdtemp(prefix="riftbundle-")
    content_dir = os.path.join(root, "content")
    try:
        os.makedirs(content_dir)
        with gzip.open(bundle_path, "rb") as gz:
            reader = _BoundedReader(gz, MAX_MANIFEST_BYTES + MAX_SIGNATURE_BYTES + _FRAMING_SLACK)
            with tarfile.open(fileobj=reader, mode="r|") as tar:  # type: ignore[call-overload]
                head: dict[str, bytes] = {}
                for _ in range(2):
                    member = tar.next()
                    name = _member_name(member) if member is not None else None
                    if member is None or name not in _HEAD_CAPS or name in head:
                        raise InvalidBundle(
                            "Bundle is missing its manifest or signature (they must be "
                            "the first two entries of the archive)"
                        )
                    head[name] = _read_small(tar, member, _HEAD_CAPS[name], name)

                signer_id = signed_by(public_key_pem, head["manifest.json"], head["manifest.sig"])
                try:
                    manifest = json.loads(head["manifest.json"])
                except (json.JSONDecodeError, ValueError) as e:
                    raise InvalidBundle("Bundle manifest is not valid JSON") from e
                entries = check_manifest(manifest)
                check_expiry(manifest, date.fromisoformat(manifest["created_at"]), today)
                if installed_version and _ver_key(manifest["bundle_version"]) <= _ver_key(
                    installed_version
                ):
                    raise DowngradeError(
                        f"Bundle {manifest['bundle_version']} is not newer than the installed "
                        f"{installed_version}; refusing to downgrade"
                    )

                declared = sum(int(c["size"]) for c in entries.values())
                reader.allow(declared + (len(entries) + 16) * _PER_MEMBER_SLACK + _FRAMING_SLACK)
                _extract_listed(tar, entries, content_dir)
    except BundleError:
        shutil.rmtree(root, ignore_errors=True)
        raise
    except (tarfile.TarError, OSError, EOFError, zlib.error) as e:
        shutil.rmtree(root, ignore_errors=True)
        raise InvalidBundle(f"Not a readable bundle archive: {e}") from e
    except BaseException:
        shutil.rmtree(root, ignore_errors=True)
        raise

    return VerifiedBundle(
        manifest=manifest, content_dir=content_dir, _root=root, signed_by=signer_id
    )
