"""Content bundle: pack vendor-side, verify & import air-gapped.

A bundle carries the offline feeds — NVD CVE data, Nuclei templates, CWE/OWASP
mappings — in a dated, versioned, Ed25519-signed tar.gz. Import verifies the
signature over the manifest, every file's hash, the schema version, and that the
bundle is not a downgrade, all with no network access.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tarfile
import tempfile
from dataclasses import dataclass
from datetime import date

from app.offline import signing

SCHEMA_VERSION = 1
KINDS = ("nvd_cve", "nuclei_templates", "cwe_owasp")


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


def pack(
    inputs: dict[str, str],
    bundle_version: str,
    signer: signing.Signer,
    out_path: str,
    created_at: str | None = None,
) -> dict:
    """Pack `{kind: source_file}` into a signed bundle at out_path. Returns the manifest."""
    created = created_at or date.today().isoformat()
    with tempfile.TemporaryDirectory() as d:
        content_dir = os.path.join(d, "content")
        os.makedirs(content_dir)
        contents = []
        counts: dict[str, int] = {}
        for kind, src in inputs.items():
            if kind not in KINDS:
                raise InvalidBundle(f"Unknown content kind: {kind}")
            name = os.path.basename(src)
            with open(src, "rb") as fh:
                data = fh.read()
            with open(os.path.join(content_dir, name), "wb") as fh:
                fh.write(data)
            contents.append(
                {"path": name, "kind": kind, "sha256": _sha256(data), "size": len(data)}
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
        manifest_bytes = _canon(manifest)
        signature = signer.sign(manifest_bytes)
        with open(os.path.join(d, "manifest.json"), "wb") as fh:
            fh.write(manifest_bytes)
        with open(os.path.join(d, "manifest.sig"), "wb") as fh:
            fh.write(signature)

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

    @property
    def bundle_version(self) -> str:
        return self.manifest["bundle_version"]

    def close(self) -> None:
        shutil.rmtree(self._root, ignore_errors=True)

    def __enter__(self) -> VerifiedBundle:
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def verify(
    bundle_path: str, public_key_pem: bytes, installed_version: str | None = None
) -> VerifiedBundle:
    """Verify a bundle's signature, hashes, schema and version. Raises BundleError
    on any failure; otherwise returns the extracted, verified content."""
    root = tempfile.mkdtemp(prefix="riftbundle-")
    try:
        with tarfile.open(bundle_path, "r:gz") as tar:
            tar.extractall(root, filter="data")  # path-traversal safe
    except (tarfile.TarError, OSError, EOFError) as e:
        shutil.rmtree(root, ignore_errors=True)
        raise InvalidBundle(f"Not a readable bundle archive: {e}") from e

    mpath = os.path.join(root, "manifest.json")
    spath = os.path.join(root, "manifest.sig")
    if not (os.path.exists(mpath) and os.path.exists(spath)):
        shutil.rmtree(root, ignore_errors=True)
        raise InvalidBundle("Bundle is missing its manifest or signature")

    with open(mpath, "rb") as fh:
        manifest_bytes = fh.read()
    with open(spath, "rb") as fh:
        signature = fh.read()

    try:
        if not signing.verify(public_key_pem, manifest_bytes, signature):
            raise BadSignature("Bundle signature does not verify against the trusted key")
        try:
            manifest = json.loads(manifest_bytes)
        except (json.JSONDecodeError, ValueError) as e:
            raise InvalidBundle("Bundle manifest is not valid JSON") from e
        if int(manifest.get("schema_version", 0)) > SCHEMA_VERSION:
            raise SchemaIncompatible(
                f"Bundle schema {manifest.get('schema_version')} is newer than supported "
                f"({SCHEMA_VERSION}); upgrade RiftScope first"
            )
        for c in manifest.get("contents", []):
            cpath = os.path.join(root, "content", c["path"])
            if not os.path.exists(cpath):
                raise ContentTampered(f"Bundle is missing content file {c['path']}")
            with open(cpath, "rb") as fh:
                if _sha256(fh.read()) != c["sha256"]:
                    raise ContentTampered(f"Content hash mismatch for {c['path']}")
        new_ver = _ver_key(manifest["bundle_version"])
        if installed_version and new_ver <= _ver_key(installed_version):
            raise DowngradeError(
                f"Bundle {manifest['bundle_version']} is not newer than the installed "
                f"{installed_version}; refusing to downgrade"
            )
    except BundleError:
        shutil.rmtree(root, ignore_errors=True)
        raise

    return VerifiedBundle(manifest=manifest, content_dir=os.path.join(root, "content"), _root=root)
