"""Applying a definition delta (``.riftdelta``, PKG-04).

A delta takes one installed release of a package to a newer one without
downloading the package whole. It is a gzipped tar laid out like a package:

    delta.json      which release it starts from, and an operation per file
    manifest.json   the target release's signed manifest, byte for byte
    manifest.sig    its signature, byte for byte
    add/<path>      a whole file the base does not have in this form
    patch/<path>    a line patch against the base's file (``cve-db.jsonl``)

Applying one reconstructs the target release's files next to its manifest and
signature, exactly what unpacking the full package gives. Nothing here is
trusted on its own: the download is held to the size and hash the **signed
catalog** lists, and the reconstruction then goes through the same
verification as a full package (``package.verify_package_dir``): the
manifest's signature against a trusted vendor key, and every file against the
size and hash that signed manifest lists. A delta that is damaged, or applied
over a damaged base, cannot produce those hashes; the update check then falls
back to downloading the full package (``offline/updates.py``).

The line patch is applied with no knowledge of the content: ``=N`` copies the
next N lines of the base file, ``-N`` skips N, and ``+N`` is followed by N
literal lines. The Update Server's ``riftdefs.delta`` is the other side of
this format.
"""

from __future__ import annotations

import gzip
import json
import os
import re
import shutil
import tarfile
import zlib
from typing import BinaryIO

from app.offline.bundle import (
    _FRAMING_SLACK,
    _PER_MEMBER_SLACK,
    MAX_MANIFEST_BYTES,
    MAX_SIGNATURE_BYTES,
    BundleError,
    _BoundedReader,
    _member_name,
    _read_small,
    _safe_content_path,
)
from app.offline.package import _PACKAGE_NAME_RE, MAX_CONTENT_ENTRIES

FORMAT = "riftdelta/1"
_OPS = ("keep", "add", "patch")
# One copy, skip or literal run of a line patch; more is a malformed patch.
MAX_RUN = 100_000_000
_COPY_CHUNK = 1024 * 1024
_RUN_RE = re.compile(rb"^[0-9]{1,12}$")


class DeltaError(Exception):
    """The delta cannot be applied here. Download the full package instead."""


def _is_int(value: object, minimum: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= minimum


def check_delta(doc: object) -> dict[str, dict]:
    """Validate the shape of a ``delta.json``; returns its operations by
    path. Raises DeltaError."""
    if not isinstance(doc, dict):
        raise DeltaError("The delta's description is not a JSON object")
    if doc.get("format") != FORMAT:
        raise DeltaError("Not a definition delta this RiftScope reads")
    if not isinstance(doc.get("package"), str) or not _PACKAGE_NAME_RE.match(doc["package"]):
        raise DeltaError("The delta names no valid package")
    if not _is_int(doc.get("base_sequence"), 1) or not _is_int(doc.get("to_sequence"), 1):
        raise DeltaError("The delta names no valid releases")
    if doc["base_sequence"] >= doc["to_sequence"]:
        raise DeltaError("A delta goes from an earlier release to a later one")
    files = doc.get("files")
    if not isinstance(files, list) or len(files) > MAX_CONTENT_ENTRIES:
        raise DeltaError("The delta has no valid file list")
    ops: dict[str, dict] = {}
    for f in files:
        if (
            not isinstance(f, dict)
            or not _safe_content_path(f.get("path"))
            or f["path"] in ops
            or f.get("op") not in _OPS
            or not _is_int(f.get("size"), 0)
        ):
            raise DeltaError("The delta lists a malformed file operation")
        ops[f["path"]] = f
    return ops


def line_patch_apply(base: BinaryIO, patch: BinaryIO, out: BinaryIO) -> None:
    """Apply one line patch. Raises DeltaError on a malformed patch or a base
    shorter than the patch expects; a wrong result is caught by the hashes the
    target's signed manifest lists."""
    while header := patch.readline():
        op, count = header[:1], header[1:].strip()
        if op not in (b"=", b"-", b"+") or not _RUN_RE.match(count):
            raise DeltaError("The delta holds a malformed line patch")
        n = int(count)
        if not 0 < n <= MAX_RUN:
            raise DeltaError("The delta holds a malformed line patch")
        for _ in range(n):
            line = (patch if op == b"+" else base).readline()
            if not line:
                raise DeltaError("The line patch runs past its base file")
            if op != b"-":
                out.write(line)


def apply_file(path: str, base_dir: str, dest: str) -> dict:
    """Reconstruct the target release at ``dest`` from the delta at ``path``
    and the base release installed at ``base_dir``: ``manifest.json`` and
    ``manifest.sig`` as the delta carries them, and the target's files under
    ``dest/content``. Returns the (not yet verified) manifest; the caller
    verifies the reconstruction as it verifies a full package. Raises
    DeltaError on anything that falling back to the full package answers."""
    os.makedirs(os.path.join(dest, "content"))
    patches = os.path.join(dest, "patches")
    os.makedirs(patches)
    caps = {"delta.json": MAX_MANIFEST_BYTES, "manifest.json": MAX_MANIFEST_BYTES}
    try:
        with gzip.open(path, "rb") as gz:
            reader = _BoundedReader(
                gz, 2 * MAX_MANIFEST_BYTES + MAX_SIGNATURE_BYTES + _FRAMING_SLACK
            )
            with tarfile.open(fileobj=reader, mode="r|") as tar:  # type: ignore[call-overload]
                head: dict[str, bytes] = {}
                for expected in ("delta.json", "manifest.json", "manifest.sig"):
                    member = tar.next()
                    name = _member_name(member) if member is not None else None
                    if member is None or name != expected:
                        raise DeltaError(
                            "The delta must start with delta.json, manifest.json and manifest.sig"
                        )
                    head[name] = _read_small(tar, member, caps.get(name, MAX_SIGNATURE_BYTES), name)
                try:
                    doc = json.loads(head["delta.json"])
                except (json.JSONDecodeError, ValueError, RecursionError) as e:
                    raise DeltaError("The delta's description is not valid JSON") from e
                ops = check_delta(doc)
                declared = sum(int(f["size"]) for f in ops.values())
                reader.allow(declared + (len(ops) + 16) * _PER_MEMBER_SLACK + _FRAMING_SLACK)
                _extract_pieces(tar, ops, dest)
        _assemble(ops, base_dir, dest)
    except DeltaError:
        raise
    except BundleError as e:
        raise DeltaError(str(e)) from e
    except (tarfile.TarError, OSError, EOFError, zlib.error) as e:
        raise DeltaError(f"Not a readable delta archive: {e}") from e
    finally:
        shutil.rmtree(patches, ignore_errors=True)
    with open(os.path.join(dest, "manifest.json"), "wb") as fh:
        fh.write(head["manifest.json"])
    with open(os.path.join(dest, "manifest.sig"), "wb") as fh:
        fh.write(head["manifest.sig"])
    try:
        manifest = json.loads(head["manifest.json"])
    except (json.JSONDecodeError, ValueError, RecursionError) as e:
        raise DeltaError("The delta's manifest is not valid JSON") from e
    if not isinstance(manifest, dict):
        raise DeltaError("The delta's manifest is not valid JSON")
    return manifest


def _extract_pieces(tar: tarfile.TarFile, ops: dict[str, dict], dest: str) -> None:
    """Write the delta's ``add`` files under ``dest/content`` and its patches
    under ``dest/patches``, each held to the size ``delta.json`` declares."""
    seen: set[str] = set()
    while (member := tar.next()) is not None:
        name = _member_name(member)
        if name is None:
            raise DeltaError("The delta contains a member with an unsafe path")
        if member.isdir():
            continue
        if not member.isreg():
            raise DeltaError(f"The delta contains a link or special file: {name}")
        kind, _, rel = name.partition("/")
        op = ops.get(rel)
        if kind not in ("add", "patch") or op is None or op["op"] != kind:
            raise DeltaError(f"The delta contains a file its description does not list: {name}")
        if name in seen:
            raise DeltaError(f"The delta contains {name} more than once")
        seen.add(name)
        if member.size != op["size"]:
            raise DeltaError(f"Size mismatch for {name}")
        src = tar.extractfile(member)
        if src is None:
            raise DeltaError(f"The delta's {name} is not readable")
        out_dir = "content" if kind == "add" else "patches"
        target = os.path.join(dest, out_dir, *rel.split("/"))
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "xb") as out:
            remaining = member.size
            while remaining > 0:
                chunk = src.read(min(_COPY_CHUNK, remaining))
                if not chunk:
                    raise DeltaError(f"The delta's {name} ends short")
                out.write(chunk)
                remaining -= len(chunk)
    missing = sorted({f"{op['op']}/{rel}" for rel, op in ops.items() if op["op"] != "keep"} - seen)
    if missing:
        raise DeltaError(f"The delta does not hold {missing[0]}")


def _assemble(ops: dict[str, dict], base_dir: str, dest: str) -> None:
    """Fill ``dest/content`` in: copy the kept files from the base release and
    apply each patch to the base's file."""
    for rel, op in ops.items():
        if op["op"] == "add":
            continue
        base_path = os.path.join(base_dir, *rel.split("/"))
        if not os.path.isfile(base_path):
            raise DeltaError(f"The release installed here holds no {rel} to build on")
        target = os.path.join(dest, "content", *rel.split("/"))
        os.makedirs(os.path.dirname(target), exist_ok=True)
        if op["op"] == "keep":
            shutil.copyfile(base_path, target)
            continue
        patch_path = os.path.join(dest, "patches", *rel.split("/"))
        with (
            open(base_path, "rb") as base,
            open(patch_path, "rb") as patch,
            open(target, "xb") as out,
        ):
            line_patch_apply(base, patch, out)
