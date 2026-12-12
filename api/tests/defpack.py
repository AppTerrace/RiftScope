"""Build definition packages and v2 bundles the way the Update Server does
(its ``riftdefs`` library), signed with the development vendor key."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import tarfile

from app.offline import signing

_DEV_PRIV = os.path.join(
    os.path.dirname(__file__), "..", "..", "deploy", "dev-keys", "vendor-dev-private.pem"
)


def dev_signer() -> signing.LocalSigner:
    with open(_DEV_PRIV, "rb") as fh:
        return signing.LocalSigner.from_pem(fh.read())


def canonical(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def targz(entries: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with (
        gzip.GzipFile(fileobj=buf, mode="wb", mtime=0, filename="") as gz,
        tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar,
    ):
        for name, body in entries:
            info = tarfile.TarInfo(name)
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))
    return buf.getvalue()


def package(
    name: str,
    files: dict[str, bytes | str],
    *,
    sequence: int = 1,
    version: str | None = None,
    released: str = "2026-11-01",
    min_engine: str = "0.1.0",
    max_engine: str | None = None,
    schema: list[str] | None = None,
    signer: signing.Signer | None = None,
) -> bytes:
    """A signed ``.riftdef`` package, as ``riftdefs.package.build`` makes one."""
    signer = signer or dev_signer()
    blobs = {p: (b.encode() if isinstance(b, str) else b) for p, b in files.items()}
    manifest = {
        "format": "riftdef/1",
        "package": name,
        "version": version or f"{released.replace('-', '.')}.{sequence}",
        "sequence": sequence,
        "released_at": released,
        "created_at": f"{released}T09:00:00+00:00",
        "schema": ["defs.riftscope/v1"] if schema is None else schema,
        "min_engine": min_engine,
        "max_engine": max_engine,
        "requires": {},
        "entitlement": {"module": "scanning"},
        "files": [
            {"path": p, "size": len(blobs[p]), "sha256": hashlib.sha256(blobs[p]).hexdigest()}
            for p in sorted(blobs)
        ],
        "counts": {},
        "notes": "",
        "key_id": signer.key_id(),
    }
    body = canonical(manifest)
    entries = [("manifest.json", body), ("manifest.sig", signer.seal(body))]
    entries += [(f"content/{p}", blobs[p]) for p in sorted(blobs)]
    return targz(entries)


def _manifest(data: bytes) -> dict:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        return json.loads(tar.extractfile("manifest.json").read())


def bundle(
    packages: list[bytes],
    *,
    license_id: str = "RS-TEST",
    revocations: list[dict] | None = None,
    signer: signing.Signer | None = None,
    not_after: str | None = None,
    trust_revocations: dict | None = None,
) -> bytes:
    """A signed v2 bundle of ``packages``, as ``riftdefs.bundle.build_v2`` makes one.
    ``not_after`` is its last day of import; ``trust_revocations`` the vendor's
    signed list of revoked keys and withdrawn licenses (app/offline/hierarchy.py)."""
    signer = signer or dev_signer()
    listed = []
    for data in packages:
        m = _manifest(data)
        listed.append(
            (
                {
                    "package": m["package"],
                    "version": m["version"],
                    "sequence": m["sequence"],
                    "file": f"{m['package']}-{m['version']}.riftdef",
                    "size": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                },
                data,
            )
        )
    listed.sort(key=lambda x: x[0]["package"])
    index = {
        "format": "riftbundle/2",
        "license_id": license_id,
        "channel": "stable",
        "created_at": "2026-11-12T09:00:00+00:00",
        "packages": [e for e, _ in listed],
        "revocations": revocations or [],
        "key_id": signer.key_id(),
    }
    if not_after is not None:
        index["not_after"] = not_after
    if trust_revocations is not None:
        index["trust_revocations"] = trust_revocations
    body = canonical(index)
    entries = [("index.json", body), ("index.sig", signer.seal(body))]
    entries += [(f"packages/{e['file']}", data) for e, data in listed]
    return targz(entries)


def v1_bundle(
    contents: list[tuple[str, str, bytes, dict | None]],
    *,
    version: str,
    created: str,
    signer: signing.Signer | None = None,
) -> bytes:
    """A signed v1 bundle, as ``riftdefs.bundle.build_v1`` makes one: each
    content is (kind, file name, bytes, the release it was made from or None)."""
    signer = signer or dev_signer()
    entries_meta = []
    for kind, name, body, source in contents:
        meta = {
            "path": name,
            "kind": kind,
            "sha256": hashlib.sha256(body).hexdigest(),
            "size": len(body),
        }
        if source is not None:
            meta["source"] = source
        entries_meta.append(meta)
    manifest = {
        "schema_version": 1,
        "bundle_version": version,
        "created_at": created,
        "key_id": signer.key_id(),
        "contents": sorted(entries_meta, key=lambda c: c["path"]),
        "counts": {},
    }
    body = canonical(manifest)
    entries = [("manifest.json", body), ("manifest.sig", signer.sign(body))]
    entries += [
        (f"content/{name}", data) for _, name, data, _ in sorted(contents, key=lambda c: c[1])
    ]
    return targz(entries)


def header_rules(*rules: dict, tombstones: tuple[str, ...] = ()) -> str:
    """A ``HeaderRuleSet`` file. Each rule gives at least ``header``."""
    import yaml

    out = []
    for r in rules:
        out.append(
            {
                "id": f"hdr.{r['header']}",
                "severity": "low",
                "cwe": "CWE-693",
                "owasp": "A05:2021",
                "cvss": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
                "description": f"No {r['header']}.",
                **r,
            }
        )
    out += [{"id": f"hdr.{h}", "deprecated": True} for h in tombstones]
    return yaml.safe_dump(
        {
            "apiVersion": "defs.riftscope/v1",
            "kind": "HeaderRuleSet",
            "metadata": {"id": "web-rules/security-headers"},
            "spec": {"rules": out},
        }
    )


def probe_list(category: str, *entries: str | dict) -> str:
    import yaml

    return yaml.safe_dump(
        {
            "apiVersion": "defs.riftscope/v1",
            "kind": "ProbeList",
            "metadata": {"id": f"probe-lists/{category}"},
            "spec": {
                "category": category,
                "entries": [e if isinstance(e, dict) else {"value": e} for e in entries],
            },
        }
    )


def apk_rules(*rules: dict) -> str:
    import yaml

    return yaml.safe_dump(
        {
            "apiVersion": "defs.riftscope/v1",
            "kind": "ApkRuleSet",
            "metadata": {"id": "apk-rules/all"},
            "spec": {"rules": [{"check": "apk_manifest", **r} for r in rules]},
        }
    )


def _package_files(data: bytes) -> dict[str, bytes]:
    """The content files of a ``.riftdef``, by path."""
    out: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for m in tar.getmembers():
            if m.name.startswith("content/"):
                out[m.name.removeprefix("content/")] = tar.extractfile(m).read()
    return out


def _line_patch(base: bytes, target: bytes) -> bytes:
    """A line patch in the ``riftdelta/1`` form (=N / -N / +N with literals),
    from difflib: small test files, exact result."""
    import difflib

    a = base.splitlines(keepends=True)
    b = target.splitlines(keepends=True)
    out = io.BytesIO()
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b).get_opcodes():
        if tag in ("equal", "delete", "replace") and i2 > i1:
            out.write(b"%c%d\n" % (ord("=") if tag == "equal" else ord("-"), i2 - i1))
        if tag in ("insert", "replace") and j2 > j1:
            out.write(b"+%d\n" % (j2 - j1))
            for line in b[j1:j2]:
                out.write(line)
    return out.getvalue()


def delta(
    base: bytes,
    target: bytes,
    *,
    also: dict[str, bytes] | None = None,
    patches: dict[str, bytes] | None = None,
    sizes: dict[str, int] | None = None,
) -> bytes:
    """A signed-manifest delta between two packages, as the Update Server's
    ``riftdefs.delta.build`` lays one out. The rest is for deltas the server
    would not build: ``also`` adds files the target's manifest does not list,
    ``patches`` puts other bytes in the place of a file's patch, and ``sizes``
    states another size for an operation than its piece has."""
    base_files = _package_files(base)
    target_files = _package_files(target)
    with tarfile.open(fileobj=io.BytesIO(target), mode="r:gz") as tar:
        manifest_body = tar.extractfile("manifest.json").read()
        signature = tar.extractfile("manifest.sig").read()
    base_m, target_m = _manifest(base), _manifest(target)
    ops = []
    pieces: list[tuple[str, bytes]] = []
    for path, body in sorted(target_files.items()):
        if base_files.get(path) == body:
            ops.append({"path": path, "op": "keep", "size": 0})
        elif path.endswith(".jsonl") and path in base_files:
            patch = (patches or {}).get(path) or _line_patch(base_files[path], body)
            ops.append({"path": path, "op": "patch", "size": len(patch)})
            pieces.append((f"patch/{path}", patch))
        else:
            ops.append({"path": path, "op": "add", "size": len(body)})
            pieces.append((f"add/{path}", body))
    for path, body in sorted((also or {}).items()):
        ops.append({"path": path, "op": "add", "size": len(body)})
        pieces.append((f"add/{path}", body))
    for op in ops:
        op["size"] = (sizes or {}).get(op["path"], op["size"])
    doc = {
        "format": "riftdelta/1",
        "package": target_m["package"],
        "base_sequence": base_m["sequence"],
        "base_version": base_m["version"],
        "to_sequence": target_m["sequence"],
        "to_version": target_m["version"],
        "files": ops,
    }
    entries = [
        ("delta.json", canonical(doc)),
        ("manifest.json", manifest_body),
        ("manifest.sig", signature),
        *pieces,
    ]
    return targz(entries)
