#!/usr/bin/env python3
"""What a release is made of, as CycloneDX 1.7 files (docs/adr/0023).

    uv run python ../tools/sbom.py api --out FILE [--version V]
    uv run python ../tools/sbom.py web --out FILE [--version V]
    uv run python ../tools/sbom.py check [--schema DIR] [--restamp] FILE...

`api` reads api/uv.lock and lists every package the API image is installed
from: what the project depends on outside its development group, and what
those depend on. It follows the lock file, not this machine: a package the
lock holds for another platform or Python version is listed too, with the
condition it is installed under. That is the list `uv export --no-dev`
gives the dependency audit (.github/workflows/ci.yml), and a test holds the
two together.

`web` reads web/pnpm-lock.yaml and lists the packages under the web app's
`dependencies` and what they depend on: what `pnpm audit --prod` audits.
The bundle a browser receives is built from these; the build's own tools
(devDependencies) are not in it and not listed.

`check` reads CycloneDX files: each must be JSON, say CycloneDX, and be of
version 1.7. With --schema it is held to the standard's own JSON schema
(the four files of api/tests/fixtures/cyclonedx-1.7). With --restamp a file
of an earlier 1.x version, which a scanner may still write, is first given
the version 1.7 and then held to the 1.7 schema: the standard adds to its
earlier versions and takes nothing away, and the schema decides whether
that was true of this file. A file that fails is left as it was.

Each component has a name, a version, a package URL and, where the lock file
has one, the SHA-256 or SHA-512 of the archive it is installed from, and the
file says what depends on what. It does not name suppliers or licenses:
the licenses are in THIRD-PARTY-NOTICES.md. What is inside the images
beyond these packages (the operating system, Chromium, the JRE, the
engines) is listed by the image scanner, from the image
(deploy/image-scan.sh --sbom).

The serial number is derived from the lock file, and the timestamp is
SOURCE_DATE_EPOCH when that is set: the same lock file and version give the
same bytes.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import tomllib
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
UV_LOCK = ROOT / "api" / "uv.lock"
PNPM_LOCK = ROOT / "web" / "pnpm-lock.yaml"
SPEC = "1.7"
SCHEMA_URL = "http://cyclonedx.org/schema/bom-1.7.schema.json"
SCHEMA_FILES = (
    "bom-1.7.schema.json",
    "spdx.schema.json",
    "jsf-0.82.schema.json",
    "cryptography-defs.schema.json",
)
_EARLIER = ("1.2", "1.3", "1.4", "1.5", "1.6")


class SbomError(Exception):
    """The lock file or the document is not what this tool can describe."""


def _app_version() -> str:
    text = (ROOT / "api" / "app" / "__init__.py").read_text(encoding="utf-8")
    found = re.search(r'^APP_VERSION = "(.*)"$', text, re.M)
    if not found:
        raise SbomError("api/app/__init__.py names no APP_VERSION")
    return found.group(1)


def _timestamp() -> str:
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "")
    when = datetime.fromtimestamp(int(epoch), UTC) if epoch.isdigit() else datetime.now(UTC)
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def _document(
    *,
    what: str,
    version: str,
    lock: Path,
    components: list[dict[str, Any]],
    depends: dict[str, set[str]],
    direct: set[str],
) -> dict[str, Any]:
    digest = hashlib.sha256(lock.read_bytes()).hexdigest()
    root_ref = f"pkg:generic/riftscope-{what}@{quote(version, safe='')}"
    components = sorted(components, key=lambda c: c["bom-ref"])
    refs = {c["bom-ref"] for c in components}
    return {
        "$schema": SCHEMA_URL,
        "bomFormat": "CycloneDX",
        "specVersion": SPEC,
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'{what}:{version}:{digest}')}",
        "version": 1,
        "metadata": {
            "timestamp": _timestamp(),
            "tools": {
                "components": [
                    {"type": "application", "name": "riftscope tools/sbom.py", "version": version}
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": f"riftscope-{what}",
                "version": version,
            },
            "properties": [
                {"name": "riftscope:lock-file", "value": lock.relative_to(ROOT).as_posix()},
                {"name": "riftscope:lock-file-sha256", "value": digest},
            ],
        },
        "components": components,
        "dependencies": [{"ref": root_ref, "dependsOn": sorted(direct & refs)}]
        + [
            {"ref": ref, "dependsOn": sorted(depends.get(ref, set()) & refs)}
            for ref in sorted(refs)
        ],
    }


# ---------------------------------------------------------------- the API (uv.lock)


def _pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _pypi_ref(package: dict[str, Any]) -> str:
    return f"pkg:pypi/{_pypi_name(package['name'])}@{quote(str(package['version']), safe='.-_~')}"


def api_document(version: str | None = None, lock: Path = UV_LOCK) -> dict[str, Any]:
    data = tomllib.loads(lock.read_text(encoding="utf-8"))
    by_name: dict[str, list[dict[str, Any]]] = {}
    for package in data.get("package", []):
        by_name.setdefault(_pypi_name(package["name"]), []).append(package)
    roots = [
        p
        for p in data.get("package", [])
        if isinstance(p.get("source"), dict) and ({"virtual", "editable"} & set(p["source"]))
    ]
    if len(roots) != 1:
        raise SbomError(f"{lock.name} holds {len(roots)} projects of its own; expected one")
    root = roots[0]

    def chosen(dep: dict[str, Any]) -> list[dict[str, Any]]:
        found = by_name.get(_pypi_name(dep["name"]), [])
        if "version" in dep:
            found = [p for p in found if str(p.get("version")) == str(dep["version"])]
        if not found:
            raise SbomError(f"{lock.name} names {dep['name']} and holds no such package")
        return found

    included: dict[str, dict[str, Any]] = {}
    markers: dict[str, set[str]] = {}
    depends: dict[str, set[str]] = {}
    direct: set[str] = set()
    # (package, the extras asked of it): an extra adds dependencies.
    todo: list[tuple[dict[str, Any], tuple[str, ...]]] = []
    done: set[tuple[str, tuple[str, ...]]] = set()

    def follow(deps: list[dict[str, Any]], parent: str | None) -> None:
        for dep in deps:
            for package in chosen(dep):
                ref = _pypi_ref(package)
                included[ref] = package
                # "" stands for "always": a package reached once without a
                # condition is installed without one.
                markers.setdefault(ref, set()).add(str(dep.get("marker", "")))
                if parent is None:
                    direct.add(ref)
                else:
                    depends.setdefault(parent, set()).add(ref)
                todo.append((package, tuple(sorted(dep.get("extra", [])))))

    follow(root.get("dependencies", []), None)
    while todo:
        package, extras = todo.pop()
        ref = _pypi_ref(package)
        if (ref, extras) in done:
            continue
        done.add((ref, extras))
        follow(package.get("dependencies", []), ref)
        optional = package.get("optional-dependencies", {})
        for extra in extras:
            follow(optional.get(extra, []), ref)

    components = []
    for ref, package in included.items():
        component: dict[str, Any] = {
            "type": "library",
            "bom-ref": ref,
            "name": package["name"],
            "version": str(package["version"]),
            "purl": ref,
        }
        sdist = package.get("sdist") or {}
        archive_hash = str(sdist.get("hash", ""))
        if archive_hash.startswith("sha256:"):
            component["hashes"] = [{"alg": "SHA-256", "content": archive_hash[7:]}]
        if sdist.get("url"):
            component["externalReferences"] = [{"type": "distribution", "url": sdist["url"]}]
        source = package.get("source") or {}
        properties = []
        if "registry" not in source:
            properties.append(
                {"name": "riftscope:source", "value": json.dumps(source, sort_keys=True)}
            )
        conditions = markers[ref]
        if "" not in conditions:
            properties.append(
                {"name": "riftscope:installed-when", "value": " or ".join(sorted(conditions))}
            )
        if properties:
            component["properties"] = properties
        components.append(component)
    return _document(
        what="api",
        version=version or _app_version(),
        lock=lock,
        components=components,
        depends=depends,
        direct=direct,
    )


# ---------------------------------------------------------------- the web app (pnpm-lock.yaml)

_PEERS = re.compile(r"\(.*$")


def _split(key: str) -> tuple[str, str]:
    """`@scope/name@1.2.3(peer@4)` -> (`@scope/name`, `1.2.3`)."""
    key = _PEERS.sub("", key)
    name, _, version = key.rpartition("@")
    if not name or not version:
        raise SbomError(f"pnpm-lock.yaml: cannot read the package key {key!r}")
    return name, version


def _npm_ref(name: str, version: str) -> str:
    return f"pkg:npm/{quote(name, safe='/')}@{quote(version, safe='.-_~')}"


def _npm_key(name: str, wanted: str) -> str:
    """The key of the snapshot a dependency line names. `npm:other@1.0.0`
    is an alias: the package installed is `other`."""
    if wanted.startswith("npm:"):
        return wanted[4:]
    return f"{name}@{wanted}"


def web_document(version: str | None = None, lock: Path = PNPM_LOCK) -> dict[str, Any]:
    import yaml  # the API's environment has it; nothing else here needs it

    data = yaml.safe_load(lock.read_text(encoding="utf-8"))
    if str(data.get("lockfileVersion", "")).split(".")[0] != "9":
        raise SbomError(
            f"pnpm-lock.yaml is of version {data.get('lockfileVersion')!r}; this reads version 9"
        )
    importer = (data.get("importers") or {}).get(".") or {}
    packages = data.get("packages") or {}
    snapshots = data.get("snapshots") or {}

    included: dict[str, tuple[str, str]] = {}
    depends: dict[str, set[str]] = {}
    direct: set[str] = set()
    todo: list[str] = []

    def add(key: str, parent: str | None) -> None:
        name, base = _split(key)
        if key not in snapshots:
            raise SbomError(f"pnpm-lock.yaml names {key} and holds no such snapshot")
        ref = _npm_ref(name, base)
        included[ref] = (name, base)
        if parent is None:
            direct.add(ref)
        else:
            depends.setdefault(parent, set()).add(ref)
        todo.append(key)

    for name, entry in (importer.get("dependencies") or {}).items():
        add(_npm_key(name, str(entry["version"])), None)
    seen: set[str] = set()
    while todo:
        key = todo.pop()
        if key in seen:
            continue
        seen.add(key)
        parent = _npm_ref(*_split(key))
        snapshot = snapshots.get(key) or {}
        for group in ("dependencies", "optionalDependencies"):
            for name, wanted in (snapshot.get(group) or {}).items():
                add(_npm_key(name, str(wanted)), parent)

    components = []
    for ref, (name, base) in included.items():
        component: dict[str, Any] = {
            "type": "library",
            "bom-ref": ref,
            "version": base,
            "purl": ref,
        }
        if name.startswith("@") and "/" in name:
            component["group"], component["name"] = name.split("/", 1)
        else:
            component["name"] = name
        integrity = str(
            ((packages.get(f"{name}@{base}") or {}).get("resolution") or {}).get("integrity", "")
        )
        if integrity.startswith("sha512-"):
            component["hashes"] = [
                {"alg": "SHA-512", "content": base64.b64decode(integrity[7:]).hex()}
            ]
        components.append(component)
    return _document(
        what="web",
        version=version or _app_version(),
        lock=lock,
        components=components,
        depends=depends,
        direct=direct,
    )


# ---------------------------------------------------------------- check


def structure_problems(doc: Any) -> list[str]:
    """What can be said without the schema: the fields every reader needs."""
    if not isinstance(doc, dict):
        return ["not a JSON object"]
    problems = []
    if doc.get("bomFormat") != "CycloneDX":
        problems.append(f"bomFormat is {doc.get('bomFormat')!r}, not 'CycloneDX'")
    if doc.get("specVersion") != SPEC:
        problems.append(f"specVersion is {doc.get('specVersion')!r}, not {SPEC!r}")
    if not isinstance(doc.get("version"), int) or doc.get("version", 0) < 1:
        problems.append("version is not a whole number from 1")
    components = doc.get("components")
    if not isinstance(components, list) or not components:
        problems.append("no components")
    else:
        for n, component in enumerate(components):
            if (
                not isinstance(component, dict)
                or not component.get("name")
                or not component.get("type")
            ):
                problems.append(f"component {n} has no name or no type")
                break
    return problems


def schema_problems(doc: Any, schema_dir: Path) -> list[str]:
    """The document against the standard's schema. Needs jsonschema, which
    the API's development environment has."""
    from jsonschema import Draft7Validator
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT7

    registry: Registry[Any] = Registry()
    main = None
    for name in SCHEMA_FILES:
        schema = json.loads((schema_dir / name).read_text(encoding="utf-8"))
        resource = Resource.from_contents(schema, default_specification=DRAFT7)
        # Under its own $id, and under the address the main schema's relative
        # references resolve to.
        registry = registry.with_resource(f"http://cyclonedx.org/schema/{name}", resource)
        if schema.get("$id"):
            registry = registry.with_resource(str(schema["$id"]), resource)
        if name == SCHEMA_FILES[0]:
            main = schema
    validator = Draft7Validator(main, registry=registry)
    return [
        f"{'/'.join(str(p) for p in error.absolute_path) or '(top)'}: {error.message[:200]}"
        for error in sorted(validator.iter_errors(doc), key=lambda e: list(e.absolute_path))[:20]
    ]


def check_file(path: Path, schema_dir: Path | None, restamp: bool) -> list[str]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        return [f"cannot be read as JSON: {e}"]
    stamped = False
    if restamp and isinstance(doc, dict) and doc.get("specVersion") in _EARLIER:
        doc = {**doc, "specVersion": SPEC, "$schema": SCHEMA_URL}
        stamped = True
    problems = structure_problems(doc)
    if not problems and schema_dir is not None:
        problems = schema_problems(doc, schema_dir)
    if not problems and stamped:
        path.write_text(json.dumps(doc, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("api", "web"):
        made = sub.add_parser(name)
        made.add_argument("--out", required=True, type=Path)
        made.add_argument("--version", default=None)
    checked = sub.add_parser("check")
    checked.add_argument("--schema", type=Path, default=None)
    checked.add_argument("--restamp", action="store_true")
    checked.add_argument("files", nargs="+", type=Path)
    args = parser.parse_args(argv)

    try:
        if args.command in ("api", "web"):
            doc = (
                api_document(args.version) if args.command == "api" else web_document(args.version)
            )
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
            print(f"{args.out}: {len(doc['components'])} components, CycloneDX {SPEC}")
            return 0
        status = 0
        for path in args.files:
            problems = check_file(path, args.schema, args.restamp)
            if problems:
                status = 1
                print(f"{path}: NOT a CycloneDX {SPEC} document this release can carry")
                for problem in problems:
                    print(f"  {problem}")
            else:
                doc = json.loads(path.read_text(encoding="utf-8"))
                how = "held to the schema" if args.schema else "structure only, no schema given"
                print(f"{path}: CycloneDX {SPEC}, {len(doc['components'])} components ({how})")
        return status
    except SbomError as e:
        print(f"sbom: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
