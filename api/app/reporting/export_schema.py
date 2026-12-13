"""The published schema of a report's JSON export.

A JSON export says which schema it follows and in which version
(``meta.schema``, ``meta.schema_version``), and the schema is a file of this
release (``app/reporting/schemas``), served by the API to whoever may read
reports. A reader written against version 1.0 can tell from the document
alone whether it still applies.

The rule a version follows:

- a key added to one of the closed objects (the document, ``meta``,
  ``project``, ``scope``, a target, a finding, a retest, an entry of
  ``standards``) is a new MINOR version: a reader of the older one finds
  everything it knew, where it was;
- a key removed, renamed or changed in type or meaning is a new MAJOR
  version;
- a schema file that a release has carried is not edited. A new version is a
  new file beside it, and tests hold each file to its digest.

Two documents have a schema: the report itself (``report-export``) and the
comparison of a report with an earlier one (``report-delta-export``), whose
findings are described by the first.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

REPORT, DELTA = "report-export", "report-delta-export"
# The version each kind of document is written in.
# 1.1 added three keys to a finding: the check that filed it, that check's
# version and the definitions version (check_id, check_version,
# definitions_version).
# 1.2 added four keys to a finding: the CVSS version of the rating it carries
# beside the 4.0 one (cvss3_version), and the day CISA added its CVE to the
# catalogue with the catalogue that was read (known_exploited_added_on,
# known_exploited_catalog_version, known_exploited_catalog_date). Its epss,
# an open object, is now what the finding keeps, with model_version and now.
# An entry of standards gained as_of, which the EPSS entry carried before any
# schema listed it.
CURRENT = {REPORT: "1.2", DELTA: "1.2"}

_DIR = Path(__file__).parent / "schemas"
_FILE = re.compile(r"^([a-z-]+)-(\d+\.\d+)\.schema\.json$")


def filename(name: str, version: str) -> str:
    return f"{name}-{version}.schema.json"


def available() -> list[tuple[str, str]]:
    """Every schema this release carries, as (name, version): each name's
    versions oldest first."""
    found = []
    for path in _DIR.glob("*.schema.json"):
        m = _FILE.match(path.name)
        if m:
            found.append((m.group(1), m.group(2)))
    return sorted(found, key=lambda nv: (nv[0], tuple(int(p) for p in nv[1].split("."))))


def read(name: str, version: str) -> bytes:
    """One schema file as it is published. ``KeyError`` for one this release
    does not carry."""
    if (name, version) not in available():
        raise KeyError(f"{name} {version}")
    return (_DIR / filename(name, version)).read_bytes()


def load(name: str, version: str) -> dict[str, Any]:
    parsed: dict[str, Any] = json.loads(read(name, version))
    return parsed


def stamp(meta: dict[str, Any], name: str = REPORT) -> dict[str, Any]:
    """``meta`` saying which schema its document follows, first."""
    return {"schema": name, "schema_version": CURRENT[name], **meta}


def _kind(schema: dict[str, Any]) -> str:
    """What a key holds, in a word or two, for the tables of the document
    that describes an export (docs/report-export.md)."""
    if "const" in schema:
        return json.dumps(schema["const"])
    if "$ref" in schema:
        return str(schema["$ref"]).rsplit("/", 1)[-1]
    if "enum" in schema:
        return "one of " + ", ".join(json.dumps(v) for v in schema["enum"])
    kinds = schema.get("type", "any")
    kinds = kinds if isinstance(kinds, list) else [kinds]
    if "array" in kinds:
        inner = _kind(schema.get("items") or {})
        kinds = [f"array of {inner}" if k == "array" else k for k in kinds]
    return " or ".join(kinds)


def _closed(schema: dict[str, Any], path: str) -> list[tuple[str, dict[str, Any]]]:
    """Every object of ``schema`` whose keys are closed, with where it is."""
    found: list[tuple[str, dict[str, Any]]] = []
    if not isinstance(schema, dict):
        return found
    if schema.get("additionalProperties") is False and schema.get("properties"):
        found.append((path, schema))
    for key, inner in (schema.get("properties") or {}).items():
        found += _closed(inner, f"{path}.{key}" if path else key)
    if isinstance(schema.get("items"), dict):
        found += _closed(schema["items"], f"{path}[]")
    return found


def described(name: str, version: str) -> str:
    """The closed objects of one schema as Markdown tables: each key, what it
    holds and what it means, in the schema's own words. The document that
    describes an export carries this text, and a test holds the two
    together."""
    schema = load(name, version)
    parts = [("the document", schema)] if schema.get("additionalProperties") is False else []
    parts += [(f"`{p}`", s) for p, s in _closed(schema, "")[1 if parts else 0 :]]
    for def_name, inner in sorted((schema.get("$defs") or {}).items()):
        parts += [
            (f"a {def_name}" if not p else f"a {def_name}'s `{p}`", s)
            for p, s in _closed(inner, "")
        ]
    out: list[str] = []
    for title, part in parts:
        required = set(part.get("required") or [])
        out.append(f"#### Keys of {title}\n")
        out.append("| Key | Holds | Meaning |")
        out.append("|---|---|---|")
        for key, inner in part["properties"].items():
            if inner is False:
                continue
            said = str(inner.get("description", "")).replace("|", "\\|")
            may = "" if key in required else " May be absent."
            out.append(f"| `{key}` | {_kind(inner)} | {said}{may} |")
        out.append("")
    return "\n".join(out).rstrip() + "\n"


if __name__ == "__main__":  # pragma: no cover
    import sys

    sys.stdout.write(described(sys.argv[1], sys.argv[2]))
