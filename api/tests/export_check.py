"""Hold a JSON export to the schema it names (app/reporting/export_schema.py).

``problems`` is what a reader with a JSON Schema validator would be told.
The tests' conftest runs it over every JSON export the suite writes, so a
key the schema does not know, or a value of another type than it says, fails
the test that produced it."""

from __future__ import annotations

import json
from functools import cache
from typing import Any

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from app.reporting import export_schema


@cache
def validator(name: str, version: str) -> Draft202012Validator:
    """The validator of one schema; a reference from one schema file to
    another is answered from the files of this release, never fetched."""
    registry: Registry = Registry().with_resources(
        (export_schema.filename(n, v), Resource.from_contents(export_schema.load(n, v)))
        for n, v in export_schema.available()
    )
    schema = export_schema.load(name, version)
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, registry=registry)


def problems(body: bytes | dict[str, Any]) -> list[str]:
    doc = json.loads(body) if isinstance(body, bytes) else body
    meta = doc.get("meta") if isinstance(doc, dict) else None
    if not isinstance(meta, dict) or "schema" not in meta or "schema_version" not in meta:
        return ["the document does not say which schema it follows"]
    try:
        held = validator(str(meta["schema"]), str(meta["schema_version"]))
    except KeyError:
        return [f"no schema {meta['schema']} {meta['schema_version']} in this release"]
    return sorted(
        f"{'/'.join(str(p) for p in e.absolute_path) or '(document)'}: {e.message[:300]}"
        for e in held.iter_errors(doc)
    )


def whole(dataset: dict[str, Any]) -> dict[str, Any]:
    """A dataset as report generation hands it to the export
    (app/reporting/generate.py): with which issue of the report it is and the
    project's retest rounds. For a test that writes an export from
    ``build_dataset`` directly."""
    meta = {"report_version": 1, "replaces": None, **dataset["meta"]}
    return {"retest_rounds": [], **dataset, "meta": meta}
