"""The JSON export of a report follows a published, versioned schema (D6b).

The schema is a promise to whoever reads an export with a program, so these
tests hold four things: an export says which schema it follows; what the
product writes passes that schema, and what it does not write is refused; a
schema file that exists is not edited; and the document that describes the
export says what the schema says (docs/report-export.md)."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path

import pytest

from app import APP_VERSION
from app.enums import REPORT_FORMATS, ReportFormat, ReportKind
from app.rbac import Role
from app.reporting import export_schema, machine
from tests import export_check
from tests.test_reports import _gen, _scanned_project

ROOT = Path(__file__).resolve().parents[2]
DOC = ROOT / "docs" / "report-export.md"

# Each schema file this release carries, and its digest. A file listed here
# has been published: it is not edited. A change to what an export carries is
# a new version, a new file and a new line (the rule: export_schema).
PUBLISHED = {
    ("report-export", "1.0"): "dae0b00a84ab1520d6a8e4d2cdf82b8e2b85df06e87782b21b6d12fd4fb694c8",
    (
        "report-delta-export",
        "1.0",
    ): "bcd6aa143fc87bb7d4521dfd18cbbbc20e00bce8a87d0807eeca09238e46d15b",
    # 1.1: a finding says which check filed it, in which version, under which
    # definitions (migration 0089).
    ("report-export", "1.1"): "7db752099c37026b8a66b4381baa0a62f5c679378632be18d841395cc7f98786",
    (
        "report-delta-export",
        "1.1",
    ): "c779701c1ca80700f593ff59c756a5d5f167c2076eaf863658ab3453f9dbceee",
    # 1.2: a finding says which CVSS version its other rating is in, and when
    # CISA listed its CVE, from which catalogue (migration 0090); the EPSS
    # entry of standards may say the day its scores are as of.
    ("report-export", "1.2"): "c702d455b1e4a125a10e3c159ef200a9afe5406816923ead59c989c167a58b5b",
    (
        "report-delta-export",
        "1.2",
    ): "b1c57885b6a069096d14d5318960e57ab98dab3d42ea6ad703db68fe4b07fb53",
}


def _download(client, eng_id, kind, base=None) -> dict:
    made = _gen(client, eng_id, kind, "json", base=base)
    assert made.status_code == 201, made.text
    got = client.get(f"/api/reports/{made.json()['id']}/download")
    assert got.status_code == 200
    doc: dict = json.loads(got.content)
    return {"id": made.json()["id"], "doc": doc}


def test_every_schema_file_is_the_one_that_was_published() -> None:
    assert set(export_schema.available()) == set(PUBLISHED)
    for (name, version), digest in PUBLISHED.items():
        assert hashlib.sha256(export_schema.read(name, version)).hexdigest() == digest, (
            f"{export_schema.filename(name, version)} was edited. A published schema is not "
            "changed: write a new version beside it."
        )
    # What an export is written in is a version this release carries.
    for name, version in export_schema.CURRENT.items():
        assert (name, version) in PUBLISHED


@pytest.mark.parametrize(("name", "version"), sorted(PUBLISHED))
def test_a_schema_is_a_sound_schema_and_describes_every_key_it_closes(name, version) -> None:
    schema = export_schema.load(name, version)
    export_check.validator(name, version)  # raises on a schema that is not one
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["$id"] == export_schema.filename(name, version)
    assert schema["additionalProperties"] is False
    major = version.split(".")[0]
    said = schema["properties"]["meta"]["properties"]
    assert said["schema"]["const"] == name
    assert re.fullmatch(said["schema_version"]["pattern"], version)
    assert not re.fullmatch(said["schema_version"]["pattern"], f"{int(major) + 1}.0")
    closed = export_schema._closed(schema, "")
    for inner in (schema.get("$defs") or {}).values():
        closed += export_schema._closed(inner, "$def")
    assert closed
    for path, part in closed:
        for key, inner in part["properties"].items():
            if inner is False:
                continue
            assert inner.get("description"), f"{name} {version}: {path or 'document'}.{key}"


def test_an_export_names_its_schema_passes_it_and_what_differs_is_refused(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    login(make_user(Role.LEAD))
    eng_id, _ = _scanned_project(client, db, make_project, vuln_server)
    docs = {}
    # Every kind of report that can be generated as JSON, but the comparison.
    kinds = [
        kind.value
        for kind, formats in REPORT_FORMATS.items()
        if ReportFormat.JSON in formats and kind != ReportKind.DELTA
    ]
    assert set(kinds) == {"technical", "executive", "tracker"}
    assert ReportFormat.JSON in REPORT_FORMATS[ReportKind.DELTA]
    for kind in kinds:
        made = _download(client, eng_id, kind)
        docs[kind] = made
        doc = made["doc"]
        assert doc["meta"]["schema"] == export_schema.REPORT
        assert doc["meta"]["schema_version"] == export_schema.CURRENT[export_schema.REPORT]
        assert doc["meta"]["version"] == APP_VERSION
        assert list(doc["meta"])[:2] == ["schema", "schema_version"]
        assert export_check.problems(doc) == []
    delta = _download(client, eng_id, "delta", base=docs["tracker"]["id"])["doc"]
    assert delta["meta"]["schema"] == export_schema.DELTA
    assert delta["meta"]["schema_version"] == export_schema.CURRENT[export_schema.DELTA]
    assert set(delta) == {"meta", "project", "base", "delta"}
    assert export_check.problems(delta) == []
    assert delta["delta"]["still_open"], "the comparison has findings to hold to the schema"

    # The check is worth something only if it can fail: each of these is a
    # change a reader would trip over.
    good = docs["technical"]["doc"]
    assert good["findings"]

    def broken(change, of=good) -> list[str]:
        doc = copy.deepcopy(of)
        change(doc)
        return export_check.problems(doc)

    # A key the schema does not know, on the document and on a finding.
    assert broken(lambda d: d.update(extra=1))
    assert broken(lambda d: d["findings"][0].update(extra=1))
    # A key gone, a type changed, a value outside its list.
    assert broken(lambda d: d.pop("stats"))
    assert broken(lambda d: d["findings"][0].pop("severity"))
    assert broken(lambda d: d["findings"][0].update(cvss4_score="9.8"))
    assert broken(lambda d: d["findings"][0].update(severity="severe"))
    assert broken(lambda d: d["meta"].update(lang="fr"))
    # A picture: the export carries none.
    assert broken(lambda d: d["findings"][0].update(screenshot={"data": "aGVsbG8="}))
    # A document of the next major version is not one this schema passes,
    # and one that names no schema, or one nobody has, is said to.
    assert "no schema" in broken(lambda d: d["meta"].update(schema_version="2.0"))[0]
    assert broken(lambda d: d["meta"].pop("schema")) == [
        "the document does not say which schema it follows"
    ]
    assert "no schema" in broken(lambda d: d["meta"].update(schema="report"))[0]
    # A later minor version names a file this release does not have: that is
    # said, and the document is not passed unread.
    assert "no schema" in broken(lambda d: d["meta"].update(schema_version="1.7"))[0]
    # The comparison: a group the schema does not know, a finding of another shape.
    assert broken(lambda d: d["delta"].update(extra=[]), delta)
    assert broken(lambda d: d["delta"]["still_open"][0].pop("severity"), delta)

    # An open object may gain a key within a version.
    more = copy.deepcopy(good)
    more["stats"]["a_new_count"] = 3
    more["coverage"]["a_new_fact"] = "x"
    more["findings"][0]["mitigation"]["a_new_hint"] = "x"
    assert export_check.problems(more) == []


def test_the_suite_s_own_check_fails_a_test_that_writes_another_shape() -> None:
    """tests/conftest.py holds every export a test writes to its schema."""
    with pytest.raises(AssertionError, match="does not follow its schema"):
        machine.json_bytes({"meta": {"tool": "x"}, "findings": []})


def test_the_schemas_are_served_to_those_who_may_read_reports(client, make_user, login) -> None:
    assert client.get("/api/report-schemas").status_code == 401
    login(make_user(Role.CLIENT_VIEWER))
    listed = client.get("/api/report-schemas")
    assert listed.status_code == 200
    rows = listed.json()
    assert {(r["name"], r["version"]) for r in rows} == set(PUBLISHED)
    assert {r["name"]: r["version"] for r in rows if r["current"]} == export_schema.CURRENT
    for row in rows:
        got = client.get(row["href"])
        assert got.status_code == 200
        assert got.headers["content-type"].startswith("application/schema+json")
        assert got.content == export_schema.read(row["name"], row["version"])
    # Only a schema this release carries: a name is never a path.
    assert client.get("/api/report-schemas/report-export/9.9").status_code == 404
    assert client.get("/api/report-schemas/..%2F..%2Fconfig/1.0").status_code == 404
    assert client.get("/api/report-schemas/report-export/..%2F1.0").status_code == 404


def test_the_document_that_describes_the_export_says_what_the_schema_says() -> None:
    text = DOC.read_text(encoding="utf-8")
    # The version an export is written in now is described key by key; every
    # version that was published is listed with what it changed.
    for name, version in sorted(PUBLISHED):
        assert f"| `{name}` | {version} | " in text, f"{name} {version} is not listed"
    for name, version in sorted(export_schema.CURRENT.items()):
        which = f"{name} {re.escape(version)}"
        block = re.search(rf"<!-- {which}: [^\n]*-->\n(.*?)<!-- end {which} -->", text, re.S)
        assert block, f"docs/report-export.md has no tables for {name} {version}"
        assert block.group(1) == export_schema.described(name, version), (
            f"docs/report-export.md: the tables of {name} {version} differ from the schema. "
            f"Write them again: python -m app.reporting.export_schema {name} {version}"
        )
    # The rule a version follows is said where a reader looks for it.
    for phrase in ("new **minor** version", "new **major** version", "is not edited"):
        assert phrase in text
