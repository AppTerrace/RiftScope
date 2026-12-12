"""NIST CSF 2.0 is a framework a project can be held to (matrix row D7c).

What is held here:

- the file holds the CSF Core as NIST states it, and every Subcategory a
  finding can be mapped to reads word for word as the Core does;
- every weakness class is placed under a Subcategory of the Core, and where
  the Subcategory's statement does not settle why, the class says why;
- nothing of it is proposed for a project that did not choose it;
- for one that did, a finding is proposed a Subcategory, a person approves
  it, and the report names the Subcategory, the version and the file.
"""

from __future__ import annotations

import copy
import json
import re

import pytest

from app import compliance, mappings
from app import standards_registry as registry
from app.enums import Confidence, Severity
from app.models import Project, User
from app.rbac import Role
from app.reporting import compliance_text
from app.reporting import html as html_r
from app.reporting.dataset import build_dataset
from tests.test_ai import _finding

CSF = compliance.CSF
_ID = re.compile(r"^(GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2}$")


def _file() -> registry.Standard:
    return registry.get(CSF, "2.0")


def _pairs(refs) -> list[tuple[str, str]]:
    return [(r["framework"], r["control"]) for r in refs]


# ── the file ─────────────────────────────────────────────────────────────────


def test_the_file_holds_the_core_as_nist_states_it() -> None:
    read = _file()
    doc = read.document
    assert read.kind == registry.CONTROLS and registry.versions(CSF) == ("2.0",)
    assert doc["source"] == "https://doi.org/10.6028/NIST.CSWP.29"
    assert len(doc["source_sha256"]) == 64 and doc["dated"] == "2024-02-26"
    # The Core of CSF 2.0: 6 Functions, 22 Categories, 106 Subcategories.
    assert list(doc["functions"]) == ["GV", "ID", "PR", "DE", "RS", "RC"]
    assert len(doc["categories"]) == 22 and len(doc["core"]) == 106
    for key, statement in doc["core"].items():
        assert _ID.match(key), key
        assert key.split("-")[0] in doc["categories"], key
        assert statement.strip() == statement and "  " not in statement, key
        assert not statement.endswith((" and", " the", ",", "-")), key
    for key, entry in doc["categories"].items():
        assert key.split(".")[0] in doc["functions"] and entry["name"] and entry["statement"]
    # A few read against the publication by eye.
    assert doc["core"]["ID.RA-01"] == (
        "Vulnerabilities in assets are identified, validated, and recorded"
    )
    assert doc["core"]["PR.AA-03"] == "Users, services, and hardware are authenticated"
    assert doc["core"]["PR.PS-06"] == (
        "Secure software development practices are integrated, and their performance is "
        "monitored throughout the software development life cycle"
    )
    assert doc["functions"]["GV"]["statement"].endswith(
        "policy are established, communicated, and monitored"
    )


def test_what_a_finding_is_mapped_to_reads_as_the_core_does() -> None:
    doc = _file().document
    assert doc["controls"], "no Subcategory can be mapped to"
    for key, titles in doc["controls"].items():
        assert titles["en"] == doc["core"][key], key
        assert titles["id"].strip() and titles["id"] != titles["en"], key
    # The translation is said to be ours, and the CSF to set no duty to test.
    assert "this product's translation" in doc["titles"]
    assert "not NIST's" in doc["note"] and "testing" not in doc
    assert compliance.testing_duties((CSF,)) == []
    framework = compliance.all_frameworks()[CSF]
    assert framework.version == "2.0" and framework.short == "NIST CSF"
    assert framework.applies(mobile=False) and framework.applies(mobile=True)
    assert compliance_text.title(CSF, "PR.AA-05", "id").startswith("Izin akses")


# ── the classes ──────────────────────────────────────────────────────────────


def test_every_weakness_class_is_placed_under_the_core() -> None:
    classes = registry.get(compliance.CLASSES, registry.versions(compliance.CLASSES)[-1])
    assert classes.version == "2" and classes.document["written_for"][CSF] == "2.0"
    assert classes.document["frameworks_in_order"][-1] == CSF
    held = set(_file().document["controls"])
    used = {"ID.RA-01"}
    for entry in classes.document["classes"]:
        placed = entry["controls"].get(CSF)
        assert placed and set(placed) <= held, entry["key"]
        assert len(placed) <= 2, entry["key"]
        used |= set(placed)
    # Nothing is offered for mapping that no class leads to.
    assert used == held
    assert [CSF, "ID.RA-01"] in classes.document["every_vulnerability"]["controls"]
    # Where the Core has no Subcategory for the matter, the class says why
    # it stands where it does.
    by = {entry["key"]: entry for entry in classes.document["classes"]}
    for key in ("session_expiry", "session_fixation", "personal_data", "hardcoded_key"):
        assert "no Subcategory" in by[key]["basis"][CSF], key
    for entry in classes.document["classes"]:
        for control in re.findall(r"[A-Z]{2}\.[A-Z]{2}-\d{2}", entry.get("basis", {}).get(CSF, "")):
            assert control in _file().document["core"], (entry["key"], control)


def test_version_2_of_the_classes_adds_the_csf_and_changes_nothing_else() -> None:
    """A version that shipped is not edited: version 1 is still installed,
    as the file it was, and what was written for it by class (the ATT&CK
    crosswalk) still names something that is there. Version 2, with the CSF
    taken out again, is version 1."""
    assert registry.versions(compliance.CLASSES) == ("1", "2")
    first = registry.get(compliance.CLASSES, "1").document
    second = copy.deepcopy(registry.get(compliance.CLASSES, "2").document)
    assert CSF not in json.dumps(first)
    assert second["note"].startswith(first["note"]) and "Version 2 adds" in second["note"]
    assert second["written_for"].pop(CSF) == "2.0"
    assert second["frameworks_in_order"].pop() == CSF
    assert second["every_vulnerability"]["controls"].pop() == [CSF, "ID.RA-01"]
    for entry in second["classes"]:
        assert entry["controls"].pop(CSF)
        entry.get("basis", {}).pop(CSF, None)
        if entry.get("basis") == {}:
            del entry["basis"]
    for key in ("version", "retrieved", "note"):
        second[key] = first[key]
    assert second == first
    assert [e["key"] for e in second["classes"]] == [e["key"] for e in first["classes"]]


def test_it_is_not_among_what_a_project_is_held_to_unasked() -> None:
    assert CSF not in compliance.default_frameworks()
    assert CSF not in compliance.new_project_frameworks()
    for cwe in ("CWE-89", "CWE-287", "CWE-99999"):
        refs, _ = compliance.suggest(cwe, "")
        assert CSF not in {r["framework"] for r in refs}, cwe
    assert "[nist_csf]" not in compliance.catalog_text(mobile=False)


@pytest.mark.parametrize(
    ("cwe", "expected"),
    [
        ("CWE-89", ["PR.PS-06"]),
        ("CWE-79", ["PR.PS-06"]),
        ("CWE-639", ["PR.AA-05"]),
        ("CWE-287", ["PR.AA-03"]),
        ("CWE-613", ["PR.AA-03"]),
        ("CWE-521", ["PR.AA-01"]),
        ("CWE-522", ["PR.AA-01", "PR.DS-01"]),
        ("CWE-319", ["PR.DS-02"]),
        ("CWE-327", ["PR.DS-01", "PR.DS-02"]),
        ("CWE-347", ["PR.AA-04", "PR.DS-02"]),
        ("CWE-494", ["ID.RA-09", "PR.PS-05"]),
        ("CWE-16", ["PR.PS-01"]),
        ("CWE-778", ["PR.PS-04"]),
        ("CWE-1104", ["ID.RA-01", "PR.PS-02"]),
    ],
)
def test_a_weakness_bears_on_the_outcome_its_class_is_placed_under(
    cwe: str, expected: list[str]
) -> None:
    refs, how = compliance.suggest(cwe, "", frameworks=(CSF,))
    assert _pairs(refs) == [(CSF, control) for control in expected]
    assert how == f"Mapped from {cwe} by the built-in catalog."


def test_a_weakness_no_class_names_and_a_known_vulnerability() -> None:
    refs, how = compliance.suggest("CWE-99999", "", frameworks=(CSF,))
    assert _pairs(refs) == [(CSF, "ID.RA-01")]
    assert "only the controls that apply to any vulnerability" in how
    # A known vulnerability in a component, whatever its own weakness.
    refs, _ = compliance.suggest("CWE-89", "", has_cve=True, frameworks=(CSF,))
    assert _pairs(refs) == [(CSF, "ID.RA-01"), (CSF, "PR.PS-02"), (CSF, "PR.PS-06")]
    # On a mobile app as well: the CSF is not written for one kind of target.
    refs, _ = compliance.suggest("CWE-89", "", mobile=True, frameworks=(CSF,))
    assert _pairs(refs) == [(CSF, "PR.PS-06")]
    said = compliance.catalog_text(mobile=False, frameworks=(CSF,))
    assert said.startswith("[nist_csf] NIST Cybersecurity Framework (CSF) 2.0\n")
    assert len(said.splitlines()) == 1 + len(_file().document["controls"])


# ── a project that chose it ──────────────────────────────────────────────────


@pytest.mark.parametrize("lang", ["en", "id"])
def test_a_project_held_to_it_maps_a_finding_and_the_report_names_the_file(
    client, make_user, login, make_target, db, lang
) -> None:
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    url = f"/api/projects/{target.project_id}"
    r = c.patch(url, json={"compliance_frameworks": [CSF, "pci_dss"]})
    assert r.status_code == 200, r.text
    assert r.json()["compliance_frameworks"] == ["pci_dss", CSF]
    listed = {f["key"]: f for f in c.get("/api/system/compliance-frameworks").json()}
    assert listed[CSF]["default"] is False
    assert listed[CSF]["controls"] == len(_file().document["controls"])

    f = _finding(db, target, severity=Severity.HIGH, confidence=Confidence.HIGH)
    r = c.post("/api/ai/proposals", json={"agent": "compliance", "subject_id": str(f.id)})
    assert r.status_code == 201, r.text
    assert c.post(f"/api/ai/proposals/{r.json()['id']}/approve").status_code == 200
    db.expire_all()
    rows = mappings.of(db, [f.id])[f.id]
    assert (CSF, "2.0", "PR.PS-06") in {(m.standard, m.version, m.item) for m in rows}

    data = build_dataset(db, db.get(Project, target.project_id), lang, db.query(User).first())
    [row] = data["findings"]
    assert row["compliance_text"].endswith("NIST CSF PR.PS-06")
    by = {(e["standard"], e["version"]): e for e in data["standards"]}
    entry = by[(CSF, "2.0")]
    assert entry["held_to"] is True and entry["findings"] == 1
    assert entry["file"] == "app/standards/nist_csf_2.0.json"
    assert entry["sha256"] == _file().sha256
    assert entry["source"] == "https://doi.org/10.6028/NIST.CSWP.29"
    classes = by[(compliance.CLASSES, "2")]
    assert classes["file"] == "app/standards/riftscope_weakness_classes_2.json"
    page = html_r.render_html(data, "technical", lang)
    assert "NIST Cybersecurity Framework (CSF) 2.0" in page
    assert html_r._e(compliance_text.title(CSF, "PR.PS-06", lang)) in page
    # The CSF sets no duty to test, so the report names none under it.
    assert all(d["framework"] != CSF for d in data["testing_duties"])
