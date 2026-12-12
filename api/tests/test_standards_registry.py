"""Standards are versioned data found by a loader (app/standards_registry.py).

What is held here:

- the tables answer as they did when they were Python literals
  (tests/fixtures/standards_snapshot.json, written before they were moved);
- every file under app/standards says what it is, and the loader stops on
  one that does not;
- a version that is added as a file, with no change to code, maps findings:
  it is shown, stored, counted by and named in a report's manifest.
"""

from __future__ import annotations

import copy
import json
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from app import compliance, mappings, top10
from app import standards_registry as registry
from app.enums import Confidence
from app.models import Project
from app.rbac import Role
from app.reporting.dataset import build_dataset
from app.schemas import ProjectUpdateIn
from tests import standards_snapshot
from tests.test_ai import _finding

SNAPSHOT = Path(__file__).parent / "fixtures" / "standards_snapshot.json"


def _differences(was: object, now: object, at: str = "") -> list[str]:
    if isinstance(was, dict) and isinstance(now, dict):
        out: list[str] = []
        for key in sorted(set(was) | set(now)):
            if key not in was or key not in now:
                out.append(f"{at}/{key}: {'added' if key not in was else 'gone'}")
            else:
                out += _differences(was[key], now[key], f"{at}/{key}")
        return out
    return [] if was == now else [f"{at}: {str(was)[:80]!r} became {str(now)[:80]!r}"]


# Answers changed on purpose since the snapshot was taken, each with its
# reason. The snapshot file itself is left as it was written.
CORRECTED_SINCE = {
    # The Indonesian name of the framework left out a rule (PADG 32/2025) that
    # its English name and its version both cite: a report in one language
    # named a different set of documents from a report in the other (matrix
    # row D10, tests/test_report_languages.py).
    "PBI 23/6/PBI/2021, PBI 23/7/PBI/2021, SNAP v1.0.2)": (
        "PBI 23/6/PBI/2021, PBI 23/7/PBI/2021, PADG 32/2025, SNAP v1.0.2)"
    ),
    # Version 2 of the Top 10 choices (riftscope_top10_choices_2.json): four
    # weaknesses no entry of the API list cites are read as entries of it,
    # where the coverage catalogue files the checks that file them. A flow
    # that completes with a step left out (841), a once-only step taken twice
    # (837) or twice at once (362) is API6, which cites no weakness at all;
    # an older version of an API that answers without the current version's
    # sign-in (288) is API9, whose only weakness (1059) CWE 5.0 prohibits.
    '      "CWE-288"\n     ]\n    },\n    "web": {': (
        '      "CWE-288"\n     ],\n     "api_2023": ["API9:2023", "ours", "CWE-288"]\n'
        '    },\n    "web": {'
    ),
    '      "CWE-841"\n     ]\n    },\n    "web": {': (
        '      "CWE-841"\n     ],\n     "api_2023": ["API6:2023", "ours", "CWE-841"]\n'
        '    },\n    "web": {'
    ),
    '      "CWE-362"\n     ]\n    },\n    "web": {': (
        '      "CWE-362"\n     ],\n     "api_2023": ["API6:2023", "ours", "CWE-362"]\n'
        '    },\n    "web": {'
    ),
    '"CWE-837": {\n    "api": {},': (
        '"CWE-837": {\n    "api": {"api_2023": ["API6:2023", "ours", "CWE-837"]},'
    ),
}


def test_the_tables_answer_as_they_did_before_they_were_data() -> None:
    """For the frameworks the catalogue held then. One added since (NIST
    CSF 2.0, with version 2 of the weakness classes) is left out of the
    comparison, which therefore also says that adding it moved nothing."""
    text = SNAPSHOT.read_text(encoding="utf-8")
    for old, new in CORRECTED_SINCE.items():
        assert old in text, "a correction names what the snapshot holds"
        text = text.replace(old, new)
    was = json.loads(text)
    then = tuple(was["controls"]["frameworks"])
    assert set(compliance.all_frameworks()) - set(then) == {compliance.CSF}
    now = json.loads(json.dumps(standards_snapshot.build(then), ensure_ascii=False))
    assert _differences(was, now)[:20] == []


def test_version_two_of_the_choices_adds_four_api_weaknesses_and_changes_nothing_else() -> None:
    """What riftscope_top10_choices_2.json says of itself. Version 1 stays
    installed as the file that shipped; the newest is the one read."""
    first = registry.get(top10.CHOICES, "1").document
    second = copy.deepcopy(registry.get(top10.CHOICES, "2").document)
    assert registry.versions(top10.CHOICES)[-1] == "2"
    added = second["api"]["owasp_api_top10/2023"]["ours"]
    assert all(added[cwe]["why"].strip() for cwe in ("841", "837", "362", "288"))
    for cwe in ("841", "837", "362", "288"):
        del added[cwe]
    for field in ("version", "retrieved", "note"):
        second[field] = first[field]
    assert second == first
    # No entry of the API list cites any of the four: each is a choice of
    # ours and overrides no answer of the standard's.
    cited = {
        int(cwe)
        for entry in top10.document(top10.API_2023)["categories"].values()
        for cwe in entry["cwes"]
    }
    assert not cited & {841, 837, 362, 288}
    assert top10.api_ours()[288] == "API9:2023"
    assert {top10.api_ours()[cwe] for cwe in (841, 837, 362)} == {"API6:2023"}


# ── what a file has to say ───────────────────────────────────────────────────


def test_every_file_of_the_directory_is_read_and_says_what_it_is() -> None:
    read = registry.everything()
    assert {s.path.name for s in read} == {p.name for p in registry.BUILT_IN.glob("*.json")}
    assert len({s.key for s in read}) == len(read)
    for s in read:
        assert s.kind in registry.KINDS and s.title.strip() and s.source.strip(), s.path.name
        assert date.fromisoformat(s.retrieved) <= datetime.now(UTC).date(), s.path.name
        assert len(s.sha256) == 64 and s.file == f"app/standards/{s.path.name}"
    # What is OWASP's or a regulator's own says where on the web it was read.
    for s in read:
        if s.kind != registry.CROSSWALK:
            assert s.source.startswith("https://"), s.path.name
    assert registry.versions("owasp_top10") == ("2021", "2025")
    assert registry.versions("owasp_api_top10") == ("2023",)
    assert registry.get("owasp_asvs", "5.0.0").kind == registry.REQUIREMENTS
    assert registry.find("owasp_top10", "2017") is None
    with pytest.raises(registry.RegistryError, match="no owasp_top10 2017"):
        registry.get("owasp_top10", "2017")


def test_versions_are_ordered_as_numbers() -> None:
    said = ["5.0.0", "4.0.3", "4.0.10", "2021", "v20.1", "v9", "2022 Amd 1", "2022"]
    assert sorted(said, key=registry._ordering) == [
        "4.0.3",
        "4.0.10",
        "5.0.0",
        "2021",
        "2022",
        "2022 Amd 1",
        "v9",
        "v20.1",
    ]


_GOOD = {
    "id": "made_up",
    "version": "1",
    "kind": "catalogue",
    "standard": "A made-up list",
    "source": "https://example.test/list",
    "retrieved": "2026-12-11",
}


@pytest.mark.parametrize(
    ("change", "said"),
    [
        ({"id": None}, "does not say its id"),
        ({"version": " "}, "does not say its version"),
        ({"retrieved": None, "source": None}, "does not say its source, retrieved"),
        ({"id": "Made Up"}, "is not a lower-case name"),
        ({"version": "x" * 121}, "cannot be stored"),
        ({"version": 2029}, "version is not text"),
        ({"kind": "poem"}, "is not one that is read"),
        ({"retrieved": "last week"}, "retrieved is not a date"),
        ({"id": "owasp_top10", "version": "2025"}, "already read from owasp_top10_2025.json"),
    ],
)
def test_a_file_that_does_not_say_what_it_is_stops_the_loader(tmp_path, change, said) -> None:
    document = {k: v for k, v in {**_GOOD, **change}.items() if v is not None}
    (tmp_path / "made_up.json").write_text(json.dumps(document), encoding="utf-8")
    with registry.also_read(tmp_path), pytest.raises(registry.RegistryError, match=said):
        registry.everything()
    # And nothing of it stays behind.
    assert registry.find("made_up", "1") is None
    assert top10.editions() == ("2021", "2025")


@pytest.mark.parametrize("text", ["{", "[]", '"a list"'])
def test_a_file_that_is_not_a_json_object_stops_the_loader(tmp_path, text) -> None:
    (tmp_path / "broken.json").write_text(text, encoding="utf-8")
    with registry.also_read(tmp_path), pytest.raises(registry.RegistryError, match=r"broken\.json"):
        registry.everything()


def test_a_file_that_was_added_is_read_for_as_long_as_its_directory_is(tmp_path) -> None:
    (tmp_path / "made_up.json").write_text(json.dumps(_GOOD), encoding="utf-8")
    with registry.also_read(tmp_path):
        added = registry.get("made_up", "1")
        assert added.file == "made_up.json" and added in registry.of_kind(registry.CATALOGUE)
    assert registry.find("made_up", "1") is None


# ── a version that is added maps findings, with no change to code ────────────


def _edition_2029(directory: Path) -> None:
    """A list nobody has published: ten categories, one weakness moved, one
    weakness of its own, and its own account of what it continues."""
    names = [
        "Broken Access Control",
        "Injection",
        "Unverified Model Output",
        "Cryptographic Failures",
        "Security Misconfiguration",
        "Insecure Design",
        "Authentication Failures",
        "Software Supply Chain Failures",
        "Logging and Alerting Failures",
        "Mishandling of Exceptional Conditions",
    ]
    cwes = {2: [89, 79], 3: [1426], 7: [287]}
    document = {
        "id": "owasp_top10",
        "version": "2029",
        "kind": "weakness_list",
        "standard": "A Top 10 of 2029, made up for a test",
        "source": "https://example.test/top10/2029",
        "published_at": "https://example.test/top10/2029/",
        "retrieved": "2026-12-11",
        "categories": {
            f"A{n:02d}:2029": {"name": name, "cwes": cwes.get(n, [])}
            for n, name in enumerate(names, start=1)
        },
        "continues": {
            "from": "2025",
            "map": {
                "A01:2025": "A01:2029",
                "A02:2025": "A05:2029",
                "A03:2025": "A08:2029",
                "A04:2025": "A04:2029",
                "A05:2025": "A02:2029",
                "A06:2025": "A06:2029",
                "A07:2025": "A07:2029",
                "A08:2025": "A08:2029",
                "A09:2025": "A09:2029",
                "A10:2025": "A10:2029",
            },
        },
    }
    (directory / "owasp_top10_2029.json").write_text(json.dumps(document), encoding="utf-8")


def test_a_made_up_edition_files_a_finding_by_its_weakness_and_by_what_it_continues(
    tmp_path,
) -> None:
    before = top10.derived("CWE-89", "A03:2021")
    _edition_2029(tmp_path)
    with registry.also_read(tmp_path):
        assert top10.editions() == ("2021", "2025", "2029")
        assert list(top10.categories("2029")) == [f"A{n:02d}:2029" for n in range(1, 11)]
        # By the weakness, where the new list names it.
        filed = top10.derived("CWE-89", "A03:2021")
        assert filed["2029"] == ("A02:2029", top10.BY_CWE, "CWE-89")
        assert {k: v for k, v in filed.items() if k != "2029"} == before
        # A weakness only the new list knows.
        assert top10.derived("CWE-1426", "") == {"2029": ("A03:2029", top10.BY_CWE, "CWE-1426")}
        # Carried on from the edition before, which was itself carried on:
        # request forgery is A10 of 2021, A01 of 2025 and so A01 of 2029.
        carried = top10.derived("CWE-99999", "A10:2021")
        assert carried["2025"] == ("A01:2025", top10.CONTINUED, "A10:2021")
        assert carried["2029"] == ("A01:2029", top10.CONTINUED, "A01:2025")
        assert top10.category("CWE-99999", "A10:2021", "2029") == "A01:2029"
        assert top10.category("CWE-89", "", "2029") == "A02:2029"
        # What a person wrote for the new edition is what they wrote.
        assert top10.derived("CWE-89", "A07:2029")["2029"] == ("A07:2029", top10.WRITTEN, "")
        assert top10.label("A03:2029") == "A03:2029 Unverified Model Output"
        # No translation was installed with it: OWASP's name stands.
        assert top10.name("A03:2029", "id") == "Unverified Model Output"
        # A project can be set to count by it, and by no edition there is not.
        assert ProjectUpdateIn(owasp_top10="2029").owasp_top10 == "2029"
        assert top10.edition_of("2029") == "2029"
    assert top10.editions() == ("2021", "2025")
    assert top10.derived("CWE-89", "A03:2021") == before
    assert top10.edition_of("2029") == "2021"
    with pytest.raises(ValueError, match="not an edition"):
        ProjectUpdateIn(owasp_top10="2029")


def test_a_made_up_edition_is_stored_shown_counted_by_and_named_in_the_manifest(
    tmp_path, db, make_user, make_target
) -> None:
    target = make_target(ready=True)
    lead = make_user(Role.LEAD)
    # CWE-89, filed under A03:2021; sure enough of to be in a report's table.
    finding = _finding(db, target, confidence=Confidence.HIGH)
    _edition_2029(tmp_path)
    with registry.also_read(tmp_path):
        mappings.issue(db, finding, api=False)
        db.commit()
        on_record = {
            (m.standard, m.version): (m.item, m.origin, m.basis)
            for m in mappings.of(db, [finding.id])[finding.id]
        }
        assert on_record[("owasp_top10", "2029")] == ("A02:2029", "cwe", "CWE-89")
        assert on_record[("owasp_top10", "2025")] == ("A05:2025", "cwe", "CWE-89")
        rows = mappings.of(db, [finding.id])[finding.id]
        assert mappings.shown(rows, finding, api=False)["2029"] == "A02:2029"

        db.expire_all()
        project = db.get(Project, target.project_id)
        project.owasp_top10 = "2029"
        db.commit()
        db.expire_all()
        project = db.get(Project, target.project_id)
        data = build_dataset(db, project, "en", lead)
        table = data["owasp_top10"]
        assert table["edition"] == "2029"
        assert {r["code"]: r["total"] for r in table["rows"] if r["total"]} == {"A02:2029": 1}
        by = {(e["standard"], e["version"]): e for e in data["standards"]}
        entry = by[("owasp_top10", "2029")]
        assert entry["counted_by"] is True and entry["findings"] == 1
        assert entry["file"] == "owasp_top10_2029.json"
        assert entry["sha256"] == registry.get("owasp_top10", "2029").sha256
        assert entry["source"] == "https://example.test/top10/2029/"
    # The list taken away again: what was filed stays on record, the lists
    # that are installed are shown, and the project counts by the edition it
    # had before any could be chosen.
    db.expire_all()
    rows = mappings.of(db, [finding.id])[finding.id]
    assert ("owasp_top10", "2029") in {(m.standard, m.version) for m in rows}
    assert set(mappings.shown(rows, finding, api=False)) == {"2021", "2025"}
    assert top10.edition_of(db.get(Project, target.project_id).owasp_top10) == "2021"


# ── the controls catalogue is data too ───────────────────────────────────────


def test_the_classes_name_only_what_the_framework_files_hold() -> None:
    classes = registry.get(compliance.CLASSES, registry.versions(compliance.CLASSES)[-1]).document
    held = compliance.all_controls()
    # The version each framework was written for is the one installed and read.
    for key, version in classes["written_for"].items():
        assert compliance.all_frameworks()[key].version == version, key
    assert classes["frameworks_in_order"] == list(compliance.all_frameworks())
    for entry in classes["classes"]:
        for key, controls in entry["controls"].items():
            assert set(controls) <= set(held[key]), (entry["key"], key)
        assert set(entry.get("basis", {})) <= set(entry["controls"]), entry["key"]
    keys = {entry["key"] for entry in classes["classes"]}
    assert len(keys) == len(classes["classes"])
    assert set(classes["by_top10_2021"]["classes"].values()) <= keys
    assert classes["known_vulnerability_class"] in keys
    for framework, control in classes["every_vulnerability"]["controls"]:
        assert control in held[framework], (framework, control)
    for entry in classes["for_a_person_to_choose"]:
        assert entry["control"] in held[entry["framework"]] and entry["why"].strip()
    # Every control has a title in both languages, and every file of
    # controls says what kind of target it is written for.
    for read in registry.of_kind(registry.CONTROLS):
        assert read.document["applies_to"] in (compliance.ANY, compliance.WEB, compliance.MOBILE)
        assert read.document["note"].strip() and read.document["short"].strip(), read.path.name
        for control, titles in read.document["controls"].items():
            assert titles["en"].strip() and titles["id"].strip(), (read.id, control)


def _made_up_framework(directory: Path) -> None:
    document = {
        "id": "made_up_rules",
        "version": "1.0",
        "kind": "controls",
        "standard": "Made-up rules 1.0",
        "standard_id": "Aturan rekaan 1.0",
        "short": "MUR",
        "source": "https://example.test/rules",
        "retrieved": "2026-12-11",
        "note": "Made up for a test.",
        "applies_to": "any",
        "testing": ["MU-2"],
        "controls": {
            "MU-1": {"en": "A made-up control", "id": "Kontrol rekaan"},
            "MU-2": {"en": "A test is due every year", "id": "Pengujian wajib tiap tahun"},
        },
    }
    (directory / "made_up_rules_1.0.json").write_text(json.dumps(document), encoding="utf-8")


def test_a_framework_added_as_a_file_can_be_chosen_and_mapped_to(
    tmp_path, db, make_user, make_target
) -> None:
    target = make_target(ready=True)
    lead = make_user(Role.LEAD)
    finding = _finding(db, target, confidence=Confidence.HIGH)
    ref = {"framework": "made_up_rules", "control": "MU-1"}
    before = list(compliance.all_frameworks())
    _made_up_framework(tmp_path)
    with registry.also_read(tmp_path):
        # After the ones the classes order, and a project can be held to it.
        assert list(compliance.all_frameworks()) == [*before, "made_up_rules"]
        assert compliance.chosen(["made_up_rules", "nothing"]) == ("made_up_rules",)
        assert compliance.normalize([ref, {**ref, "control": "MU-9"}]) == [ref]
        shown = compliance.resolve([ref], "id")[0]
        assert (
            shown["title"] == "Kontrol rekaan" and shown["framework_label"] == "Aturan rekaan 1.0"
        )
        assert compliance.short_text([ref]) == "MUR MU-1"
        assert [d["control"] for d in compliance.testing_duties(("made_up_rules",))] == ["MU-2"]
        said = compliance.catalog_text(mobile=False, frameworks=("made_up_rules",))
        assert said == "[made_up_rules] Made-up rules 1.0\n  MU-1: A made-up control\n" + (
            "  MU-2: A test is due every year"
        )
        # No class names its controls, so nothing of it is proposed.
        assert compliance.suggest("CWE-89", "", frameworks=("made_up_rules",))[0] == []
        # A person maps a finding to it: stored with its version, and a
        # report's list of standards names the file and its digest.
        finding.compliance = [ref]
        mappings.set_controls(db, finding)
        db.commit()
        db.expire_all()
        project = db.get(Project, target.project_id)
        project.compliance_frameworks = ["made_up_rules"]
        db.commit()
        db.expire_all()
        data = build_dataset(db, db.get(Project, target.project_id), "en", lead)
        by = {(e["standard"], e["version"]): e for e in data["standards"]}
        entry = by[("made_up_rules", "1.0")]
        assert entry["held_to"] is True and entry["findings"] == 1
        assert entry["file"] == "made_up_rules_1.0.json" and len(entry["sha256"]) == 64
        # And the file of classes that proposes controls is named beside it.
        classes = by[(compliance.CLASSES, registry.versions(compliance.CLASSES)[-1])]
        assert classes["file"] == "app/standards/riftscope_weakness_classes_2.json"
    assert list(compliance.all_frameworks()) == before
    # Taken away again: the mapping stays on record and is shown by its
    # identifier alone; it is no longer a control the catalogue holds.
    db.expire_all()
    rows = mappings.of(db, [finding.id])[finding.id]
    assert ("made_up_rules", "1.0", "MU-1") in {(m.standard, m.version, m.item) for m in rows}
    assert compliance.normalize([ref]) == []
    assert compliance.resolve([ref])[0]["title"] == ""


def test_a_newer_version_of_a_framework_moves_nothing_until_the_classes_are_written_for_it(
    tmp_path,
) -> None:
    proposed = compliance.suggest("CWE-89", "")
    newer = dict(registry.get("pci_dss", "4.0.1").document)
    newer["version"] = "9.9"
    newer["standard"] = "PCI DSS v9.9, made up for a test"
    newer["controls"] = {"1.1": {"en": "Software resists common attacks", "id": "Perangkat lunak"}}
    (tmp_path / "pci_dss_9.9.json").write_text(json.dumps(newer), encoding="utf-8")
    with registry.also_read(tmp_path):
        assert registry.versions("pci_dss") == ("4.0.1", "9.9")
        assert compliance.all_frameworks()["pci_dss"].version == "4.0.1"
        assert compliance.suggest("CWE-89", "") == proposed
        # The classes written for it: a file, with a version of its own.
        newest = registry.versions(compliance.CLASSES)[-1]
        classes = json.loads(
            registry.get(compliance.CLASSES, newest).path.read_text(encoding="utf-8")
        )
        classes["version"] = "99"
        classes["written_for"]["pci_dss"] = "9.9"
        for entry in classes["classes"]:
            if "pci_dss" in entry["controls"]:
                entry["controls"]["pci_dss"] = ["1.1"]
        classes["every_vulnerability"]["controls"] = [
            pair for pair in classes["every_vulnerability"]["controls"] if pair[0] != "pci_dss"
        ]
        second = tmp_path / "more"
        second.mkdir()
        (second / "classes_99.json").write_text(json.dumps(classes), encoding="utf-8")
        with registry.also_read(second):
            assert compliance.all_frameworks()["pci_dss"].version == "9.9"
            assert compliance.all_frameworks()["pci_dss"].label.startswith("PCI DSS v9.9")
            refs, how = compliance.suggest("CWE-89", "")
            assert {"framework": "pci_dss", "control": "1.1"}.items() <= refs[0].items()
            assert how == proposed[1]
        assert compliance.all_frameworks()["pci_dss"].version == "4.0.1"
    assert registry.versions("pci_dss") == ("4.0.1",)
    assert compliance.suggest("CWE-89", "") == proposed
