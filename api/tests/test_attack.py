"""ATT&CK techniques a finding is mapped to (app/attack.py, app/mappings.py).

What is held here:

- ATT&CK is a data file that says which version it is and whose it is;
- the crosswalk from weakness classes to techniques is ours, covers every
  class, names only techniques the installed version holds, and gives a
  reason for every entry, the empty ones too;
- a finding is issued its techniques with its other mappings, stored with the
  ATT&CK version, moved only when it is filed again, and untouched by the
  controls a person approves;
- a report prints them and names ATT&CK and the crosswalk among its standards;
- a newer ATT&CK installed beside the old one moves nothing until a crosswalk
  is written for it.
"""

from __future__ import annotations

import json
import re
import uuid

from app import attack, compliance, mappings
from app import standards_registry as registry
from app.enums import Confidence, TargetType
from app.models import Project
from app.rbac import Role
from app.reporting import firm_text
from app.reporting import html as html_r
from app.reporting.dataset import build_dataset
from tests.test_ai import _finding
from tests.test_finding_work import _manual

ATTACK = attack.ATTACK


def _techniques(db, finding_id) -> list[tuple[str, str, str, str]]:
    db.expire_all()
    finding_id = uuid.UUID(str(finding_id))
    return [
        (m.version, m.item, m.origin, m.basis)
        for m in mappings.of(db, [finding_id])[finding_id]
        if m.standard == ATTACK
    ]


# ── the files ────────────────────────────────────────────────────────────────


def test_attack_says_which_version_it_is_and_whose_it_is() -> None:
    read = attack.installed()
    assert read is not None and (read.id, read.kind) == (ATTACK, registry.TECHNIQUES)
    document = read.document
    assert read.version == document["version"] and read.version in read.title
    assert re.fullmatch(r"[0-9a-f]{64}", document["source_sha256"])
    # MITRE's terms ask that its copyright and the licence go with any copy.
    assert "The MITRE Corporation" in document["copyright"]
    assert document["license"].startswith("The MITRE Corporation (MITRE) hereby grants you")
    counts = document["counts"]
    assert len(document["tactics"]) == counts["tactics"] > 10
    assert len(document["techniques"]) == counts["techniques"] + counts["sub_techniques"]
    tactics = set(document["tactics"])
    for technique_id, found in document["techniques"].items():
        assert re.fullmatch(r"T\d{4}(\.\d{3})?", technique_id) and found["name"].strip()
        assert found["tactics"] and set(found["tactics"]) <= tactics, technique_id
    assert attack.technique("T1190") == {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactics": ["Initial Access"],
    }
    assert attack.technique("T9999") is None and attack.name("T9999") == ""


def test_the_crosswalk_covers_every_class_and_names_only_what_attack_holds() -> None:
    read = attack.crosswalk()
    assert read is not None and read.kind == registry.CROSSWALK
    document = read.document
    # Written for versions that are installed.
    for standard, version in document["written_for"].items():
        assert registry.find(standard, version) is not None, (standard, version)
    classes = {t.key for t in compliance.all_topics()}
    assert set(document["classes"]) == classes
    held = attack.installed().document["techniques"]
    with_one = 0
    for key, entry in document["classes"].items():
        assert entry["why"].strip(), key
        assert set(entry["techniques"]) <= set(held), key
        assert attack.of_class(key) == entry["techniques"]
        # What a reason rests on is a sentence of a technique the entry names.
        for basis in entry.get("rests_on", []):
            assert basis["technique"] in entry["techniques"] and basis["says"].strip(), key
        with_one += bool(entry["techniques"])
        assert bool(entry.get("rests_on")) == bool(entry["techniques"]) or key == "xss", key
    assert 30 < with_one < len(classes)
    # Our reading and no publisher's, and it says so.
    assert "MITRE publishes no table" in document["note"]


def test_a_finding_is_mapped_by_the_class_of_its_weakness() -> None:
    assert attack.of_finding("CWE-89") == {"T1190": "class:injection"}
    assert attack.of_finding("CWE-79") == {
        "T1189": "class:xss",
        "T1059.007": "class:xss",
    }
    # A class the crosswalk gives no technique, and a weakness of no class.
    assert attack.of_finding("CWE-352") == {} and attack.why("csrf")
    assert attack.of_finding("CWE-999999") == {} and attack.of_finding("") == {}
    # A known vulnerability in a component is of that class as well.
    assert attack.of_finding("CWE-352", has_cve=True) == {"T1190": "class:components"}
    assert attack.of_finding("CWE-307", has_cve=True) == {
        "T1110": "class:brute_force",
        "T1190": "class:components",
    }
    # The file read is the Enterprise domain: nothing for a mobile app.
    assert attack.of_finding("CWE-89", mobile=True) == {}


# ── issued with a finding's other mappings ───────────────────────────────────


def test_a_finding_is_issued_its_techniques_and_they_move_only_when_it_is_filed_again(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    version = attack.installed().version
    made = _manual(client, target, cwe="CWE-78")
    assert _techniques(db, made["id"]) == [(version, "T1190", "ours", "class:injection")]
    shown = [m for m in made["mappings"] if m["standard"] == ATTACK]
    assert [(m["item"], m["title"], m["origin"]) for m in shown] == [
        ("T1190", "Exploit Public-Facing Application", "ours")
    ]
    # Every other mapping has no title of its own.
    assert {m["title"] for m in made["mappings"] if m["standard"] != ATTACK} == {""}

    # The weakness is another: it is filed again, and the audit log says so.
    r = client.patch(f"/api/findings/{made['id']}/text", json={"cwe": "CWE-307"})
    assert r.status_code == 200
    assert _techniques(db, made["id"]) == [(version, "T1110", "ours", "class:brute_force")]
    # A class with no technique leaves none.
    assert client.patch(f"/api/findings/{made['id']}/text", json={"cwe": "CWE-352"}).status_code
    assert _techniques(db, made["id"]) == []


def test_the_controls_a_person_approves_leave_the_techniques_alone(db, make_target) -> None:
    target = make_target(ready=True)
    finding = _finding(db, target, cwe="CWE-79")
    mappings.issue(db, finding, api=False)
    db.commit()
    before = _techniques(db, finding.id)
    assert [item for _v, item, _o, _b in before] == ["T1059.007", "T1189"]
    finding.compliance = [{"framework": compliance.PCI, "control": "6.2.4"}]
    mappings.set_controls(db, finding)
    db.commit()
    assert _techniques(db, finding.id) == before
    on_record = {(m.standard, m.item) for m in mappings.of(db, [finding.id])[finding.id]}
    assert (compliance.PCI, "6.2.4") in on_record
    finding.compliance = []
    mappings.set_controls(db, finding)
    db.commit()
    assert _techniques(db, finding.id) == before


def test_a_finding_on_a_mobile_app_is_issued_no_technique(db, make_target) -> None:
    target = make_target(ready=True)
    target.type = TargetType.MOBILE_APP
    db.commit()
    finding = _finding(db, target, cwe="CWE-89")
    mappings.issue(db, finding, api=False)
    db.commit()
    assert _techniques(db, finding.id) == []


def test_a_finding_never_filed_is_shown_its_techniques_and_marked(db, make_target) -> None:
    target = make_target(ready=True)
    finding = _finding(db, target, cwe="CWE-22")
    rows = mappings.listed([], finding, api=False)
    computed = [(m["item"], m["origin"], m["basis"]) for m in rows if m["standard"] == ATTACK]
    assert computed == [
        ("T1005", mappings.COMPUTED, "class:path_traversal"),
        ("T1190", mappings.COMPUTED, "class:path_traversal"),
    ]
    assert [t["name"] for t in mappings.techniques(rows)] == [
        "Data from Local System",
        "Exploit Public-Facing Application",
    ]


# ── a report prints them and names its sources ───────────────────────────────


def test_a_report_prints_the_techniques_and_names_attack_and_the_crosswalk(
    db, make_user, make_target
) -> None:
    target = make_target(ready=True)
    lead = make_user(Role.LEAD)
    finding = _finding(db, target, cwe="CWE-94", confidence=Confidence.HIGH)
    quiet = _finding(db, target, cwe="CWE-352", confidence=Confidence.HIGH)
    for f in (finding, quiet):
        mappings.issue(db, f, api=False)
    db.commit()
    db.expire_all()
    data = build_dataset(db, db.get(Project, target.project_id), "en", lead)
    by_id = {f["id"]: f for f in data["findings"]}
    assert [(t["id"], t["name"]) for t in by_id[str(finding.id)]["attack"]] == [
        ("T1059", "Command and Scripting Interpreter"),
        ("T1190", "Exploit Public-Facing Application"),
    ]
    assert by_id[str(quiet.id)]["attack"] == []

    read, crosswalk = attack.installed(), attack.crosswalk()
    by = {(e["standard"], e["version"]): e for e in data["standards"]}
    entry = by[(ATTACK, read.version)]
    # Two rows of one finding: counted per mapping, as the controls are.
    assert entry["findings"] == 2 and entry["computed"] == 0
    assert (entry["file"], entry["sha256"]) == (read.file, read.sha256)
    assert entry["source"].startswith("https://attack.mitre.org/")
    ours = by[(crosswalk.id, crosswalk.version)]
    assert (ours["file"], ours["sha256"]) == (crosswalk.file, crosswalk.sha256)
    for lang, said in (("en", "does not say that anyone did"), ("id", "Bukan pernyataan")):
        rows = {r["title"]: r for r in firm_text.standards_rows(data, lang)}
        assert said in rows[read.title]["about"]
        assert rows[crosswalk.title]["about"]
    # A report does not name the product, and neither does the crosswalk's title.
    assert "RiftScope" not in crosswalk.title

    page = html_r.render_html(data, "technical", "en")
    assert "ATT&amp;CK technique an adversary could use" in page
    assert (
        "T1059 Command and Scripting Interpreter; T1190 Exploit Public-Facing Application" in page
    )


# ── a newer ATT&CK is a newer file, and a crosswalk written for it ───────────


def test_a_newer_attack_moves_nothing_until_a_crosswalk_is_written_for_it(
    tmp_path, db, make_target
) -> None:
    target = make_target(ready=True)
    finding = _finding(db, target, cwe="CWE-89")
    mappings.issue(db, finding, api=False)
    db.commit()
    now = attack.installed()
    issued = _techniques(db, finding.id)
    assert issued == [(now.version, "T1190", "ours", "class:injection")]

    newer = json.loads(now.path.read_text(encoding="utf-8"))
    newer["version"] = "99.0"
    newer["standard"] = "MITRE ATT&CK Enterprise v99.0 (made up for a test)"
    newer["techniques"] = {"T9190": {"name": "Exploit What Faces Outward", "tactics": ["TA0001"]}}
    (tmp_path / "mitre_attack_99.0.json").write_text(json.dumps(newer), encoding="utf-8")
    with registry.also_read(tmp_path):
        # Installed, and nothing reads it: the crosswalk was written for the other.
        assert registry.find(ATTACK, "99.0") is not None
        assert attack.installed().version == now.version
        assert mappings.reissue(db, finding, api=False, dry_run=True) is None

        second = json.loads(attack.crosswalk().path.read_text(encoding="utf-8"))
        second["version"] = "2"
        second["written_for"][ATTACK] = "99.0"
        second["classes"]["injection"] = {
            "techniques": ["T9190"],
            "why": "Made up for a test.",
        }
        (tmp_path / "riftscope_attack_crosswalk_2.json").write_text(
            json.dumps(second), encoding="utf-8"
        )
        registry.reset()
        assert attack.installed().version == "99.0"
        assert attack.of_finding("CWE-89") == {"T9190": "class:injection"}
        # A technique the newer version does not hold is not issued under it.
        assert attack.of_finding("CWE-79") == {}
        # On record it stays as it was filed, until a person asks.
        assert _techniques(db, finding.id) == issued
        moved = mappings.reissue(db, finding, api=False, dry_run=True)
        assert moved is not None
        assert f"{ATTACK} {now.version} T1190" in moved["before"]
        assert f"{ATTACK} 99.0 T9190" in moved["after"]
        mappings.reissue(db, finding, api=False)
        db.commit()
        assert _techniques(db, finding.id) == [("99.0", "T9190", "ours", "class:injection")]
        rows = mappings.listed(mappings.of(db, [finding.id])[finding.id], finding, api=False)
        assert [t["name"] for t in mappings.techniques(rows)] == ["Exploit What Faces Outward"]
    # The newer file taken away: the row stays on record under its version,
    # and is named by its id alone.
    db.expire_all()
    rows = mappings.listed(mappings.of(db, [finding.id])[finding.id], finding, api=False)
    assert mappings.techniques(rows) == [
        {"id": "T9190", "version": "99.0", "name": "", "tactics": []}
    ]
