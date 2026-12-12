"""For a project held to a framework that has provisions about the test
itself, the report says what the engagement's records show of each (matrix
row D7a).

PCI DSS requirement 11.4 is about penetration testing, not about a weakness,
and NIST CSF ID.IM-02 is about improvements identified from security tests:
no finding is mapped to those. The engagement is, by a table of this
product's own. What is held here:

- the table names only records the product keeps and frameworks that are
  installed, and says whose words each subject is;
- a provision is stated on a record, never beyond the product's reach; one
  the product keeps no record of is a person's to state, and segmentation
  testing is stated as not done;
- nothing is said for a framework the project is not held to;
- both report formats print it in both languages, and the report's list of
  standards names the table.
"""

from __future__ import annotations

import io
import json

import pytest
from docx import Document as read_docx

from app import methods, provisions
from app import standards_registry as registry
from app.models import FindingRetest, Project, User
from app.rbac import Role
from app.reporting import html as html_r
from app.reporting.dataset import build_dataset
from app.reporting.i18n import t
from tests.test_methodology import _finding, _ok, _scan
from tests.test_reports import _gen

PCI, CSF = "pci_dss", "nist_csf"
EVERYTHING = dict.fromkeys(methods.RECORDS, 2)


def _by(statement: list[dict]) -> dict[str, dict[str, dict]]:
    return {f["framework"]: {p["provision"]: p for p in f["provisions"]} for f in statement}


# ── the table ────────────────────────────────────────────────────────────────


def test_the_table_names_installed_frameworks_and_says_whose_words_a_subject_is() -> None:
    table = provisions._table()
    assert table["written_for"] == {PCI: "4.0.1", CSF: "2.0"}
    assert list(table["provisions"][PCI]) == ["11.4.1", "11.4.2", "11.4.3", "11.4.4", "11.4.5"]
    assert list(table["provisions"][CSF]) == ["ID.IM-02"]
    for key, entries in table["provisions"].items():
        assert registry.find(key, table["written_for"][key]) is not None
        for entry in entries.values():
            assert entry["limit"]["en"] and entry["limit"]["id"]
    # PCI DSS is not freely readable: every subject of it is ours, and the
    # table says that nobody who holds the standard has read it against it.
    assert {e["subject_is"] for e in table["provisions"][PCI].values()} == {provisions.OURS}
    assert all(e["subject"]["en"] and e["subject"]["id"] for e in table["provisions"][PCI].values())
    assert "nobody who holds it has read this table against it" in table["note"]
    assert "11.4.6 and 11.4.7 bind service providers only" in table["note"]
    # The CSF Subcategory is NIST's sentence, from the installed Core.
    assert table["provisions"][CSF]["ID.IM-02"]["subject_is"] == provisions.PUBLISHER
    assert "subject" not in table["provisions"][CSF]["ID.IM-02"]
    stated = _by(provisions.statement((PCI, CSF), {}))
    assert (
        stated[CSF]["ID.IM-02"]["subject"] == registry.get(CSF, "2.0").document["core"]["ID.IM-02"]
    )
    assert stated[CSF]["ID.IM-02"]["subject"].startswith(
        "Improvements are identified from security tests"
    )
    assert "riftscope" not in provisions.crosswalk().title.lower()


def test_a_provision_is_stated_on_its_record_and_never_beyond_the_reach() -> None:
    assert provisions.state(provisions.PERSON, True) == provisions.PERSON
    assert provisions.state(methods.NONE, True) == methods.NOT_DONE
    assert provisions.state(methods.PART, True) == methods.IN_PART
    assert provisions.state(methods.PART, False) == methods.NO_RECORD

    nothing = _by(provisions.statement((PCI, CSF), {}))
    assert [p["state"] for p in nothing[PCI].values()] == [
        methods.NO_RECORD,
        provisions.PERSON,
        provisions.PERSON,
        methods.NO_RECORD,
        methods.NOT_DONE,
    ]
    assert nothing[CSF]["ID.IM-02"]["state"] == methods.NO_RECORD

    full = _by(provisions.statement((PCI, CSF), EVERYTHING))
    # With every record there is, nothing is stated as carried out in full.
    assert [p["state"] for p in full[PCI].values()] == [
        methods.IN_PART,
        provisions.PERSON,
        provisions.PERSON,
        methods.IN_PART,
        methods.NOT_DONE,
    ]
    assert full[CSF]["ID.IM-02"]["state"] == methods.IN_PART
    for key in ("11.4.2", "11.4.3", "11.4.5"):
        assert full[PCI][key]["records"] == []
    # Retesting stands on retests and on nothing else.
    only = _by(provisions.statement((PCI,), {"retests": 3}))[PCI]
    assert only["11.4.4"]["state"] == methods.IN_PART
    assert (
        only["11.4.4"]["records"][0]["text"] == "retests of a finding with an outcome on record: 3"
    )
    assert only["11.4.1"]["state"] == methods.NO_RECORD
    without = _by(provisions.statement((PCI,), {**EVERYTHING, "retests": 0}))[PCI]
    assert without["11.4.4"]["state"] == methods.NO_RECORD


def test_nothing_is_said_for_a_framework_the_project_is_not_held_to() -> None:
    assert provisions.statement((), EVERYTHING) == []
    assert provisions.statement(("iso_27001", "owasp_asvs"), EVERYTHING) == []
    assert [f["framework"] for f in provisions.statement((CSF,), EVERYTHING)] == [CSF]
    said = provisions.statement((PCI,), EVERYTHING, "id")[0]
    assert said["short"] == "PCI DSS" and said["version"] == "4.0.1"
    assert said["provisions"][4]["limit"].startswith("Tidak dilakukan.")


def _second(change) -> dict:
    document = json.loads(provisions.crosswalk().path.read_text(encoding="utf-8"))
    document["version"] = "2"
    change(document)
    return document


@pytest.mark.parametrize(
    ("change", "says"),
    [
        (lambda d: d["provisions"]["pci_dss"]["11.4.5"].update(reach="most"), "reach"),
        (
            lambda d: d["provisions"]["pci_dss"]["11.4.4"].update(records=["corrections"]),
            "unknown records",
        ),
        (
            lambda d: d["provisions"]["pci_dss"]["11.4.2"].update(records=["scans_completed"]),
            "names no record",
        ),
        (lambda d: d["provisions"]["pci_dss"]["11.4.1"].pop("subject"), "no subject"),
        (
            lambda d: d["provisions"]["nist_csf"].update(
                {
                    "ID.IM-99": {
                        "subject_is": "publisher",
                        "reach": "none",
                        "records": [],
                        "limit": {},
                    }
                }
            ),
            "not in nist_csf_2.0.json",
        ),
        (lambda d: d["records"].pop("retests"), "no words for the records"),
        (lambda d: d["written_for"].pop("pci_dss"), "no version"),
    ],
)
def test_a_table_that_does_not_fit_is_refused(tmp_path, change, says) -> None:
    (tmp_path / "riftscope_engagement_provisions_2.json").write_text(
        json.dumps(_second(change)), encoding="utf-8"
    )
    with registry.also_read(tmp_path), pytest.raises(methods.MethodsError, match=says):
        provisions.statement((PCI, CSF), EVERYTHING)
    assert _by(provisions.statement((PCI,), {}))[PCI]["11.4.5"]["state"] == methods.NOT_DONE


def test_a_newer_table_adds_a_provision_with_no_change_to_code(tmp_path) -> None:
    def more(document: dict) -> None:
        document["provisions"]["nist_csf"]["ID.RA-01"] = {
            "subject_is": "publisher",
            "reach": "part",
            "records": ["findings_reported"],
            "limit": {"en": "Made up for a test.", "id": "Dibuat untuk pengujian."},
        }

    (tmp_path / "riftscope_engagement_provisions_2.json").write_text(
        json.dumps(_second(more)), encoding="utf-8"
    )
    with registry.also_read(tmp_path):
        stated = _by(provisions.statement((CSF,), {"findings_reported": 1}))[CSF]
        assert stated["ID.RA-01"]["state"] == methods.IN_PART
        assert stated["ID.RA-01"]["subject"].startswith("Vulnerabilities in assets are identified")
        assert provisions.manifest_entry()["version"] == "2"
    assert "ID.RA-01" not in _by(provisions.statement((CSF,), {"findings_reported": 1}))[CSF]


# ── the report ───────────────────────────────────────────────────────────────


def _held_to(db, target, *frameworks: str) -> Project:
    db.expire_all()
    project = db.get(Project, target.project_id)
    project.compliance_frameworks = list(frameworks)
    db.commit()
    return project


def test_a_project_held_to_nothing_with_such_a_provision_gets_no_section(
    db, make_user, make_target
) -> None:
    make_user(Role.LEAD)
    target = make_target(ready=True)
    # A project that chose nothing is proposed PCI DSS controls all the same;
    # its report does not say that it is held to PCI DSS.
    db.expire_all()
    project = db.get(Project, target.project_id)
    assert not project.compliance_frameworks
    data = build_dataset(db, project, "en", db.query(User).first())
    assert "pci_dss" in data["compliance_frameworks"]
    assert data["engagement_provisions"] == []
    assert t("en", "sec.provisions") not in html_r.render_html(data, "technical", "en")
    project = _held_to(db, target, "iso_27001")
    data = build_dataset(db, project, "en", db.query(User).first())
    assert data["engagement_provisions"] == []
    assert t("en", "sec.provisions") not in html_r.render_html(data, "technical", "en")
    assert all(e["standard"] != provisions.CROSSWALK for e in data["standards"])


def test_a_retest_on_record_moves_only_the_provision_on_retesting(
    db, make_user, make_target
) -> None:
    make_user(Role.LEAD)
    target = make_target(ready=True)
    project = _held_to(db, target, PCI)
    scan = _scan(db, target, {"input_reflection": _ok()})
    finding_id = _finding(db, target, scan).id
    db.expire_all()
    data = build_dataset(db, db.get(Project, project.id), "en", db.query(User).first())
    before = _by(data["engagement_provisions"])[PCI]
    assert before["11.4.4"]["state"] == methods.NO_RECORD
    assert before["11.4.1"]["state"] == methods.IN_PART

    # A retest that has not ended is not an outcome; one that has, is.
    db.add(FindingRetest(finding_id=finding_id, kind="engine", outcome=""))
    db.commit()
    db.expire_all()
    data = build_dataset(db, db.get(Project, project.id), "en", db.query(User).first())
    assert _by(data["engagement_provisions"])[PCI]["11.4.4"]["state"] == methods.NO_RECORD
    db.add(FindingRetest(finding_id=finding_id, kind="person", outcome="fixed"))
    db.commit()
    db.expire_all()
    data = build_dataset(db, db.get(Project, project.id), "en", db.query(User).first())
    after = _by(data["engagement_provisions"])[PCI]
    assert after["11.4.4"]["state"] == methods.IN_PART
    assert [r["key"] for r in after["11.4.4"]["records"]] == ["retests"]
    assert after["11.4.2"]["state"] == after["11.4.3"]["state"] == provisions.PERSON
    assert after["11.4.5"]["state"] == methods.NOT_DONE


@pytest.mark.parametrize("lang", ["en", "id"])
def test_both_formats_print_the_provisions(client, make_user, login, make_target, db, lang) -> None:
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    project = _held_to(db, target, PCI, CSF)
    _scan(db, target, {"input_reflection": _ok(), "crawl": {"complete": True, "pages": ["/"]}})
    db.expire_all()
    project = db.get(Project, project.id)
    data = build_dataset(db, project, lang, db.query(User).first())
    assert [f["framework"] for f in data["engagement_provisions"]] == [PCI, CSF]
    page = html_r.render_html(data, "technical", lang)
    assert html_r._e(t(lang, "sec.provisions")) in page
    assert html_r._e(t(lang, "provisions.text"))[:60] in page
    assert html_r._e(t(lang, "provisions.ours")) in page
    for framework in data["engagement_provisions"]:
        for row in framework["provisions"]:
            assert html_r._e(f"{framework['short']} {row['provision']}") in page
            assert html_r._e(row["subject"]) in page
            assert html_r._e(row["limit"]) in page
            assert html_r._e(t(lang, "methods.state." + row["state"])) in page
    assert t(lang, "provisions.text")[:40] not in html_r.render_html(data, "executive", lang)
    named = {e["standard"]: e for e in data["standards"]}
    assert named[provisions.CROSSWALK]["version"] == "1"
    assert len(named[provisions.CROSSWALK]["sha256"]) == 64

    r = _gen(c, project.id, "technical", "docx", lang=lang)
    assert r.status_code == 201, r.text
    docx = read_docx(io.BytesIO(c.get(f"/api/reports/{r.json()['id']}/download").content))
    text = "\n".join(p.text for p in docx.paragraphs) + "\n".join(
        cell.text for table in docx.tables for row in table.rows for cell in row.cells
    )
    assert t(lang, "sec.provisions") in text and t(lang, "provisions.text")[:60] in text
    for framework in data["engagement_provisions"]:
        for row in framework["provisions"]:
            assert f"{framework['short']} {row['provision']}" in text
            assert row["limit"] in text
            assert t(lang, "methods.state." + row["state"]) in text
