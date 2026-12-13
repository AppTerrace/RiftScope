"""A report names its methods with their versions, and says which of their
phases the engagement's own records show (matrix rows D2 and M-PTES).

The two methods are data files (PTES, NIST SP 800-115 section 5.2.1), and
which record counts toward which phase is a table of this product's own.
What is held here:

- the files hold the phases their publishers state, and the table covers
  every phase and names only records the product keeps;
- a phase is stated as carried out only on a record, never as more than "in
  part" where the product goes part of the way, and post-exploitation is
  stated as not done whatever is on record;
- a newer version of a method that is added as a file is named in no report
  until a table is written for it, and then with no change to code;
- both report formats print the statement in both languages, the coverage
  section names the guide by version, and the report's list of standards
  names each method with its file and digest.
"""

from __future__ import annotations

import io
import json
from datetime import UTC, date, datetime

import pytest
from docx import Document as read_docx

from app import methodology, methods, provisions
from app import standards_registry as registry
from app.models import Project, User
from app.rbac import Role
from app.reporting import dataset as ds
from app.reporting import html as html_r
from app.reporting.dataset import build_dataset
from app.reporting.i18n import coverage_text, t
from tests.test_methodology import _ok, _scan
from tests.test_reports import _gen

PTES = [
    "Pre-engagement Interactions",
    "Intelligence Gathering",
    "Threat Modeling",
    "Vulnerability Analysis",
    "Exploitation",
    "Post Exploitation",
    "Reporting",
]
EVERYTHING = dict.fromkeys(methods.RECORDS, 3)


def _by(statement: list[dict]) -> dict[str, dict[str, dict]]:
    return {m["id"]: {p["key"]: p for p in m["phases"]} for m in statement}


# ── the files ────────────────────────────────────────────────────────────────


def test_the_methods_hold_the_phases_their_publishers_state() -> None:
    ptes = registry.get("ptes", "1.0")
    assert ptes.kind == registry.PHASES
    assert [p["name"] for p in ptes.document["phases"]] == PTES
    # The page the names were read from says how many there are.
    assert "consists of seven (7) main sections" in ptes.document["says"]
    assert "unofficial fork" in ptes.document["note"]
    nist = registry.get("nist_sp_800_115", "2008")
    assert [p["name"] for p in nist.document["phases"]] == [
        "Planning",
        "Discovery",
        "Attack",
        "Reporting",
    ]
    assert all(p["section"] == "5.2.1" and p["says"] for p in nist.document["phases"])
    assert [m.id for m in methods.installed()] == ["ptes", "nist_sp_800_115"]
    for read in (ptes, nist):
        assert all(p.get("name_id") for p in read.document["phases"])
        assert len(read.document["source_sha256"]) == 64


def test_the_table_covers_every_phase_and_names_only_records_the_product_keeps() -> None:
    table = methods._table()
    assert table["written_for"] == {"ptes": "1.0", "nist_sp_800_115": "2008"}
    assert set(table["records"]) <= set(methods.RECORDS)
    assert all(words.get("en") and words.get("id") for words in table["records"].values())
    used: set[str] = set()
    for method in methods.installed():
        entries = table["methods"][method.id]
        assert list(entries) == [p["key"] for p in method.document["phases"]]
        for entry in entries.values():
            assert entry["limit"]["en"] and entry["limit"]["id"]
            used |= set(entry["records"])
    # The table has words for exactly the records it names, and between
    # this table and the one of provisions no record is kept for nothing.
    assert used == set(table["records"])
    of_provisions = {
        record
        for entries in provisions._table()["provisions"].values()
        for entry in entries.values()
        for record in entry["records"]
    }
    assert used | of_provisions == set(methods.RECORDS)
    # The sentences of the guide the table rests on, as the guide has them.
    assert len(table["methods"]["nist_sp_800_115"]["attack"]["rests_on"]) == 2
    # What a method's own file says is its publisher's; the table is ours.
    assert methods.crosswalk().kind == registry.CROSSWALK
    assert "riftscope" not in methods.crosswalk().title.lower()


# ── what is stated of a phase ────────────────────────────────────────────────


def test_a_phase_is_stated_on_its_record_and_never_beyond_the_products_reach() -> None:
    assert methods.state(methods.WHOLE, True) == methods.ON_RECORD
    assert methods.state(methods.PART, True) == methods.IN_PART
    assert methods.state(methods.WHOLE, False) == methods.NO_RECORD
    assert methods.state(methods.PART, False) == methods.NO_RECORD
    assert methods.state(methods.NONE, True) == methods.NOT_DONE
    assert methods.state(methods.NONE, False) == methods.NOT_DONE

    nothing = _by(methods.statement({}))
    for method, phases in nothing.items():
        for key, phase in phases.items():
            wanted = methods.NOT_DONE if phase["reach"] == methods.NONE else methods.NO_RECORD
            assert phase["state"] == wanted, (method, key)
            assert phase["records"] == []

    full = _by(methods.statement(EVERYTHING))
    ptes = full["ptes"]
    assert ptes["post_exploitation"]["state"] == methods.NOT_DONE
    assert ptes["post_exploitation"]["records"] == []
    for key in ("pre_engagement", "intelligence_gathering", "threat_modeling", "exploitation"):
        assert ptes[key]["state"] == methods.IN_PART, key
    assert ptes["vulnerability_analysis"]["state"] == methods.ON_RECORD
    assert ptes["reporting"]["state"] == methods.ON_RECORD
    nist = full["nist_sp_800_115"]
    assert [nist[k]["state"] for k in ("planning", "discovery", "attack", "reporting")] == [
        methods.IN_PART,
        methods.ON_RECORD,
        methods.IN_PART,
        methods.ON_RECORD,
    ]
    assert nist["attack"]["section"] == "5.2.1"


def test_each_record_moves_only_the_phases_that_name_it() -> None:
    table = methods._table()["methods"]
    for record in methods.RECORDS:
        stated = _by(methods.statement({record: 7}))
        for method, phases in stated.items():
            for key, phase in phases.items():
                named = record in table[method][key]["records"]
                assert (phase["state"] in (methods.ON_RECORD, methods.IN_PART)) == named, (
                    record,
                    method,
                    key,
                )
                if named:
                    assert [r["key"] for r in phase["records"]] == [record]
                    assert r"{n}" not in phase["records"][0]["text"]
    # Only a design document makes threat modelling stand, and only in part.
    only = _by(methods.statement({"design_rules": 4}))["ptes"]["threat_modeling"]
    assert only["state"] == methods.IN_PART
    assert only["records"][0]["text"] == "rules read from a design document: 4"
    said = _by(methods.statement({"design_rules": 4}, "id"))["ptes"]["threat_modeling"]
    assert (
        said["name"] == "Pemodelan ancaman" and "dokumen rancangan: 4" in said["records"][0]["text"]
    )


# ── a table that cannot be read ──────────────────────────────────────────────


def _second(change) -> dict:
    document = json.loads(methods.crosswalk().path.read_text(encoding="utf-8"))
    document["version"] = "2"
    change(document)
    return document


@pytest.mark.parametrize(
    ("change", "says"),
    [
        (lambda d: d["methods"]["ptes"].pop("post_exploitation"), "has the phases"),
        (lambda d: d["methods"]["ptes"]["reporting"].update(reach="most"), "reach"),
        (
            lambda d: d["methods"]["ptes"]["exploitation"].update(records=["shells_kept"]),
            "unknown records",
        ),
        (
            lambda d: d["methods"]["ptes"]["post_exploitation"].update(records=["report"]),
            "names no record",
        ),
        (lambda d: d["records"].pop("report"), "no words for the records"),
    ],
)
def test_a_table_that_does_not_fit_the_methods_is_refused(tmp_path, change, says) -> None:
    (tmp_path / "riftscope_method_phases_2.json").write_text(
        json.dumps(_second(change)), encoding="utf-8"
    )
    with registry.also_read(tmp_path), pytest.raises(methods.MethodsError, match=says):
        methods.statement(EVERYTHING)
    # And once the directory is no longer read, the shipped table is.
    assert _by(methods.statement(EVERYTHING))["ptes"]["reporting"]["state"] == methods.ON_RECORD


def test_a_newer_method_is_named_once_a_table_is_written_for_it(tmp_path) -> None:
    newer = json.loads(registry.get("ptes", "1.0").path.read_text(encoding="utf-8"))
    newer["version"] = "2.0"
    newer["standard"] = "Penetration Testing Execution Standard v2.0 (made up for a test)"
    newer["phases"].append({"key": "retest", "name": "Retest", "name_id": "Uji ulang"})
    (tmp_path / "ptes_2.0.json").write_text(json.dumps(newer), encoding="utf-8")
    with registry.also_read(tmp_path):
        # Installed, and no report names it: the table was written for 1.0.
        assert registry.find("ptes", "2.0") is not None
        assert [(m.id, m.version) for m in methods.installed()][0] == ("ptes", "1.0")

        def for_two(document: dict) -> None:
            document["written_for"]["ptes"] = "2.0"
            document["methods"]["ptes"]["retest"] = {
                "reach": "whole",
                "records": ["report"],
                "limit": {"en": "Made up for a test.", "id": "Dibuat untuk pengujian."},
            }

        (tmp_path / "riftscope_method_phases_2.json").write_text(
            json.dumps(_second(for_two)), encoding="utf-8"
        )
        registry.reset()
        stated = methods.statement({"report": 1})
        assert (stated[0]["id"], stated[0]["version"]) == ("ptes", "2.0")
        assert stated[0]["phases"][-1]["name"] == "Retest"
        assert stated[0]["phases"][-1]["state"] == methods.ON_RECORD
        named = {(e["standard"], e["version"]) for e in methods.manifest_entries()}
        assert ("ptes", "2.0") in named and ("riftscope_method_phases", "2") in named
    assert [(m.id, m.version) for m in methods.installed()][0] == ("ptes", "1.0")


# ── what an engagement has on record ─────────────────────────────────────────


def test_the_records_are_read_from_the_engagement(db, make_user, make_target) -> None:
    make_user(Role.LEAD)
    target = make_target(ready=True)
    db.expire_all()
    project = db.get(Project, target.project_id)
    data = build_dataset(db, project, "en", db.query(User).first())
    stated = _by(data["methods"])
    # Control of the target was shown and nothing was run.
    pre = stated["ptes"]["pre_engagement"]
    assert pre["state"] == methods.IN_PART
    assert "targets whose ownership was verified: 1" in [r["text"] for r in pre["records"]]
    for key in (
        "intelligence_gathering",
        "threat_modeling",
        "vulnerability_analysis",
        "exploitation",
    ):
        assert stated["ptes"][key]["state"] == methods.NO_RECORD, key
    assert stated["ptes"]["post_exploitation"]["state"] == methods.NOT_DONE
    assert stated["ptes"]["reporting"]["state"] == methods.ON_RECORD
    assert stated["nist_sp_800_115"]["discovery"]["state"] == methods.NO_RECORD

    # A scan that read, probed and (with the authorization) changed state.
    project.roe_signed_on = project.roe_signed_on or date(2026, 12, 1)
    _scan(
        db,
        target,
        {"input_reflection": _ok(), "crawl": {"complete": True, "pages": ["/"]}},
        destructive=True,
        started_at=datetime.now(UTC),
        timeline=[
            {
                "stage": "checks",
                "sent": {"reads": 40, "signs_in": 2, "probes": 12, "destructive": 3},
            }
        ],
    )
    db.expire_all()
    project = db.get(Project, target.project_id)
    data = build_dataset(db, project, "en", db.query(User).first())
    records = ds._method_records(db, project, [target], data)
    assert records["roe_signed"] == 1 and records["targets_verified"] == 1
    assert records["requests_reads"] == 40 and records["requests_probes"] == 12
    assert records["requests_attack"] == 3 and records["attack_scans"] == 1
    assert records["scans_completed"] == 1 and records["cases_tested"] > 0
    assert set(records) == set(methods.RECORDS)
    stated = _by(data["methods"])
    assert stated["ptes"]["intelligence_gathering"]["state"] == methods.IN_PART
    assert stated["ptes"]["vulnerability_analysis"]["state"] == methods.ON_RECORD
    assert stated["ptes"]["exploitation"]["state"] == methods.IN_PART
    assert stated["ptes"]["threat_modeling"]["state"] == methods.NO_RECORD
    assert stated["ptes"]["post_exploitation"]["state"] == methods.NOT_DONE
    assert stated["nist_sp_800_115"]["attack"]["state"] == methods.IN_PART


# ── both formats, both languages ─────────────────────────────────────────────


@pytest.mark.parametrize("lang", ["en", "id"])
def test_both_formats_state_the_methods_and_their_versions(
    client, make_user, login, make_target, db, lang
) -> None:
    c = login(make_user(Role.LEAD))
    target = make_target(ready=True)
    _scan(db, target, {"input_reflection": _ok(), "crawl": {"complete": True, "pages": ["/"]}})
    db.expire_all()
    project = db.get(Project, target.project_id)
    data = build_dataset(db, project, lang, db.query(User).first())
    page = html_r.render_html(data, "technical", lang)
    assert html_r._e(t(lang, "sec.methods")) in page
    assert html_r._e(t(lang, "methods.text"))[:60] in page
    # The coverage section names the guide and the list by version.
    assert methodology.frameworks()[methodology.WSTG].endswith("v4.2")
    assert "Web Security Testing Guide v4.2" in coverage_text(lang)
    assert "API Security Top 10 2023" in coverage_text(lang)
    assert html_r._e(coverage_text(lang)) in page
    for method in data["methods"]:
        assert html_r._e(method["title"]) in page
        for phase in method["phases"]:
            assert html_r._e(phase["name"]) in page
            assert html_r._e(t(lang, "methods.state." + phase["state"])) in page
            assert html_r._e(phase["limit"]) in page
    assert "Penetration Testing Execution Standard" in page and "800-115" in page
    # The executive report is not where the statement goes.
    assert t(lang, "methods.text")[:40] not in html_r.render_html(data, "executive", lang)

    named = {(e["standard"], e["version"]): e for e in data["standards"]}
    for key in (("ptes", "1.0"), ("nist_sp_800_115", "2008"), ("riftscope_method_phases", "1")):
        assert len(named[key]["sha256"]) == 64 and named[key]["file"].startswith("app/standards/")
        assert "riftscope" not in named[key]["title"].lower()
    assert (
        named[("nist_sp_800_115", "2008")]["source"]
        == "https://csrc.nist.gov/pubs/sp/800/115/final"
    )

    r = _gen(c, project.id, "technical", "docx", lang=lang)
    assert r.status_code == 201, r.text
    docx = read_docx(io.BytesIO(c.get(f"/api/reports/{r.json()['id']}/download").content))
    text = "\n".join(p.text for p in docx.paragraphs) + "\n".join(
        cell.text for table in docx.tables for row in table.rows for cell in row.cells
    )
    assert t(lang, "sec.methods") in text and t(lang, "methods.text")[:60] in text
    assert coverage_text(lang) in text
    for method in data["methods"]:
        assert method["title"] in text
        for phase in method["phases"]:
            assert phase["name"] in text and phase["limit"] in text
            assert t(lang, "methods.state." + phase["state"]) in text
