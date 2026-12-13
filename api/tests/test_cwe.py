"""The CWE list the installation carries, and what is done with it (app/cwe.py).

What is held here:

- the list is a data file that says which version it is, where it was read
  and under whose terms;
- a weakness a person types is read against it, and refused with the list's
  own reason where the list does not hold or allow it;
- a weakness an engine or another tool filed is kept, and what the list says
  of it is shown beside it and counted in a report;
- every weakness this product's own checks, lists and classes name is in the
  list, and the one deprecated identifier the checks still file is on record
  with why;
- a newer list is a newer file: it is read with no change to code.
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import func, select

from app import cwe as cwe_list
from app import mappings
from app import standards_registry as registry
from app.agent_tools import ToolError
from app.enums import Confidence
from app.models import Finding, FindingDraft, Project
from app.rbac import Role
from app.reporting import firm_text
from app.reporting.dataset import build_dataset
from tests import agent_seed
from tests.test_ai import _finding
from tests.test_finding_drafts import draft
from tests.test_finding_work import _manual

APP = Path(__file__).resolve().parents[1] / "app"

# ── the list itself ──────────────────────────────────────────────────────────


def test_the_list_says_which_version_it_is_and_whose_it_is() -> None:
    read = cwe_list.installed()
    document = read.document
    assert (read.id, read.kind) == ("cwe", registry.CATALOGUE)
    assert read.version == document["version"] and cwe_list.title().endswith(read.version)
    assert read.source.startswith("https://cwe.mitre.org/")
    assert re.fullmatch(r"[0-9a-f]{64}", document["source_sha256"])
    # MITRE's terms ask that its copyright and the licence go with any copy.
    assert "The MITRE Corporation" in document["copyright"]
    assert document["license"].startswith("CWE™ is free to use")
    for section in ("weaknesses", "groupings", "views"):
        assert len(document[section]) == document["counts"][section] > 0
    usages = {w["usage"] for w in document["weaknesses"].values()}
    assert usages == {"Allowed", "Allowed-with-Review", "Discouraged", "Prohibited"}
    # A reason goes with every usage that is not plain "Allowed".
    for number, w in document["weaknesses"].items():
        assert bool(w.get("rationale")) == (w["usage"] != "Allowed"), number


@pytest.mark.parametrize(
    ("written", "state"),
    [
        ("", cwe_list.NONE),
        ("CWE-0", cwe_list.NONE),
        ("CWE-79", cwe_list.ALLOWED),
        ("cwe 89", cwe_list.ALLOWED),
        ("1462", cwe_list.REVIEW),
        ("CWE-200", cwe_list.DISCOURAGED),
        ("CWE-1125", cwe_list.PROHIBITED),
        ("CWE-613", cwe_list.DEPRECATED),
        ("CWE-16", cwe_list.GROUPING),
        ("CWE-1000", cwe_list.VIEW),
        ("CWE-999999", cwe_list.UNKNOWN),
        ("cross-site scripting", cwe_list.MALFORMED),
    ],
)
def test_what_the_list_says_of_an_identifier(written, state) -> None:
    assert cwe_list.state(written) == state
    assert bool(cwe_list.why_not(written)) == (state in cwe_list.NOT_FOR_CLASSIFYING)


def test_a_typed_weakness_is_written_one_way_and_read_against_the_list() -> None:
    for written in ("79", "cwe-79", "CWE 79", " CWE-79 "):
        assert cwe_list.typed(written) == "CWE-79"
    assert cwe_list.typed("") == "" and cwe_list.typed("CWE-0") == "CWE-0"
    # Discouraged is the list's advice, not its refusal.
    assert cwe_list.typed("CWE-200") == "CWE-200"
    refused = {
        "injection": "written like CWE-79",
        "CWE-999999": "is not in CWE List Version",
        "CWE-16": "is a grouping, not a weakness",
        "CWE-1000": "is a view of the list",
        "CWE-613": "Consider CWE-1462 and its descendants",
        "CWE-1125": "prohibits classifying a vulnerability",
    }
    for written, reason in refused.items():
        with pytest.raises(ValueError, match=re.escape(reason)):
            cwe_list.typed(written)
    # What a finding already carries is not refused when it is sent again.
    assert cwe_list.typed("CWE-16", was="CWE-16") == "CWE-16"
    with pytest.raises(ValueError, match="grouping"):
        cwe_list.typed("CWE-16", was="CWE-79")


# ── what this product names is in the list ───────────────────────────────────


def _tracked(*suffixes: str) -> list[Path]:
    listed = subprocess.run(  # noqa: S603
        ["git", "ls-files", "app"],  # noqa: S607
        cwd=APP.parent,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    return [APP.parent / name for name in listed if name.endswith(suffixes)]


_FILED = re.compile(r"""\bcwe\s*=\s*["']CWE-(\d+)["']""")


def _filed_by_checks() -> dict[str, set[str]]:
    """Every identifier a check, rule or importer of this product files a
    finding under, with the files that do."""
    out: dict[str, set[str]] = {}
    for path in _tracked(".py"):
        for number in _FILED.findall(path.read_text(encoding="utf-8")):
            out.setdefault(f"CWE-{int(number)}", set()).add(str(path.relative_to(APP.parent)))
    return out


def test_the_checks_file_only_what_the_list_allows_but_for_what_is_on_record() -> None:
    filed = _filed_by_checks()
    assert len(filed) > 40
    on_record = cwe_list.still_filed()
    not_allowed = {
        written: cwe_list.state(written)
        for written in filed
        if cwe_list.state(written) in cwe_list.NOT_FOR_CLASSIFYING
    }
    assert set(not_allowed) == set(on_record), not_allowed
    for written, record in on_record.items():
        # On record with what the list says, by which files, and what to
        # consider: each of those is itself in the list and allowed.
        assert record["state"] == not_allowed[written]
        assert set(record["filed_by"]) == filed[written], written
        assert record["list_says"] in cwe_list.why_not(written)
        assert record["why"].strip()
        for other in record["consider"]:
            assert cwe_list.state(other) in (cwe_list.ALLOWED, cwe_list.REVIEW), other


def _named_in(document: Any) -> set[int]:
    out: set[int] = set()
    if isinstance(document, dict):
        for key, value in document.items():
            if key in ("cwes", "mobile_cwes") and isinstance(value, list):
                out |= {n for n in map(cwe_list.number, value) if n is not None}
            else:
                out |= _named_in(value)
    elif isinstance(document, list):
        for value in document:
            out |= _named_in(value)
    return out


def test_every_weakness_the_lists_and_classes_name_is_in_the_list() -> None:
    document = cwe_list.installed().document
    held = {*document["weaknesses"], *document["groupings"], *document["views"]}
    seen = 0
    for standard in registry.everything():
        if standard.id == "cwe":
            continue
        named = _named_in(standard.document)
        seen += len(named)
        assert {n for n in named if str(n) not in held} == set(), standard.file
    # The Top 10 lists and our classes between them name hundreds.
    assert seen > 500


def test_the_names_a_report_prints_are_of_identifiers_the_list_holds() -> None:
    names = registry.get(cwe_list.CHOICES, "1").document["names"]
    assert names[cwe_list.none_id()] and len(names) > 30
    for written in names:
        assert cwe_list.state(written) not in (cwe_list.UNKNOWN, cwe_list.MALFORMED), written
    assert cwe_list.short_name("CWE-79") == "Cross-site scripting"
    # One we wrote no name for is named as the list names it.
    assert "CWE-1463" not in names
    assert cwe_list.short_name("CWE-1463") == cwe_list.name("CWE-1463") != ""
    assert cwe_list.short_name("CWE-999999") == ""


# ── a person's typing is checked ─────────────────────────────────────────────


def test_a_finding_written_by_hand_carries_only_a_weakness_the_list_allows(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    url = f"/api/targets/{target.id}/findings"
    body = {"title": "Orders of another customer can be read", "severity": "high"}
    for written, reason in (
        ("CWE-999999", "is not in CWE List Version"),
        ("CWE-16", "grouping"),
        ("CWE-613", "deprecated"),
        ("idor", "written like CWE-79"),
    ):
        r = client.post(url, json=body | {"cwe": written})
        assert r.status_code == 422 and reason in r.json()["detail"], (written, r.text)
    assert db.scalar(select(func.count()).select_from(Finding)) == 0

    made = _manual(client, target, cwe="cwe 639")
    assert made["cwe"] == "CWE-639"
    listed = made["cwe_listed"]
    assert listed["state"] == cwe_list.ALLOWED and listed["list_version"] == cwe_list.version()
    assert listed["name"] == cwe_list.name("CWE-639") and listed["why_not"] == ""
    assert _manual(client, target)["cwe_listed"]["state"] == cwe_list.NONE

    edit = f"/api/findings/{made['id']}/text"
    r = client.patch(edit, json={"cwe": "CWE-613"})
    assert r.status_code == 422 and "Consider CWE-1462" in r.json()["detail"]
    r = client.patch(edit, json={"cwe": "1465"})
    assert r.status_code == 200 and r.json()["cwe"] == "CWE-1465"
    assert client.patch(edit, json={"cwe": ""}).json()["cwe"] == ""


def test_what_another_tool_filed_is_kept_and_shown_for_what_it_is(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    # As an import files it: a person's finding, under a grouping.
    imported = _finding(db, target, cwe="CWE-16", confidence=Confidence.HIGH)
    imported.is_manual = True
    db.commit()
    shown = client.get(f"/api/findings/{imported.id}").json()
    assert shown["cwe"] == "CWE-16"
    assert shown["cwe_listed"]["state"] == cwe_list.GROUPING
    assert "grouping, not a weakness" in shown["cwe_listed"]["why_not"]
    # Its other fields can be changed, and the form may send the weakness back.
    edit = f"/api/findings/{imported.id}/text"
    r = client.patch(edit, json={"title": "Directory listing is on", "cwe": "CWE-16"})
    assert r.status_code == 200 and r.json()["cwe"] == "CWE-16"
    # Changed, it is read against the list like any other.
    assert client.patch(edit, json={"cwe": "CWE-264"}).status_code == 422
    assert client.patch(edit, json={"cwe": "CWE-548"}).json()["cwe"] == "CWE-548"


def test_an_agents_draft_is_refused_when_it_is_written(db, make_user, make_target) -> None:
    w = agent_seed.world(db, make_user, make_target)
    tester = make_user(Role.TESTER, email="t2@example.test")
    for written in ("CWE-999999", "CWE-16", "CWE-613"):
        with pytest.raises(ToolError) as caught:
            draft(db, tester, w.target, cwe=written)
        assert caught.value.code == "invalid_arguments" and "cwe:" in caught.value.message
    assert db.scalar(select(func.count()).select_from(FindingDraft)) == 0
    assert draft(db, tester, w.target, cwe="639")["status"] == "pending"
    kept = db.scalars(select(FindingDraft)).one()
    assert kept.payload["cwe"] == "CWE-639"


def test_a_rule_is_given_only_a_weakness_the_list_allows(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    rules = client.get("/api/system/scan-header-rules").json()["rules"]
    rule = next(r for r in rules if r["cwe"])
    fields = ("title", "severity", "cwe", "owasp", "cvss", "description", "requires_https")
    body = {k: rule[k] for k in fields} | {"enabled": rule["enabled"]}
    url = f"/api/system/scan-header-rules/{rule['header']}"
    for written, reason in (("CWE-999999", "is not in CWE List"), ("CWE-16", "grouping")):
        r = client.put(url, json=body | {"cwe": written})
        assert r.status_code == 422 and reason in r.json()["detail"], r.text
    assert client.put(url, json=body | {"cwe": "CWE-1021"}).status_code == 200

    apk = "/api/system/apk-rules/debuggable"
    for written, reason in (("CWE-999999", "is not in CWE List"), ("CWE-613", "deprecated")):
        r = client.put(apk, json={"cwe": written})
        assert r.status_code == 422 and reason in r.json()["detail"], r.text
    r = client.put(apk, json={"cwe": "cwe-215"})
    assert r.status_code == 200 and r.json()["cwe"] == "CWE-215"


# ── a report names the list and counts what it does not allow ────────────────


def test_a_report_names_the_list_its_version_and_what_it_does_not_allow(
    db, make_user, make_target
) -> None:
    target = make_target(ready=True)
    lead = make_user(Role.LEAD)
    for written in ("CWE-89", "CWE-613", "CWE-16", "CWE-999999", "CWE-0"):
        _finding(db, target, cwe=written, confidence=Confidence.HIGH, endpoint=f"/{written}")
    db.expire_all()
    data = build_dataset(db, db.get(Project, target.project_id), "en", lead)
    by_cwe = {f["cwe"]: f for f in data["findings"]}
    assert by_cwe["CWE-613"]["cwe_state"] == cwe_list.DEPRECATED
    assert by_cwe["CWE-89"]["cwe_name"] == "SQL injection"
    assert by_cwe["CWE-613"]["cwe_name"] == cwe_list.name("CWE-613")
    read = cwe_list.installed()
    entry = next(e for e in data["standards"] if e["standard"] == mappings.CWE)
    assert entry["version"] == read.version and entry["title"] == read.title
    assert (entry["file"], entry["sha256"]) == (read.file, read.sha256)
    assert entry["retrieved"] == read.retrieved
    # CWE-0 is no weakness class and is not counted as one.
    assert (entry["findings"], entry["not_in_list"], entry["not_for_classifying"]) == (4, 1, 2)
    for lang in ("en", "id"):
        row = next(r for r in firm_text.standards_rows(data, lang) if r["title"] == read.title)
        assert row["version"] == read.version and read.sha256 in row["digest"]
        assert row["findings"] == "4"
    english = next(r for r in firm_text.standards_rows(data, "en") if r["title"] == read.title)
    assert "1 of them carry an identifier this version does not hold." in english["about"]
    assert "2 carry an identifier the list does not allow" in english["about"]


# ── a newer list is a newer file ─────────────────────────────────────────────


def test_a_newer_list_is_read_with_no_change_to_code(tmp_path) -> None:
    now = cwe_list.installed()
    assert cwe_list.typed("CWE-79") == "CWE-79"
    newer = {
        "id": "cwe",
        "version": "99.0",
        "kind": "catalogue",
        "standard": "CWE List Version 99.0 (made up for a test)",
        "source": "https://example.test/cwe/99.0",
        "retrieved": "2029-01-01",
        "weaknesses": {
            "79": {
                "name": "DEPRECATED: Cross-site Scripting",
                "abstraction": "Base",
                "status": "Deprecated",
                "usage": "Prohibited",
                "rationale": "This CWE has been deprecated.",
                "description": "Deprecated in this made-up list. Consider CWE-7979.",
            },
            "7979": {
                "name": "A Weakness Of 2029",
                "abstraction": "Base",
                "status": "Draft",
                "usage": "Allowed",
            },
        },
        "groupings": {},
        "views": {},
    }
    (tmp_path / "cwe_99.0.json").write_text(json.dumps(newer), encoding="utf-8")
    with registry.also_read(tmp_path):
        assert cwe_list.version() == "99.0"
        assert cwe_list.typed("7979") == "CWE-7979"
        with pytest.raises(ValueError, match="Consider CWE-7979"):
            cwe_list.typed("CWE-79")
        assert cwe_list.state("CWE-89") == cwe_list.UNKNOWN
        assert cwe_list.shown("CWE-79")["list_version"] == "99.0"
    assert cwe_list.installed().key == now.key
    assert cwe_list.typed("CWE-79") == "CWE-79"
