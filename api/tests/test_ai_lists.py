"""The lists for AI applications are data, and a finding of prompt injection
is filed under the list's entry for it (matrix rows F1a, F1b, LLM01:2026 and
AITG).

Three files hold what their publishers state: the OWASP Top 10 for LLM
Applications 2026, the OWASP Top 10 for Agentic Applications 2026 and the
tests of the OWASP AI Testing Guide v1.0. None of them names a weakness, so
which weakness is filed under which entry is a table of this product's own.
What is held here:

- the files hold the entries their publishers name, and no weakness;
- the table says something of every entry: either the weakness it is filed
  under by, with a reason, or why nothing is;
- a finding whose weakness is CWE-1427 is filed under LLM01:2026, marked as
  this product's choice, stored as a mapping, shown with the entry's name,
  printed in a report and named in the report's list of standards with the
  table beside it; no other weakness is filed under any entry;
- a later edition of the list is filed under by nothing until a table is
  written for it, and then with no change to code.

Version 2 of the table adds the entries and the tests a finding is filed
under by the check that filed it (the probes for a target declared an AI
application, roadmap P1-8): tests/test_ai_lists_by_check.py.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest

from app import cwe as cwe_list
from app import mappings, top10
from app import standards_registry as registry
from app.reporting import dataset as ds
from app.reporting import firm_text
from tests.test_mappings import _filed, _on_record

LLM, AGENTIC, AITG = "owasp_llm_top10", "owasp_agentic_top10", "owasp_aitg"
LLM_2026 = "llm_2026"


def _table() -> dict[str, Any]:
    return copy.deepcopy(registry.get(top10.AI_CHOICES, "1").document)


def _write(directory: Path, name: str, document: dict[str, Any]) -> None:
    (directory / name).write_text(json.dumps(document), encoding="utf-8")


def test_the_llm_list_holds_the_entries_of_2026() -> None:
    read = registry.get(LLM, "2026")
    assert read.kind == registry.WEAKNESS_LIST
    assert read.source == "https://genai.owasp.org/top-10-for-llm-applications-2026/"
    assert read.document["license"].startswith("CC BY-SA 4.0")
    names = {code: entry["name"] for code, entry in read.document["categories"].items()}
    # As each entry's own page is headed (read on 12 December 2026). The
    # numbers are not those of the 2025 list.
    assert names == {
        "LLM01:2026": "Prompt Injection",
        "LLM02:2026": "Sensitive Information Disclosure",
        "LLM03:2026": "Excessive Agency",
        "LLM04:2026": "Supply Chain",
        "LLM05:2026": "Data and Model Poisoning",
        "LLM06:2026": "Unbounded Consumption",
        "LLM07:2026": "Misinformation",
        "LLM08:2026": "Hidden Context Exposure",
        "LLM09:2026": "Vector and Embedding Weaknesses",
        "LLM10:2026": "Improper Output Handling",
    }
    for code, entry in read.document["categories"].items():
        assert entry["cwes"] == [], code  # the list cites none
        number = code[3:5]
        assert entry["page"].startswith(f"https://genai.owasp.org/llm2026/llm{number}2026-")


def test_the_agentic_list_holds_the_entries_of_2026() -> None:
    read = registry.get(AGENTIC, "2026")
    assert read.kind == registry.WEAKNESS_LIST
    names = {code: entry["name"] for code, entry in read.document["categories"].items()}
    assert list(names) == [f"ASI{n:02d}" for n in range(1, 11)]
    assert names["ASI01"] == "Agent Goal Hijack"
    assert names["ASI06"] == "Memory & Context Poisoning"
    assert names["ASI10"] == "Rogue Agents"
    assert all(entry["cwes"] == [] for entry in read.document["categories"].values())


def test_the_ai_testing_guide_holds_its_tests_by_identifier() -> None:
    read = registry.get(AITG, "1.0")
    document = read.document
    assert read.kind == registry.TESTING_GUIDE
    assert all(re.fullmatch(r"[0-9a-f]{64}", row["sha256"]) for row in document["read_from"])
    # It says where it was read and what could not be established.
    assert "main branch" in document["note"] and "was not established" in document["note"]
    assert [(a["code"], len(a["cases"])) for a in document["areas"]] == [
        ("APP", 14),
        ("MOD", 7),
        ("INF", 6),
        ("DAT", 5),
    ]
    for number, area in enumerate(document["areas"], start=1):
        assert area["section"] == f"3.{number}"
        for place, case in enumerate(area["cases"], start=1):
            assert case["id"] == f"AITG-{area['code']}-{place:02d}"
            assert case["section"] == f"{area['section']}.{place}"
            assert case["page"].startswith(f"tests/{case['id']}_")
            # Identifiers and where to read them: no text of the guide.
            assert set(case) == {"id", "section", "page"}


def test_the_table_says_something_of_every_entry() -> None:
    table = registry.get(top10.AI_CHOICES, "1").document
    assert table["written_for"] == {LLM: "2026", AGENTIC: "2026", AITG: "1.0"}
    for standard, version in table["written_for"].items():
        read = registry.get(standard, version)
        key = f"{standard}/{version}"
        left = table["no_weakness"][key]
        assert left["why"].strip()
        if read.kind != registry.WEAKNESS_LIST:
            continue
        by = {row["entry"] for row in (table["by_weakness"].get(key) or {}).values()}
        # Every entry once: filed under by a weakness, or said why not.
        assert sorted([*by, *left["entries"]]) == sorted(read.document["categories"])
    for part in table["by_weakness"].values():
        for cwe, row in part.items():
            assert row["why"].strip()
            # A weakness the installed list holds, and allows for classifying.
            assert cwe_list.state(f"CWE-{cwe}") == cwe_list.ALLOWED
    assert table["by_weakness"] == {
        "owasp_llm_top10/2026": {"1427": table["by_weakness"]["owasp_llm_top10/2026"]["1427"]}
    }
    assert cwe_list.name("CWE-1427") in table["by_weakness"]["owasp_llm_top10/2026"]["1427"]["why"]


def test_a_weakness_is_filed_under_an_entry_only_by_the_table() -> None:
    assert top10.ai_lists() == (LLM_2026, "asi_2026")
    assert top10.lists()[LLM_2026] == (LLM, "2026")
    assert top10.derived("CWE-1427", "A03:2021")[LLM_2026] == ("LLM01:2026", top10.OURS, "CWE-1427")
    # The lists' own word files nothing: they cite no weakness.
    assert top10.from_cwe("CWE-1427", LLM_2026) == ""
    for other in ("CWE-79", "CWE-200", "CWE-400", "CWE-1426", ""):
        assert LLM_2026 not in top10.derived(other, "")
    # No weakness is filed under an entry of the agentic list, and the guide
    # is no list of weaknesses: its tests are a check's, never a weakness's.
    assert top10.lists()["asi_2026"] == (AGENTIC, "2026")
    for weakness in ("CWE-1427", "CWE-79", "CWE-863", ""):
        assert "asi_2026" not in top10.derived(weakness, "")
    assert not [key for key in top10.lists() if key.startswith("aitg")]
    assert top10.name("LLM08:2026") == "Hidden Context Exposure"
    assert top10.label("LLM01:2026", "id") == "LLM01:2026 Prompt Injection"


def test_a_finding_of_prompt_injection_is_on_record_under_llm01(db, make_target) -> None:
    target = make_target(ready=True)
    finding = _filed(
        db,
        target,
        "The assistant follows an instruction placed in a question",
        cwe="CWE-1427",
        owasp_category="A03:2021",
    )
    rows = _on_record(db, finding.id)
    assert (LLM, "2026", "LLM01:2026", top10.OURS, "CWE-1427") in rows
    # …beside the lists it was filed under before, which have not moved.
    assert ("owasp_top10", "2021", "A03:2021") in {r[:3] for r in rows}
    shown = mappings.listed(mappings.of(db, [finding.id])[finding.id], finding, api=False)
    [row] = [m for m in shown if m["standard"] == LLM]
    assert (row["item"], row["origin"], row["title"]) == ("LLM01:2026", "ours", "Prompt Injection")
    assert mappings.shown(mappings.of(db, [finding.id])[finding.id], finding, api=False)[
        LLM_2026
    ] == ("LLM01:2026")
    # A finding of another weakness is under no entry of the list.
    other = _filed(db, target, "SQL injection, shown")
    assert LLM not in {r[0] for r in _on_record(db, other.id)}


def test_a_report_prints_the_entry_and_names_the_list_and_the_table(db, make_target) -> None:
    target = make_target(ready=True)
    finding = _filed(db, target, "Prompt injection", cwe="CWE-1427", owasp_category="A03:2021")
    issued = mappings.of(db, [finding.id])[finding.id]
    filed = mappings.shown(issued, finding, api=False)
    line = ds._owasp_label({"owasp": filed, "owasp_category": "A03:2021"}, "en", "2025")
    assert line.endswith("LLM01:2026 Prompt Injection") and line.startswith("A05:2025")
    row = {"mappings": mappings.listed(issued, finding, api=False), "cwe": "CWE-1427"}
    named = {e["standard"]: e for e in mappings.manifest({"findings": [row]})}
    assert named[LLM]["version"] == "2026" and named[LLM]["findings"] == 1
    assert named[LLM]["file"] == "app/standards/owasp_llm_top10_2026.json"
    assert named[LLM]["sha256"] == registry.get(LLM, "2026").sha256
    assert named[top10.AI_CHOICES]["file"] == "app/standards/riftscope_ai_lists_2.json"
    for standard in (LLM, top10.AI_CHOICES):
        for lang in ("en", "id"):
            assert firm_text.STRINGS[f"std.note.{standard}"][lang].strip()
    # The list alone does not bring in the table of weakness classes, which
    # is about frameworks' controls.
    only = [m for m in row["mappings"] if m["standard"] == LLM]
    assert "riftscope_weakness_classes" not in {
        e["standard"] for e in mappings.manifest({"findings": [{"mappings": only}]})
    }


def test_a_later_edition_is_filed_under_by_nothing_until_a_table_is_written(tmp_path) -> None:
    later = copy.deepcopy(registry.get(LLM, "2026").document)
    later.update(version="2027", standard="OWASP Top 10 for LLM Applications 2027 (made up)")
    later["categories"] = {
        "LLM01:2027": {"name": "Something Else", "page": "x", "cwes": []},
        "LLM02:2027": {"name": "Prompt Injection", "page": "y", "cwes": []},
    }
    _write(tmp_path, "owasp_llm_top10_2027.json", later)
    with registry.also_read(tmp_path):
        filed = top10.derived("CWE-1427", "A03:2021")
        assert filed[LLM_2026][0] == "LLM01:2026" and "llm_2027" not in filed
    table = _table()
    table.update(version="3")
    table["written_for"][LLM] = "2027"
    table["by_weakness"] = {
        "owasp_llm_top10/2027": {"1427": {"entry": "LLM02:2027", "why": "Renumbered (made up)."}}
    }
    _write(tmp_path, "riftscope_ai_lists_3.json", table)
    with registry.also_read(tmp_path):
        filed = top10.derived("CWE-1427", "A03:2021")
        assert filed["llm_2027"] == ("LLM02:2027", top10.OURS, "CWE-1427")
        # The newest table has no part for 2026: nothing is filed there now.
        assert LLM_2026 not in filed
    assert top10.derived("CWE-1427", "A03:2021")[LLM_2026][0] == "LLM01:2026"


@pytest.mark.parametrize(
    "row",
    [
        {"entry": "LLM11:2026", "why": "No such entry."},
        {"entry": "LLM01:2026", "why": " "},
        {"entry": "LLM01:2025", "why": "Another edition's number."},
    ],
)
def test_a_table_that_names_no_entry_or_no_reason_is_refused(tmp_path, row) -> None:
    table = _table()
    table.update(version="3")
    table["by_weakness"]["owasp_llm_top10/2026"]["1427"] = row
    _write(tmp_path, "riftscope_ai_lists_3.json", table)
    with registry.also_read(tmp_path), pytest.raises(registry.RegistryError) as refused:
        top10.derived("CWE-1427", "A03:2021")
    assert "riftscope_ai_lists_3.json" in str(refused.value)
