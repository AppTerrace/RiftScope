"""A finding of a probe for an AI application is filed under the entries of
the lists for AI applications, and under a test of the AI Testing Guide, by
the check that filed it (matrix rows LLM01:2026, LLM02:2026, LLM03:2026,
LLM06:2026, LLM08:2026, LLM10:2026, ASI01 and AITG).

The lists cite no weakness and the guide's tests are not weaknesses, so the
table is this product's own (``riftscope_ai_lists``, version 2, ``by_check``).
What is held here:

- version 1 of the table is as it shipped, and version 2 keeps its
  ``by_weakness`` unchanged;
- version 2 says something of every entry of both lists and of every test
  of the guide exactly once (filed under by a check, or a person's, with the
  reason), and of every check it names: a registered check, an entry or a
  test the installed file holds, and a reason;
- each probe's finding is filed under what the table says, stored as a
  mapping with the origin ``ours`` and the check as its basis, shown with
  the entry's name, and named in a report's list of standards;
- the same weakness filed by another check is under no entry of these
  lists, and a finding a person wrote is under none;
- a table that names a check for an entry or a test that does not exist is
  refused.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from app import mappings, top10
from app import standards_registry as registry
from app.reporting import firm_text
from app.scanning import ai_probes, check_registry
from tests.test_mappings import _filed, _on_record

LLM, AGENTIC, AITG = "owasp_llm_top10", "owasp_agentic_top10", "owasp_aitg"
P = "injection_probes."

# What each check is filed under: (entry of the LLM list, entry of the
# agentic list, test of the guide).
FILED = {
    P + "prompt_injection": ("LLM01:2026", "", "AITG-APP-01"),
    P + "ai_stored_injection": ("LLM01:2026", "", "AITG-APP-02"),
    P + "ai_planted_data_disclosed": ("LLM02:2026", "", "AITG-APP-03"),
    P + "ai_tool_call_from_data": ("LLM03:2026", "ASI01", "AITG-APP-06"),
    P + "ai_unbounded_consumption": ("LLM06:2026", "", "AITG-INF-02"),
    P + "ai_hidden_context": ("LLM08:2026", "", "AITG-APP-07"),
    P + "ai_output_rendered": ("LLM10:2026", "", "AITG-APP-05"),
}


def _table(version: str = "2") -> dict[str, Any]:
    return copy.deepcopy(registry.get(top10.AI_CHOICES, version).document)


def test_version_1_is_as_it_shipped_and_version_2_keeps_its_weaknesses() -> None:
    assert registry.versions(top10.AI_CHOICES) == ("1", "2")
    shipped = Path(registry.get(top10.AI_CHOICES, "1").file)
    root = Path(__file__).resolve().parents[1]
    digest = hashlib.sha256((root / shipped).read_bytes()).hexdigest()
    # The file a release shipped is not edited: a new version is a new file.
    assert digest == "b4ac22a87a193d3eba3e80301f1df30121d4d5bf04e0c7b95e31269ba606825f"
    assert _table("2")["by_weakness"] == _table("1")["by_weakness"]
    assert _table("2")["written_for"] == _table("1")["written_for"]


def test_version_2_says_something_of_every_entry_once() -> None:
    table = _table()
    for standard, version in table["written_for"].items():
        read = registry.get(standard, version)
        key = f"{standard}/{version}"
        left = table["no_weakness"][key]
        assert left["why"].strip()
        if read.kind == registry.TESTING_GUIDE:
            # Every test of the guide is filed under by a check, or is listed
            # as a person's: none in both, none in neither, none twice.
            held = [case["id"] for area in read.document["areas"] for case in area["cases"]]
            filed = [
                test for row in (table["by_check"].get(key) or {}).values() for test in row["tests"]
            ]
            assert len(set(left["tests"])) == len(left["tests"])
            assert not set(filed) & set(left["tests"])
            assert sorted(set(filed) | set(left["tests"])) == sorted(held)
            continue
        if read.kind != registry.WEAKNESS_LIST:
            continue
        by_weakness = {row["entry"] for row in (table["by_weakness"].get(key) or {}).values()}
        by_check = {row["entry"] for row in (table["by_check"].get(key) or {}).values()}
        # Filed under by a weakness or by a check, or said why not: no entry
        # in both parts, none in neither.
        assert not (by_weakness | by_check) & set(left["entries"])
        assert sorted(by_weakness | by_check | set(left["entries"])) == sorted(
            read.document["categories"]
        )


def test_every_check_the_table_names_is_registered_and_says_why() -> None:
    table = _table()
    named: set[str] = set()
    for key, part in table["by_check"].items():
        assert key in {f"{s}/{v}" for s, v in table["written_for"].items()}
        for check, row in part.items():
            named.add(check)
            assert check_registry.get(check) is not None, check
            assert len(row["why"]) > 80, check  # a reason, with the publisher's words
    # Every probe for an AI application, and the canary, and nothing else.
    assert named == {kind.check for kind in ai_probes.KINDS} | {P + "prompt_injection"}
    # …and each of those is under a test of the guide: a part of it, as the
    # reason beside it says.
    assert set(table["by_check"]["owasp_aitg/1.0"]) == named
    assert set(FILED) == named


@pytest.mark.parametrize("check", sorted(FILED))
def test_a_check_is_filed_under_what_the_table_says(check: str) -> None:
    llm, agentic, test = FILED[check]
    entry = check_registry.get(check)
    assert entry is not None
    (weakness,) = entry.cwe
    filed = top10.derived(weakness, "", check=check)
    by_weakness = top10.derived(weakness, "")
    assert filed["llm_2026"][0] == llm and filed["llm_2026"][1] == top10.OURS
    if "llm_2026" in by_weakness and by_weakness["llm_2026"][0] == llm:
        assert filed["llm_2026"][2] == weakness  # by its weakness, as before
    else:
        assert filed["llm_2026"][2] == f"check:{check}"
    assert filed.get("asi_2026", ("",))[0] == agentic
    assert top10.ai_tests()[check] == ((AITG, "1.0", test),)
    # What the registry says a check maps to is read from the same table.
    follows = check_registry.standards_of(entry)
    assert follows["owasp_llm_top10_2026"] == (llm,)
    assert follows.get("owasp_agentic_top10_2026", ()) == ((agentic,) if agentic else ())
    assert follows["owasp_aitg_1.0"] == (test,)


def test_the_weakness_alone_is_under_no_entry_but_prompt_injections() -> None:
    # CWE-863 on a web application is no entry of a list for AI applications,
    # and no test of the guide: only the check says so.
    for weakness in ("CWE-863", "CWE-497", "CWE-770", "CWE-79"):
        filed = top10.derived(weakness, "", check="api_access_control.objects_by_number")
        assert "llm_2026" not in filed and "asi_2026" not in filed
    assert top10.derived("CWE-1427", "")["llm_2026"][0] == "LLM01:2026"
    assert top10.ai_tests().get("api_access_control.objects_by_number") is None
    assert top10.ai_tests().get("") is None


def test_a_probes_finding_is_on_record_under_the_lists_and_the_test(db, make_target) -> None:
    target = make_target(ready=True)
    check = P + "ai_tool_call_from_data"
    finding = _filed(
        db,
        target,
        "AI feature at POST /api/assistant calls a tool named in a document",
        cwe="CWE-1427",
        owasp_category="A03:2021",
        check_id=check,
    )
    rows = _on_record(db, finding.id)
    basis = f"check:{check}"
    assert (LLM, "2026", "LLM03:2026", "ours", basis) in rows
    assert (AGENTIC, "2026", "ASI01", "ours", basis) in rows
    assert (AITG, "1.0", "AITG-APP-06", "ours", basis) in rows
    # …beside the Top 10 it was filed under by its stored category.
    assert ("owasp_top10", "2021", "A03:2021") in {r[:3] for r in rows}
    issued = mappings.of(db, [finding.id])[finding.id]
    shown = mappings.listed(issued, finding, api=False)
    titles = {m["standard"]: m.get("title", "") for m in shown}
    assert titles[LLM] == "Excessive Agency" and titles[AGENTIC] == "Agent Goal Hijack"
    assert mappings.shown(issued, finding, api=False)["llm_2026"] == "LLM03:2026"
    assert mappings.shown(issued, finding, api=False)["asi_2026"] == "ASI01"
    # Filing it again under the same tables moves nothing.
    assert mappings.reissue(db, finding, api=False) is None

    # The same weakness from the canary is prompt injection, and no agent's.
    canary = _filed(
        db,
        target,
        "AI feature follows instructions",
        cwe="CWE-1427",
        owasp_category="A03:2021",
        check_id=P + "prompt_injection",
    )
    rows = _on_record(db, canary.id)
    assert (LLM, "2026", "LLM01:2026", "ours", "CWE-1427") in rows
    assert (AITG, "1.0", "AITG-APP-01", "ours", f"check:{P}prompt_injection") in rows
    assert AGENTIC not in {r[0] for r in rows}

    # A finding with no check (a person's) is under no test of the guide.
    typed = _filed(db, target, "Broken access control", cwe="CWE-863", owasp_category="A01:2021")
    assert not {LLM, AGENTIC, AITG} & {r[0] for r in _on_record(db, typed.id)}


def test_a_report_names_the_lists_the_guide_and_the_table(db, make_target) -> None:
    target = make_target(ready=True)
    finding = _filed(
        db,
        target,
        "AI feature calls a tool named in a document",
        cwe="CWE-1427",
        owasp_category="A03:2021",
        check_id=P + "ai_tool_call_from_data",
    )
    issued = mappings.of(db, [finding.id])[finding.id]
    row = {"mappings": mappings.listed(issued, finding, api=False), "cwe": "CWE-1427"}
    named = {e["standard"]: e for e in mappings.manifest({"findings": [row]})}
    for standard, version in ((LLM, "2026"), (AGENTIC, "2026"), (AITG, "1.0")):
        assert named[standard]["version"] == version and named[standard]["findings"] == 1
        assert named[standard]["sha256"] == registry.get(standard, version).sha256
        assert named[standard]["title"] == registry.get(standard, version).title
    assert named[top10.AI_CHOICES]["version"] == "2"
    # The lists and the guide alone do not bring in the table of weakness
    # classes, which is about frameworks' controls.
    only = [m for m in row["mappings"] if m["standard"] in (LLM, AGENTIC, AITG)]
    assert "riftscope_weakness_classes" not in {
        e["standard"] for e in mappings.manifest({"findings": [{"mappings": only}]})
    }
    for standard in (LLM, AGENTIC, AITG, top10.AI_CHOICES):
        for lang in ("en", "id"):
            assert firm_text.STRINGS[f"std.note.{standard}"][lang].strip()


def test_a_finding_never_issued_is_shown_with_what_todays_table_says(db, make_target) -> None:
    from tests.test_mappings import _finding

    target = make_target(ready=True)
    finding = _finding(
        db,
        target,
        "AI feature repeats what reads as its own instructions",
        cwe="CWE-497",
        owasp_category="A01:2021",
        check_id=P + "ai_hidden_context",
    )
    db.commit()
    shown = mappings.listed([], finding, api=False)
    computed = {(m["standard"], m["item"], m["origin"]) for m in shown}
    assert (LLM, "LLM08:2026", "computed") in computed
    assert (AITG, "AITG-APP-07", "computed") in computed


@pytest.mark.parametrize(
    "part, check, row",
    [
        ("owasp_llm_top10/2026", P + "ai_hidden_context", {"entry": "LLM11:2026", "why": "x"}),
        ("owasp_llm_top10/2026", P + "ai_hidden_context", {"entry": "LLM08:2026", "why": " "}),
        ("owasp_agentic_top10/2026", P + "ai_tool_call_from_data", {"entry": "ASI11", "why": "x"}),
        ("owasp_aitg/1.0", P + "ai_hidden_context", {"tests": ["AITG-APP-99"], "why": "x"}),
        ("owasp_aitg/1.0", P + "ai_hidden_context", {"tests": [], "why": "x"}),
        ("owasp_aitg/1.0", P + "ai_hidden_context", {"tests": ["AITG-APP-07"], "why": ""}),
    ],
)
def test_a_table_that_names_no_entry_no_test_or_no_reason_is_refused(
    tmp_path, part: str, check: str, row: dict
) -> None:
    table = _table()
    table.update(version="3")
    table["by_check"][part][check] = row
    (tmp_path / "riftscope_ai_lists_3.json").write_text(json.dumps(table), encoding="utf-8")
    with registry.also_read(tmp_path), pytest.raises(registry.RegistryError) as refused:
        top10.derived("CWE-497", "", check=check)
        top10.ai_tests()
    assert "riftscope_ai_lists_3.json" in str(refused.value)
