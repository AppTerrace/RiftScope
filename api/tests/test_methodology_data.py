"""The test cases are data, and so is which check tests which of them
(matrix rows F1a, F1b and TR2).

Which cases there are is the publishers': the testing guide's are read from
``app/standards/owasp_wstg_4.2.json`` and the API list's from
``owasp_api_top10_2023.json``. Which of our checks test which case, and how
far, is a table of this product's own (``riftscope_test_sources.json``).
What is held here:

- the cases the first version of the table makes are, item for item, the
  ones the application held in code before the table was written;
- the guide's file holds the 97 cases of the guide's own checklist, each
  numbered as its section is;
- a table that names a case its list does not hold, leaves out one the list
  does hold, or names a check, a part or a group the engine does not have is
  refused, with the file and the case;
- a newer edition of the guide, added as a file with a table written for it,
  is read with no change to code, and a table based on an earlier version
  holds only what it changes;
- a report's list of standards names the guide and the table with their
  files and digests.
"""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest

from app import mappings
from app import methodology as m
from app import standards_registry as registry
from app.reporting import firm_text
from app.reporting import methodology_text as words

# The cases as app/methodology.py held them in code at commit 99db428, the
# last before they were read from data: every item with its sources, in
# order, as canonical JSON. Version 1 of the table has to make exactly these.
# What may move this digest: an input test the engine adds to a group the
# table names ("form", "kept", "asked"). Nothing else — a check placed
# differently is a new version of the table, not an edit of this one.
AS_IT_WAS_IN_CODE = "09d478a77b28dbb21ebd5c3ad04532225f7a8766ac153ef49009c7ffdf62e570"


def _digest(items: tuple[m.Item, ...]) -> str:
    canon = json.dumps(
        [dataclasses.asdict(item) for item in items], sort_keys=True, separators=(",", ":")
    )
    return hashlib.sha256(canon.encode()).hexdigest()


def _table() -> dict[str, Any]:
    return copy.deepcopy(registry.get(m.SOURCES, "1").document)


def _guide() -> dict[str, Any]:
    return copy.deepcopy(registry.get("owasp_wstg", "4.2").document)


def _write(directory: Path, name: str, document: dict[str, Any]) -> None:
    (directory / name).write_text(json.dumps(document), encoding="utf-8")


def test_version_one_makes_the_cases_the_code_held() -> None:
    items, lists = m._build(registry.get(m.SOURCES, "1"))
    assert len(items) == 107
    assert _digest(items) == AS_IT_WAS_IN_CODE
    assert {key: read.key for key, read in lists.items()} == {
        m.WSTG: ("owasp_wstg", "4.2"),
        m.API_TOP10: ("owasp_api_top10", "2023"),
    }


def test_what_is_installed_is_what_is_read() -> None:
    assert m.crosswalk().key == (m.SOURCES, "2")
    # Version 2 is a whole table: version 1 with the cases that the web and
    # API coverage work changed, and every other as version 1 has it.
    first, second = _table()["cases"], m.crosswalk().document["cases"]
    assert list(second) == list(first)
    changed = {case for case in first if first[case] != second[case]}
    assert {"WSTG-CLNT-10", "WSTG-CLNT-11"} <= changed and len(changed) < 30
    built = {item.id: item for item in m._build(registry.get(m.SOURCES, "1"))[0]}
    assert all(item == built[item.id] for item in m.catalog() if item.id not in changed)
    assert m.catalog() == m._build(m.crosswalk())[0]
    assert m.by_id()["WSTG-INPV-05"].area == "INPV"
    assert m.frameworks() == {
        m.WSTG: "OWASP Web Security Testing Guide v4.2",
        m.API_TOP10: "OWASP API Security Top 10 2023",
    }


def test_the_guides_file_holds_the_checklists_cases() -> None:
    read = registry.get("owasp_wstg", "4.2")
    document = read.document
    assert read.kind == registry.TESTING_GUIDE
    assert document["license"].startswith("CC BY-SA 4.0")
    # What it was read from, by digest: the guide's checklist and its table
    # of contents at the v4.2 tag.
    assert [row["file"] for row in document["read_from"]] == [
        "checklist/checklist.json",
        "document/README.md",
    ]
    assert all(re.fullmatch(r"[0-9a-f]{64}", row["sha256"]) for row in document["read_from"])
    ids = []
    for number, area in enumerate(document["areas"], start=1):
        assert area["section"] == f"4.{number}"
        assert area["code"] in words.AREAS
        for place, case in enumerate(area["cases"], start=1):
            # The identifier's number is the case's place in its section.
            assert case["id"] == f"WSTG-{area['code']}-{place:02d}"
            assert case["section"] == f"{area['section']}.{place}"
            assert case["page"].startswith(f"{area['folder']}/{place:02d}-")
            ids.append(case["id"])
    assert len(ids) == len(set(ids)) == 97
    # No title or other text of the guide is carried: the words are ours.
    assert not {"name", "title", "objectives"} & {k for a in document["areas"] for k in a}
    assert all(set(c) == {"id", "section", "page"} for a in document["areas"] for c in a["cases"])
    assert set(ids) | {f"API{n}:2023" for n in range(1, 11)} == set(words.TITLES)


def test_the_table_says_something_of_every_case_and_only_of_cases() -> None:
    table = registry.get(m.SOURCES, "1").document
    assert table["written_for"] == {"owasp_wstg": "4.2", "owasp_api_top10": "2023"}
    assert list(table["cases"]) == [item.id for item in m.catalog()]
    # A case no check tests is there, and empty: a person's.
    assert table["cases"]["WSTG-INFO-01"] == {}
    assert m.by_id()["WSTG-INFO-01"].sources == ()
    # A group stands for the engine's tests of it, as they are today.
    from app.scanning import input_tests

    kept = [s.key for s in m.by_id()["WSTG-BUSL-02"].sources if s.kind == m.INPUT]
    assert kept == list(input_tests.KEPT_TESTS)
    # The weakness of a model's claim is the claim's own, not the table's.
    model = next(s for s in m.by_id()["WSTG-INPV-05"].sources if s.kind == m.MODEL)
    assert model.cwes == (m._CLAIMS[model.key].cwe,)
    assert "cwes" not in next(
        row for row in table["cases"]["WSTG-INPV-05"]["sources"] if row["kind"] == m.MODEL
    )


# A made-up next version of the table, and the file a test writes it to.
NEXT = "3"
NEXT_FILE = f"riftscope_test_sources_{NEXT}.json"


def _change(case: str, **source: Any) -> dict[str, Any]:
    """A next version of the table: version 1 with one source of one case set."""
    table = _table()
    table["version"] = NEXT
    table["cases"][case] = {"sources": [{"kind": "check", "depth": "partly", **source}]}
    return table


def _without(case: str) -> dict[str, Any]:
    table = _table()
    table["version"] = NEXT
    del table["cases"][case]
    return table


def _with(**fields: Any) -> dict[str, Any]:
    return {**_table(), "version": NEXT, **fields}


def _with_case(case: str, entry: Any) -> dict[str, Any]:
    table = _table()
    table["version"] = NEXT
    table["cases"][case] = entry
    return table


def _refusals() -> list[tuple[dict[str, Any], str]]:
    return [
        (_with_case("WSTG-INFO-99", {}), "WSTG-INFO-99 is no case of a list"),
        (_without("WSTG-CLNT-13"), "says nothing of WSTG-CLNT-13, a case of OWASP Web"),
        (_with_case("API10:2023", None), "says nothing of API10:2023"),
        (_change("WSTG-INFO-01", key="no_such_check"), "no check called 'no_such_check'"),
        (_change("WSTG-INFO-01", kind="guess", key="x"), "'guess' is not a kind"),
        (_change("WSTG-INFO-01", key="graphql", depth="mostly"), "not 'mostly'"),
        (
            _change("WSTG-INFO-01", key="graphql", subtest="everything"),
            "graphql has no part called 'everything'",
        ),
        (
            _change("WSTG-INFO-01", kind="engine", key="zap_active", subtest="1"),
            "'1' is not a rule of ZAP's attack",
        ),
        (_change("WSTG-INFO-01", kind="model", key="sql", cwes=["CWE-89"]), "the claim's own"),
        (_change("WSTG-INFO-01", key="graphql", cwes=["89"]), "CWE identifiers"),
        (_change("WSTG-INFO-01", kind="input", group="all"), "'all' is not a group"),
        (_change("WSTG-INFO-01", key="graphql", weight=3), "something that is not read"),
        (_with_case("WSTG-INFO-01", {"severity": "high"}), "WSTG-INFO-01: holds something"),
        (_with_case("WSTG-INFO-01", {"needs_session": "yes"}), "need of a session"),
        (_with(written_for={"owasp_wstg": "9.9"}), "owasp_wstg 9.9, which is not installed"),
        (
            _with(frameworks=[{"key": "llm", "standard": "owasp_wstg"}]),
            "'llm' is not a list whose cases are kept",
        ),
        (_with(based_on="7"), "based on version 7, which cannot be read"),
        (_with(based_on=NEXT), f"based on version {NEXT}, which cannot be read"),
    ]


@pytest.mark.parametrize(("table", "says"), _refusals(), ids=[says for _t, says in _refusals()])
def test_a_table_that_cannot_be_right_is_refused(tmp_path, table, says) -> None:
    _write(tmp_path, NEXT_FILE, table)
    with registry.also_read(tmp_path), pytest.raises(m.CatalogError) as refused:
        m.catalog()
    assert says in str(refused.value)
    # …and names the file, so whoever wrote it knows where to look.
    assert NEXT_FILE in str(refused.value)
    # Once the file is gone, what shipped is read again.
    assert len(m.catalog()) == 107


def test_a_newer_edition_of_the_guide_is_a_file_and_a_table(tmp_path) -> None:
    """A made-up edition with two cases, one of them new: no code changes."""
    guide = _guide()
    guide.update(version="5.0", standard="OWASP Web Security Testing Guide v5.0 (made up)")
    guide["areas"] = [
        {
            "code": "INFO",
            "section": "4.1",
            "folder": "01-Information_Gathering",
            "cases": [
                {"id": "WSTG-INFO-01", "section": "4.1.1", "page": "x/01-a.md"},
                {"id": "WSTG-INFO-77", "section": "4.1.2", "page": "x/02-b.md"},
            ],
        }
    ]
    _write(tmp_path, "owasp_wstg_5.0.json", guide)
    # The edition alone changes nothing: no table is written for it.
    with registry.also_read(tmp_path):
        assert len(m.catalog()) == 107
        assert m.frameworks()[m.WSTG].endswith("v4.2")
    table = _table()
    table.update(version=NEXT, written_for={"owasp_wstg": "5.0", "owasp_api_top10": "2023"})
    table["cases"] = {
        "WSTG-INFO-01": {},
        "WSTG-INFO-77": {"sources": [{"kind": "crawl", "key": "crawl", "depth": "partly"}]},
        **{case: entry for case, entry in table["cases"].items() if case.startswith("API")},
    }
    _write(tmp_path, NEXT_FILE, table)
    with registry.also_read(tmp_path):
        assert [i.id for i in m.catalog() if i.framework == m.WSTG] == [
            "WSTG-INFO-01",
            "WSTG-INFO-77",
        ]
        assert m.by_id()["WSTG-INFO-77"].sources == (m.Source(m.CRAWL, "crawl", m.PARTLY),)
        assert len(m.catalog()) == 12
        assert m.frameworks()[m.WSTG] == "OWASP Web Security Testing Guide v5.0 (made up)"
        named = {(e["standard"], e["version"]): e for e in m.manifest_entries({m.WSTG})}
        assert set(named) == {("owasp_wstg", "5.0"), (m.SOURCES, NEXT)}
        assert named[("owasp_wstg", "5.0")]["file"] == "owasp_wstg_5.0.json"
    assert len(m.catalog()) == 107 and "WSTG-INFO-77" not in m.by_id()


def test_a_table_based_on_another_holds_only_what_it_changes(tmp_path) -> None:
    table = _table()
    table.update(version=NEXT, based_on="2")
    table["cases"] = {
        "WSTG-INFO-01": {"sources": [{"kind": "crawl", "key": "crawl", "depth": "partly"}]}
    }
    _write(tmp_path, NEXT_FILE, table)
    before = m.catalog()
    with registry.also_read(tmp_path):
        after = m.catalog()
        assert [i.id for i in after] == [i.id for i in before]
        assert after[0].sources == (m.Source(m.CRAWL, "crawl", m.PARTLY),)
        assert after[1:] == before[1:]
        ours = m.manifest_entries({m.WSTG})[-1]
        assert (ours["version"], ours["based_on"]) == (NEXT, "2")


def test_a_reports_list_of_standards_names_the_guide_and_the_table() -> None:
    coverage = [{"items": [{"id": "WSTG-INFO-01", "framework": m.WSTG}]}]
    named = {e["standard"]: e for e in mappings.manifest({"methodology": coverage})}
    assert set(named) == {"owasp_wstg", m.SOURCES}
    for standard, file in (
        ("owasp_wstg", "app/standards/owasp_wstg_4.2.json"),
        (m.SOURCES, "app/standards/riftscope_test_sources_2.json"),
    ):
        read = registry.get(standard, named[standard]["version"])
        assert named[standard]["file"] == file
        assert named[standard]["sha256"] == read.sha256
        # Each is explained to a reader in both languages.
        for lang in ("en", "id"):
            assert firm_text.STRINGS[f"std.note.{standard}"][lang].strip()
    assert named["owasp_wstg"]["version"] == "4.2"
    assert named["owasp_wstg"]["retrieved"] == "2026-12-12"
    # The API list is named where the coverage holds a case of it, and once
    # where the findings are mapped to it as well.
    coverage[0]["items"].append({"id": "API1:2023", "framework": m.API_TOP10})
    listed = [e["standard"] for e in mappings.manifest({"methodology": coverage})]
    assert listed.count("owasp_api_top10") == 1
    # A report with no coverage section names neither.
    assert mappings.manifest({}) == []
