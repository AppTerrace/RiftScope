"""The ASVS 5.0.0 walk (roadmap package P1-10): the annex of the gap matrix
that holds one row for each requirement of Levels 1 and 2.

A walk cannot be tested for being right. What these tests hold is its shape
and that it stays attached to the repository: every chapter has the number of
requirements the standard gives it at each level, no requirement is there
twice, a status is one of the four, a row that is "met" names its evidence, a
row that is not says what is absent and which package closes it, every file a
row names exists, and the counts in the annex's table and in the matrix's
chapter rows are the counts of the rows."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ANNEX = ROOT / "docs" / "standards-gap-matrix-asvs.md"
MATRIX = ROOT / "docs" / "standards-gap-matrix.md"
ROADMAP = ROOT / "docs" / "standards-roadmap.md"

STATUSES = ("met", "partial", "missing", "not applicable")

# How many requirements each chapter of ASVS 5.0.0 has at Level 1 and at
# Level 2, counted from the publisher's file the annex names in its header.
REQUIREMENTS = {
    "V1": (8, 19),
    "V2": (4, 7),
    "V3": (8, 11),
    "V4": (2, 8),
    "V5": (4, 5),
    "V6": (13, 22),
    "V7": (6, 12),
    "V8": (4, 3),
    "V9": (4, 3),
    "V10": (5, 24),
    "V11": (3, 11),
    "V12": (3, 6),
    "V13": (1, 12),
    "V14": (2, 7),
    "V15": (3, 10),
    "V16": (0, 16),
    "V17": (0, 7),
}


def _cells(line: str) -> list[str]:
    return [c.strip() for c in line.strip().strip("|").split(" | ")]


def _rows() -> list[list[str]]:
    return [
        _cells(line)
        for line in ANNEX.read_text(encoding="utf-8").splitlines()
        if re.match(r"\| V\d+\.\d+\.\d+ \|", line)
    ]


def _chapter(requirement: str) -> str:
    return requirement.split(".")[0]


def _counts() -> dict[str, dict[str, int]]:
    counts = {chapter: dict.fromkeys(STATUSES, 0) for chapter in REQUIREMENTS}
    for row in _rows():
        counts[_chapter(row[0])][row[3]] += 1
    return counts


def test_every_requirement_of_levels_1_and_2_has_one_row() -> None:
    rows = _rows()
    assert all(len(row) == 7 for row in rows), [row[0] for row in rows if len(row) != 7]
    ids = [row[0] for row in rows]
    assert len(ids) == len(set(ids)), sorted({i for i in ids if ids.count(i) > 1})
    assert len(ids) == 253 == sum(a + b for a, b in REQUIREMENTS.values())
    for chapter, (level_1, level_2) in REQUIREMENTS.items():
        levels = [row[1] for row in rows if _chapter(row[0]) == chapter]
        assert (levels.count("1"), levels.count("2")) == (level_1, level_2), chapter
        assert len(levels) == level_1 + level_2, chapter


def test_a_row_says_what_stands_behind_its_status() -> None:
    packages = set(re.findall(r"\bP\d-\d+\b", ROADMAP.read_text(encoding="utf-8")))
    for requirement, _level, asks, status, evidence, gap, package in _rows():
        assert status in STATUSES, requirement
        assert asks, requirement
        if status == "met":
            # Met is never a bare word: it points at code, a test or configuration.
            assert "`" in evidence, f"{requirement} is met and names no file"
            assert gap.startswith("None found"), requirement
            assert package == "none", requirement
        elif status == "not applicable":
            assert gap, f"{requirement} does not apply and gives no reason"
            assert package == "n/a", requirement
        else:
            assert gap and not gap.startswith("None found"), requirement
            assert package == "not assigned" or package.split(",")[0] in packages, (
                f"{requirement} names the package {package!r}, which the roadmap does not have"
            )
        if status == "missing":
            assert package != "not assigned" or gap, requirement


def test_every_file_a_row_names_exists() -> None:
    text = ANNEX.read_text(encoding="utf-8")
    named = set(re.findall(r"`([A-Za-z0-9_.\-/]+\.[a-z]{1,5})(?::\d+)?`", text))
    named |= set(re.findall(r"`([A-Za-z0-9_.\-/]+/)`", text))
    # A route such as `/api/` is an address, not a file of the repository.
    paths = {n for n in named if not n.startswith("/") and ("/" in n or (ROOT / n).exists())}
    assert len(paths) > 100
    absent = sorted(p for p in paths if not (ROOT / p).exists())
    assert not absent, f"the annex names files that are not in the repository: {absent}"


def test_the_counts_table_is_the_count_of_the_rows() -> None:
    counts = _counts()
    table = {
        cells[0].split(" ")[0]: [int(c) for c in cells[1:]]
        for cells in map(_cells, ANNEX.read_text(encoding="utf-8").splitlines())
        if len(cells) == 8 and re.match(r"(V\d+ |All$)", cells[0])
    }
    assert set(table) == set(REQUIREMENTS) | {"All"}
    total = [0] * 7
    for chapter, (level_1, level_2) in REQUIREMENTS.items():
        want = [level_1, level_2, *(counts[chapter][s] for s in STATUSES), level_1 + level_2]
        assert table[chapter] == want, chapter
        total = [a + b for a, b in zip(total, want, strict=True)]
    assert table["All"] == total


def test_the_matrix_chapter_rows_carry_the_annex_counts() -> None:
    counts = _counts()
    seen = set()
    for line in MATRIX.read_text(encoding="utf-8").splitlines():
        cells = _cells(line)
        if len(cells) != 8 or cells[0] not in REQUIREMENTS:
            continue
        chapter, c = cells[0], counts[cells[0]]
        seen.add(chapter)
        assert "`docs/standards-gap-matrix-asvs.md`" in cells[4], chapter
        said = (
            f"{sum(c.values())} requirements: {c['met']} met, {c['partial']} partial, "
            f"{c['missing']} missing, {c['not applicable']} not applicable"
        )
        assert said in cells[4], f"{chapter}: the matrix does not say {said!r}"
        applicable = sum(c.values()) - c["not applicable"]
        if applicable == 0:
            assert cells[3] == "not applicable", chapter
        elif c["met"] == applicable:
            assert cells[3] == "met", chapter
        else:
            assert cells[3] == "partial", chapter
    assert seen == set(REQUIREMENTS)


def test_the_annex_names_its_source_and_does_not_judge() -> None:
    text = ANNEX.read_text(encoding="utf-8")
    assert "https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/" in text
    assert re.search(r"SHA-256 `[0-9a-f]{64}`", text)
    assert "CC BY-SA 4.0" in text
    assert "makes no statement that the product satisfies the standard" in text
