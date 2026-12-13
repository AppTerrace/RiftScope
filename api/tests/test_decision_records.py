"""The architecture decision records (docs/adr/): every record is in the
index, has the template's head and its first two parts, and a record that another replaces
names it. A decision without a record is not something a test can see; a
record that the index or a reader cannot find is."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ADR = ROOT / "docs" / "adr"
NAME = re.compile(r"^(\d{4})-[a-z0-9-]+\.md$")


def _records() -> dict[str, Path]:
    found: dict[str, Path] = {}
    for path in sorted(ADR.glob("*.md")):
        match = NAME.match(path.name)
        if path.name == "README.md":
            continue
        assert match, f"{path.name} is not named NNNN-short-name.md"
        assert match.group(1) not in found, f"{match.group(1)} is used twice"
        found[match.group(1)] = path
    return found


def test_every_record_is_in_the_index_and_the_index_lists_no_other():
    records = _records()
    records.pop("0000")  # the template
    index = (ADR / "README.md").read_text(encoding="utf-8")
    listed = dict(re.findall(r"^\| \[(\d{4})\]\(([^)]+)\) \|", index, re.M))
    assert set(listed) == set(records)
    for number, name in listed.items():
        assert name == records[number].name, number
    assert len(records) >= 50


def test_every_record_has_the_templates_head_a_context_and_a_decision():
    for number, path in _records().items():
        text = path.read_text(encoding="utf-8")
        if number == "0000":
            continue
        lines = text.splitlines()
        assert lines[0].startswith(f"# {number}. "), path.name
        assert re.search(r"^- Status: (proposed|accepted|superseded by \d{4})", text, re.M), (
            path.name
        )
        assert re.search(r"^- Date: \d{4}-\d{2}-\d{2}$", text, re.M), path.name
        # What follows from a decision is headed differently from record to
        # record (Consequences, What stays open); the two parts every record
        # has are held.
        for part in ("## Context", "## Decision"):
            assert f"\n{part}" in text, f"{path.name} has no {part}"


def test_a_record_another_replaces_names_one_that_exists():
    records = _records()
    for path in records.values():
        status = re.search(r"^- Status: superseded by (\d{4})", path.read_text("utf-8"), re.M)
        if status:
            assert status.group(1) in records, path.name


def test_a_record_cited_by_number_in_another_exists():
    records = _records()
    for path in records.values():
        for number in re.findall(r"\brecords? (\d{4})\b", path.read_text(encoding="utf-8")):
            assert number in records, f"{path.name} cites {number}"
