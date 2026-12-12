"""The standards watch (docs/standards-watch.md) names every publisher's file
of the standards registry and a review every quarter through 2029, and the
tool that reads it (tools/standards_watch.py) says which rows a review has
not reached."""

import datetime as dt
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
WATCH = ROOT / "docs" / "standards-watch.md"
REGISTRY = ROOT / "api" / "app" / "standards"
_spec = importlib.util.spec_from_file_location(
    "standards_watch", ROOT / "tools" / "standards_watch.py"
)
watch = importlib.util.module_from_spec(_spec)
sys.modules["standards_watch"] = watch
_spec.loader.exec_module(watch)

TEXT = WATCH.read_text(encoding="utf-8")


def test_every_publishers_file_of_the_registry_has_a_row():
    """A new edition is a new file: adding one without saying where its
    publisher is watched fails here."""
    files = sorted(REGISTRY.glob("*.json"))
    assert len(files) > 20
    for path in files:
        ident = json.loads(path.read_text(encoding="utf-8"))["id"]
        if ident.startswith("riftscope_"):
            # The product's own tables have no publisher to watch.
            continue
        assert f"`{path.name}`" in TEXT, f"{path.name} has no row in the standards watch"


def test_no_row_names_a_registry_file_that_is_not_there():
    for name in re.findall(r"`([a-z0-9_.]+\.json)`", TEXT):
        if "*" in name:
            continue
        assert (REGISTRY / name).is_file(), name


def test_every_row_has_a_source_and_a_day():
    rows = watch.rows(TEXT)
    assert len(rows) >= 28
    names = [r.name for r in rows]
    assert len(names) == len(set(names))
    for row in rows:
        assert row.last_read >= dt.date(2026, 11, 1), row.name
        cells = watch._cells(TEXT.splitlines()[row.line - 1])
        assert len(cells) == 6, row.name
        assert all(cells), f"{row.name}: an empty cell"


def test_paths_the_watch_cites_exist():
    for path in re.findall(r"`((?:api|docs|tools)/[A-Za-z0-9_./-]+)`", TEXT):
        assert (ROOT / path).exists(), path


def test_a_review_is_due_every_quarter_through_2029():
    due = [dt.date.fromisoformat(d) for d in re.findall(r"\| 20\d\d Q[1-4] \| (\S+) \|", TEXT)]
    want = [
        dt.date(year, month, 31 if month in (3, 12) else 30)
        for year in (2027, 2028, 2029)
        for month in (3, 6, 9, 12)
    ]
    assert due == want


def test_the_watch_has_an_owner_field_and_a_first_review_on_record():
    assert "**[OWNER TO FILL: the person who does the quarterly review" in TEXT
    done = TEXT.split("## 5. Reviews done", 1)[1]
    assert re.search(r"^\| 2026-12-11 \|", done, re.M)


def test_a_row_is_late_when_no_review_reached_it_last_quarter_or_since():
    rows = watch.rows(TEXT)
    assert watch.quarter_before(dt.date(2027, 3, 31)) == dt.date(2026, 10, 1)
    assert watch.quarter_before(dt.date(2027, 4, 1)) == dt.date(2027, 1, 1)
    assert watch.quarter_before(dt.date(2028, 2, 29)) == dt.date(2027, 10, 1)
    # Through the first review's due day nothing is late; the day after, every
    # row of the audit is.
    assert watch.overdue(rows, dt.date(2027, 3, 31)) == []
    assert len(watch.overdue(rows, dt.date(2027, 4, 1))) == len(rows)


def test_the_tool_ends_with_1_for_a_late_row_and_reads_only_its_file(tmp_path, capsys):
    page = tmp_path / "watch.md"
    page.write_text(
        "| Standard | Source | Last read |\n|---|---|---|\n"
        "| One | example.org | 2027-02-01 |\n| Two | example.org | 2026-12-11 |\n",
        encoding="utf-8",
    )
    assert watch.main(["--file", str(page), "--today", "2027-03-01"]) == 0
    assert watch.main(["--file", str(page), "--today", "2027-04-02"]) == 1
    out = capsys.readouterr().out
    assert "Two: last read 2026-12-11" in out
    assert "One:" not in out


@pytest.mark.parametrize(
    "page",
    [
        "no table here\n",
        "| Standard | Last read |\n|---|---|\n| One | last week |\n",
    ],
)
def test_a_file_the_tool_cannot_read_is_a_failure_not_a_pass(tmp_path, page, capsys):
    path = tmp_path / "watch.md"
    path.write_text(page, encoding="utf-8")
    assert watch.main(["--file", str(path), "--today", "2027-01-01"]) == 1
    assert watch.main(["--file", str(tmp_path / "none.md")]) == 1
