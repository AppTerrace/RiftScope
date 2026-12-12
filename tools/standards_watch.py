"""Which rows of docs/standards-watch.md have not been read for too long.

    uv run python ../tools/standards_watch.py [--today 2027-04-02]

Reads the file and nothing else: it fetches no publisher's page and decides
nothing about a standard. A row is a line of a table whose last cell is a day
(YYYY-MM-DD) under a column headed "Last read". The review is quarterly, so a
row is late when it was read neither in the calendar quarter before today's
nor since. Exit code 1 when a row is late or the file has no such table, 0
otherwise.

It is not a step of the gate: a gate that fails on a date stops a release for
a reason no commit caused. The quarterly review runs it (section "How often"
of the file it reads).
"""

from __future__ import annotations

import argparse
import datetime as dt
import re
import sys
from dataclasses import dataclass
from pathlib import Path

WATCH = Path(__file__).resolve().parents[1] / "docs" / "standards-watch.md"
DAY = re.compile(r"^\d{4}-\d{2}-\d{2}$")
HEADING = "Last read"


@dataclass(frozen=True)
class Row:
    name: str
    last_read: dt.date
    line: int


class WatchError(ValueError):
    """The file does not have the shape this tool reads."""


def _cells(line: str) -> list[str]:
    return [c.strip() for c in line.strip().strip("|").split(" | ")]


def rows(text: str) -> list[Row]:
    """Every row of every table that has a "Last read" column."""
    found: list[Row] = []
    column: int | None = None
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.startswith("|"):
            column = None
            continue
        cells = _cells(line)
        if column is None:
            column = cells.index(HEADING) if HEADING in cells else -1
            continue
        if column < 0 or set(line) <= set("|-: "):
            continue
        if len(cells) <= column or not DAY.match(cells[column]):
            raise WatchError(f"line {number}: no day under {HEADING!r}")
        found.append(Row(cells[0], dt.date.fromisoformat(cells[column]), number))
    if not found:
        raise WatchError(f"no table with a {HEADING!r} column")
    return found


def quarter_before(today: dt.date) -> dt.date:
    """The first day of the calendar quarter before the one today is in."""
    first_month = 3 * ((today.month - 1) // 3) + 1
    if first_month == 1:
        return dt.date(today.year - 1, 10, 1)
    return dt.date(today.year, first_month - 3, 1)


def overdue(found: list[Row], today: dt.date) -> list[Row]:
    since = quarter_before(today)
    return [r for r in found if r.last_read < since]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--today", type=dt.date.fromisoformat, default=None)
    parser.add_argument("--file", type=Path, default=WATCH)
    args = parser.parse_args(argv)
    today = args.today or dt.datetime.now(dt.UTC).date()
    try:
        found = rows(args.file.read_text(encoding="utf-8"))
    except (OSError, WatchError) as exc:
        print(f"standards watch: {exc}")
        return 1
    late = overdue(found, today)
    for row in late:
        print(f"{row.name}: last read {row.last_read} (line {row.line})")
    print(
        f"standards watch: {len(found)} rows, {len(late)} not read "
        f"since {quarter_before(today)}"
    )
    return 1 if late else 0


if __name__ == "__main__":
    sys.exit(main())
