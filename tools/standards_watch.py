"""Which rows of docs/standards-watch.md have not been read for too long.

    uv run python ../tools/standards_watch.py [--today 2027-04-02]

The default enforces the quarterly watchlist deadline. --alignment checks the
shipped OWASP catalogue metadata and only warns on overdue reviews.
Neither mode fetches a publisher's page.
A row is a line of a table whose last cell is a day
(YYYY-MM-DD) under a column headed "Last read". The review is quarterly, so a
row is late when it was read neither in the calendar quarter before today's
nor since. Exit code 1 on invalid input, a late row in the default mode or
inconsistent metadata in alignment mode.

The quarterly review runs the default check (section "How often" of the file).
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

WATCH = Path(__file__).resolve().parents[1] / "docs" / "standards-watch.md"
REGISTRY = WATCH.parents[1] / "api" / "app" / "standards"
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
        try:
            day = dt.date.fromisoformat(cells[column])
        except ValueError as exc:
            raise WatchError(f"line {number}: invalid day under {HEADING!r}") from exc
        found.append(Row(cells[0], day, number))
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


@dataclass(frozen=True)
class Catalogue:
    ident: str
    version: str
    source: str

    @property
    def filename(self) -> str:
        return f"{self.ident}_{self.version}.json"


# The first file pins the current edition. Subsequent files include alternate
# representations and historical editions retained for existing reports.
OWASP = {
    "OWASP WSTG": (
        "owasp.org/www-project-web-security-testing-guide",
        [Catalogue("owasp_wstg", "4.2", "https://github.com/OWASP/wstg/tree/v4.2")],
    ),
    "OWASP API Security Top 10": (
        "owasp.org/API-Security",
        [
            Catalogue(
                "owasp_api_top10",
                "2023",
                "https://github.com/OWASP/API-Security/tree/master/editions/2023/en",
            )
        ],
    ),
    "OWASP ASVS": (
        "github.com/OWASP/ASVS",
        [
            Catalogue(
                "owasp_asvs",
                "5.0.0",
                "https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/docs_en/"
                "OWASP_Application_Security_Verification_Standard_5.0.0_en.csv",
            ),
            Catalogue("owasp_asvs_5", "5.0.0", "https://github.com/OWASP/ASVS/tree/v5.0.0/5.0"),
            Catalogue("owasp_asvs", "4.0.3", "https://github.com/OWASP/ASVS/tree/v4.0.3/4.0"),
        ],
    ),
    "OWASP MASVS": (
        "mas.owasp.org/MASVS",
        [Catalogue("owasp_masvs", "2.1", "https://mas.owasp.org/MASVS/")],
    ),
}


def _catalogue_errors(expected: Catalogue, last_read: dt.date) -> list[str]:
    try:
        data = json.loads((REGISTRY / expected.filename).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return [f"cannot read catalogue ({exc})"]
    if not isinstance(data, dict):
        return ["expected a JSON object"]
    errors = []
    for key, want in (
        ("id", expected.ident),
        ("version", expected.version),
        ("source", expected.source),
    ):
        if data.get(key) != want:
            errors.append(f"missing or different {key}, expected {want}")
    retrieved = data.get("retrieved")
    try:
        if not isinstance(retrieved, str) or not DAY.fullmatch(retrieved):
            raise ValueError
        if dt.date.fromisoformat(retrieved) > last_read:
            errors.append(f"retrieved {retrieved} after the last review on {last_read}")
    except ValueError:
        errors.append("missing or invalid retrieved date")
    return errors


def alignment(text: str, found: list[Row], today: dt.date) -> int:
    """Compare the watch and catalogue headers to the reviewed edition and source pins."""
    lines = text.splitlines()
    errors = []
    checked = 0
    for name, (publisher, catalogues) in OWASP.items():
        matches = [row for row in found if row.name == name]
        if len(matches) != 1:
            errors.append(f"{name} needs one watch row, found {len(matches)}")
            continue
        row = matches[0]
        cells = _cells(lines[row.line - 1])
        if len(cells) != 6:
            errors.append(f"{name} has an incomplete watch row on line {row.line}")
            continue
        _, edition, files, source, note, _ = cells
        if source.removeprefix("https://").split(" (")[0].rstrip("/") != publisher:
            errors.append(f"{name} missing or different primary source, expected {publisher}")
        if edition.split(",", 1)[0].split(" (")[0].removeprefix("v") != catalogues[0].version:
            errors.append(f"{name} expected current edition {catalogues[0].version}")
        listed = re.findall(r"`([^`]+[.]json)`", files)
        if sorted(listed) != sorted(c.filename for c in catalogues):
            errors.append(f"{name} watch file list differs from the reviewed catalogues")
        if row.last_read < quarter_before(today):
            print(f"REVIEW {name} overdue, last read {row.last_read}")
        if note.lower().startswith("not read"):
            print(f"REVIEW {name} {note}")
        for catalogue in catalogues:
            checked += 1
            if not re.search(rf"(?<![0-9.]){re.escape(catalogue.version)}(?![0-9.])", edition):
                errors.append(f"{name} edition cell omits {catalogue.version}")
            for error in _catalogue_errors(catalogue, row.last_read):
                errors.append(f"{catalogue.filename} {error}")
    for error in errors:
        print(f"ERROR {error}")
    print(f"OWASP metadata checked {checked} catalogues with {len(errors)} errors")
    return int(bool(errors))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--today", type=dt.date.fromisoformat, default=None)
    parser.add_argument("--file", type=Path, default=WATCH)
    parser.add_argument(
        "--alignment",
        action="store_true",
        help="Check OWASP catalogue versions, source links and dates against the watchlist",
    )
    args = parser.parse_args(argv)
    today = args.today or dt.datetime.now(dt.UTC).date()
    try:
        text = args.file.read_text(encoding="utf-8")
        found = rows(text)
    except (OSError, WatchError, UnicodeError) as exc:
        print(f"standards watch: {exc}")
        return 1
    future = [row for row in found if row.last_read > today]
    for row in future:
        print(f"ERROR {row.name} future review date {row.last_read} (line {row.line})")
    if args.alignment:
        return 1 if future else alignment(text, found, today)
    late = overdue(found, today)
    for row in late:
        print(f"{row.name}: last read {row.last_read} (line {row.line})")
    print(f"standards watch: {len(found)} rows, {len(late)} not read since {quarter_before(today)}")
    return 1 if late or future else 0


if __name__ == "__main__":
    sys.exit(main())
