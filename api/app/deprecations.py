"""What the product has said it will one day stop accepting or answering.

The register is data (``deprecations.yaml`` beside this file) and the rules it
keeps are written in ``docs/deprecation-policy.md``. This module reads it, and
gives a deprecated route's response the two header fields a client can act on
without reading a changelog:

- ``Deprecation`` (RFC 9745, section 2.1): "Deprecation is an Item Structured
  Header Field; its value MUST be a Date as per Section 3.3.7 of [RFC9651]",
  written as ``@`` and the seconds since 1970.
- ``Sunset`` (RFC 8594, section 3): ``Sunset = HTTP-date``. RFC 9745, section
  4: "The timestamp given in the Sunset HTTP header field MUST NOT be earlier
  than the one given in the Deprecation header field."

"Deprecated" changes nothing about what a route does (RFC 9745, section 5);
the route answers as before until a later release removes it.

Nothing of the product is imported here: the settings can read this module.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from email.utils import format_datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

FILE = Path(__file__).with_name("deprecations.yaml")
API_VERSION = "defs.riftscope/v1"
KIND = "Deprecations"
KINDS = ("route", "field", "configuration", "format", "edition")
POLICY = "docs/deprecation-policy.md"
MIN_NOTICE_DAYS = 180
_KEYS = {
    "id",
    "kind",
    "what",
    "replacement",
    "announced",
    "released",
    "not_removed_before",
    "still_works_in",
}
_ROUTE_KEYS = {"method", "path"}


class RegisterError(ValueError):
    """The register is not what the policy says it is."""


@dataclass(frozen=True)
class Entry:
    id: str
    kind: str
    what: str
    replacement: str
    announced: dt.date
    released: dt.date | None
    not_removed_before: dt.date | None
    still_works_in: str
    method: str | None = None
    path: str | None = None


@dataclass(frozen=True)
class Register:
    notice_days: int
    entries: tuple[Entry, ...]

    def route(self, method: str, path: str) -> Entry | None:
        for e in self.entries:
            if e.kind == "route" and e.method == method.upper() and e.path == path:
                return e
        return None


def _day(value: Any, where: str, *, optional: bool = False) -> dt.date | None:
    if value is None and optional:
        return None
    if isinstance(value, dt.datetime) or not isinstance(value, dt.date):
        raise RegisterError(f"{where}: a day, as YYYY-MM-DD")
    return value


def _text(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RegisterError(f"{where}: a sentence")
    return " ".join(value.split())


def parse(doc: Any) -> Register:
    """The register a document holds, or ``RegisterError`` naming what is wrong."""
    if not isinstance(doc, dict) or doc.get("apiVersion") != API_VERSION:
        raise RegisterError(f"apiVersion: {API_VERSION}")
    if doc.get("kind") != KIND:
        raise RegisterError(f"kind: {KIND}")
    notice = doc.get("notice_days")
    if isinstance(notice, bool) or not isinstance(notice, int) or notice < MIN_NOTICE_DAYS:
        raise RegisterError(f"notice_days: a whole number, {MIN_NOTICE_DAYS} or more")
    rows = doc.get("entries")
    if not isinstance(rows, list):
        raise RegisterError("entries: a list")
    entries: list[Entry] = []
    seen: set[str] = set()
    for n, row in enumerate(rows):
        where = f"entries[{n}]"
        if not isinstance(row, dict):
            raise RegisterError(f"{where}: an entry")
        kind = row.get("kind")
        if kind not in KINDS:
            raise RegisterError(f"{where}.kind: one of {', '.join(KINDS)}")
        want = _KEYS | (_ROUTE_KEYS if kind == "route" else set())
        if set(row) != want:
            raise RegisterError(f"{where}: exactly the keys {', '.join(sorted(want))}")
        ident = _text(row["id"], f"{where}.id")
        if ident in seen:
            raise RegisterError(f"{where}.id: {ident} is used twice")
        seen.add(ident)
        announced = _day(row["announced"], f"{where}.announced")
        released = _day(row["released"], f"{where}.released", optional=True)
        last = _day(row["not_removed_before"], f"{where}.not_removed_before", optional=True)
        if announced is None:  # unreachable: only an optional day is None
            raise RegisterError(f"{where}.announced: a day, as YYYY-MM-DD")
        if released is None and last is not None:
            raise RegisterError(f"{where}: no day of removal before the release is out")
        if released is not None:
            if released < announced:
                raise RegisterError(f"{where}.released: not before it was announced")
            if last is None or (last - released).days < notice:
                raise RegisterError(
                    f"{where}.not_removed_before: {notice} days or more after the release"
                )
        method = path = None
        if kind == "route":
            method = _text(row["method"], f"{where}.method").upper()
            path = _text(row["path"], f"{where}.path")
            if not path.startswith("/"):
                raise RegisterError(f"{where}.path: a path, as the API description gives it")
        entries.append(
            Entry(
                id=ident,
                kind=kind,
                what=_text(row["what"], f"{where}.what"),
                replacement=_text(row["replacement"], f"{where}.replacement"),
                announced=announced,
                released=released,
                not_removed_before=last,
                still_works_in=_text(row["still_works_in"], f"{where}.still_works_in"),
                method=method,
                path=path,
            )
        )
    return Register(notice_days=notice, entries=tuple(entries))


def read(path: Path = FILE) -> Register:
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise RegisterError(f"{path.name}: {exc}") from exc
    return parse(doc)


@lru_cache(maxsize=1)
def current() -> Register:
    return read()


def _midnight(day: dt.date) -> dt.datetime:
    return dt.datetime(day.year, day.month, day.day, tzinfo=dt.UTC)


def headers(entry: Entry) -> dict[str, str]:
    """The header fields of a deprecated route's response."""
    out = {
        "Deprecation": f"@{int(_midnight(entry.announced).timestamp())}",
        "Link": f'<{POLICY}>; rel="deprecation"',
    }
    if entry.not_removed_before is not None:
        out["Sunset"] = format_datetime(_midnight(entry.not_removed_before), usegmt=True)
    return out


def headers_for(method: str, path: str | None, register: Register | None = None) -> dict[str, str]:
    """What to add to the response of ``method`` on the route ``path`` (its
    template, with the API's prefix), or nothing."""
    if not path:
        return {}
    entry = (register or current()).route(method, path)
    return headers(entry) if entry else {}
