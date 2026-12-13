"""The testing methods a report names, and which of their phases the
engagement's own records show.

A method is a data file of kind ``phases`` (``app/standards/ptes_1.0.json``,
``nist_sp_800_115_2008.json``, read through ``app/standards_registry.py``): its
phases by name, in its order, as its publisher states them.

Neither publisher says which record of a tool shows that a phase was carried
out. That table is this product's own (``riftscope_method_phases.json``): for
each phase, the records of an engagement that count toward it, how far the
product goes in the phase at most (``reach``), and what it leaves undone
whatever the engagement. It names the version of each method it was written
for, and that version is the one read: a newer one installed beside it is
named in no report until a table is written for it.

What a report then says of a phase is one of four things, and never more than
its records carry:

    on_record   a record named for the phase exists, and the product's
                reach in the phase is whole
    in_part     a record exists, and the product goes only part of the way
    no_record   no record named for the phase exists for this engagement
    not_done    the product does not do this phase at all

Naming a method is not a statement that it was followed in full, and nothing
here says so. docs/adr/0021-standards-registry.md, part 9.
"""

from __future__ import annotations

from typing import Any

from app import standards_registry as registry

CROSSWALK = "riftscope_method_phases"
ON_RECORD, IN_PART, NO_RECORD, NOT_DONE = "on_record", "in_part", "no_record", "not_done"
STATES = (ON_RECORD, IN_PART, NO_RECORD, NOT_DONE)
WHOLE, PART, NONE = "whole", "part", "none"
# The records of an engagement a table may name. Each is a count the report's
# dataset already holds (app/reporting/dataset.py, ``_method_records``); a
# table that names another is refused when it is read.
RECORDS = (
    "roe_signed",
    "targets_verified",
    "places_known",
    "requests_reads",
    "requests_probes",
    "scans_completed",
    "cases_tested",
    "design_rules",
    "requests_attack",
    "attack_scans",
    "report",
    # Named by the table of provisions about the test itself
    # (app/provisions.py), not by a method's phases.
    "retests",
    "findings_reported",
)


class MethodsError(ValueError):
    """A table of phases that cannot be read against the methods installed."""


def crosswalk() -> registry.Standard | None:
    """The table in its newest version, or None where none is installed."""
    versions = registry.versions(CROSSWALK)
    return registry.get(CROSSWALK, versions[-1]) if versions else None


@registry.cached
def _table() -> dict[str, Any]:
    """The table, held to the methods it names: every phase of a method has
    an entry and no entry names a phase the method lacks, a reach is one of
    three, and a record is one the product keeps."""
    read = crosswalk()
    if read is None:
        return {}
    document = read.document
    for method, version in (document.get("written_for") or {}).items():
        found = registry.find(method, str(version))
        if found is None:
            continue
        if found.kind != registry.PHASES:
            raise MethodsError(f"{read.path.name}: {method} {version} is not a method")
        entries = (document.get("methods") or {}).get(method) or {}
        phases = [str(p.get("key") or "") for p in found.document.get("phases") or []]
        if set(entries) != set(phases):
            raise MethodsError(
                f"{read.path.name}: {method} {version} has the phases {sorted(phases)}, "
                f"the table has {sorted(entries)}"
            )
        for key, entry in entries.items():
            if entry.get("reach") not in (WHOLE, PART, NONE):
                raise MethodsError(
                    f"{read.path.name}: {method}.{key}: reach {entry.get('reach')!r}"
                )
            unknown = [r for r in entry.get("records") or [] if r not in RECORDS]
            if unknown:
                raise MethodsError(f"{read.path.name}: {method}.{key}: unknown records {unknown}")
            if (entry["reach"] == NONE) != (not entry.get("records")):
                raise MethodsError(
                    f"{read.path.name}: {method}.{key}: a phase that is not done names no "
                    "record, and one that is done names at least one"
                )
    named = {
        record
        for entries in (document.get("methods") or {}).values()
        for entry in entries.values()
        for record in entry.get("records") or []
    }
    check_words(read.path.name, document, named)
    return document


def check_words(file: str, document: dict[str, Any], named: set[str]) -> None:
    """Every record a table names has its words in the table, in English at
    least: a record with none would be stated as an empty line."""
    labels = document.get("records") or {}
    missing = sorted(r for r in named if not (labels.get(r) or {}).get("en"))
    if missing:
        raise MethodsError(f"{file}: no words for the records {missing}")


def installed() -> list[registry.Standard]:
    """The methods a report names: each in the version the table was written
    for, where that version is installed, in the table's order."""
    out = []
    for method, version in (_table().get("written_for") or {}).items():
        found = registry.find(method, str(version))
        if found is not None:
            out.append(found)
    return out


def words(entry: dict[str, Any] | None, lang: str) -> str:
    entry = entry or {}
    return str(entry.get(lang) or entry.get("en") or "")


def state(reach: str, on_record: bool) -> str:
    if reach == NONE:
        return NOT_DONE
    if not on_record:
        return NO_RECORD
    return ON_RECORD if reach == WHOLE else IN_PART


def on_record(
    entry: dict[str, Any], labels: dict[str, Any], records: dict[str, int], lang: str
) -> list[dict[str, Any]]:
    """The records an entry of a table names that exist for an engagement,
    each in the table's words."""
    return [
        {
            "key": name,
            "n": int(records.get(name) or 0),
            "text": words(labels.get(name), lang).format(n=f"{int(records[name]):,}"),
        }
        for name in entry.get("records") or []
        if int(records.get(name) or 0) > 0
    ]


def statement(records: dict[str, int], lang: str = "en") -> list[dict[str, Any]]:
    """For each method installed, its phases in its own order, each with how
    it stands for an engagement whose records are ``records`` (a count per
    name of :data:`RECORDS`; a name that is absent counts as nothing), the
    records it stands on, and what the product leaves undone in it."""
    table = _table()
    labels = table.get("records") or {}
    out = []
    for method in installed():
        entries = (table.get("methods") or {}).get(method.id) or {}
        phases = []
        for phase in method.document.get("phases") or []:
            entry = entries[phase["key"]]
            shown = on_record(entry, labels, records, lang)
            phases.append(
                {
                    "key": phase["key"],
                    "name": str(phase.get("name_id" if lang == "id" else "name") or phase["name"]),
                    "section": str(phase.get("section") or ""),
                    "reach": entry["reach"],
                    "state": state(entry["reach"], bool(shown)),
                    "records": shown,
                    "limit": words(entry.get("limit"), lang),
                }
            )
        out.append(
            {
                "id": method.id,
                "version": method.version,
                "title": str(
                    method.document.get("standard_id" if lang == "id" else "standard")
                    or method.title
                ),
                "short": str(method.document.get("short") or method.title),
                "phases": phases,
            }
        )
    return out


def manifest_entries() -> list[dict[str, Any]]:
    """The methods and the table, as a report's list of standards names them."""
    out: list[dict[str, Any]] = [
        {
            "standard": read.id,
            "version": read.version,
            "title": read.title,
            "source": read.published_at,
            "retrieved": read.retrieved,
            "file": read.file,
            "sha256": read.sha256,
        }
        for read in installed()
    ]
    table = crosswalk()
    if out and table is not None:
        out.append(
            {
                "standard": table.id,
                "version": table.version,
                "title": table.title,
                "source": table.source,
                "file": table.file,
                "sha256": table.sha256,
            }
        )
    return out
