"""Provisions of a framework that are about the test itself, and what an
engagement's records show of each.

Most of a framework is mapped by weakness: a finding bears on a control
(app/compliance.py). A few provisions are about the test instead: that a
penetration test is done, by what method, and that what it found is
retested (PCI DSS requirement 11.4), or that improvements are identified
from security tests (NIST CSF, ID.IM-02). A finding cannot be mapped to
those. The engagement can, and only as far as its records go.

Which record bears on which provision is a table of this product's own
(``riftscope_engagement_provisions.json``), read like the table of a
method's phases (app/methods.py) and held to the same rule: a provision is
stated on a record that exists, never beyond the product's reach, and one
only a person can speak to says so.

    on_record   a record named for the provision exists; reach whole
    in_part     a record exists; the product goes part of the way
    no_record   no record named for it exists for this engagement
    not_done    the product does not do what the provision is about
    person      the product keeps no record of it: a person states it

What is stated is that the engagement's records bear on a provision. Whether
the entity meets the provision is an assessor's to judge, and nothing here
says it. docs/adr/0021-standards-registry.md, part 10.
"""

from __future__ import annotations

from typing import Any

from app import compliance, methods
from app import standards_registry as registry

CROSSWALK = "riftscope_engagement_provisions"
PERSON = "person"
STATES = (*methods.STATES, PERSON)
_REACH = (methods.WHOLE, methods.PART, methods.NONE, PERSON)
# Where a provision's subject comes from: the publisher's own text in the
# installed file, or a short description of ours.
OURS, PUBLISHER = "ours", "publisher"


def crosswalk() -> registry.Standard | None:
    """The table in its newest version, or None where none is installed."""
    versions = registry.versions(CROSSWALK)
    return registry.get(CROSSWALK, versions[-1]) if versions else None


def _published(framework: registry.Standard, provision: str) -> str:
    """A provision's text as the framework's own file has it: among the
    controls a finding is mapped to, or in the rest the file carries."""
    document = framework.document
    for part in ("core", "controls"):
        found = (document.get(part) or {}).get(provision)
        if isinstance(found, dict):
            found = found.get("en")
        if found:
            return str(found)
    return ""


@registry.cached
def _table() -> dict[str, Any]:
    """The table, held to the frameworks it names: a reach is one of four, a
    record is one the product keeps and has words in the table, a provision
    that stands on no record is not done or a person's, and a subject said
    to be the publisher's is in the publisher's file."""
    read = crosswalk()
    if read is None:
        return {}
    document, file = read.document, read.path.name
    named: set[str] = set()
    for key, entries in (document.get("provisions") or {}).items():
        version = str((document.get("written_for") or {}).get(key) or "")
        if not version:
            raise methods.MethodsError(f"{file}: {key} has provisions and no version")
        framework = registry.find(key, version)
        for provision, entry in entries.items():
            where = f"{file}: {key} {provision}"
            if entry.get("reach") not in _REACH:
                raise methods.MethodsError(f"{where}: reach {entry.get('reach')!r}")
            unknown = [r for r in entry.get("records") or [] if r not in methods.RECORDS]
            if unknown:
                raise methods.MethodsError(f"{where}: unknown records {unknown}")
            if (entry["reach"] in (methods.NONE, PERSON)) != (not entry.get("records")):
                raise methods.MethodsError(
                    f"{where}: a provision that is not done or is a person's names no "
                    "record, and any other names at least one"
                )
            if entry.get("subject_is") not in (OURS, PUBLISHER):
                raise methods.MethodsError(f"{where}: whose words the subject is")
            if entry["subject_is"] == OURS and not (entry.get("subject") or {}).get("en"):
                raise methods.MethodsError(f"{where}: no subject")
            if (
                entry["subject_is"] == PUBLISHER
                and framework is not None
                and not _published(framework, provision)
            ):
                raise methods.MethodsError(f"{where}: not in {framework.path.name}")
            named |= set(entry.get("records") or [])
    methods.check_words(file, document, named)
    return document


def state(reach: str, on_record: bool) -> str:
    return PERSON if reach == PERSON else methods.state(reach, on_record)


def statement(
    frameworks: tuple[str, ...] | list[str], records: dict[str, int], lang: str = "en"
) -> list[dict[str, Any]]:
    """For each framework among ``frameworks`` the table has provisions for,
    in the version it was written for where that version is installed: each
    provision with its subject, whose words the subject is, how it stands for
    an engagement whose records are ``records``, and what is left to the
    entity. Nothing for a framework the project is not held to."""
    table = _table()
    labels = table.get("records") or {}
    out = []
    for key, entries in (table.get("provisions") or {}).items():
        if key not in frameworks:
            continue
        framework = registry.find(key, str((table.get("written_for") or {}).get(key) or ""))
        if framework is None:
            continue
        known = compliance.all_frameworks().get(key)
        rows = []
        for provision, entry in entries.items():
            shown = methods.on_record(entry, labels, records, lang)
            ours = entry["subject_is"] == OURS
            rows.append(
                {
                    "provision": provision,
                    "subject": methods.words(entry.get("subject"), lang)
                    if ours
                    else _published(framework, provision),
                    "subject_is": entry["subject_is"],
                    "reach": entry["reach"],
                    "state": state(entry["reach"], bool(shown)),
                    "records": shown,
                    "limit": methods.words(entry.get("limit"), lang),
                }
            )
        out.append(
            {
                "framework": key,
                "version": framework.version,
                "title": framework.title,
                "short": known.short if known is not None else framework.title,
                "provisions": rows,
            }
        )
    return out


def manifest_entry() -> dict[str, Any] | None:
    """The table, as a report's list of standards names it."""
    read = crosswalk()
    if read is None:
        return None
    return {
        "standard": read.id,
        "version": read.version,
        "title": read.title,
        "source": read.source,
        "file": read.file,
        "sha256": read.sha256,
    }
