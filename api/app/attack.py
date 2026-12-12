"""MITRE ATT&CK techniques, and which of them a finding is mapped to.

ATT&CK is a data file (``app/standards/mitre_attack_<version>.json``, read
through ``app/standards_registry.py``): the Enterprise domain's tactics and
techniques, by identifier and name.

MITRE publishes no table from a weakness to a technique. The one used here is
this product's own (``riftscope_attack_crosswalk.json``): for each weakness
class of ``riftscope_weakness_classes.json``, the techniques an adversary uses
with a weakness of that class, the reason, and the sentence of the
technique's own description the reason rests on. A class with no technique
says why. The crosswalk names the ATT&CK version it was written for, and that
version is the one read: a newer ATT&CK installed beside it moves no mapping
until a crosswalk is written for it.

A mapping says what an adversary could do with the weakness that was found.
It does not say that anyone did.
"""

from __future__ import annotations

from typing import Any

from app import compliance
from app import standards_registry as registry

ATTACK = "mitre_attack"
CROSSWALK = "riftscope_attack_crosswalk"
# Where a mapping came from, as a mapping row says it (app/mappings.py): the
# crosswalk is our reading.
ORIGIN = "ours"


@registry.cached
def _crosswalk() -> dict[str, Any]:
    versions = registry.versions(CROSSWALK)
    return registry.get(CROSSWALK, versions[-1]).document if versions else {}


def crosswalk() -> registry.Standard | None:
    """The crosswalk in its newest version, or None where none is installed."""
    versions = registry.versions(CROSSWALK)
    return registry.get(CROSSWALK, versions[-1]) if versions else None


def installed() -> registry.Standard | None:
    """The ATT&CK version the crosswalk was written for, where it is
    installed; None otherwise, and then no finding is mapped to a technique."""
    wanted = str((_crosswalk().get("written_for") or {}).get(ATTACK) or "")
    return registry.find(ATTACK, wanted) if wanted else None


def technique(technique_id: str) -> dict[str, Any] | None:
    """A technique of the installed version: its name and its tactics by
    name; None for an identifier that version does not hold."""
    read = installed()
    if read is None:
        return None
    found = (read.document.get("techniques") or {}).get(technique_id)
    if found is None:
        return None
    tactics = read.document.get("tactics") or {}
    return {
        "id": technique_id,
        "name": str(found.get("name") or ""),
        "tactics": [
            str((tactics.get(t) or {}).get("name") or t) for t in found.get("tactics") or []
        ],
    }


def name(technique_id: str) -> str:
    found = technique(technique_id)
    return str(found["name"]) if found else ""


def of_class(key: str) -> list[str]:
    """The techniques the crosswalk names for a weakness class; those the
    installed ATT&CK version holds."""
    entry = (_crosswalk().get("classes") or {}).get(key) or {}
    return [t for t in entry.get("techniques") or [] if technique(t) is not None]


def why(key: str) -> str:
    """The crosswalk's reason for a class: for its techniques, or for none."""
    return str(((_crosswalk().get("classes") or {}).get(key) or {}).get("why") or "")


def of_finding(cwe: str, *, has_cve: bool = False, mobile: bool = False) -> dict[str, str]:
    """The techniques a finding is mapped to, each with what it rests on
    (``class:<key>``): by the class of its weakness, and, for a known
    vulnerability in a component, by the class of those.

    Nothing for a finding on a mobile app: the file read is the Enterprise
    domain. Nothing for a weakness that belongs to no class: a class is not
    guessed from a Top 10 category here."""
    if mobile or installed() is None:
        return {}
    out: dict[str, str] = {}
    topic = compliance.topic_for(cwe, "")
    keys = [topic.key] if topic is not None else []
    known = compliance.known_vulnerability_class()
    if has_cve and known not in keys:
        keys.append(known)
    for key in keys:
        for found in of_class(key):
            out.setdefault(found, f"class:{key}")
    return out
