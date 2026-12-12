"""The CWE list this installation carries, and what it says of an identifier.

The list is a data file (``app/standards/cwe_<version>.json``, read through
``app/standards_registry.py``): each entry's identifier, name and status, and
for a weakness MITRE's note on whether it may be used to classify a
vulnerability. A newer list is a newer file; nothing here names a version.

Two things are done with it:

- **A weakness a person types is checked.** An identifier the list does not
  hold, one it has deprecated, a grouping or a view, and a weakness it
  prohibits for classifying a vulnerability are refused, with the list's own
  reason (``typed``).
- **A weakness an engine or another tool filed is kept as filed**, and what
  the list says of it is shown beside it (``state``): a scanner's result is
  not rewritten, and a report says how many of its findings carry an
  identifier the list does not allow.

What is ours and not the list's is in ``riftscope_cwe_choices.json``: the
identifier that stands for "no weakness class", the shorter names a report
prints, and the deprecated identifiers this product's own checks still file.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from app import standards_registry as registry

CWE = "cwe"
CHOICES = "riftscope_cwe_choices"

# What the list says of an identifier (``state``).
NONE = "none"  # no weakness class: "" or the identifier that stands for none
MALFORMED = "malformed"  # not an identifier at all
UNKNOWN = "unknown"  # not in the list
GROUPING = "grouping"  # a grouping (a category), not a weakness
VIEW = "view"  # a view, not a weakness
DEPRECATED = "deprecated"
PROHIBITED = "prohibited"
DISCOURAGED = "discouraged"
REVIEW = "allowed_with_review"
ALLOWED = "allowed"

# The states in which an identifier does not classify a vulnerability by the
# list's own word: what a person may not type, and what a report counts.
NOT_FOR_CLASSIFYING = frozenset({UNKNOWN, GROUPING, VIEW, DEPRECATED, PROHIBITED})

_USAGE = {
    "Allowed": ALLOWED,
    "Allowed-with-Review": REVIEW,
    "Discouraged": DISCOURAGED,
    "Prohibited": PROHIBITED,
}
_WRITTEN = re.compile(r"(?i)^(?:cwe[-\s]?)?(\d{1,7})$")


@dataclass(frozen=True)
class Entry:
    """One entry of the list."""

    number: int
    name: str
    kind: str  # weakness, grouping or view
    status: str  # the list's own word: Stable, Draft, Incomplete, Deprecated, Obsolete
    usage: str = ""  # a weakness only: Allowed, Allowed-with-Review, Discouraged, Prohibited
    abstraction: str = ""  # a weakness only: Pillar, Class, Base, Variant, Compound
    rationale: str = ""  # MITRE's reason, where the usage is anything but Allowed
    description: str = ""  # a deprecated weakness only: what to consider instead

    @property
    def id(self) -> str:
        return f"CWE-{self.number}"

    @property
    def state(self) -> str:
        if self.kind == "grouping":
            return GROUPING
        if self.kind == "view":
            return VIEW
        if self.status == "Deprecated":
            return DEPRECATED
        return _USAGE.get(self.usage, ALLOWED)


def installed() -> registry.Standard:
    """The newest CWE list installed."""
    versions = registry.versions(CWE)
    if not versions:
        raise registry.RegistryError("no CWE list is installed")
    return registry.get(CWE, versions[-1])


def version() -> str:
    return installed().version


def title() -> str:
    """The list as a sentence names it: "CWE List Version 5.0"."""
    return f"CWE List Version {version()}"


@registry.cached
def _choices() -> dict[str, Any]:
    versions = registry.versions(CHOICES)
    return registry.get(CHOICES, versions[-1]).document if versions else {}


def none_id() -> str:
    """The identifier findings carry for "no weakness class"."""
    return str((_choices().get("no_class") or {}).get("id") or "CWE-0")


def still_filed() -> dict[str, dict[str, Any]]:
    """The identifiers the list no longer allows that this product's own
    checks still file, each with why and what the list says to consider."""
    return dict(_choices().get("still_filed") or {})


def number(value: object) -> int | None:
    """The number of an identifier written "CWE-79", "cwe 79" or "79"."""
    m = _WRITTEN.match(str(value or "").strip())
    return int(m.group(1)) if m else None


def entry(value: object) -> Entry | None:
    """What the installed list holds for ``value``, or None."""
    n = number(value)
    if n is None:
        return None
    document = installed().document
    key = str(n)
    found = (document.get("weaknesses") or {}).get(key)
    if found is not None:
        return Entry(
            number=n,
            name=str(found.get("name") or ""),
            kind="weakness",
            status=str(found.get("status") or ""),
            usage=str(found.get("usage") or ""),
            abstraction=str(found.get("abstraction") or ""),
            rationale=str(found.get("rationale") or ""),
            description=str(found.get("description") or ""),
        )
    for kind, section in (("grouping", "groupings"), ("view", "views")):
        found = (document.get(section) or {}).get(key)
        if found is not None:
            return Entry(
                number=n,
                name=str(found.get("name") or ""),
                kind=kind,
                status=str(found.get("status") or ""),
            )
    return None


def state(value: object) -> str:
    """What the installed list says of ``value``."""
    text = str(value or "").strip()
    if not text or text.upper() == none_id():
        return NONE
    if number(text) is None:
        return MALFORMED
    found = entry(text)
    return found.state if found else UNKNOWN


def name(value: object) -> str:
    """The list's own name of ``value``, or ""."""
    found = entry(value)
    return found.name if found else ""


def short_name(value: object) -> str:
    """The name a report prints beside an identifier: the shorter one of ours
    where we wrote one, the list's own otherwise, "" for one it does not hold."""
    ours = (_choices().get("names") or {}).get(str(value or ""))
    return str(ours) if ours else name(value)


def why_not(value: object) -> str:
    """Why ``value`` does not classify a vulnerability, as a person reads it;
    "" where it does (or is no identifier at all)."""
    what = state(value)
    if what not in NOT_FOR_CLASSIFYING:
        return ""
    n = number(value)
    found = entry(value)
    if found is None:
        return f"CWE-{n} is not in {title()}"
    if what == GROUPING:
        return (
            f"{found.id} ({found.name}) is a grouping, not a weakness: {title()} prohibits "
            "classifying a vulnerability by it"
        )
    if what == VIEW:
        return f"{found.id} ({found.name}) is a view of the list, not a weakness"
    if what == DEPRECATED:
        said = found.description or found.rationale
        return f"{found.id} is deprecated in {title()}" + (f": {said}" if said else "")
    reason = f" {found.rationale}" if found.rationale else ""
    return (
        f"{found.id} ({found.name}): {title()} prohibits classifying a vulnerability by it.{reason}"
    )


def typed(value: object, *, was: str = "") -> str:
    """A weakness a person typed, as findings store it ("CWE-79"; "" for none).

    ``ValueError`` with the reason for text that is no identifier, and for an
    identifier the installed list does not hold or does not allow. ``was`` is
    what the finding carried before: a value left as it was is not checked
    again, so a finding another tool filed under a grouping can still have its
    other fields changed."""
    text = str(value or "").strip()
    if not text:
        return ""
    n = number(text)
    if n is None:
        raise ValueError("A weakness is written like CWE-79; leave it empty for none")
    written = f"CWE-{n}"
    if written in (was, none_id()):
        return written
    reason = why_not(written)
    if reason:
        raise ValueError(reason)
    return written


def shown(value: object) -> dict[str, str]:
    """What the product shows beside a finding's weakness: the list's name of
    it, what the list says of it, and which list said so."""
    what = state(value)
    return {
        "name": name(value),
        "state": what,
        "list_version": version(),
        "why_not": why_not(value),
    }
