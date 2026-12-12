"""What a person writes on a finding: which of it they may change, and how it
is checked and masked before it is stored or recorded.

A finding a person entered (by hand, or by importing another tool's result) is
theirs to rewrite. A finding an engine filed is not: its title, evidence and
proof are what the engine observed, and the next scan writes them again. A
person adds to it instead — steps, impact, a fix, references, the testing-guide
case, and a title of their own that is shown in place of the engine's.
"""

from __future__ import annotations

from typing import Any

from app import cwe as cwe_list
from app import methodology
from app import redaction as shared_redaction
from app.models import Finding
from app.scanning.normalize import storable

# What a person wrote and may rewrite, on a finding a person entered.
PERSON_FIELDS: tuple[str, ...] = (
    "title",
    "description",
    "evidence",
    "cwe",
    "cve",
    "owasp_category",
    "endpoint",
    "param",
    "severity",
)
# What a person adds to any finding.
ADDED_FIELDS: tuple[str, ...] = (
    "steps_to_reproduce",
    "impact",
    "tester_remediation",
    "tester_references",
    "test_case_id",
)
# Captured material rather than prose: a request, an answer, a command. Masked
# when it is stored, as an engine's evidence is.
MASKED_FIELDS = frozenset({"evidence", "steps_to_reproduce"})

# The longest value an audit entry keeps of one field, before and after.
AUDIT_VALUE_MAX = 1000


def editable_fields(finding: Finding) -> tuple[str, ...]:
    """The fields of ``finding`` a person may change."""
    if finding.is_manual:
        return (*PERSON_FIELDS, *ADDED_FIELDS)
    return ("title_override", *ADDED_FIELDS)


def mask(text: object) -> str:
    """``text`` as it may be stored: what the database cannot hold taken out,
    and secrets masked by the rules an engine's evidence is masked by."""
    return shared_redaction.redact(storable(text), skip=shared_redaction.EVIDENCE_SKIP).text


def cwe(value: str, *, was: str = "") -> str:
    """A weakness a person typed, as the findings write it ("CWE-79"), from
    "79", "cwe-79" or "CWE 79"; "" for none. ``ValueError`` with the reason
    for text that is no identifier and for one the installed CWE list does
    not hold or does not allow for classifying a vulnerability (app/cwe.py).
    ``was`` is what the finding carried: left as it was, it is not refused."""
    return cwe_list.typed(storable(value), was=was)


def test_case(value: str) -> str:
    """The id of a case of the testing-guide catalog, as the catalog writes
    it, or "" for none. ``ValueError`` for an id the catalog does not hold."""
    value = value.strip()
    if not value:
        return ""
    by_upper = {item_id.upper(): item_id for item_id in methodology.by_id()}
    found = by_upper.get(value.upper())
    if found is None:
        raise ValueError(f"{value} is not a case of the testing-guide catalog (WSTG-INPV-05)")
    return found


def audit_value(value: Any) -> Any:
    """One field's value as an audit entry keeps it: masked, and cut to
    size. The log is read by more people than the finding and is never
    rewritten, so a secret typed into a finding must not reach it."""
    if isinstance(value, list):
        return [audit_value(v) for v in value[:20]]
    if isinstance(value, dict):
        return {str(k): audit_value(v) for k, v in value.items()}
    if hasattr(value, "value") and not isinstance(value, str):
        value = value.value  # an enum
    if isinstance(value, str):
        text = mask(value)
        return text if len(text) <= AUDIT_VALUE_MAX else text[:AUDIT_VALUE_MAX] + "…[cut]"
    return value
