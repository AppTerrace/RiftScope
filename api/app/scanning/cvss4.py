"""CVSS v4.0 scoring and proposal.

Scoring uses the maintained `cvss` library (FIRST.org-conformant). Proposal
translates the deterministic engine's CVSS 3.1 vector into a 4.0 vector the
human reviewer then confirms or edits — the AI/engine proposes, a human
decides. No network I/O.
"""

from __future__ import annotations

from cvss import CVSS4
from cvss.exceptions import CVSS4Error

from app.enums import Severity

_SEVERITY_FROM_LABEL = {
    "none": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}

# Fallback 4.0 vectors by qualitative severity, used when there is no 3.1 vector
# to translate (e.g. a manually entered finding). Each one scores inside the
# band it stands for, so the number proposed next to "Low" is a Low one.
_TEMPLATE_BY_SEVERITY: dict[Severity, str] = {
    Severity.CRITICAL: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    Severity.HIGH: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N",
    Severity.MEDIUM: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
    Severity.LOW: "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
    Severity.INFO: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
}

# CVSS 3.1 -> 4.0 user-interaction mapping (3.1 has N/R; 4.0 has N/P/A).
_UI_31_TO_40 = {"N": "N", "R": "P"}


def is_valid(vector: str) -> bool:
    try:
        CVSS4(vector)
        return True
    except (CVSS4Error, Exception):  # noqa: BLE001 — any parse failure is "invalid"
        return False


def score(vector: str) -> tuple[float, Severity]:
    """Return (base score, qualitative severity) for a CVSS 4.0 vector.

    Returns (0.0, INFO) for an unparseable vector."""
    try:
        c = CVSS4(vector)
        base = float(c.base_score)
        label = c.severities()[0].lower()
    except (CVSS4Error, Exception):  # noqa: BLE001
        return 0.0, Severity.INFO
    return base, _SEVERITY_FROM_LABEL.get(label, Severity.INFO)


def _parse_31(vector: str) -> dict[str, str]:
    return {k: v for part in vector.split("/") if ":" in part for k, v in [part.split(":", 1)]}


def propose_from_cvss31(vector_31: str, severity: Severity) -> str:
    """Translate a CVSS 3.1 vector to a proposed 4.0 vector.

    AV/AC/PR carry over; UI R->P; C/I/A map to VC/VI/VA; AT and the subsequent-
    system metrics (SC/SI/SA) default to N for a human to refine. Falls back to a
    severity template when the 3.1 vector is missing or unparseable. A vector
    that is already a valid 4.0 one (a Nuclei template's) is its own proposal.
    """
    if isinstance(vector_31, str) and vector_31.strip().startswith("CVSS:4.0/"):
        given = vector_31.strip()
        if is_valid(given):
            return given
    m = _parse_31(vector_31) if vector_31 else {}
    needed = ("AV", "AC", "PR", "UI", "C", "I", "A")
    if not all(k in m for k in needed):
        return _TEMPLATE_BY_SEVERITY[severity]
    proposed = (
        f"CVSS:4.0/AV:{m['AV']}/AC:{m['AC']}/AT:N/PR:{m['PR']}"
        f"/UI:{_UI_31_TO_40.get(m['UI'], 'N')}"
        f"/VC:{m['C']}/VI:{m['I']}/VA:{m['A']}/SC:N/SI:N/SA:N"
    )
    return proposed if is_valid(proposed) else _TEMPLATE_BY_SEVERITY[severity]
