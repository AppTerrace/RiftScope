"""Finding triage & remediation logic: the lifecycle state machine and the
priority proposal. Pure functions — no I/O."""

from __future__ import annotations

from app.enums import (
    Confidence,
    DataSensitivity,
    FindingStatus,
    Priority,
    Severity,
)

# Allowed lifecycle transitions. confirm/reject live at OPEN; remediation flows
# from CONFIRMED; RISK_ACCEPTED and FALSE_POSITIVE are reachable from any active
# state and can be revoked back to OPEN.
_ACTIVE = (
    FindingStatus.OPEN,
    FindingStatus.CONFIRMED,
    FindingStatus.ASSIGNED,
    FindingStatus.IN_PROGRESS,
    FindingStatus.FIX_CLAIMED,
    FindingStatus.RETEST,
    FindingStatus.REOPENED,
)

ALLOWED_TRANSITIONS: dict[FindingStatus, set[FindingStatus]] = {
    FindingStatus.OPEN: {
        FindingStatus.CONFIRMED,
        FindingStatus.FALSE_POSITIVE,
        FindingStatus.RISK_ACCEPTED,
    },
    FindingStatus.CONFIRMED: {
        FindingStatus.ASSIGNED,
        FindingStatus.OPEN,
        FindingStatus.FALSE_POSITIVE,
        FindingStatus.RISK_ACCEPTED,
    },
    FindingStatus.ASSIGNED: {
        FindingStatus.IN_PROGRESS,
        FindingStatus.CONFIRMED,
        FindingStatus.RISK_ACCEPTED,
        FindingStatus.FALSE_POSITIVE,
    },
    FindingStatus.IN_PROGRESS: {
        FindingStatus.FIX_CLAIMED,
        FindingStatus.ASSIGNED,
        FindingStatus.RISK_ACCEPTED,
    },
    FindingStatus.FIX_CLAIMED: {FindingStatus.RETEST, FindingStatus.IN_PROGRESS},
    # RETEST transitions to CLOSED / REOPENED are driven by the retest result,
    # but a human may also resolve manually.
    FindingStatus.RETEST: {FindingStatus.CLOSED, FindingStatus.REOPENED, FindingStatus.IN_PROGRESS},
    FindingStatus.REOPENED: {
        FindingStatus.ASSIGNED,
        FindingStatus.IN_PROGRESS,
        FindingStatus.RISK_ACCEPTED,
        FindingStatus.FALSE_POSITIVE,
    },
    FindingStatus.CLOSED: {FindingStatus.REOPENED},
    FindingStatus.REMEDIATED: {FindingStatus.REOPENED},  # back-compat alias of CLOSED
    FindingStatus.RISK_ACCEPTED: {FindingStatus.OPEN, FindingStatus.REOPENED},
    FindingStatus.FALSE_POSITIVE: {FindingStatus.OPEN},
}


def can_transition(current: FindingStatus, target: FindingStatus) -> bool:
    if current == target:
        return True
    return target in ALLOWED_TRANSITIONS.get(current, set())


_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


_PRIORITY_UP = {Priority.P4: Priority.P3, Priority.P3: Priority.P2, Priority.P2: Priority.P1}


def propose_priority(
    severity: Severity,
    confidence: Confidence,
    sensitivity: DataSensitivity | None = None,
    *,
    exploited: bool = False,
) -> Priority:
    """Propose P1–P4 from severity, confidence and (if known) data sensitivity.

    Sensitive data or high confidence bumps borderline findings up a band.
    ``exploited``: the finding names a CVE that is known to be exploited (the
    CVE feed's ``kev`` mark, app/scanning/cve_feed.py) — one band higher: of
    two findings rated alike, the one attackers are using is fixed first."""
    sensitive = sensitivity in (DataSensitivity.CONFIDENTIAL, DataSensitivity.RESTRICTED)
    high_conf = confidence == Confidence.HIGH

    if severity == Severity.CRITICAL:
        priority = Priority.P1
    elif severity == Severity.HIGH:
        priority = Priority.P1 if (high_conf or sensitive) else Priority.P2
    elif severity == Severity.MEDIUM:
        priority = Priority.P2 if sensitivity == DataSensitivity.RESTRICTED else Priority.P3
    elif severity == Severity.LOW:
        priority = Priority.P3 if sensitive else Priority.P4
    else:
        priority = Priority.P4
    return _PRIORITY_UP.get(priority, priority) if exploited else priority


def is_active(status: FindingStatus) -> bool:
    return status in _ACTIVE


def is_lead(status: FindingStatus, confidence: Confidence, manual: bool = False) -> bool:
    """Whether a finding is a lead: something an engine reported without being
    sure of it, that no person has looked at.

    A finding is established when the engine is sure (high confidence), when a
    person wrote it down, or when a person took a decision on it — confirmed
    it, accepted its risk, called it false, had it fixed. Everything else is a
    lead. A report's body, its numbers and its risk rating carry what is
    established; the leads are listed apart, for the tester, until one is
    confirmed or dismissed."""
    return status == FindingStatus.OPEN and confidence != Confidence.HIGH and not manual
