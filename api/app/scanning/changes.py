"""What a scan changed, and how two scans of a target differ.

``summarize`` runs when a scan completes and compares it with the target's
previous completed scan:

  - **new** — findings this run reported for the first time;
  - **reopened** — findings a human had closed as fixed that this run saw again;
  - **no longer observed** — findings the previous run reported that this run
    did not, counted only when this run could have seen them
    (``findings_scope.could_reobserve``): a narrower scan does not make the
    findings it did not look for "gone".

``compare`` is the on-demand, symmetric view: which findings only scan A
reported, which only scan B, and which both.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.enums import FindingStatus, ScanStatus, Severity
from app.findings_scope import could_reobserve
from app.models import Finding, Scan

# Enough to read at the top of a dialog; the counts carry the full totals.
MAX_LISTED = 50

_SEVERITY_ORDER = {
    s: i
    for i, s in enumerate(
        [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
    )
}
# A human closed these as fixed; the runner reopens them when they show up again.
_RESOLVED = frozenset({FindingStatus.CLOSED.value, FindingStatus.REMEDIATED.value})


def snapshot(db: Session, scan: Scan) -> dict[str, str]:
    """Each of the target's findings and its status, taken before the run so
    the summary can tell which ones this run reopened."""
    rows = db.execute(select(Finding.id, Finding.status).where(Finding.target_id == scan.target_id))
    return {str(fid): FindingStatus(status).value for fid, status in rows}


def previous_completed(db: Session, scan: Scan) -> Scan | None:
    """The target's most recent completed scan before this one."""
    return db.scalar(
        select(Scan)
        .where(
            Scan.target_id == scan.target_id,
            Scan.status == ScanStatus.COMPLETED,
            Scan.id != scan.id,
        )
        .order_by(Scan.finished_at.desc().nulls_last(), Scan.created_at.desc())
        .limit(1)
    )


def _brief(f: Finding) -> dict[str, Any]:
    return {
        "id": str(f.id),
        "title": f.title,
        "severity": Severity(f.severity).value,
        "status": FindingStatus(f.status).value,
        "endpoint": f.endpoint,
        "cwe": f.cwe,
    }


def _ranked(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (_SEVERITY_ORDER.get(f.severity, 9), f.title))


def _load(db: Session, ids: set[str]) -> dict[str, Finding]:
    wanted = []
    for raw in ids:
        try:
            wanted.append(uuid.UUID(raw))
        except ValueError:
            continue
    if not wanted:
        return {}
    return {str(f.id): f for f in db.scalars(select(Finding).where(Finding.id.in_(wanted)))}


def summarize(
    db: Session,
    scan: Scan,
    before: dict[str, str] | None = None,
    *,
    suppressed: int = 0,
    rule_suggested: int = 0,
) -> dict[str, Any]:
    """The change summary stored on a completed scan (``Scan.summary``).

    ``before`` is :func:`snapshot` taken before the run; without it nothing is
    counted as reopened. ``suppressed`` and ``rule_suggested`` are what the
    store says the false-positive rules did with the run's new findings."""
    previous = previous_completed(db, scan)
    now_ids = {str(i) for i in (scan.finding_ids or [])}
    prev_ids = {str(i) for i in (previous.finding_ids or [])} if previous is not None else set()
    findings = _load(db, now_ids | prev_ids)
    before = before or {}

    seen = [f for fid, f in findings.items() if fid in now_ids]
    new = [f for f in seen if f.first_scan_id == scan.id]
    reopened = [f for f in seen if before.get(str(f.id)) in _RESOLVED]
    missing = [f for fid, f in findings.items() if fid in prev_ids and fid not in now_ids]
    gone = [f for f in missing if not f.is_manual and could_reobserve(scan, f)]
    changed = {f.id for f in new} | {f.id for f in reopened}

    def listed(items: list[Finding]) -> list[dict[str, Any]]:
        return [_brief(f) for f in _ranked(items)[:MAX_LISTED]]

    return {
        "previous_scan_id": str(previous.id) if previous is not None else None,
        "previous_finished_at": (
            previous.finished_at.isoformat()
            if previous is not None and previous.finished_at is not None
            else None
        ),
        "counts": {
            "new": len(new),
            "reopened": len(reopened),
            "no_longer_observed": len(gone),
            # Seen again, and neither new nor a regression.
            "unchanged": len([f for f in seen if f.id not in changed]),
            # Reported by the previous run, absent from this one, but this run
            # could not have seen them: neither gone nor confirmed.
            "not_checked": len(missing) - len(gone),
            # New findings a false-positive rule marked as it filed them: part
            # of "new", and never in anyone's queue. And new High or Critical
            # ones a rule matched but left open, with its suggestion.
            "suppressed_by_rule": suppressed,
            "rule_suggested": rule_suggested,
        },
        "new": listed(new),
        "reopened": listed(reopened),
        "no_longer_observed": listed(gone),
    }


def compare(db: Session, a: Scan, b: Scan) -> dict[str, list[dict[str, Any]]]:
    """Findings only scan A reported, only scan B, and both — from each scan's
    ``finding_ids``, with every finding's current severity and status. Findings
    deleted since are left out."""
    a_ids = {str(i) for i in (a.finding_ids or [])}
    b_ids = {str(i) for i in (b.finding_ids or [])}
    findings = _load(db, a_ids | b_ids)

    def pick(ids: set[str]) -> list[dict[str, Any]]:
        return [_brief(f) for f in _ranked([findings[i] for i in ids if i in findings])]

    return {
        "only_a": pick(a_ids - b_ids),
        "only_b": pick(b_ids - a_ids),
        "both": pick(a_ids & b_ids),
    }


def suppressed_by_rule(scan: Scan) -> int:
    """How many of the scan's new findings a false-positive rule marked (0
    for a scan with no summary: one that did not complete, or an old one)."""
    counts = (scan.summary or {}).get("counts") or {}
    return int(counts.get("suppressed_by_rule") or 0)
