"""Whether a stored report still says what one generated now would say.

A report keeps a snapshot of the findings it listed — their status, severity
and priority — at generation time (app/reporting/delta.py). It is *up to date*
while the findings a report of the same scope would list now are the same
ones, in the same state. A newer scan that changes nothing leaves it up to
date; a new finding, one no longer observed, or a triage decision does not.
A lead (app/triage.py) is in neither: a new one leaves a report up to date,
and confirming one does not. A finding signed off since, or one that lost what
stood behind it, does not either: the report marks it otherwise
(app/signoff.py).
"""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import signoff, triage
from app.apk.scope import ApkScope
from app.enums import ScanEngine
from app.findings_scope import in_latest_scan, latest_scans
from app.models import Finding, Report
from app.reporting.delta import GATE

# finding id -> (target id, status, severity, priority, why it holds a report back)
Current = dict[str, tuple[str, str, str, str | None, str]]


def current_findings(db: Session, project_id: uuid.UUID) -> Current:
    """The findings a report of the whole project would list now — the same
    choice app/reporting/dataset.py makes."""
    return for_projects(db, {project_id})[project_id]


def for_projects(db: Session, projects: set[uuid.UUID]) -> dict[uuid.UUID, Current]:
    """Read each input to freshness once across the projects on this page."""
    current: dict[uuid.UUID, Current] = {pid: {} for pid in projects}
    findings = list(db.scalars(select(Finding).where(Finding.project_id.in_(projects))))
    if not findings:
        return current
    latest = latest_scans(db, {f.target_id for f in findings})
    apk = ApkScope(db, {f.target_id for f in findings if f.engine == ScanEngine.APK})
    # What stands behind each, read as a report reads it (app/signoff.py).
    behind = signoff.states_for_projects(db, projects)
    for f in findings:
        if triage.lead(f) or (triage.is_active(f.status) and not in_latest_scan(f, latest, apk)):
            continue
        current[f.project_id][str(f.id)] = (
            str(f.target_id),
            f.status.value,
            f.severity.value,
            f.priority.value if f.priority else None,
            signoff.holding(
                f.status, f.signed_off_at is not None, behind.get(f.id, f.evidence_state)
            ),
        )
    return current


def up_to_date(report: Report, current: Current) -> bool:
    scope = {str(t.get("id")) for t in report.scope_targets or []}
    listed = {
        fid: entry
        for fid, entry in (report.snapshot or {}).items()
        if isinstance(entry, dict) and fid != GATE
    }
    now = {fid: state[1:4] for fid, state in current.items() if not scope or state[0] in scope}
    then = {
        fid: (entry.get("status"), entry.get("severity"), entry.get("priority"))
        for fid, entry in listed.items()
    }
    if now != then:
        return False
    # A report generated before sign-offs were recorded says nothing of them.
    return all(
        entry["awaiting"] == current[fid][4] for fid, entry in listed.items() if "awaiting" in entry
    )
