"""Whether a stored report still says what one generated now would say.

A report keeps a snapshot of the findings it listed — their status, severity
and priority — at generation time (app/reporting/delta.py). It is *up to date*
while the findings a report of the same scope would list now are the same
ones, in the same state. A newer scan that changes nothing leaves it up to
date; a new finding, one no longer observed, or a triage decision does not.
A lead (app/triage.py) is in neither: a new one leaves a report up to date,
and confirming one does not. A finding signed off since, or one that lost what
stood behind it, does not either: the report marks it otherwise
(app/signoff.py). Replacing a sign-off or editing a finding also changes
what a reader sees, even if the reason for holding the report is unchanged.
"""

from __future__ import annotations

import uuid
from typing import NamedTuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import signoff, triage
from app.apk.scope import ApkScope
from app.enums import ScanEngine
from app.findings_scope import in_latest_scan, latest_scans
from app.models import Finding, Report
from app.reporting.dataset import finding_revision
from app.reporting.delta import GATE
from app.reporting.textsafe import clean


class _State(NamedTuple):
    target_id: str
    status: str
    severity: str
    priority: str | None
    awaiting: str
    title: str
    revision: str


Current = dict[str, _State]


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
        evidence = behind.get(f.id, f.evidence_state)
        current[f.project_id][str(f.id)] = _State(
            str(f.target_id),
            f.status.value,
            f.severity.value,
            f.priority.value if f.priority else None,
            signoff.holding(f.status, f.signed_off_at is not None, evidence),
            clean(f.shown_title),
            finding_revision(f, evidence),
        )
    return current


def up_to_date(report: Report, current: Current) -> bool:
    scope = {str(t.get("id")) for t in report.scope_targets or []}
    listed = {
        fid: entry
        for fid, entry in (report.snapshot or {}).items()
        if isinstance(entry, dict) and fid != GATE
    }
    now = {fid: state for fid, state in current.items() if not scope or state.target_id in scope}
    if now.keys() != listed.keys():
        return False
    # Older snapshots can only be compared on the fields they recorded.
    for fid, entry in listed.items():
        state = now[fid]
        if (
            entry.get("status") != state.status
            or entry.get("severity") != state.severity
            or entry.get("priority") != state.priority
            or entry.get("title", state.title) != state.title
            or entry.get("awaiting", state.awaiting) != state.awaiting
            or entry.get("revision_v1", state.revision) != state.revision
        ):
            return False
    return True
