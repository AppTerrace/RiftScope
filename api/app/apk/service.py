"""Store an APK analysis and its findings.

The findings go through the same path a scan's do (``runner.upsert_findings``):
de-duplicated by fingerprint, so the next build of the same app refreshes the
findings it still has instead of duplicating them; a human-confirmed severity
is kept; and a finding closed as fixed that is back is reopened.

What a new build no longer shows is *listed*, not closed: closing a finding is
a person's decision here as everywhere else.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.apk.analyzer import ApkReport
from app.apk.scope import looked
from app.enums import FindingStatus, Severity
from app.models import ApkAnalysis, Finding, Target, User
from app.scanning.normalize import NormalizedFinding, normalize
from app.scanning.runner import upsert_findings

# Enough to read at the top of a dialog; the counts carry the full totals.
MAX_LISTED = 50

_SEVERITY_ORDER = {
    s: i
    for i, s in enumerate(
        [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
    )
}


def previous_analysis(
    db: Session, target_id: uuid.UUID, package: str, before: ApkAnalysis | None = None
) -> ApkAnalysis | None:
    """The newest analysis of ``package`` on the target (before ``before``)."""
    stmt = select(ApkAnalysis).where(
        ApkAnalysis.target_id == target_id, ApkAnalysis.package == package
    )
    if before is not None:
        stmt = stmt.where(ApkAnalysis.id != before.id)
    return db.scalar(stmt.order_by(ApkAnalysis.created_at.desc()).limit(1))


def _brief(f: Finding) -> dict[str, Any]:
    return {
        "id": str(f.id),
        "title": f.title,
        "severity": Severity(f.severity).value,
        "status": FindingStatus(f.status).value,
        "endpoint": f.endpoint,
        "cwe": f.cwe,
    }


def _listed(items: list[Finding]) -> list[dict[str, Any]]:
    ranked = sorted(items, key=lambda f: (_SEVERITY_ORDER.get(f.severity, 9), f.title))
    return [_brief(f) for f in ranked[:MAX_LISTED]]


def _summary(
    db: Session,
    previous: ApkAnalysis | None,
    report: ApkReport,
    new: list[Finding],
    reopened: list[Finding],
    hit: list[Finding],
) -> dict[str, Any] | None:
    """What this build changed against the previous analysis of the same app."""
    if previous is None:
        return None
    now_ids = {str(f.id) for f in hit}
    missing_ids = [i for i in (previous.finding_ids or []) if i not in now_ids]
    missing: list[Finding] = []
    if missing_ids:
        wanted = []
        for raw in missing_ids:
            try:
                wanted.append(uuid.UUID(str(raw)))
            except ValueError:
                continue
        missing = list(db.scalars(select(Finding).where(Finding.id.in_(wanted))))
    # "Gone" only when this analysis's check looked at everything.
    gone = [f for f in missing if looked(report.checks.get(f.test_class))]
    changed = {f.id for f in new} | {f.id for f in reopened}
    return {
        "previous_analysis_id": str(previous.id),
        "previous_version_name": previous.version_name,
        "previous_version_code": previous.version_code,
        "previous_created_at": previous.created_at.isoformat() if previous.created_at else None,
        "counts": {
            "new": len(new),
            "reopened": len(reopened),
            "no_longer_observed": len(gone),
            "unchanged": len([f for f in hit if f.id not in changed]),
            "not_checked": len(missing) - len(gone),
        },
        "new": _listed(new),
        "reopened": _listed(reopened),
        "no_longer_observed": _listed(gone),
    }


def store(
    db: Session,
    *,
    target: Target,
    actor: User,
    filename: str,
    size: int,
    sha256: str,
    report: ApkReport,
) -> tuple[ApkAnalysis, list[Finding]]:
    """Persist ``report`` for ``target``. Returns the analysis and the findings
    it reopened (for the caller to announce). Flushes; the caller commits."""
    by_fingerprint: dict[str, NormalizedFinding] = {}
    kept: dict[str, int] = {}
    for raw in report.findings:
        n = normalize(raw, str(target.id))
        if n.fingerprint not in by_fingerprint:
            by_fingerprint[n.fingerprint] = n
            kept[n.test_class] = kept.get(n.test_class, 0) + 1

    previous = previous_analysis(db, target.id, report.package)
    new, reopened, hit = upsert_findings(
        db,
        project_id=target.project_id,
        target_id=target.id,
        findings=list(by_fingerprint.values()),
    )
    checks = {
        name: {**entry, "findings": kept.get(name, 0)} for name, entry in report.checks.items()
    }
    analysis = ApkAnalysis(
        project_id=target.project_id,
        target_id=target.id,
        filename=filename[:255],
        size=size,
        sha256=sha256,
        package=report.package,
        app_label=report.label[:200],
        version_name=report.version_name[:100],
        version_code=report.version_code[:32],
        min_sdk=report.min_sdk,
        target_sdk=report.target_sdk,
        report=report.metadata,
        checks=checks,
        partial_reason=report.partial_reason,
        finding_ids=[str(f.id) for f in hit],
        findings_new=len(new),
        findings_total=len(hit),
        findings_reopened=len(reopened),
        summary=_summary(db, previous, report, new, reopened, hit),
        uploaded_by=actor.id,
    )
    db.add(analysis)
    db.flush()
    return analysis, reopened
