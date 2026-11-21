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
from app.apk.endpoints import EndpointSet
from app.apk.scope import looked
from app.enums import NETWORK_TARGET_TYPES, FindingStatus, Severity
from app.models import ApkAnalysis, Finding, Target, User
from app.scanning.normalize import NormalizedFinding, RawFinding, normalize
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


def backend_targets(db: Session, project_id: uuid.UUID) -> dict[str, str]:
    """Host name -> target id of the project's network targets: the servers an
    app of this project may talk to."""
    rows = db.execute(
        select(Target.hostname, Target.id).where(
            Target.project_id == project_id, Target.type.in_(NETWORK_TARGET_TYPES)
        )
    )
    return {host.lower(): str(target_id) for host, target_id in rows}


def endpoint_set(
    db: Session, analysis: ApkAnalysis, urls: list[tuple[str, str]] | None = None
) -> tuple[EndpointSet, dict[str, str]]:
    """The analysis's endpoints so far, with ``urls`` added, and the project's
    backends to tell them apart by."""
    targets = backend_targets(db, analysis.project_id)
    found = EndpointSet(own_hosts=targets)
    found.merge_dict(analysis.endpoints)
    for url, source in urls or []:
        found.add_url(url, source)
    return found, targets


def _summary(
    db: Session,
    previous: ApkAnalysis | None,
    checks: dict[str, Any],
    new_ids: set[str],
    reopened_ids: set[str],
    hit: list[Finding],
) -> dict[str, Any] | None:
    """What this build changed against the previous analysis of the same app."""
    if previous is None:
        return None
    new = [f for f in hit if str(f.id) in new_ids]
    reopened = [f for f in hit if str(f.id) in reopened_ids]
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
    gone = [f for f in missing if looked(checks.get(f.test_class), f.param)]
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
        # Every id, not only the ones listed above: a later stage works the
        # comparison out again from these (see :func:`extend`).
        "new_ids": sorted(str(f.id) for f in new),
        "reopened_ids": sorted(str(f.id) for f in reopened),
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
    targets = backend_targets(db, target.project_id)
    endpoints = EndpointSet(own_hosts=targets)
    for url, source in report.urls:
        endpoints.add_url(url, source)
    new_ids = {str(f.id) for f in new}
    reopened_ids = {str(f.id) for f in reopened}
    analysis = ApkAnalysis(
        project_id=target.project_id,
        target_id=target.id,
        filename=filename[:255],
        size=size,
        sha256=sha256,
        package=report.package,
        platform="ios" if report.metadata.get("platform") == "ios" else "android",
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
        summary=_summary(db, previous, checks, new_ids, reopened_ids, hit),
        endpoints=endpoints.as_dict(targets),
        uploaded_by=actor.id,
    )
    if report.excerpts:
        analysis.code_excerpts = report.excerpts
    db.add(analysis)
    db.flush()
    return analysis, reopened


def extend(
    db: Session,
    analysis: ApkAnalysis,
    check: str,
    raw: list[RawFinding],
    *,
    complete: bool,
    sampled: bool = False,
    detail: str = "",
    notes: list[str] | None = None,
) -> tuple[list[Finding], list[Finding]]:
    """Add what a later stage found to an analysis that is already stored: its
    findings (the same way the first ones went in), its line in the coverage,
    and the comparison with the previous build, worked out again now that
    there is more to compare. Returns (new, reopened). Flushes; the caller
    commits.

    ``complete`` says whether the stage looked at everything it reports on. A
    stage that did not leaves the findings it reported for an earlier build
    alone: they are *not checked*, not gone. ``sampled`` says the same of a
    stage that only ever reads a choice (a code review): nothing went wrong,
    but its silence proves nothing."""
    by_fingerprint: dict[str, NormalizedFinding] = {}
    for item in raw:
        n = normalize(item, str(analysis.target_id))
        by_fingerprint.setdefault(n.fingerprint, n)
    new, reopened, hit = upsert_findings(
        db,
        project_id=analysis.project_id,
        target_id=analysis.target_id,
        findings=list(by_fingerprint.values()),
    )
    known = [str(i) for i in (analysis.finding_ids or [])]
    added = [str(f.id) for f in hit if str(f.id) not in known]
    analysis.finding_ids = [*known, *added]
    analysis.checks = {
        **(analysis.checks or {}),
        check: {
            "findings": len(hit),
            "complete": complete,
            "detail": detail,
            "notes": (notes or [])[:10],
            **({"sampled": True} if sampled else {}),
        },
    }
    analysis.findings_total = len(analysis.finding_ids)
    analysis.findings_new += len(new)
    analysis.findings_reopened += len(reopened)

    # The build before this one — not a newer one uploaded while this job ran.
    previous = db.scalar(
        select(ApkAnalysis)
        .where(
            ApkAnalysis.target_id == analysis.target_id,
            ApkAnalysis.package == analysis.package,
            ApkAnalysis.id != analysis.id,
            ApkAnalysis.created_at < analysis.created_at,
        )
        .order_by(ApkAnalysis.created_at.desc())
        .limit(1)
    )
    if previous is not None:
        ids = []
        for raw_id in analysis.finding_ids:
            try:
                ids.append(uuid.UUID(str(raw_id)))
            except ValueError:
                continue
        everything = list(db.scalars(select(Finding).where(Finding.id.in_(ids)))) if ids else []
        before = analysis.summary or {}
        # The lists shown are cut to MAX_LISTED; the ids are all of them. (An
        # analysis stored before the ids were kept has only the lists.)
        new_ids = set(before.get("new_ids") or [i["id"] for i in before.get("new", [])]) | {
            str(f.id) for f in new
        }
        reopened_ids = set(
            before.get("reopened_ids") or [i["id"] for i in before.get("reopened", [])]
        ) | {str(f.id) for f in reopened}
        analysis.summary = _summary(
            db, previous, analysis.checks, new_ids, reopened_ids, everything
        )
    incomplete = [
        f"{name}: {entry.get('detail', '')}"
        for name, entry in analysis.checks.items()
        if not entry.get("complete") and not entry.get("skipped") and entry.get("detail")
    ]
    analysis.partial_reason = "; ".join(incomplete)
    db.flush()
    return new, reopened
