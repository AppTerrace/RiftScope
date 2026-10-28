"""Assemble the single-source report dataset from stored findings.

Returns a plain, JSON-serializable dict that every renderer consumes, so an
executive summary, a technical report, a tracker export and a SARIF file all
describe exactly the same findings. No formatting or translation here — that is
the renderers' job (via i18n).
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import triage
from app.enums import FindingStatus, Priority, ResolutionStack, Severity
from app.models import Engagement, Finding, ResolutionGuide, Target, User

_SEVERITIES = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
_SEV_RANK = {s: i for i, s in enumerate(_SEVERITIES)}
_PRIO_RANK = {Priority.P1: 0, Priority.P2: 1, Priority.P3: 2, Priority.P4: 3, None: 9}

RESOLVED_STATUSES = (FindingStatus.CLOSED, FindingStatus.REMEDIATED)


def _resolution_index(db: Session, cwes: set[str]) -> dict[tuple[str, str], ResolutionGuide]:
    if not cwes:
        return {}
    guides = db.scalars(select(ResolutionGuide).where(ResolutionGuide.cwe.in_(cwes))).all()
    return {(g.cwe, g.stack.value): g for g in guides}


def _resolution_for(
    idx: dict[tuple[str, str], ResolutionGuide], cwe: str, stack: ResolutionStack
) -> dict | None:
    g = idx.get((cwe, stack.value)) or idx.get((cwe, ResolutionStack.GENERIC.value))
    if g is None:
        return None
    return {
        "cwe": g.cwe,
        "stack": g.stack.value,
        "title": g.title,
        "summary": g.summary,
        "short_term": g.short_term,
        "permanent_fix": g.permanent_fix,
        "code_example": g.code_example,
        "code_language": g.code_language,
        "references": list(g.references),
    }


def _finding_dict(f: Finding, hostname: str, stack: ResolutionStack, idx) -> dict:
    trace = None
    if f.catalog_function is not None:
        fn = f.catalog_function
        trace = {
            "function_name": fn.name,
            "method": fn.method,
            "path": fn.path,
            "source_section": fn.source_section,
            "spec_filename": fn.spec.filename if fn.spec else "",
        }
    return {
        "id": str(f.id),
        "title": f.title,
        "description": f.description,
        "severity": f.severity.value,
        "confidence": f.confidence.value,
        "cvss3_score": f.cvss_score,
        "cvss3_vector": f.cvss_vector,
        "cvss4_score": f.cvss4_score,
        "cvss4_vector": f.cvss4_vector,
        "severity_confirmed": f.severity_confirmed,
        "priority": f.priority.value if f.priority else None,
        "status": f.status.value,
        "cwe": f.cwe,
        "cve": f.cve,
        "owasp_category": f.owasp_category,
        "endpoint": f.endpoint,
        "param": f.param,
        "evidence": f.evidence,
        "engine": f.engine.value,
        "is_manual": f.is_manual,
        "assignee": f.assignee.name if f.assignee else None,
        "fix_note": f.fix_note,
        "triage_note": f.triage_note,
        "risk_accepted_until": f.risk_accepted_until.isoformat() if f.risk_accepted_until else None,
        "times_seen": f.times_seen,
        "last_seen_at": f.last_seen_at.isoformat() if f.last_seen_at else None,
        "created_at": f.created_at.isoformat() if f.created_at else None,
        "target_hostname": hostname,
        "trace": trace,
        "resolution": _resolution_for(idx, f.cwe, stack) if f.cwe else None,
    }


def _stats(findings: list[dict]) -> dict:
    by_sev = {s.value: 0 for s in _SEVERITIES}
    open_by_sev = {s.value: 0 for s in _SEVERITIES}
    by_status: dict[str, int] = {}
    by_priority = {p.value: 0 for p in Priority}
    resolved = risk_accepted = false_positive = open_count = 0

    for f in findings:
        by_sev[f["severity"]] += 1
        by_status[f["status"]] = by_status.get(f["status"], 0) + 1
        if f["priority"]:
            by_priority[f["priority"]] += 1
        status = FindingStatus(f["status"])
        if status in RESOLVED_STATUSES:
            resolved += 1
        elif status == FindingStatus.RISK_ACCEPTED:
            risk_accepted += 1
        elif status == FindingStatus.FALSE_POSITIVE:
            false_positive += 1
        if triage.is_active(status):
            open_count += 1
            open_by_sev[f["severity"]] += 1

    actionable = len(findings) - false_positive
    handled = resolved + risk_accepted
    remediation_pct = round(handled / actionable * 100) if actionable else 100
    highest = next((s.value for s in _SEVERITIES if open_by_sev[s.value] > 0), None)
    return {
        "total": len(findings),
        "open": open_count,
        "resolved": resolved,
        "risk_accepted": risk_accepted,
        "false_positive": false_positive,
        "by_severity": by_sev,
        "open_by_severity": open_by_sev,
        "by_status": by_status,
        "by_priority": by_priority,
        "remediation_pct": remediation_pct,
        "highest_open_severity": highest,
        "max_cvss4": max((f["cvss4_score"] for f in findings), default=0.0),
    }


def build_dataset(db: Session, engagement: Engagement, lang: str, generated_by: User) -> dict:
    """The single source every renderer consumes."""
    targets = db.scalars(
        select(Target).where(Target.engagement_id == engagement.id).order_by(Target.hostname)
    ).all()
    host_by_id = {t.id: t.hostname for t in targets}
    stack_by_id = {t.id: t.tech_stack for t in targets}

    findings = db.scalars(select(Finding).where(Finding.engagement_id == engagement.id)).all()
    idx = _resolution_index(db, {f.cwe for f in findings if f.cwe})

    fdicts = [
        _finding_dict(
            f,
            host_by_id.get(f.target_id, ""),
            stack_by_id.get(f.target_id, ResolutionStack.GENERIC),
            idx,
        )
        for f in findings
    ]
    fdicts.sort(
        key=lambda f: (
            _PRIO_RANK[Priority(f["priority"]) if f["priority"] else None],
            _SEV_RANK[Severity(f["severity"])],
            -f["cvss4_score"],
        )
    )

    return {
        "meta": {
            "tool": "RiftScope",
            "version": "0.1",
            "lang": lang,
            "generated_at": datetime.now(UTC).isoformat(),
            "generated_by": generated_by.name or generated_by.email,
        },
        "engagement": {
            "id": str(engagement.id),
            "name": engagement.name,
            "description": engagement.description,
            "status": engagement.status.value,
            "criticality": engagement.criticality.value,
            "organization": engagement.organization.name,
            "window_start": engagement.window_start.isoformat(),
            "window_end": engagement.window_end.isoformat(),
            "roe_signed_by": engagement.roe_signed_by,
            "roe_signed_on": engagement.roe_signed_on.isoformat()
            if engagement.roe_signed_on
            else None,
        },
        "targets": [
            {
                "hostname": t.hostname,
                "base_url": t.base_url,
                "type": t.type.value,
                "status": t.status.value,
                "tech_stack": t.tech_stack.value,
            }
            for t in targets
        ],
        "stats": _stats(fdicts),
        "findings": fdicts,
    }
