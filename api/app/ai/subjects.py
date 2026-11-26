"""What an AI proposal is about, named for the people who decide it.

A proposal keeps the id of its subject (a finding, a target, a project, a
scan, a pentest, a function catalog, an app build). Whoever reads it is told
what that is by name, which target it belongs to, and, for a finding, what it
holds now of what the proposal would change, so a decision is made on what is
there rather than on an id. Nothing here changes a proposal or its subject.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.orm import Session

from app import compliance
from app.ai.types import AgentKind, ProposalStatus
from app.enums import FindingStatus
from app.models import (
    AiProposal,
    ApkAnalysis,
    Finding,
    Pentest,
    Project,
    Scan,
    SpecDocument,
    Target,
)


@dataclass
class Subject:
    name: str = ""
    target_id: uuid.UUID | None = None
    target_name: str = ""
    project_name: str = ""
    now: dict[str, Any] = field(default_factory=dict)
    no_change: bool = False


def _target_name(target: Target | None) -> str:
    return (target.label or target.hostname) if target is not None else ""


def _refs(controls: object) -> list[tuple[str, str]]:
    """Compliance references, as the catalog holds them, in a comparable form."""
    return sorted((c["framework"], c["control"]) for c in compliance.normalize(controls))


def _fix_text(proposed: dict[str, Any]) -> str:
    """What approving a remediation proposal writes to the fix note (the agent's
    own order: app/ai/agents/remediation.py)."""
    for key in ("permanent_fix", "short_term", "summary"):
        value = proposed.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _finding_now(f: Finding) -> dict[str, Any]:
    return {
        "status": f.status.value,
        "severity": f.severity.value,
        "priority": f.priority.value if f.priority else None,
        "cvss4_score": round(f.cvss4_score or 0.0, 1),
        "severity_confirmed": f.severity_confirmed,
        "has_fix_note": bool((f.fix_note or "").strip()),
        "compliance": [{"framework": fw, "control": c} for fw, c in _refs(f.compliance)],
    }


def no_change(p: AiProposal, f: Finding) -> bool:
    """Whether approving ``p`` would leave the finding as it is: the rating it
    proposes is the one it has, the controls are those it maps to, the fix is
    already in its note. Only some agents can tell; the others say False."""
    proposed = p.proposed or {}
    if p.agent == AgentKind.TRIAGE:
        if proposed.get("false_positive"):
            return f.status == FindingStatus.FALSE_POSITIVE
        value = proposed.get("cvss4_score")
        if not isinstance(value, int | float | str):
            return False
        try:
            score = round(float(value), 1)
        except ValueError:
            return False
        return (
            proposed.get("priority") == (f.priority.value if f.priority else None)
            and proposed.get("severity") == f.severity.value
            and score == round(f.cvss4_score or 0.0, 1)
        )
    if p.agent == AgentKind.COMPLIANCE:
        wanted = _refs(proposed.get("controls"))
        return bool(wanted) and wanted == _refs(f.compliance)
    if p.agent == AgentKind.REMEDIATION:
        text = _fix_text(proposed)
        return bool(text) and text in (f.fix_note or "")
    return False


def describe(db: Session | None, p: AiProposal) -> Subject:
    """Name ``p``'s subject as it stands now. A subject that is gone is
    nameless; nothing is raised."""
    out = Subject()
    if db is None:
        return out
    if p.project_id is not None:
        project = db.get(Project, p.project_id)
        out.project_name = project.name if project is not None else ""
    kind, sid = p.subject_type, p.subject_id
    target: Target | None = None
    if kind == "finding":
        finding = db.get(Finding, sid)
        if finding is not None:
            out.name = finding.title
            target = db.get(Target, finding.target_id)
            out.now = _finding_now(finding)
            out.no_change = p.status == ProposalStatus.PENDING and no_change(p, finding)
    elif kind == "target":
        target = db.get(Target, sid)
        out.name = _target_name(target)
    elif kind == "project":
        project = db.get(Project, sid)
        out.name = project.name if project is not None else ""
    elif kind == "scan":
        scan = db.get(Scan, sid)
        if scan is not None:
            target = db.get(Target, scan.target_id)
            out.name = f"{scan.profile.value.capitalize()} scan of {_target_name(target)}"
    elif kind == "pentest":
        pentest = db.get(Pentest, sid)
        if pentest is not None:
            target = db.get(Target, pentest.target_id)
            out.name = f"Pentest of {_target_name(target)}"
    elif kind == "spec_document":
        spec = db.get(SpecDocument, sid)
        if spec is not None:
            target = db.get(Target, spec.target_id)
            out.name = spec.filename
    elif kind == "apk_analysis":
        build = db.get(ApkAnalysis, sid)
        if build is not None:
            target = db.get(Target, build.target_id)
            name = build.app_label or build.package
            out.name = f"{name} {build.version_name}".strip()
    if target is not None:
        out.target_id = target.id
        out.target_name = _target_name(target)
        if not out.project_name and target.project is not None:
            out.project_name = target.project.name
    return out
