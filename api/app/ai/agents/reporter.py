"""Reporter agent — proposes an executive summary for a project.

Works from AGGREGATES only: finding counts by severity and status, remediation
progress, the worst open severity. It never sees raw evidence. The proposal is
advisory: approving finalizes the draft for a human to use in a report; nothing is
mutated.
"""

from __future__ import annotations

import uuid
from collections import Counter

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai.agents.base import Agent, AgentError, AgentInput
from app.ai.redaction import redact
from app.ai.types import AgentKind
from app.config import get_settings
from app.enums import OPEN_FINDING_STATUSES, FindingStatus, Severity
from app.models import Finding, Organization, Project
from app.rbac import Permission

_SEV_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


class ReporterOut(BaseModel):
    executive_summary: str = Field(default="", max_length=4000)
    key_risks: list[str] = Field(default_factory=list)
    recommended_next_steps: list[str] = Field(default_factory=list)


class ReporterAgent(Agent):
    kind = AgentKind.REPORTER
    title = "Reporter"
    description = "Draft an executive summary from the project's findings."
    subject_type = "project"
    apply_permission = Permission.REPORTS_READ
    output_model = ReporterOut
    max_output_tokens = 1800
    minutes_saved = 45
    task_instructions = (
        "Draft a concise executive summary for an authorized penetration-test "
        "project, written for a non-technical leadership audience. Use only the "
        "aggregate statistics provided — do not invent specific findings. State the "
        "overall risk posture, the key risks, and the recommended next steps."
    )
    schema_hint = '{"executive_summary": "…", "key_risks": ["…"], "recommended_next_steps": ["…"]}'

    def gather(self, db: Session, subject_id: uuid.UUID) -> AgentInput:
        project = db.get(Project, subject_id)
        if project is None:
            raise AgentError("project not found")
        settings = get_settings()
        org = db.get(Organization, project.organization_id)
        findings = list(db.scalars(select(Finding).where(Finding.project_id == project.id)))

        by_sev: Counter[str] = Counter()
        open_by_sev: Counter[str] = Counter()
        resolved = 0
        for f in findings:
            by_sev[f.severity.value] += 1
            if f.status in OPEN_FINDING_STATUSES:
                open_by_sev[f.severity.value] += 1
            elif f.status in (FindingStatus.CLOSED, FindingStatus.REMEDIATED):
                resolved += 1

        total = len(findings)
        open_count = sum(open_by_sev.values())
        highest = next((s.value for s in _SEV_ORDER if open_by_sev.get(s.value)), "none")
        remediation_pct = round(100 * resolved / total) if total else 0

        # A few finding titles for colour — redacted, no evidence.
        top_titles = []
        for s in _SEV_ORDER:
            for f in findings:
                if f.severity == s and f.status in OPEN_FINDING_STATUSES:
                    top_titles.append(
                        f"[{s.value}] {redact(f.title, redact_pii=settings.ai_redact_pii).text}"
                    )
                if len(top_titles) >= 8:
                    break
            if len(top_titles) >= 8:
                break

        context = {
            "organization": org.name if org else "the client",
            "project": project.name,
            "criticality": project.criticality.value,
            "status": project.status.value,
            "totals": {
                "total": total,
                "open": open_count,
                "resolved": resolved,
                "remediation_pct": remediation_pct,
                "highest_open_severity": highest,
                "open_by_severity": dict(open_by_sev),
            },
            "sample_open_titles": top_titles,
        }
        return AgentInput(
            subject_id=project.id,
            project_id=project.id,
            data_blocks=[],
            context=context,
            redaction={},
        )

    def heuristic(self, inp: AgentInput) -> dict:
        t = inp.context["totals"]
        org = inp.context["organization"]
        # No author is named: the assessment is the testing firm's, and the
        # person who takes this as a start says whose it is.
        parts = [
            f'{org} was assessed during the "{inp.context["project"]}" project. '
            f"{t['total']} findings were identified, of which {t['open']} remain open; "
            f"{t['remediation_pct']}% have been remediated."
        ]
        if t["highest_open_severity"] != "none":
            parts.append(
                f"The highest open severity is {t['highest_open_severity']}. "
                "Prioritised remediation is recommended for the items below."
            )
        else:
            parts.append("No open findings remain; the residual risk is low.")
        risks = [
            f"{n} open {sev} finding(s)"
            for sev, n in t["open_by_severity"].items()
            if n and sev in ("critical", "high")
        ]
        steps = [
            "Remediate open critical and high findings first, then re-test.",
            "Confirm fixes via targeted re-tests before closure.",
            "Track remaining items to closure against the project timeline.",
        ]
        return {
            "executive_summary": " ".join(parts),
            "key_risks": risks or ["No critical or high open findings."],
            "recommended_next_steps": steps,
        }

    def summarize(self, payload: dict, inp: AgentInput) -> tuple[str, str]:
        return (
            f"Executive summary — {inp.context['project']}",
            payload.get("executive_summary", "")[:200],
        )

    def apply(self, db: Session, proposal, actor) -> str:
        # Advisory: approving finalizes the draft; nothing is mutated.
        return ""
