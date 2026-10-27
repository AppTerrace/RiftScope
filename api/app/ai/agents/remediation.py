"""Remediation agent — proposes remediation for a finding, grounded in the library.

Grounding is the existing CWE × stack resolution guide (our own data). The proposal
tailors a short-term mitigation, a permanent fix and a code example to the finding.
On approval the finding's fix note is set and the guidance is upserted into the
resolution library so it is reusable.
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
from app.enums import ResolutionStack
from app.models import Finding, ResolutionGuide, Target
from app.rbac import Permission


class RemediationOut(BaseModel):
    summary: str = Field(default="", max_length=600)
    short_term: str = Field(default="", max_length=2000)
    permanent_fix: str = Field(default="", max_length=2000)
    code_example: str = Field(default="", max_length=4000)
    code_language: str = Field(default="", max_length=32)
    references: list[str] = Field(default_factory=list)


def _lookup_guide(db: Session, cwe: str, stack: ResolutionStack) -> ResolutionGuide | None:
    guide = db.scalar(
        select(ResolutionGuide).where(ResolutionGuide.cwe == cwe, ResolutionGuide.stack == stack)
    )
    if guide is None and stack != ResolutionStack.GENERIC:
        guide = db.scalar(
            select(ResolutionGuide).where(
                ResolutionGuide.cwe == cwe, ResolutionGuide.stack == ResolutionStack.GENERIC
            )
        )
    return guide


class RemediationAgent(Agent):
    kind = AgentKind.REMEDIATION
    title = "Remediation"
    description = "Propose remediation (mitigation, permanent fix, code) for a finding."
    subject_type = "finding"
    apply_permission = Permission.FINDINGS_WRITE
    output_model = RemediationOut
    max_output_tokens = 2000
    task_instructions = (
        "Propose remediation for one finding in an authorized penetration test. Give a "
        "short-term mitigation that reduces risk quickly, a permanent fix, and a minimal "
        "code example in the target's stack. Prefer and refine the provided library "
        "guidance when present. Keep it specific and actionable."
    )
    schema_hint = (
        '{"summary": "…", "short_term": "…", "permanent_fix": "…", '
        '"code_example": "…", "code_language": "python", "references": ["https://…"]}'
    )

    def gather(self, db: Session, subject_id: uuid.UUID) -> AgentInput:
        finding = db.get(Finding, subject_id)
        if finding is None:
            raise AgentError("finding not found")
        if not finding.cwe:
            raise AgentError("finding has no CWE; remediation needs a weakness class")
        settings = get_settings()
        target = db.get(Target, finding.target_id)
        stack = target.tech_stack if target else ResolutionStack.GENERIC
        guide = _lookup_guide(db, finding.cwe, stack)

        counts: Counter[str] = Counter()
        blocks: list[tuple[str, str]] = []
        for label, raw_text in (("title", finding.title), ("description", finding.description)):
            r = redact(raw_text, redact_pii=settings.ai_redact_pii)
            counts.update(r.hits)
            blocks.append((label, r.text))

        context: dict = {
            "cwe": finding.cwe,
            "owasp_category": finding.owasp_category,
            "stack": stack.value,
            "library_guidance": None,
        }
        if guide is not None:
            context["library_guidance"] = {
                "title": guide.title,
                "summary": guide.summary,
                "short_term": guide.short_term,
                "permanent_fix": guide.permanent_fix,
                "code_example": guide.code_example,
                "code_language": guide.code_language,
                "references": guide.references,
            }
        return AgentInput(
            subject_id=finding.id,
            engagement_id=finding.engagement_id,
            data_blocks=blocks,
            context=context,
            redaction=dict(counts),
        )

    def heuristic(self, inp: AgentInput) -> dict:
        g = inp.context.get("library_guidance")
        if g:
            return {
                "summary": g["summary"],
                "short_term": g["short_term"],
                "permanent_fix": g["permanent_fix"],
                "code_example": g["code_example"],
                "code_language": g["code_language"],
                "references": g["references"],
            }
        cwe = inp.context.get("cwe", "the weakness")
        return {
            "summary": f"No library entry for {cwe} on this stack yet.",
            "short_term": (
                "Apply input validation and least-privilege controls around the affected "
                "function, and add detection for exploitation attempts."
            ),
            "permanent_fix": (
                f"Remediate the root cause of {cwe}: validate and encode all untrusted "
                "input at the trust boundary, and add a regression test."
            ),
            "code_example": "",
            "code_language": "",
            "references": [],
        }

    def summarize(self, payload: dict, inp: AgentInput) -> tuple[str, str]:
        cwe = inp.context.get("cwe", "")
        title = f"Remediation for {cwe}" if cwe else "Remediation"
        return title, payload.get("summary", "") or payload.get("permanent_fix", "")[:200]

    def apply(self, db: Session, proposal, actor) -> str:
        finding = db.get(Finding, proposal.subject_id)
        if finding is None:
            raise AgentError("finding no longer exists")
        p = proposal.proposed
        # Record a concise fix note on the finding.
        note = p.get("permanent_fix") or p.get("short_term") or p.get("summary") or ""
        finding.fix_note = note[:4000]

        # Upsert the reusable library entry for this CWE × stack.
        target = db.get(Target, finding.target_id)
        stack = target.tech_stack if target else ResolutionStack.GENERIC
        guide = db.scalar(
            select(ResolutionGuide).where(
                ResolutionGuide.cwe == finding.cwe, ResolutionGuide.stack == stack
            )
        )
        if guide is None:
            guide = ResolutionGuide(
                cwe=finding.cwe,
                stack=stack,
                title=f"{finding.cwe} — {stack.value}",
            )
            db.add(guide)
        guide.summary = p.get("summary", guide.summary if guide.summary else "")
        guide.short_term = p.get("short_term", "")
        guide.permanent_fix = p.get("permanent_fix", "")
        guide.code_example = p.get("code_example", "")
        guide.code_language = p.get("code_language", "")
        guide.references = list(p.get("references", []))
        db.flush()
        return f"resolution:{finding.cwe}/{stack.value}"
