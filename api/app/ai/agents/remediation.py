"""Remediation agent — proposes remediation for a finding, grounded in the library.

Grounding is the existing CWE × stack resolution guide (our own data). The proposal
tailors a short-term mitigation, a permanent fix and a code example to the finding.
On approval the fix is recorded on that finding only (added below any note already
there). Filing the guidance in the shared resolution library, which every project
reads, is a separate explicit action (``promote``) for whoever manages the system.
"""

from __future__ import annotations

import uuid
from collections import Counter
from datetime import date

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai.agents.base import Agent, AgentError, AgentInput, lock_row
from app.ai.redaction import redact
from app.ai.types import AgentKind, ProposalStatus
from app.config import get_settings
from app.enums import OPEN_FINDING_STATUSES, ResolutionStack
from app.models import Finding, ResolutionGuide, Target
from app.rbac import Permission

# Finding.fix_note as the API accepts it (schemas.FindingTriageIn).
MAX_FIX_NOTE = 4000
# Advice sources that are about one finding, not its weakness class.
SPECIFIC_ADVICE = ("header", "component", "playbook")


class GuideExists(AgentError):
    """Promotion would replace a library entry and ``replace`` was not given."""


class RemediationOut(BaseModel):
    summary: str = Field(default="", max_length=600)
    short_term: str = Field(default="", max_length=2000)
    permanent_fix: str = Field(default="", max_length=2000)
    code_example: str = Field(default="", max_length=4000)
    code_language: str = Field(default="", max_length=32)
    references: list[str] = Field(default_factory=list)


class RemediationAgent(Agent):
    kind = AgentKind.REMEDIATION
    title = "Remediation"
    description = "Propose remediation (mitigation, permanent fix, code) for a finding."
    subject_type = "finding"
    apply_permission = Permission.FINDINGS_WRITE
    output_model = RemediationOut
    max_output_tokens = 2000
    minutes_saved = 20
    batchable = True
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
        # Ground on the advice the app itself shows for this finding: written for
        # what was found (the header, cookie, parameter), with the CWE library as
        # its fallback. A CWE lookup alone hands the model the wrong guide for
        # findings that share a CWE (a missing CSP is not clickjacking).
        from app.reporting.dataset import finding_advice

        advice = finding_advice(db, finding, "en", stack)
        grounded = advice["source"] in ("header", "component", "playbook", "library")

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
        if grounded:
            context["library_guidance"] = {
                "title": advice["title"],
                "summary": advice["summary"],
                "short_term": advice["short_term"],
                "permanent_fix": advice["permanent_fix"],
                "code_example": advice["code_example"],
                "code_language": advice["code_language"],
                "references": advice["references"],
            }
        return AgentInput(
            subject_id=finding.id,
            project_id=finding.project_id,
            data_blocks=blocks,
            context=context,
            redaction=dict(counts),
        )

    def candidates(self, db: Session, project_id: uuid.UUID) -> list[uuid.UUID]:
        """Findings still being worked that name a weakness and have no fix
        note yet."""
        from app.ai.agents.triage import severity_rank

        return list(
            db.scalars(
                select(Finding.id)
                .where(
                    Finding.project_id == project_id,
                    Finding.status.in_(OPEN_FINDING_STATUSES),
                    Finding.cwe != "",
                    Finding.fix_note == "",
                )
                .order_by(severity_rank(), Finding.created_at, Finding.id)
            )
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

    def subject_state(self, db: Session, subject_id: uuid.UUID) -> dict | None:
        finding = db.get(Finding, subject_id)
        if finding is None:
            return None
        target = db.get(Target, finding.target_id)
        return {
            "cwe": finding.cwe,
            "title": finding.title,
            "stack": (target.tech_stack if target else ResolutionStack.GENERIC).value,
        }

    def apply(self, db: Session, proposal, actor) -> str:
        """Record the approved fix on this one finding — and nowhere else.

        Approving a proposal for one finding does not rewrite the shared
        resolution library (that is ``promote``, a separate, deliberate action),
        and it does not replace a fix note somebody already wrote: the proposal
        is added underneath it. Either way the words are labelled as a
        model's, with who approved them and when.
        """
        finding: Finding | None = lock_row(db, Finding, proposal.subject_id)
        if finding is None:
            raise AgentError("finding no longer exists")
        p = proposal.proposed
        note = (p.get("permanent_fix") or p.get("short_term") or p.get("summary") or "").strip()
        existing = (finding.fix_note or "").strip()
        if not note or note in existing:
            return f"finding:{finding.id}"
        # Said wherever the note is shown or printed: a model wrote these
        # words and a person approved them (OWASP LLM Top 10 2026, LLM07).
        who = actor.name or actor.email
        label = f"[AI-proposed remediation, approved by {who} on {date.today().isoformat()}]"
        if existing:
            room = MAX_FIX_NOTE - len(existing) - len(label) - 3
            if room < 40:
                raise AgentError(
                    "this finding's fix note is full; shorten it before adding the proposal"
                )
            finding.fix_note = f"{existing}\n\n{label}\n{note[:room]}"
            ref = f"finding:{finding.id} (added below the existing fix note)"
        else:
            finding.fix_note = f"{label}\n{note[: MAX_FIX_NOTE - len(label) - 1]}"
            ref = f"finding:{finding.id}"
        db.flush()
        return ref

    def promote(self, db: Session, proposal, actor, *, replace: bool = False) -> ResolutionGuide:
        """Write an approved proposal's guidance into the shared resolution
        library, as the entry for the finding's CWE on its target's stack.

        The library is read by every project, so this is never a side effect of
        approving a proposal. It refuses guidance written for one finding (a
        named header, cookie or parameter is not advice for its whole CWE) and,
        unless ``replace`` is given, refuses to overwrite an existing entry.
        Raises AgentError; the caller audits and commits.
        """
        if proposal.agent != AgentKind.REMEDIATION:
            raise AgentError("only a remediation proposal can be promoted to the library")
        if proposal.status != ProposalStatus.APPLIED:
            raise AgentError("approve this proposal before promoting it to the library")
        finding = db.get(Finding, proposal.subject_id)
        if finding is None:
            raise AgentError("finding no longer exists")
        if not finding.cwe:
            raise AgentError("the finding has no CWE to file the guidance under")
        target = db.get(Target, finding.target_id)
        stack = target.tech_stack if target else ResolutionStack.GENERIC
        from app.reporting.dataset import finding_advice

        if finding_advice(db, finding, "en", stack)["source"] in SPECIFIC_ADVICE:
            raise AgentError(
                "this remediation was written for one finding (a specific header, cookie, "
                f"parameter or component); it is not general guidance for {finding.cwe}"
            )
        guide = db.scalar(
            select(ResolutionGuide)
            .where(ResolutionGuide.cwe == finding.cwe, ResolutionGuide.stack == stack)
            .with_for_update()
        )
        if guide is not None and not replace:
            raise GuideExists(
                f"the library already has guidance for {finding.cwe} on {stack.value} "
                f"(“{guide.title}”); promoting would replace it for every project"
            )
        p = proposal.proposed
        if guide is None:
            guide = ResolutionGuide(
                cwe=finding.cwe, stack=stack, title=f"{finding.cwe} — {stack.value}"[:200]
            )
            db.add(guide)
        # The library's entry is read by every project and printed in every
        # report: it says that a model wrote it, and who put it there.
        who = actor.name or actor.email
        label = f"[AI-proposed guidance, promoted by {who} on {date.today().isoformat()}]"
        guide.summary = f"{label} {p.get('summary', '')}".strip()
        guide.short_term = p.get("short_term", "")
        guide.permanent_fix = p.get("permanent_fix", "")
        guide.code_example = p.get("code_example", "")
        guide.code_language = p.get("code_language", "")[:32]
        guide.references = list(p.get("references", []))
        db.flush()
        return guide
