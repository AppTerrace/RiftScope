"""Triage agent — proposes a CVSS v4.0 rating, confidence and priority for a finding.

The authoritative score/severity always come from the deterministic CVSS calculator,
not the model's say-so: whatever vector is proposed, we recompute the score and derive
severity and priority from it. Approval routes through the same path as the human
"confirm severity" action.
"""

from __future__ import annotations

import uuid
from collections import Counter
from datetime import UTC, datetime

from pydantic import BaseModel, Field
from sqlalchemy import case, select
from sqlalchemy.orm import Session

from app import audit
from app.ai.agents.base import Agent, AgentError, AgentInput, lock_row
from app.ai.redaction import redact
from app.ai.types import AgentKind
from app.config import get_settings
from app.enums import OPEN_FINDING_STATUSES, Confidence, Priority, Severity
from app.models import Finding
from app.rbac import Permission
from app.scanning import cvss4
from app.triage import propose_priority


def severity_rank():
    """An ORDER BY term that puts the most severe findings first."""
    order = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)
    return case({sev: i for i, sev in enumerate(order)}, value=Finding.severity, else_=len(order))


class TriageOut(BaseModel):
    cvss4_vector: str = Field(default="")
    severity: Severity
    confidence: Confidence
    priority: Priority
    false_positive: bool = False
    rationale: str = Field(default="", max_length=2000)


class TriageAgent(Agent):
    kind = AgentKind.TRIAGE
    title = "Triage"
    description = "Propose a CVSS v4.0 rating, confidence and priority for a finding."
    subject_type = "finding"
    apply_permission = Permission.FINDINGS_TRIAGE
    output_model = TriageOut
    minutes_saved = 10
    batchable = True
    task_instructions = (
        "You are rating one security finding for an authorized penetration test. From "
        "the finding's metadata and redacted evidence, propose a CVSS v4.0 base vector, "
        "an overall confidence, a remediation priority (p1 highest … p4 lowest), and "
        "whether the evidence leaves you in doubt that the finding is real "
        '("false_positive": true). A doubt does not dismiss the finding: it asks a person '
        "to check it again. Base the rating only on the evidence shown; do not assume "
        "facts not present."
    )
    schema_hint = (
        '{"cvss4_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", '
        '"severity": "critical|high|medium|low|info", "confidence": "low|medium|high", '
        '"priority": "p1|p2|p3|p4", "false_positive": false, "rationale": "…"}'
    )

    def gather(self, db: Session, subject_id: uuid.UUID) -> AgentInput:
        finding = db.get(Finding, subject_id)
        if finding is None:
            raise AgentError("finding not found")
        settings = get_settings()
        counts: Counter[str] = Counter()
        blocks: list[tuple[str, str]] = []
        for label, raw_text in (
            ("title", finding.title),
            ("description", finding.description),
            ("endpoint", f"{finding.endpoint} {finding.param}".strip()),
            ("evidence", (finding.evidence or "")[: settings.ai_max_evidence_chars]),
        ):
            r = redact(raw_text, redact_pii=settings.ai_redact_pii)
            counts.update(r.hits)
            blocks.append((label, r.text))

        context = {
            "test_class": finding.test_class,
            "cwe": finding.cwe,
            "owasp_category": finding.owasp_category,
            "engine": finding.engine.value,
            "current_severity": finding.severity.value,
            "current_confidence": finding.confidence.value,
            "current_cvss31_vector": finding.cvss_vector,
            "current_cvss31_score": finding.cvss_score,
            "current_cvss4_vector": finding.cvss4_vector,
            # One of its CVEs is known to be exploited (app/scanning/cve_feed.py).
            "known_exploited": bool(finding.known_exploited),
        }
        return AgentInput(
            subject_id=finding.id,
            project_id=finding.project_id,
            data_blocks=blocks,
            context=context,
            redaction=dict(counts),
        )

    def candidates(self, db: Session, project_id: uuid.UUID) -> list[uuid.UUID]:
        """Findings still being worked whose severity nobody has confirmed: a
        rating proposal for a confirmed one would be refused on approval."""
        return list(
            db.scalars(
                select(Finding.id)
                .where(
                    Finding.project_id == project_id,
                    Finding.status.in_(OPEN_FINDING_STATUSES),
                    Finding.severity_confirmed.is_(False),
                )
                .order_by(severity_rank(), Finding.created_at, Finding.id)
            )
        )

    def heuristic(self, inp: AgentInput) -> dict:
        # Translate the finding's existing 3.1 vector to a 4.0 proposal.
        sev = Severity(inp.context["current_severity"])
        vector = cvss4.propose_from_cvss31(inp.context.get("current_cvss31_vector", ""), sev)
        return {
            "cvss4_vector": vector,
            "severity": sev.value,
            "confidence": inp.context["current_confidence"],
            "priority": Priority.P3.value,
            "false_positive": False,
            "rationale": "Derived from the finding's CVSS 3.1 vector and recorded severity.",
        }

    def finalize(self, payload: dict, inp: AgentInput) -> dict:
        # The deterministic calculator is authoritative: recompute score + severity from
        # the proposed vector, falling back to the severity template if it's invalid.
        severity_hint = Severity(payload["severity"])
        vector = payload.get("cvss4_vector", "")
        if not cvss4.is_valid(vector):
            vector = cvss4.propose_from_cvss31("", severity_hint)
        score, severity = cvss4.score(vector)
        confidence = Confidence(payload["confidence"])
        priority = propose_priority(
            severity, confidence, exploited=bool(inp.context.get("known_exploited"))
        )
        payload.update(
            cvss4_vector=vector,
            cvss4_score=score,
            severity=severity.value,
            priority=priority.value,
        )
        # A model's doubt is a reason to look again, never a verdict. The
        # evidence it read is text the target wrote, and a page can argue,
        # inside what is quoted, that it is harmless: so "false positive" is
        # never something a proposal does. What is proposed is a retest, and
        # the decision stays a person's, taken on what the retest shows.
        payload["retest_suggested"] = bool(payload.get("false_positive"))
        payload["false_positive"] = False
        return payload

    def summarize(self, payload: dict, inp: AgentInput) -> tuple[str, str]:
        sev = payload["severity"].capitalize()
        if payload.get("retest_suggested"):
            return "Doubted: check it again before deciding", payload.get("rationale", "")
        title = f"{sev} · CVSS {payload['cvss4_score']:.1f} · {payload['priority'].upper()}"
        return title, payload.get("rationale", "")

    def subject_state(self, db: Session, subject_id: uuid.UUID) -> dict | None:
        finding = db.get(Finding, subject_id)
        if finding is None:
            return None
        return {
            "status": finding.status.value,
            "severity": finding.severity.value,
            "confidence": finding.confidence.value,
            "severity_confirmed": finding.severity_confirmed,
            "cvss_vector": finding.cvss_vector,
            "cvss4_vector": finding.cvss4_vector,
            "priority": finding.priority.value if finding.priority else None,
        }

    def apply(self, db: Session, proposal, actor) -> str:
        # Locked for the rest of the transaction, so a person's edit and this
        # approval cannot interleave.
        finding: Finding | None = lock_row(db, Finding, proposal.subject_id)
        if finding is None:
            raise AgentError("finding no longer exists")
        p = proposal.proposed
        if p.get("false_positive"):
            # A proposal written before a doubt stopped being a verdict. It is
            # not applied as it was written: nothing a model says marks a
            # finding a false positive.
            raise AgentError(
                "a proposal does not mark a finding a false positive: retest the finding "
                "and decide on what that shows; reject this proposal"
            )
        if p.get("retest_suggested"):
            # Approving a doubt changes neither the finding's state nor its
            # rating: it writes down that the finding is to be checked again,
            # and why the model doubted it. Marking it a false positive, if
            # the retest bears the doubt out, is a person's own act.
            note = (
                "Doubted by the triage agent — check it again before deciding: "
                + str(p.get("rationale") or "no reason given")[:600]
            )
            finding.triage_note = (
                f"{finding.triage_note}\n{note}".strip() if finding.triage_note else note
            )[:2000]
            audit.record(
                db,
                actor=actor,
                action="finding.update",
                entity_type="finding",
                entity_id=finding.id,
                project_id=finding.project_id,
                target_id=finding.target_id,
                details={
                    "changed": ["triage_note"],
                    "retest_suggested": True,
                    "ai_proposal": str(proposal.id),
                },
            )
            return "retest_suggested"
        if finding.severity_confirmed:
            raise AgentError(
                "this finding's severity was confirmed by a person and a proposal does not "
                "replace it; reject this proposal, or change the rating with Confirm severity"
            )
        finding.cvss4_vector = p["cvss4_vector"]
        finding.cvss4_score = float(p["cvss4_score"])
        finding.severity = Severity(p["severity"])
        finding.confidence = Confidence(p["confidence"])
        finding.priority = Priority(p["priority"])
        finding.severity_confirmed = True
        finding.severity_confirmed_by = actor.id
        finding.triaged_by = actor.id
        finding.last_seen_at = finding.last_seen_at or datetime.now(UTC)
        audit.record(
            db,
            actor=actor,
            action="finding.severity_confirm",
            entity_type="finding",
            entity_id=finding.id,
            project_id=finding.project_id,
            target_id=finding.target_id,
            details={
                "vector": finding.cvss4_vector,
                "score": finding.cvss4_score,
                "severity": finding.severity.value,
                "ai_proposal": str(proposal.id),
            },
        )
        return "rating_confirmed"
