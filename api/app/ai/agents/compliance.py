"""Compliance agent — proposes the framework controls a finding bears on.

A finding says what is wrong; an audit asks which requirement that touches. This
agent proposes the answer for one finding — PCI DSS, ISO/IEC 27001 Annex A and
OWASP ASVS (MASVS for a mobile app) — and a person approves it.

Two rules keep it honest:

- It chooses from the catalog (``app/compliance.py``) and nothing else. A model
  is shown the catalog and asked to pick; an identifier that is not in it —
  a requirement number recalled wrongly, or made up — is dropped before the
  proposal is stored, and the proposal says how many were.
- It works from the finding's classification and its redacted title and
  description. It is never given evidence: nothing in a mapping needs it.

Approving writes the mapping to the finding, replacing what was there, through
an audited change. Whether a requirement applies to the system at all (is it in
the cardholder data environment?) is a matter of scope, which is why this is a
proposal for a person and not a rule the scanner applies.
"""

from __future__ import annotations

import uuid
from collections import Counter

from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app import audit, compliance, mappings
from app.ai.agents.base import Agent, AgentError, AgentInput, lock_row
from app.ai.agents.triage import severity_rank
from app.ai.redaction import redact
from app.ai.types import AgentKind
from app.config import get_settings
from app.enums import OPEN_FINDING_STATUSES, TargetType
from app.models import Finding, Project, Target
from app.rbac import Permission

# A CWE that says only that there is no classification.
_UNCLASSIFIED = ("", "CWE-0")


class ControlOut(BaseModel):
    framework: str = Field(max_length=40)
    control: str = Field(max_length=40)
    reason: str = Field(default="", max_length=300)


class ComplianceOut(BaseModel):
    controls: list[ControlOut] = Field(default_factory=list, max_length=60)
    rationale: str = Field(default="", max_length=2000)


def _refs(controls: object) -> list[dict[str, str]]:
    """Catalog references as a finding stores them: no reasons, no titles."""
    return [
        {"framework": c["framework"], "control": c["control"]}
        for c in compliance.normalize(controls)
    ]


class ComplianceAgent(Agent):
    kind = AgentKind.COMPLIANCE
    title = "Compliance"
    description = (
        "Map a finding to the controls it bears on, in the compliance frameworks its "
        "project is held to: PCI DSS, ISO 27001 and OWASP ASVS / MASVS, and — where the "
        "project chose them — OJK's rules for banks, Bank Indonesia's for the payment "
        "system, and the personal data protection law."
    )
    subject_type = "finding"
    apply_permission = Permission.FINDINGS_TRIAGE
    output_model = ComplianceOut
    max_output_tokens = 1200
    minutes_saved = 10
    batchable = True
    task_instructions = (
        "Map one security finding from an authorized penetration test to the compliance "
        "controls it bears on. The block labelled `catalog` lists every control you may "
        "choose, by framework: `[framework key] name`, then one `identifier: description` "
        "per line. Use a framework key and an identifier exactly as written there, and "
        "nothing that is not there — do not recall requirement numbers from memory. "
        "Include a control only if fixing this finding is part of meeting it; a few "
        "precise controls are better than many loose ones, and none for a framework is a "
        "valid answer. `catalog_suggestion` in the facts is what a lookup by weakness "
        "class gives: keep, drop or add to it as the finding warrants. Give one short "
        "reason per control."
    )
    schema_hint = (
        '{"controls": [{"framework": "pci_dss", "control": "6.2.4", "reason": "…"}], '
        '"rationale": "…"}'
    )

    def gather(self, db: Session, subject_id: uuid.UUID) -> AgentInput:
        finding = db.get(Finding, subject_id)
        if finding is None:
            raise AgentError("finding not found")
        settings = get_settings()
        target = db.get(Target, finding.target_id)
        mobile = target is not None and target.type == TargetType.MOBILE_APP

        counts: Counter[str] = Counter()
        blocks: list[tuple[str, str]] = []
        for label, raw_text in (("title", finding.title), ("description", finding.description)):
            r = redact(raw_text, redact_pii=settings.ai_redact_pii)
            counts.update(r.hits)
            blocks.append((label, r.text))
        # Only the frameworks the project is held to: the model is shown no
        # other, and may propose no other.
        project = db.get(Project, finding.project_id)
        frameworks = compliance.chosen(project.compliance_frameworks if project else None)
        blocks.append(("catalog", compliance.catalog_text(mobile=mobile, frameworks=frameworks)))

        suggestion, how = compliance.suggest(
            finding.cwe,
            finding.owasp_category,
            has_cve=bool(finding.cve),
            mobile=mobile,
            frameworks=frameworks,
        )
        context = {
            "cwe": finding.cwe,
            "owasp_category": finding.owasp_category,
            "has_cve": bool(finding.cve),
            "test_class": finding.test_class,
            "severity": finding.severity.value,
            "target_type": target.type.value if target else "",
            "mobile": mobile,
            "frameworks": list(frameworks),
            "catalog_suggestion": suggestion,
            "catalog_basis": how,
        }
        return AgentInput(
            subject_id=finding.id,
            project_id=finding.project_id,
            data_blocks=blocks,
            context=context,
            redaction=dict(counts),
        )

    def candidates(self, db: Session, project_id: uuid.UUID) -> list[uuid.UUID]:
        """Findings still being worked that have a classification to map from
        and no mapping yet."""
        return list(
            db.scalars(
                select(Finding.id)
                .where(
                    Finding.project_id == project_id,
                    Finding.status.in_(OPEN_FINDING_STATUSES),
                    func.jsonb_array_length(Finding.compliance) == 0,
                    or_(
                        Finding.cwe.notin_(_UNCLASSIFIED),
                        Finding.owasp_category != "",
                        Finding.cve != "",
                    ),
                )
                .order_by(severity_rank(), Finding.created_at, Finding.id)
            )
        )

    def heuristic(self, inp: AgentInput) -> dict:
        return {
            "controls": inp.context["catalog_suggestion"],
            "rationale": inp.context["catalog_basis"],
        }

    def finalize(self, payload: dict, inp: AgentInput) -> dict:
        # The catalog is authoritative, whoever answered: what is not in it (or
        # belongs to a framework that does not apply to this kind of target) is
        # left out, and the proposal says how much was.
        asked = payload.get("controls") or []
        mobile = bool(inp.context.get("mobile"))
        # (A proposal made before a project could choose has none listed.)
        frameworks = compliance.chosen(inp.context.get("frameworks"))
        kept = compliance.normalize(asked, mobile=mobile, frameworks=frameworks)
        refused = {
            (c.get("framework"), c.get("control"))
            for c in asked
            if isinstance(c, dict)
            and not compliance.normalize([c], mobile=mobile, frameworks=frameworks)
        }
        titles = {(r["framework"], r["control"]): r for r in compliance.resolve(kept)}
        payload["controls"] = [
            {
                "framework": c["framework"],
                "framework_label": titles[(c["framework"], c["control"])]["framework_label"],
                "control": c["control"],
                "title": titles[(c["framework"], c["control"])]["title"],
                "reason": c.get("reason", ""),
            }
            for c in kept
        ]
        payload["not_in_catalog"] = len(refused)
        return payload

    def summarize(self, payload: dict, inp: AgentInput) -> tuple[str, str]:
        controls = payload["controls"]
        if not controls:
            return "No control proposed", payload.get("rationale", "")
        frameworks = list(
            dict.fromkeys(compliance.FRAMEWORKS[c["framework"]].short for c in controls)
        )
        n = len(controls)
        title = f"{n} control{'' if n == 1 else 's'} · {', '.join(frameworks)}"
        return title, payload.get("rationale", "")

    def subject_state(self, db: Session, subject_id: uuid.UUID) -> dict | None:
        finding = db.get(Finding, subject_id)
        if finding is None:
            return None
        return {
            "cwe": finding.cwe,
            "owasp_category": finding.owasp_category,
            "cve": finding.cve,
            # A mapping someone approved since: this proposal would replace it.
            "compliance": _refs(finding.compliance),
        }

    def apply(self, db: Session, proposal, actor) -> str:
        finding: Finding | None = lock_row(db, Finding, proposal.subject_id)
        if finding is None:
            raise AgentError("finding no longer exists")
        # Checked against the catalog again: what is applied is what the catalog
        # holds now, not what a stored proposal says it held.
        refs = _refs(proposal.proposed.get("controls"))
        if not refs:
            raise AgentError("this proposal names no control to map the finding to; reject it")
        before = _refs(finding.compliance)
        finding.compliance = refs
        # Stored with the version of each framework today, and as what it is:
        # a proposal a person approved (app/mappings.py).
        mappings.set_controls(db, finding, mappings.PROPOSED, f"ai_proposal:{proposal.id}")
        audit.record(
            db,
            actor=actor,
            action="finding.compliance_map",
            entity_type="finding",
            entity_id=finding.id,
            project_id=finding.project_id,
            target_id=finding.target_id,
            details={
                "controls": [f"{r['framework']}:{r['control']}" for r in refs],
                "previous": [f"{r['framework']}:{r['control']}" for r in before],
                "ai_proposal": str(proposal.id),
            },
        )
        n = len(refs)
        return f"compliance:{n} control{'' if n == 1 else 's'}"
