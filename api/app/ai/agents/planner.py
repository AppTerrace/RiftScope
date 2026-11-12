"""Planner agent — proposes a scan plan for a target.

It proposes a profile and intensity (and whether to focus on approved spec functions)
with a rationale. The deterministic planner derives the actual test classes and
request budget. Approval creates a scan that still AWAITS HUMAN APPROVAL before it
runs — the AI never starts a scan, and never sends traffic.
"""

from __future__ import annotations

import uuid

from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.ai.agents.base import Agent, AgentError, AgentInput
from app.ai.types import AgentKind
from app.enums import (
    CatalogFunctionStatus,
    ScanIntensity,
    ScanProfile,
    ScanStatus,
    TargetType,
)
from app.gate import MOBILE_APP_REASON, TargetNotActionable, assert_actionable
from app.models import CatalogFunction, Finding, Scan, Target
from app.offline import service as offline_service
from app.rbac import Permission
from app.scanning import killswitch
from app.scanning.focus import focus_scope_endpoints
from app.scanning.planner import build_plan


class PlannerOut(BaseModel):
    profile: ScanProfile
    intensity: ScanIntensity
    use_focus: bool = False
    rationale: str = Field(default="", max_length=2000)
    notes: list[str] = Field(default_factory=list)


class PlannerAgent(Agent):
    kind = AgentKind.PLANNER
    title = "Planner"
    description = "Propose a scan profile and intensity for a target."
    subject_type = "target"
    apply_permission = Permission.SCANS_RUN
    output_model = PlannerOut
    task_instructions = (
        "Propose a scan plan for one authorized target. Choose a profile (quick, full, "
        "or focus), an intensity (passive, active, or thorough), and whether to focus on "
        "approved specification functions. Weigh the target type, its technology stack, "
        "the approved attack surface, and prior findings. Be conservative: non-destructive "
        "testing, appropriate to the authorization in place."
    )
    schema_hint = (
        '{"profile": "quick|full|focus", "intensity": "passive|active|thorough", '
        '"use_focus": false, "rationale": "…", "notes": ["…"]}'
    )

    def gather(self, db: Session, subject_id: uuid.UUID) -> AgentInput:
        target = db.get(Target, subject_id)
        if target is None:
            raise AgentError("target not found")
        if target.type == TargetType.MOBILE_APP:
            # Nothing to plan: a plan for it could never be approved.
            raise AgentError(MOBILE_APP_REASON)
        approved_fns = int(
            db.scalar(
                select(func.count())
                .select_from(CatalogFunction)
                .where(
                    CatalogFunction.target_id == target.id,
                    CatalogFunction.status == CatalogFunctionStatus.APPROVED,
                )
            )
            or 0
        )
        prior_findings = int(
            db.scalar(
                select(func.count()).select_from(Finding).where(Finding.target_id == target.id)
            )
            or 0
        )
        context = {
            "target_type": target.type.value,
            "tech_stack": target.tech_stack.value,
            "approved_functions": approved_fns,
            "prior_findings": prior_findings,
        }
        return AgentInput(
            subject_id=target.id,
            project_id=target.project_id,
            data_blocks=[],
            context=context,
            redaction={},
        )

    def heuristic(self, inp: AgentInput) -> dict:
        has_focus = inp.context["approved_functions"] > 0
        if has_focus:
            return {
                "profile": ScanProfile.FOCUS.value,
                "intensity": ScanIntensity.ACTIVE.value,
                "use_focus": True,
                "rationale": (
                    f"{inp.context['approved_functions']} approved spec function(s) are "
                    "available — a focused, active scan targets the reviewed surface."
                ),
                "notes": ["Derived from the approved function catalog."],
            }
        return {
            "profile": ScanProfile.FULL.value,
            "intensity": ScanIntensity.ACTIVE.value,
            "use_focus": False,
            "rationale": (
                "No approved spec functions yet — a full, active baseline scan establishes "
                "coverage. Review approved functions later for a focused pass."
            ),
            "notes": [],
        }

    def summarize(self, payload: dict, inp: AgentInput) -> tuple[str, str]:
        return (
            f"Scan plan — {payload['profile']} / {payload['intensity']}",
            payload.get("rationale", ""),
        )

    def apply(self, db: Session, proposal, actor) -> str:
        if killswitch.is_halted():
            raise AgentError("scanning is halted by the kill switch")
        offline_service.assert_mutations(db)
        p = proposal.proposed
        profile = ScanProfile(p["profile"])
        intensity = ScanIntensity(p["intensity"])
        if profile == ScanProfile.FOCUS:
            offline_service.assert_module(db, "focus")

        target = db.get(Target, proposal.subject_id)
        if target is None:
            raise AgentError("target no longer exists")
        try:
            assert_actionable(target)
        except TargetNotActionable as e:
            raise AgentError(f"target is not actionable: {', '.join(e.reasons)}") from e

        scoped: list[dict] = []
        if profile == ScanProfile.FOCUS:
            fn_ids = list(
                db.scalars(
                    select(CatalogFunction.id).where(
                        CatalogFunction.target_id == target.id,
                        CatalogFunction.status == CatalogFunctionStatus.APPROVED,
                    )
                )
            )
            scoped = focus_scope_endpoints(db, target, fn_ids) if fn_ids else []

        plan = build_plan(profile, intensity, target, scoped)
        scan = Scan(
            project_id=target.project_id,
            target_id=target.id,
            requested_by=actor.id,
            status=ScanStatus.AWAITING_APPROVAL,
            profile=profile,
            intensity=intensity,
            severity_floor=plan.severity_floor,
            test_classes=[t.value for t in plan.test_classes],
            plan=plan.as_dict(),
        )
        db.add(scan)
        db.flush()
        return f"scan:{scan.id}"
