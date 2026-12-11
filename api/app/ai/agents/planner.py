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

from app import audit, entitlements, notify, target_identities
from app.ai.agents.base import Agent, AgentError, AgentInput
from app.ai.types import AgentKind
from app.design import rules as design_rules
from app.enums import (
    CatalogFunctionStatus,
    ScanIntensity,
    ScanProfile,
    ScanStatus,
    TargetType,
)
from app.gate import (
    MOBILE_APP_REASON,
    NETWORK_RANGE_REASON,
    TargetNotActionable,
    assert_actionable,
)
from app.models import CatalogFunction, Finding, Scan, Target
from app.oast import tokens as oast_tokens
from app.rbac import Permission
from app.scanning import killswitch, plan_basis, wordlists
from app.scanning import settings as scan_settings
from app.scanning.focus import focus_scope_endpoints
from app.scanning.planner import build_plan

# The most a proposal plans. Intensity bounds how many requests a scan sends
# and which probes it runs; how hard a target is tested is a person's choice.
# A model may ask for less than this, never for more: a Thorough scan is
# planned by a person, from Run scan. (The authorization record holds no
# intensity of its own to read a higher ceiling from; its rate ceiling and
# its techniques bind every plan, this one included: app/scanning/planner.py.)
CEILING = ScanIntensity.ACTIVE
_RANK = {
    ScanIntensity.PASSIVE: 0,
    ScanIntensity.SAFE: 1,
    ScanIntensity.ACTIVE: 1,
    ScanIntensity.THOROUGH: 2,
}
LOWERED = (
    "The proposal asked for a Thorough scan. A proposal plans no higher than Active: "
    "a Thorough scan is planned by a person, from Run scan."
)


def capped(intensity: ScanIntensity) -> ScanIntensity:
    """``intensity``, or the ceiling where it is above it."""
    return CEILING if _RANK[intensity] > _RANK[CEILING] else intensity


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
        "or focus), an intensity (passive or active), and whether to focus on "
        "approved specification functions. Weigh the target type, its technology stack, "
        "the approved attack surface, and prior findings. Be conservative: non-destructive "
        "testing, appropriate to the authorization in place."
    )
    schema_hint = (
        '{"profile": "quick|full|focus", "intensity": "passive|active", '
        '"use_focus": false, "rationale": "…", "notes": ["…"]}'
    )

    def gather(self, db: Session, subject_id: uuid.UUID) -> AgentInput:
        target = db.get(Target, subject_id)
        if target is None:
            raise AgentError("target not found")
        if target.type == TargetType.MOBILE_APP:
            # Nothing to plan: a plan for it could never be approved.
            raise AgentError(MOBILE_APP_REASON)
        if target.type == TargetType.NETWORK_RANGE:
            # Its plan is fixed (discovery, then services): nothing to propose.
            raise AgentError(NETWORK_RANGE_REASON)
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

    def finalize(self, payload: dict, inp: AgentInput) -> dict:
        """Whoever answered, the plan is no higher than the ceiling, and says
        so where it was lowered."""
        asked = ScanIntensity(payload["intensity"])
        if capped(asked) != asked:
            notes = [n for n in payload.get("notes") or [] if n != LOWERED]
            payload = {**payload, "intensity": capped(asked).value, "notes": [*notes, LOWERED]}
        return payload

    def summarize(self, payload: dict, inp: AgentInput) -> tuple[str, str]:
        return (
            f"Scan plan — {payload['profile']} / {payload['intensity']}",
            payload.get("rationale", ""),
        )

    def apply(self, db: Session, proposal, actor) -> str:
        if killswitch.is_halted():
            raise AgentError("scanning is halted by the kill switch")
        p = proposal.proposed
        profile = ScanProfile(p["profile"])
        # Capped here as well as when the proposal was stored: what runs is
        # decided by this code, not by what a stored proposal says.
        intensity = capped(ScanIntensity(p["intensity"]))

        target = db.get(Target, proposal.subject_id)
        if target is None:
            raise AgentError("target no longer exists")
        entitlements.assert_feature(
            entitlements.current(db), *entitlements.plan_features(profile, [], False, target)
        )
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

        # The same plan a person would get from the Run-scan dialog: Scan
        # configuration applies (request rate, budget, User-Agent, the checks
        # switched off, the operator's probe lists). Built with the defaults,
        # an approved proposal ran at the built-in rate with every check on,
        # whatever the operator — or the client — had agreed.
        plan = build_plan(
            profile,
            intensity,
            target,
            scoped,
            wordlists=wordlists.load(db),
            design_rules=design_rules.for_run(db, target.id),
            settings=scan_settings.load(db),
            oob_available=bool(oast_tokens.public_url()),
            accounts=target_identities.all_for(db, target.id),
        )
        if not plan.test_classes:
            raise AgentError(
                "this plan has nothing to run: every check it would use is switched off "
                "in Scan configuration"
            )
        scan = Scan(
            project_id=target.project_id,
            target_id=target.id,
            requested_by=actor.id,
            status=ScanStatus.AWAITING_APPROVAL,
            profile=profile,
            intensity=intensity,
            severity_floor=plan.severity_floor,
            test_classes=[t.value for t in plan.test_classes],
            plan=plan_basis.stamp(plan.as_dict(), db, target),
        )
        db.add(scan)
        db.flush()
        # A plan is a plan, whoever drafted it: recorded and announced as one.
        audit.record(
            db,
            actor=actor,
            action="scan.plan",
            entity_type="scan",
            entity_id=scan.id,
            project_id=target.project_id,
            target_id=target.id,
            details={
                "profile": profile.value,
                "intensity": intensity.value,
                "estimated_requests": plan.estimated_requests,
                "destructive": False,
                "checks": [t.value for t in plan.test_classes],
                "rate_per_second": plan.rate_per_second,
                "crawl": plan.crawl,
                "via": "ai_proposal",
                "proposal_id": str(proposal.id),
            },
        )
        notify.scan_awaiting_approval(db, scan)
        return f"scan:{scan.id}"
