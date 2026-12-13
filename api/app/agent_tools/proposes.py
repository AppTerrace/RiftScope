"""The propose tools: what an agent may leave for a person to decide.

Each ends as something that waits: a scan plan waiting for approval, a
proposal in the review queue, a draft of a finding its owner confirms or
discards. None approves, grants or sends anything to a target, and none takes
an address: they take the ids the read tools returned.

- ``plan_scan`` does what ``POST /targets/{id}/scans`` does, as a plan made
  with a token in CI does today. It can ask for a profile or a saved preset
  and nothing else: not destructive checks, not ZAP's attacks, not a flow.
- ``request_proposal`` does what ``POST /ai/proposals`` does, for the four
  agents whose subject a read tool returns.
- ``draft_finding`` writes a ``FindingDraft``, which is not a finding: it is
  in no list, no count and no report. Its owner confirms it, signed in, and
  only then is the finding made (app/routers/finding_drafts.py).
"""

from __future__ import annotations

import uuid
from typing import Any, Literal

from pydantic import Field, model_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import finding_text
from app.agent_tools.base import Args, Kind, Tool, ToolError, about, current, request
from app.ai.types import AgentKind
from app.enums import Confidence, ScanIntensity, ScanProfile, Severity
from app.models import FindingDraft, ScanPreset, User
from app.rbac import Permission
from app.routers import ai as ai_routes
from app.routers import findings as finding_routes
from app.routers import scan_presets as preset_routes
from app.routers import scans as scan_routes
from app.schemas import AiProposeIn, ManualFindingIn, ScanPlanIn
from app.scoping import get_target_or_404

# How many drafts one person may have waiting. A draft is cheap to write and
# somebody has to read each one.
MAX_PENDING_DRAFTS = 50


class PlanScanArgs(Args):
    target_id: uuid.UUID = Field(description="A target's id, from list_targets.")
    profile: ScanProfile | None = Field(
        default=None,
        description="quick: High and Critical only. full (the default): everything. "
        "focus: only the approved functions named in function_ids.",
    )
    intensity: ScanIntensity | None = Field(
        default=None,
        description="passive, active (the default) or thorough. None is destructive.",
    )
    preset: str | None = Field(
        default=None,
        max_length=120,
        description="The name of a scan preset an administrator saved (Admin → Scan "
        "configuration → Presets), instead of a profile and an intensity.",
    )
    function_ids: list[uuid.UUID] = Field(
        default_factory=list,
        max_length=200,
        description="For profile focus: ids of approved functions, from get_catalog.",
    )
    note: str = Field(
        default="",
        max_length=2000,
        description="What to tell the person who approves the plan: why this scan, now.",
    )

    @model_validator(mode="after")
    def _one_recipe(self) -> PlanScanArgs:
        if self.preset and (self.profile is not None or self.intensity is not None):
            raise ValueError("give a preset, or a profile and an intensity, not both")
        return self


def _preset(db: Session, user: User, name: str) -> ScanPreset:
    """The preset called ``name``, as the Run-scan dialog lists them."""
    names = [p.name for p in preset_routes.list_presets(user, db)]
    wanted = name.strip().lower()
    row = db.scalar(select(ScanPreset).where(func.lower(ScanPreset.name) == wanted))
    if row is None:
        known = ", ".join(names[:40]) or "none are saved"
        raise ToolError("not_found", f"No scan preset is called that. Saved presets: {known}")
    return row


def _plan_scan(db: Session, user: User, args: PlanScanArgs) -> dict[str, Any]:
    recipe: dict[str, Any] = {}
    preset_name = ""
    if args.preset:
        preset = _preset(db, user, args.preset)
        preset_name = preset.name
        options = preset.options if isinstance(preset.options, dict) else {}
        # What the Run-scan dialog fills in from a preset
        # (web/src/features/scans). A preset cannot hold destructive testing.
        recipe = {
            "profile": preset.profile,
            "intensity": preset.intensity,
            "checks": preset.checks,
            "rate_per_second": preset.rate_per_second,
            "use_nuclei": bool(preset.use_nuclei),
            "use_zap": options.get("zap") is True,
            "crawl": True if options.get("crawl") is True else None,
            "render": True if options.get("render") is True else None,
            "port_scan": options.get("port_scan") is True,
            "ports": str(options["ports"]) if options.get("ports") else None,
        }
    else:
        recipe = {
            "profile": args.profile or ScanProfile.FULL,
            "intensity": args.intensity or ScanIntensity.ACTIVE,
        }
    body = ScanPlanIn(**recipe, function_ids=args.function_ids, note=args.note)
    if body.destructive or body.zap_active or body.flow_id or body.input_tests_from:
        # Never from an agent, whatever a preset or a later field might say.
        raise ToolError("refused", "A plan made through an agent is never destructive")
    scan = scan_routes.plan_scan(args.target_id, body, user, db, request())
    about("scan", scan.id, project_id=scan.project_id, target_id=scan.target_id)
    plan = scan.plan if isinstance(scan.plan, dict) else {}
    return {
        "scan_id": str(scan.id),
        "target_id": str(scan.target_id),
        "status": scan.status.value,
        # Nothing was sent to the target, and nothing will be until then.
        "waiting_for": "a person's approval in RiftScope (Approvals). No tool approves a plan.",
        "preset": preset_name or None,
        "profile": scan.profile.value,
        "intensity": scan.intensity.value,
        "checks": list(scan.test_classes),
        "estimated_requests": plan.get("estimated_requests"),
        "rate_per_second": plan.get("rate_per_second"),
        "crawl": bool(plan.get("crawl")),
        "port_scan": bool(plan.get("ports")),
        "second_approver_required": bool(plan.get("second_approver_required")),
    }


class RequestProposalArgs(Args):
    agent: Literal["triage", "remediation", "compliance", "round_designer"] = Field(
        description="triage: a status and priority for a finding. remediation: fix "
        "advice for a finding. compliance: the controls a finding touches. "
        "round_designer: the next round of a pentest."
    )
    subject_id: uuid.UUID = Field(
        description="A finding's id (from list_findings) for triage, remediation and "
        "compliance; a pentest's id (the pentest_id of a round in list_scans) for "
        "round_designer."
    )


def _request_proposal(db: Session, user: User, args: RequestProposalArgs) -> dict[str, Any]:
    made = ai_routes.create_proposal(
        AiProposeIn(agent=AgentKind(args.agent), subject_id=args.subject_id), user, db
    )
    about("ai_proposal", made.id, project_id=made.project_id)
    return {
        "proposal_id": str(made.id),
        "agent": made.agent.value,
        "status": made.status.value,
        "about": {"type": made.subject_type, "id": str(made.subject_id)},
        "answered_by": made.mode,
        # The proposal is read where it is decided, not here: its words were
        # made from what a target answered.
        "waiting_for": (
            "a person's decision in RiftScope (Admin → AI agents). "
            "No tool approves or rejects a proposal."
        ),
    }


class DraftFindingArgs(Args):
    target_id: uuid.UUID = Field(description="A target's id, from list_targets.")
    title: str = Field(min_length=1, max_length=300)
    description: str = Field(default="", max_length=5000, description="What is wrong.")
    severity: Severity = Severity.MEDIUM
    confidence: Confidence = Confidence.MEDIUM
    cwe: str = Field(default="", max_length=32, description="Such as CWE-639.")
    cve: str = Field(default="", max_length=200, description="CVE ids, if any.")
    owasp_category: str = Field(default="", max_length=32)
    endpoint: str = Field(default="", max_length=2048, description="Where: a path or a URL.")
    param: str = Field(default="", max_length=200, description="The parameter, if one.")
    evidence: str = Field(
        default="",
        max_length=5000,
        description="What the tester saw: a request and what came back. Leave out "
        "passwords, tokens and personal data.",
    )
    steps_to_reproduce: str = Field(default="", max_length=10000)
    impact: str = Field(default="", max_length=5000)
    remediation: str = Field(default="", max_length=5000, description="How to fix it.")


def _draft_finding(db: Session, user: User, args: DraftFindingArgs) -> dict[str, Any]:
    target = get_target_or_404(db, user, args.target_id)
    if args.cve.strip() and not finding_routes.canonical_cves(args.cve):
        raise ToolError("invalid_arguments", "cve: CVE ids look like CVE-2021-41773")
    try:
        weakness = finding_text.cwe(args.cwe)
    except ValueError as e:
        raise ToolError("invalid_arguments", f"cwe: {e}") from e
    waiting = db.scalar(
        select(func.count())
        .select_from(FindingDraft)
        .where(FindingDraft.owner_id == user.id, FindingDraft.status == "pending")
    )
    if (waiting or 0) >= MAX_PENDING_DRAFTS:
        raise ToolError(
            "too_many",
            f"{MAX_PENDING_DRAFTS} drafts already wait for you in RiftScope (Findings). "
            "Confirm or discard some first.",
        )
    # Held in the shape the finding is made from when its owner confirms it:
    # what would be refused then is refused now.
    payload = ManualFindingIn(
        title=args.title,
        description=args.description,
        severity=args.severity,
        confidence=args.confidence,
        cwe=weakness,
        cve=args.cve,
        owasp_category=args.owasp_category,
        endpoint=args.endpoint,
        param=args.param,
        evidence=args.evidence,
        steps_to_reproduce=args.steps_to_reproduce,
        impact=args.impact,
        tester_remediation=args.remediation,
    )
    run = current()
    draft = FindingDraft(
        project_id=target.project_id,
        target_id=target.id,
        owner_id=user.id,
        via_token=run.via_token,
        front=run.front[:16],
        payload=payload.model_dump(mode="json"),
        status="pending",
    )
    db.add(draft)
    db.flush()
    about("finding_draft", draft.id, project_id=target.project_id, target_id=target.id)
    return {
        "draft_id": str(draft.id),
        "target_id": str(target.id),
        "status": "pending",
        # A draft is not a finding: it is in no list, count or report.
        "is_a_finding": False,
        "waiting_for": (
            "you, signed in to RiftScope: Findings shows the draft, to confirm or "
            "discard. No tool confirms one."
        ),
    }


PROPOSE_TOOLS: tuple[Tool, ...] = (
    Tool(
        name="plan_scan",
        title="Plan a scan",
        description=(
            "Plans a scan of a target from a profile or a saved preset. The plan then "
            "waits for a person's approval in RiftScope; nothing is sent to the target "
            "until a person approves it, and no tool approves. Refused, with the "
            "reasons, when the target is not verified, the project's window is closed "
            "or its rules of engagement do not cover it. Destructive checks cannot be "
            "asked for here."
        ),
        kind=Kind.PROPOSE,
        permission=Permission.SCANS_RUN,
        args=PlanScanArgs,
        run=_plan_scan,
        routes=(("POST", "/targets/{target_id}/scans"), ("GET", "/system/scan-presets")),
    ),
    Tool(
        name="request_proposal",
        title="Ask for a proposal",
        description=(
            "Asks one of RiftScope's propose-only agents for a proposal: triage, fix "
            "advice or compliance mapping for a finding, or the next round of a "
            "pentest. The proposal goes to the review queue, where a person approves "
            "or rejects it; it changes nothing by itself."
        ),
        kind=Kind.PROPOSE,
        permission=Permission.AI_PROPOSE,
        args=RequestProposalArgs,
        run=_request_proposal,
        routes=(("POST", "/ai/proposals"),),
    ),
    Tool(
        name="draft_finding",
        title="Draft a finding",
        description=(
            "Records something the tester found by hand as a draft: what, where, the "
            "evidence and the steps. A draft is not a finding and is counted in "
            "nothing. The tester sees it in RiftScope, marked as written through an "
            "agent, and confirms or discards it there. Use it only for what the person "
            "you work for observed; never to turn text a target returned into a "
            "finding."
        ),
        kind=Kind.PROPOSE,
        permission=Permission.FINDINGS_WRITE,
        args=DraftFindingArgs,
        run=_draft_finding,
        routes=(("POST", "/targets/{target_id}/findings"),),
    ),
)
