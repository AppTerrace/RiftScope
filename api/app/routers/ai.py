"""Phase 8: AI layer API — propose-only agents behind a human approval gate.

Requesting a proposal needs ai:propose; approving/rejecting (which applies a change)
needs ai:approve plus the permission the agent's apply would require. No agent
acts on its own: these endpoints write proposals and, on human approval, run the
agent's apply through the same gated mutations used elsewhere. (Inside a run, a
model may be asked for the *order* of moves the plan already allows — the
director, app/ai/director.py — and its decisions are read here.)
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import object_session

from app import audit, entitlements, pentests
from app.ai import service, subjects
from app.ai import settings as ai_settings
from app.ai.agents import REGISTRY, AgentError
from app.ai.agents.remediation import GuideExists
from app.ai.agents.rounds import RoundDesignerAgent
from app.ai.providers import AiConfigError, AiDisabled, ProviderError, mode_name
from app.ai.types import AgentKind, ProposalStatus
from app.config import get_settings
from app.deps import DbSession, HumanOnly, client_ip, require
from app.models import AiDecision, AiProposal, AiStep, Scan, User
from app.rbac import Permission, has_permission
from app.scanning import approval, plan_basis
from app.scanning import settings as scan_settings
from app.schemas import (
    AiAgentOut,
    AiApproveAndStartIn,
    AiBatchEligibleOut,
    AiBatchIn,
    AiBatchOut,
    AiDecisionOut,
    AiExchangeOut,
    AiLevelIn,
    AiModelsIn,
    AiOversightRowOut,
    AiPreviewOut,
    AiPromoteIn,
    AiProposalOut,
    AiProposeIn,
    AiRejectIn,
    AiSettingsIn,
    AiSettingsOut,
    AiSettingsTestOut,
    AiStatsOut,
    AiStatusOut,
    AiStepOut,
)
from app.scoping import get_project_or_404

router = APIRouter(prefix="/ai", tags=["ai"])

Proposer = Annotated[User, Depends(require(Permission.AI_PROPOSE))]
Approver = Annotated[User, Depends(require(Permission.AI_APPROVE))]
# The resolution library is shared by every project: changing it is system management.
LibraryManager = Annotated[User, Depends(require(Permission.SYSTEM_MANAGE))]
# So is which model answers, and with whose key.
SettingsManager = Annotated[User, Depends(require(Permission.SYSTEM_MANAGE))]
# The oversight record names who asked and who decided, across every project:
# it is read by whoever reads the audit log.
OversightReader = Annotated[User, Depends(require(Permission.AUDIT_READ))]

# The window the impact figures and the oversight record look back over.
Days = Annotated[int, Query(ge=1, le=366)]


def _name(u: User | None) -> str | None:
    if u is None:
        return None
    return u.name or u.email


def _out(p: AiProposal) -> AiProposalOut:
    # What it is about, by name, read in the session the proposal came from.
    about = subjects.describe(object_session(p), p)
    return AiProposalOut(
        id=p.id,
        agent=p.agent,
        status=p.status,
        subject_type=p.subject_type,
        subject_id=p.subject_id,
        project_id=p.project_id,
        title=p.title,
        summary=p.summary,
        proposed=p.proposed,
        rationale=p.rationale,
        mode=mode_name(p.mode),
        model=p.model,
        seat=p.seat,
        prompt_version=p.prompt_version or "",
        has_exchange=bool(p.prompt_sha256),
        level=p.level or "",
        note=p.note or "",
        redaction=p.redaction,
        usage=p.usage,
        apply_ref=p.apply_ref,
        created_by_name=_name(p.creator) or "",
        reviewed_by_name=_name(p.reviewer),
        reviewed_at=p.reviewed_at,
        decision_note=p.decision_note,
        created_at=p.created_at,
        subject_name=about.name,
        subject_target_id=about.target_id,
        subject_target_name=about.target_name,
        project_name=about.project_name,
        subject_now=about.now,
        subject_before=p.subject_state or {},
        no_change=about.no_change,
    )


@router.get("", response_model=AiStatusOut)
def ai_status(user: Proposer, db: DbSession) -> AiStatusOut:
    licensed = entitlements.current(db).has(entitlements.Feature.AI_MODELS)
    return AiStatusOut(**service.status(service.settings_for(db), models_licensed=licensed))


def _settings_out(db: DbSession) -> AiSettingsOut:
    licensed = entitlements.current(db).has(entitlements.Feature.AI_MODELS)
    return AiSettingsOut(**ai_settings.describe(db, models_licensed=licensed))


@router.get("/settings", response_model=AiSettingsOut)
def read_settings(user: SettingsManager, db: DbSession) -> AiSettingsOut:
    """Which model answers, and where each setting comes from: saved on this
    screen, or the server's environment. The API key is never returned."""
    return _settings_out(db)


@router.put("/settings", response_model=AiSettingsOut, dependencies=[HumanOnly])
def write_settings(
    body: AiSettingsIn, request: Request, actor: SettingsManager, db: DbSession
) -> AiSettingsOut:
    """Choose the mode and the model, and save or remove the hosted model's API
    key (encrypted at rest). ``mode`` null gives both back to the environment.
    A change that would leave the layer unable to answer is refused whole."""
    try:
        ai_settings.save(
            db,
            actor,
            mode=body.mode,
            model=body.model,
            api_key=body.api_key,
            clear_api_key=body.clear_api_key,
            ip=client_ip(request),
        )
    except ai_settings.Refused as e:
        db.rollback()
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from e
    db.commit()
    return _settings_out(db)


@router.put("/settings/level", response_model=AiSettingsOut, dependencies=[HumanOnly])
def write_level(
    body: AiLevelIn, request: Request, actor: SettingsManager, db: DbSession
) -> AiSettingsOut:
    """Choose how much of the AI layer's work a model does — No AI, Less, Half
    or Full — and, with it, a second model for the roles that read findings
    and the most tokens a month may spend. It applies at the next proposal.
    For whoever manages the system, as the mode and the model are."""
    try:
        ai_settings.save_level(
            db,
            actor,
            level=body.level,
            bulk_model=body.bulk_model,
            monthly_token_cap=body.monthly_token_cap,
            ip=client_ip(request),
        )
    except ai_settings.Refused as e:
        db.rollback()
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from e
    db.commit()
    return _settings_out(db)


@router.put("/settings/models", response_model=AiSettingsOut, dependencies=[HumanOnly])
def write_models(
    body: AiModelsIn, request: Request, actor: SettingsManager, db: DbSession
) -> AiSettingsOut:
    """Put a model in the run seat and in the reading seat, move a role to
    another seat, set a model's price, and cap what a month may cost. The
    planning seat's model is the one chosen with the mode. It applies at the
    next call. For whoever manages the system."""
    try:
        ai_settings.save_models(
            db,
            actor,
            run_model=body.run_model,
            reading_model=body.reading_model,
            roles={k: v.model_dump(exclude_none=True) for k, v in body.roles.items()}
            if body.roles is not None
            else None,
            prices={k: v.model_dump(exclude_none=True) for k, v in body.prices.items()}
            if body.prices is not None
            else None,
            monthly_cost_cap=body.monthly_cost_cap,
            ip=client_ip(request),
        )
    except ai_settings.Refused as e:
        db.rollback()
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from e
    db.commit()
    return _settings_out(db)


@router.get("/decisions", response_model=list[AiDecisionOut])
def list_decisions(scan_id: uuid.UUID, user: SettingsManager, db: DbSession) -> list[AiDecisionOut]:
    """What the director of one scan decided where a model was asked, or was
    to be: which of the run's allowed moves it put first, its one line of
    why, the model, the tokens — and what the model was shown, as it was
    sent. For whoever manages the system."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
    get_project_or_404(db, user, scan.target.project_id)  # another organization's: 404
    rows = db.scalars(
        select(AiDecision).where(AiDecision.scan_id == scan.id).order_by(AiDecision.position)
    ).all()
    return [AiDecisionOut.model_validate(row) for row in rows]


@router.get("/steps", response_model=list[AiStepOut])
def list_steps(scan_id: uuid.UUID, user: SettingsManager, db: DbSession) -> list[AiStepOut]:
    """Every step of one scan in which a model wrote requests: the case, what
    the model wrote, whether the engine sent it or refused it and why, which
    oracle read the answer and what it said — and what the model was shown,
    as it was sent. For whoever manages the system."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
    get_project_or_404(db, user, scan.target.project_id)  # another organization's: 404
    rows = db.scalars(
        select(AiStep).where(AiStep.scan_id == scan.id).order_by(AiStep.position)
    ).all()
    return [AiStepOut.model_validate(row) for row in rows]


@router.post("/settings/test", response_model=AiSettingsTestOut)
def test_settings(actor: SettingsManager, db: DbSession) -> AiSettingsTestOut:
    """Ask the saved model whether it is there. For the hosted model that is a
    lookup of the model with the key: nothing is generated, and nothing about a
    project or a target is sent."""
    ok, message = ai_settings.check(db)
    return AiSettingsTestOut(ok=ok, message=message)


@router.get("/agents", response_model=list[AiAgentOut])
def list_agents(user: Proposer) -> list[AiAgentOut]:
    settings = get_settings()
    return [
        AiAgentOut(
            kind=a.kind,
            title=a.title,
            description=a.description,
            subject_type=a.subject_type,
            batchable=a.batchable,
            minutes_saved=service.minutes_for(a, settings),
        )
        for a in REGISTRY.values()
    ]


@router.get("/stats", response_model=AiStatsOut)
def ai_stats(user: Proposer, db: DbSession, days: Days = 30) -> AiStatsOut:
    """What became of the proposals made in the last ``days`` days: how many a
    person accepted, how long a decision took, how much was masked before a
    model, and an estimate of the time the accepted ones saved."""
    return AiStatsOut(**service.stats(db, days=days, viewer=user))


@router.get("/oversight", response_model=list[AiOversightRowOut])
def ai_oversight(user: OversightReader, db: DbSession, days: Days = 90) -> list[AiOversightRowOut]:
    """The record of human oversight: one row per proposal, with who asked,
    what answered and where, and who decided. Newest first."""
    return [AiOversightRowOut(**row) for row in service.oversight(db, days=days, viewer=user)]


@router.get("/preview", response_model=AiPreviewOut)
def preview_proposal(
    agent: AgentKind, subject_id: uuid.UUID, user: Proposer, db: DbSession
) -> AiPreviewOut:
    """Exactly what a proposal for this subject would hand a model — redacted,
    stored credentials masked, fenced as data. Asks no model, stores nothing."""
    try:
        return AiPreviewOut(**service.preview(db, agent, subject_id, viewer=user))
    except service.NotVisible as e:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Subject not found") from e
    except AiDisabled as e:
        raise HTTPException(status.HTTP_403_FORBIDDEN, str(e)) from e
    except AiConfigError as e:
        raise HTTPException(status.HTTP_409_CONFLICT, str(e)) from e
    except AgentError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e


@router.get("/batch", response_model=AiBatchEligibleOut)
def batch_eligible(
    agent: AgentKind, project_id: uuid.UUID, user: Proposer, db: DbSession
) -> AiBatchEligibleOut:
    """How many subjects in the project a batch would propose for."""
    get_project_or_404(db, user, project_id)
    try:
        return AiBatchEligibleOut(eligible=len(service.batch_eligible(db, agent, project_id)))
    except AgentError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e


@router.post("/batch", response_model=AiBatchOut, status_code=status.HTTP_201_CREATED)
def create_batch(body: AiBatchIn, actor: Proposer, db: DbSession) -> AiBatchOut:
    """Propose for every eligible subject in a project, most urgent first, up
    to ``limit``. Each proposal waits for its own decision: nothing here
    approves anything."""
    get_project_or_404(db, actor, body.project_id)
    try:
        result = service.propose_batch(db, body.agent, body.project_id, actor, limit=body.limit)
    except AiDisabled as e:
        raise HTTPException(status.HTTP_403_FORBIDDEN, str(e)) from e
    except AiConfigError as e:
        raise HTTPException(status.HTTP_409_CONFLICT, str(e)) from e
    except AgentError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
    return AiBatchOut(
        created=[_out(p) for p in result["created"]],
        failed=result["failed"],
        eligible=result["eligible"],
        remaining=result["remaining"],
        stopped=result["stopped"],
    )


@router.get("/proposals", response_model=list[AiProposalOut])
def list_proposals(
    user: Proposer,
    db: DbSession,
    status_filter: Annotated[ProposalStatus | None, Query(alias="status")] = None,
    agent: AgentKind | None = None,
    project_id: uuid.UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
    subject_id: uuid.UUID | None = None,
) -> list[AiProposalOut]:
    """Proposals newest first; ``subject_id`` keeps those about one object (a
    finding, a target, a scan…), as its page shows them."""
    rows = service.list_proposals(
        db,
        status_filter=status_filter,
        agent_filter=agent,
        project_id=project_id,
        limit=limit,
        viewer=user,
        subject_id=subject_id,
    )
    return [_out(p) for p in rows]


@router.post("/proposals", response_model=AiProposalOut, status_code=status.HTTP_201_CREATED)
def create_proposal(body: AiProposeIn, actor: Proposer, db: DbSession) -> AiProposalOut:
    try:
        proposal = service.propose(db, body.agent, body.subject_id, actor)
    except service.NotVisible as e:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Subject not found") from e
    except AiDisabled as e:
        raise HTTPException(status.HTTP_403_FORBIDDEN, str(e)) from e
    except AiConfigError as e:
        raise HTTPException(status.HTTP_409_CONFLICT, str(e)) from e
    except ProviderError as e:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(e)) from e
    except service.TooManyProposals as e:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, str(e)) from e
    except AgentError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
    return _out(proposal)


def _decidable(db: DbSession, proposal_id: uuid.UUID, actor) -> AiProposal:
    """The proposal a person is about to decide — or 404, for one that is not
    there and for one of an organization this person may not see. Reading a
    proposal checked that; approving, rejecting and filing one did not."""
    proposal = service.get(db, proposal_id)
    if proposal is None or not service.visible_to(db, proposal, actor):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Proposal not found")
    return proposal


@router.get("/proposals/{proposal_id}", response_model=AiProposalOut)
def get_proposal(proposal_id: uuid.UUID, user: Proposer, db: DbSession) -> AiProposalOut:
    proposal = service.get(db, proposal_id)
    if proposal is None or not service.visible_to(db, proposal, user):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Proposal not found")
    return _out(proposal)


@router.get("/proposals/{proposal_id}/exchange", response_model=AiExchangeOut)
def get_proposal_exchange(
    proposal_id: uuid.UUID, user: SettingsManager, db: DbSession
) -> AiExchangeOut:
    """What the model was sent for this proposal and what it answered: read
    by whoever may read a run's decisions and steps. The read is on record."""
    proposal = service.get(db, proposal_id)
    if proposal is None or not service.visible_to(db, proposal, user):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Proposal not found")
    prompt, answer = proposal.prompt or "", proposal.answer or ""
    held = bool(prompt or answer)
    audit.record(
        db,
        actor=user,
        action="ai.exchange_read",
        entity_type="ai_proposal",
        entity_id=proposal.id,
        project_id=proposal.project_id,
        details={"held": held},
    )
    db.commit()
    return AiExchangeOut(
        held=held,
        removed=bool(proposal.prompt_sha256) and not held,
        prompt=prompt,
        answer=answer,
        prompt_sha256=proposal.prompt_sha256 or "",
        prompt_version=proposal.prompt_version or "",
        mode=mode_name(proposal.mode),
        model=proposal.model,
        seat=proposal.seat,
    )


@router.post(
    "/proposals/{proposal_id}/approve", response_model=AiProposalOut, dependencies=[HumanOnly]
)
def approve_proposal(proposal_id: uuid.UUID, actor: Approver, db: DbSession) -> AiProposalOut:
    proposal = _decidable(db, proposal_id, actor)
    agent = REGISTRY[AgentKind(proposal.agent)]
    # Applying requires the same permission the underlying action requires.
    if not has_permission(actor.role, agent.apply_permission):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            f"Approving this proposal requires {agent.apply_permission.value}",
        )
    try:
        proposal = service.approve(db, proposal, actor)
    except AgentError as e:
        raise HTTPException(status.HTTP_409_CONFLICT, str(e)) from e
    return _out(proposal)


def _round_proposal(
    db: DbSession, proposal_id: uuid.UUID, actor
) -> tuple[AiProposal, RoundDesignerAgent]:
    proposal = _decidable(db, proposal_id, actor)
    agent = REGISTRY[AgentKind(proposal.agent)]
    if not isinstance(agent, RoundDesignerAgent):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "Only the proposal of a pentest's round plans a scan that can be read first",
        )
    return proposal, agent


@router.get("/proposals/{proposal_id}/plan")
def proposal_plan(proposal_id: uuid.UUID, user: Proposer, db: DbSession) -> dict:
    """The scan plan approving this proposal would make, as things stand now
    — what a person reads before deciding. Plans nothing, writes nothing,
    sends nothing. ``digest`` names this plan: handed back with
    ``approve-and-start``, it holds that step to what was read here."""
    proposal, agent = _round_proposal(db, proposal_id, user)
    if not service.visible_to(db, proposal, user):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Proposal not found")
    try:
        service.assert_fresh(db, proposal)
        pentest, made = agent.round_plan(db, proposal)
    except AgentError as e:
        raise HTTPException(status.HTTP_409_CONFLICT, str(e)) from e
    document = made.document(db, pentest.target)
    shown = {k: v for k, v in document.items() if k != plan_basis.KEY}
    return {
        "proposal_id": str(proposal.id),
        "digest": pentests.digest(document, made.destructive),
        "round": pentests.next_round(db, pentest.id),
        "destructive": made.destructive,
        "families": [{"key": f.key, "title": f.title} for f in made.families],
        "left_out": made.left_out,
        "plan": shown,
        # Whoever approves the proposal is who planned the round: where the
        # policy asks for two people, the plan then waits for another.
        "second_person": bool(
            made.plan.second_approver_required
            or scan_settings.load(db).needs_second_approver(destructive=made.destructive)
        ),
    }


@router.post("/proposals/{proposal_id}/approve-and-start", dependencies=[HumanOnly])
def approve_and_start(
    proposal_id: uuid.UUID,
    body: AiApproveAndStartIn,
    actor: Approver,
    db: DbSession,
    request: Request,
) -> dict:
    """Approve a round's proposal and the scan plan it makes, in one step.

    Two decisions, each held to its own rules and each recorded as itself:
    the proposal (``ai:approve``), and the plan (``scans:run``, the gate, the
    license, the destructive grant, the approval policy). The plan made here
    must be the one that was read: with another digest nothing is approved.
    Where the policy asks for a second person, the proposal is approved and
    its plan waits for them — ``started`` is false and ``detail`` says why."""
    proposal, agent = _round_proposal(db, proposal_id, actor)
    if not has_permission(actor.role, agent.apply_permission):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            f"Approving this proposal requires {agent.apply_permission.value}",
        )

    def same_plan(ref: str) -> None:
        scan = db.get(Scan, uuid.UUID(ref.split(":", 1)[1]))
        if scan is None or pentests.digest(scan.plan, scan.destructive) != body.plan_digest:
            raise AgentError(
                "the plan this proposal makes has changed since it was read: read it "
                "again before approving it"
            )

    try:
        proposal = service.approve(db, proposal, actor, before_commit=same_plan)
    except AgentError as e:
        raise HTTPException(status.HTTP_409_CONFLICT, str(e)) from e
    scan = db.get(Scan, uuid.UUID(proposal.apply_ref.split(":", 1)[1]))
    if scan is None:  # gone between the two decisions, with its target
        raise HTTPException(status.HTTP_409_CONFLICT, "The round's scan no longer exists")
    started, detail = True, ""
    try:
        approval.approve(db, scan, actor, note=body.note, ip=client_ip(request))
    except (approval.Refused, HTTPException) as e:
        # The proposal is approved and its plan stands; what kept the plan
        # from starting is said, not raised — the first decision was made.
        started = False
        said = e.detail
        detail = str(said.get("message") if isinstance(said, dict) else said)
        if isinstance(said, dict) and said.get("reasons"):
            detail += ": " + "; ".join(str(r) for r in said["reasons"])
    return {
        "proposal": _out(proposal),
        "scan_id": str(scan.id),
        "started": started,
        "detail": detail,
    }


# Filing guidance in the shared library changes what every project reads: a
# person's decision, like approving.
@router.post(
    "/proposals/{proposal_id}/promote", response_model=AiProposalOut, dependencies=[HumanOnly]
)
def promote_proposal(
    proposal_id: uuid.UUID, body: AiPromoteIn, actor: LibraryManager, db: DbSession
) -> AiProposalOut:
    """File an approved remediation proposal's guidance in the shared resolution
    library (its CWE × the target's stack), where every project will read it.

    Deliberately not part of approving the proposal, and limited to whoever
    manages the system. Replacing an existing entry needs ``replace: true``.
    """
    proposal = _decidable(db, proposal_id, actor)
    try:
        proposal, _guide = service.promote_to_library(db, proposal, actor, replace=body.replace)
    except GuideExists as e:
        raise HTTPException(
            status.HTTP_409_CONFLICT, {"code": "guide_exists", "message": str(e)}
        ) from e
    except AgentError as e:
        raise HTTPException(status.HTTP_409_CONFLICT, str(e)) from e
    return _out(proposal)


@router.post(
    "/proposals/{proposal_id}/reject", response_model=AiProposalOut, dependencies=[HumanOnly]
)
def reject_proposal(
    proposal_id: uuid.UUID, body: AiRejectIn, actor: Approver, db: DbSession
) -> AiProposalOut:
    proposal = _decidable(db, proposal_id, actor)
    try:
        proposal = service.reject(db, proposal, actor, body.note)
    except AgentError as e:
        raise HTTPException(status.HTTP_409_CONFLICT, str(e)) from e
    return _out(proposal)
