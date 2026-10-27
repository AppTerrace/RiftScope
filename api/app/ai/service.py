"""AI proposal service — propose, list, approve, reject.

Dispatches between a model backend and the built-in deterministic proposer, persists
the proposal, and (on approval) applies it through the agent, recording every step in
the hash-chained audit log. Nothing here sends scan traffic.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.ai.agents import AgentError, get_agent
from app.ai.providers import (
    MODEL_MODES,
    AiConfigError,
    AiDisabled,
    AiMode,
    current_mode,
    model_provider,
)
from app.ai.types import AgentKind, ProposalStatus
from app.config import Settings, get_settings
from app.models import AiProposal, User

_MODE_LABEL = {
    AiMode.HEURISTIC: "built-in proposer (deterministic, offline)",
    AiMode.DISABLED: "disabled",
}


def status(settings: Settings | None = None) -> dict:
    """A UI-friendly snapshot of the AI configuration (never raises)."""
    s = settings or get_settings()
    info: dict = {
        "enabled": s.ai_enabled,
        "configured_mode": s.ai_mode,
        "air_gapped": s.air_gapped,
        "redact_pii": s.ai_redact_pii,
        "base_url_set": bool(s.ai_base_url),
        "error": None,
    }
    try:
        mode = current_mode(s)
        info["mode"] = mode.value
        info["offline"] = mode != AiMode.ANTHROPIC
        if mode == AiMode.SELF_HOSTED:
            info["model_label"] = f"{s.ai_model} (self-hosted)"
        elif mode == AiMode.ANTHROPIC:
            info["model_label"] = f"{s.ai_model} (hosted)"
        else:
            info["model_label"] = _MODE_LABEL.get(mode, mode.value)
    except AiConfigError as e:
        info["mode"] = "misconfigured"
        info["offline"] = True
        info["model_label"] = "—"
        info["error"] = str(e)
    return info


def propose(db: Session, agent_kind: AgentKind, subject_id: uuid.UUID, actor: User) -> AiProposal:
    """Produce one proposal (model- or heuristic-backed) and store it as PENDING."""
    settings = get_settings()
    mode = current_mode(settings)  # raises AiConfigError
    if mode == AiMode.DISABLED:
        raise AiDisabled("the AI layer is disabled")

    agent = get_agent(agent_kind)
    inp = agent.gather(db, subject_id)  # AgentError if the subject is missing/unsuitable

    if mode in MODEL_MODES:
        provider = model_provider(settings)
        prompt = agent.build_prompt(inp)
        gen = provider.generate(
            prompt.system,
            prompt.user,
            max_tokens=agent.max_output_tokens,
            timeout_s=settings.ai_timeout_s,
        )
        raw, model_name, usage = gen.data, gen.model, gen.usage
    else:  # HEURISTIC
        raw, model_name, usage = agent.heuristic(inp), "builtin", {}

    payload = agent.finalize(agent.validate(raw), inp)
    title, summary = agent.summarize(payload, inp)

    proposal = AiProposal(
        agent=agent_kind,
        status=ProposalStatus.PENDING,
        subject_type=agent.subject_type,
        subject_id=subject_id,
        engagement_id=inp.engagement_id,
        title=title[:300],
        summary=summary,
        proposed=payload,
        rationale=str(payload.get("rationale", "") or ""),
        mode=mode.value,
        model=model_name,
        redaction=inp.redaction,
        usage=usage,
        created_by=actor.id,
    )
    db.add(proposal)
    db.flush()
    audit.record(
        db,
        actor=actor,
        action="ai.propose",
        entity_type="ai_proposal",
        entity_id=proposal.id,
        engagement_id=inp.engagement_id,
        details={
            "agent": agent_kind.value,
            "mode": mode.value,
            "model": model_name,
            "redaction": inp.redaction,
        },
    )
    db.commit()
    db.refresh(proposal)
    return proposal


def get(db: Session, proposal_id: uuid.UUID) -> AiProposal | None:
    return db.get(AiProposal, proposal_id)


def list_proposals(
    db: Session,
    *,
    status_filter: ProposalStatus | None = None,
    agent_filter: AgentKind | None = None,
    engagement_id: uuid.UUID | None = None,
    limit: int = 100,
) -> list[AiProposal]:
    stmt = select(AiProposal).order_by(AiProposal.created_at.desc())
    if status_filter is not None:
        stmt = stmt.where(AiProposal.status == status_filter)
    if agent_filter is not None:
        stmt = stmt.where(AiProposal.agent == agent_filter)
    if engagement_id is not None:
        stmt = stmt.where(AiProposal.engagement_id == engagement_id)
    return list(db.scalars(stmt.limit(limit)))


def approve(db: Session, proposal: AiProposal, actor: User) -> AiProposal:
    """Apply an approved proposal through its agent, then record the decision."""
    if proposal.status != ProposalStatus.PENDING:
        raise AgentError("this proposal has already been decided")
    agent = get_agent(AgentKind(proposal.agent))
    ref = agent.apply(db, proposal, actor)  # mutates within this transaction
    proposal.status = ProposalStatus.APPLIED if ref else ProposalStatus.APPROVED
    proposal.reviewed_by = actor.id
    proposal.reviewed_at = datetime.now(UTC)
    proposal.apply_ref = ref
    audit.record(
        db,
        actor=actor,
        action="ai.approve",
        entity_type="ai_proposal",
        entity_id=proposal.id,
        engagement_id=proposal.engagement_id,
        details={
            "agent": str(proposal.agent),
            "apply_ref": ref,
            "status": proposal.status.value,
        },
    )
    db.commit()
    db.refresh(proposal)
    return proposal


def reject(db: Session, proposal: AiProposal, actor: User, note: str = "") -> AiProposal:
    if proposal.status != ProposalStatus.PENDING:
        raise AgentError("this proposal has already been decided")
    proposal.status = ProposalStatus.REJECTED
    proposal.reviewed_by = actor.id
    proposal.reviewed_at = datetime.now(UTC)
    proposal.decision_note = note[:2000]
    audit.record(
        db,
        actor=actor,
        action="ai.reject",
        entity_type="ai_proposal",
        entity_id=proposal.id,
        engagement_id=proposal.engagement_id,
        details={"agent": str(proposal.agent)},
    )
    db.commit()
    db.refresh(proposal)
    return proposal
