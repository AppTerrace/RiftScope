"""AI proposal service — propose, list, approve, reject.

Dispatches between a model backend and the built-in deterministic proposer, persists
the proposal, and (on approval) applies it through the agent, recording every step in
the hash-chained audit log. Nothing here sends scan traffic.
"""

from __future__ import annotations

import time
import uuid
from collections import Counter
from datetime import UTC, datetime

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit, entitlements
from app.ai.agents import Agent, AgentError, AgentInput, get_agent
from app.ai.agents.remediation import RemediationAgent
from app.ai.providers import (
    MODEL_MODES,
    AiConfigError,
    AiDisabled,
    AiMode,
    InvalidModelOutput,
    Provider,
    ProviderError,
    current_mode,
    model_provider,
)
from app.ai.redaction import credential_scrubber, scrub_input, scrub_text
from app.ai.types import AgentKind, ProposalStatus
from app.config import Settings, get_settings
from app.enums import ResolutionStack
from app.models import AiProposal, ResolutionGuide, User
from app.reporting.textsafe import scrub as storable
from app.scanning.auth import Scrubber

# Not worth starting a model call with less time than this left.
_MIN_CALL_S = 5

_MODE_LABEL = {
    AiMode.HEURISTIC: "built-in proposer (deterministic, offline)",
    AiMode.DISABLED: "disabled",
}


def status(settings: Settings | None = None, models_licensed: bool = True) -> dict:
    """A UI-friendly snapshot of the AI configuration (never raises).
    ``models_licensed``: whether the license includes model-backed proposals;
    without it a configured model is not used and the built-in proposer answers."""
    s = settings or get_settings()
    info: dict = {
        "enabled": s.ai_enabled,
        "configured_mode": s.ai_mode,
        "air_gapped": s.air_gapped,
        "redact_pii": s.ai_redact_pii,
        "base_url_set": bool(s.ai_base_url),
        "models_licensed": models_licensed,
        "error": None,
    }
    try:
        mode = current_mode(s)
        if mode in MODEL_MODES and not models_licensed:
            info["mode"] = AiMode.HEURISTIC.value
            info["offline"] = True
            info["model_label"] = (
                f"{_MODE_LABEL[AiMode.HEURISTIC]} — a configured model needs the "
                "Professional edition"
            )
            return info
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


def _validated(agent: Agent, data: dict) -> dict:
    """Validate a model's answer against the agent's schema. A model that
    answers in the wrong shape is a bad upstream reply (502), not our bug."""
    try:
        return agent.validate(data)
    except ValidationError as e:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in err['loc']) or 'answer'}: {err['msg']}"
            for err in e.errors(include_url=False, include_input=False)[:5]
        )
        more = f" (+{e.error_count() - 5} more)" if e.error_count() > 5 else ""
        raise InvalidModelOutput(
            f"the model's answer did not fit the {agent.title.lower()} proposal format — "
            f"{problems}{more}"
        ) from e


def _ask_model(
    agent: Agent, inp: AgentInput, provider: Provider, scrubber: Scrubber, settings: Settings
) -> tuple[dict, str, dict, int]:
    """Ask the model for each of the agent's batches and merge the validated
    answers. Returns (payload, model name, usage, credentials masked in prompts).

    The whole exchange is bounded by ``ai_total_timeout_s`` and each call by
    ``ai_timeout_s``. If the model fails or time runs out after some batches
    were answered, what was answered is kept and the proposal says so; if
    nothing was, the error is raised.
    """
    deadline = time.monotonic() + settings.ai_total_timeout_s
    batches = agent.batches(inp)
    parts: list[dict] = []
    usage: Counter[str] = Counter()
    model_name = provider.info.model
    masked = 0
    stopped = ""
    for batch in batches:
        remaining = deadline - time.monotonic()
        if remaining < _MIN_CALL_S:
            stopped = f"the {settings.ai_total_timeout_s}s time budget ran out"
            break
        prompt = agent.build_prompt(batch)
        # The prompt is the only form in which a model sees anything, the
        # structured context included: scrub the finished text as well.
        system, in_system = scrub_text(prompt.system, scrubber)
        user, in_user = scrub_text(prompt.user, scrubber)
        masked += in_system + in_user
        try:
            gen = provider.generate(
                system,
                user,
                max_tokens=agent.output_budget(batch),
                timeout_s=max(1, int(min(settings.ai_timeout_s, remaining))),
            )
            parts.append(_validated(agent, gen.data))
        except ProviderError as e:
            if not parts:
                raise
            stopped = str(e)
            break
        usage.update({k: v for k, v in gen.usage.items() if isinstance(v, int)})
        usage["requests"] += 1
        model_name = gen.model or model_name
    if not parts:
        raise ProviderError(f"{stopped or 'the model was not asked'}; nothing was proposed")
    merged = agent.merge(parts, inp, total=len(batches), stopped=stopped)
    return merged, model_name, dict(usage), masked


def propose(db: Session, agent_kind: AgentKind, subject_id: uuid.UUID, actor: User) -> AiProposal:
    """Produce one proposal (model- or heuristic-backed) and store it as PENDING."""
    settings = get_settings()
    mode = current_mode(settings)  # raises AiConfigError
    if mode == AiMode.DISABLED:
        raise AiDisabled("the AI layer is disabled")

    agent = get_agent(agent_kind)
    inp = agent.gather(db, subject_id)  # AgentError if the subject is missing/unsuitable
    # The agent redacted secret *shapes*; now mask the credentials we actually
    # hold for this project's targets, whatever shape they were pasted in.
    scrubber = credential_scrubber(db, inp.project_id)
    masked = scrub_input(inp, scrubber)
    subject_state = agent.subject_state(db, subject_id)

    if mode in MODEL_MODES and not entitlements.current(db).has(entitlements.Feature.AI_MODELS):
        # The license does not include model-backed proposals: the built-in
        # proposer answers instead, and the proposal says so.
        mode = AiMode.HEURISTIC
    if mode in MODEL_MODES:
        provider = model_provider(settings)
        merged, model_name, usage, masked_in_prompt = _ask_model(
            agent, inp, provider, scrubber, settings
        )
        masked += masked_in_prompt
    else:  # HEURISTIC
        merged, model_name, usage = agent.validate(agent.heuristic(inp)), "builtin", {}
    if masked:
        inp.redaction = {**inp.redaction, "credential": masked}

    # Model text is stored and later rendered into reports: drop the characters
    # neither PostgreSQL nor a document can hold.
    payload = storable(agent.finalize(merged, inp))
    title, summary = agent.summarize(payload, inp)

    proposal = AiProposal(
        agent=agent_kind,
        status=ProposalStatus.PENDING,
        subject_type=agent.subject_type,
        subject_id=subject_id,
        project_id=inp.project_id,
        title=title[:300],
        summary=summary,
        proposed=payload,
        rationale=str(payload.get("rationale", "") or ""),
        mode=mode.value,
        model=model_name[:80],
        redaction=inp.redaction,
        usage=usage,
        subject_state=subject_state,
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
        project_id=inp.project_id,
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
    project_id: uuid.UUID | None = None,
    limit: int = 100,
) -> list[AiProposal]:
    stmt = select(AiProposal).order_by(AiProposal.created_at.desc())
    if status_filter is not None:
        stmt = stmt.where(AiProposal.status == status_filter)
    if agent_filter is not None:
        stmt = stmt.where(AiProposal.agent == agent_filter)
    if project_id is not None:
        stmt = stmt.where(AiProposal.project_id == project_id)
    return list(db.scalars(stmt.limit(limit)))


def _locked(db: Session, proposal: AiProposal) -> AiProposal:
    """Re-read the proposal under a row lock, for the rest of the transaction.

    The caller's copy was read before any lock was held, so two requests can
    both have seen it as pending. Whoever gets the lock second waits here and
    then reads the first one's decision instead of acting on a stale copy.
    """
    fresh = db.scalar(
        select(AiProposal)
        .where(AiProposal.id == proposal.id)
        .with_for_update(of=AiProposal)
        .execution_options(populate_existing=True)
    )
    if fresh is None:
        raise AgentError("this proposal no longer exists")
    return fresh


_STATE_LABEL = {
    "status": "status",
    "severity": "severity",
    "confidence": "confidence",
    "severity_confirmed": "severity confirmation",
    "cvss_vector": "CVSS 3.1 vector",
    "cvss4_vector": "CVSS 4.0 vector",
    "priority": "priority",
    "cwe": "CWE",
    "title": "title",
    "stack": "technology stack",
    "catalog_approved": "catalog approval",
}


def _assert_fresh(db: Session, agent: Agent, proposal: AiProposal) -> None:
    """Refuse a proposal whose subject is no longer what it was written about."""
    recorded = proposal.subject_state
    if recorded is None:
        return  # made before states were recorded, or by an agent with none
    current = agent.subject_state(db, proposal.subject_id)
    if current is None or current == recorded:
        return  # (a subject that is gone is reported by apply itself)
    changed = sorted(k for k in {*recorded, *current} if recorded.get(k) != current.get(k))
    what = ", ".join(_STATE_LABEL.get(k, k) for k in changed)
    raise AgentError(
        f"the {agent.subject_type.replace('_', ' ')} changed after this proposal was made "
        f"({what}); reject it and request a new one"
    )


def approve(db: Session, proposal: AiProposal, actor: User) -> AiProposal:
    """Apply an approved proposal through its agent, then record the decision."""
    try:
        proposal = _locked(db, proposal)
        if proposal.status != ProposalStatus.PENDING:
            raise AgentError("this proposal has already been decided")
        agent = get_agent(AgentKind(proposal.agent))
        _assert_fresh(db, agent, proposal)
        ref = agent.apply(db, proposal, actor)  # mutates within this transaction
    except AgentError:
        db.rollback()  # release the lock and drop anything half-applied
        raise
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
        project_id=proposal.project_id,
        details={
            "agent": str(proposal.agent),
            "apply_ref": ref,
            "status": proposal.status.value,
        },
    )
    db.commit()
    db.refresh(proposal)
    return proposal


def promote_to_library(
    db: Session, proposal: AiProposal, actor: User, *, replace: bool = False
) -> tuple[AiProposal, ResolutionGuide]:
    """File an approved remediation proposal in the shared resolution library.

    A separate, audited action from approving the proposal: the library is read
    by every project. The previous entry's text goes into the audit record, so
    a replacement is neither silent nor unrecoverable.
    """
    try:
        proposal = _locked(db, proposal)
        agent = get_agent(AgentKind(proposal.agent))
        if not isinstance(agent, RemediationAgent):
            raise AgentError("only a remediation proposal can be promoted to the library")
        existing = _library_entry(db, agent, proposal)
        previous = (
            {
                "title": existing.title,
                "summary": existing.summary,
                "short_term": existing.short_term,
                "permanent_fix": existing.permanent_fix,
                "code_example": existing.code_example,
                "code_language": existing.code_language,
                "references": list(existing.references),
            }
            if existing is not None
            else None
        )
        guide = agent.promote(db, proposal, actor, replace=replace)
    except AgentError:
        db.rollback()
        raise
    ref = f"resolution:{guide.cwe}/{guide.stack.value}"
    if ref not in proposal.apply_ref:
        proposal.apply_ref = f"{proposal.apply_ref}; {ref}".strip("; ")[:200]
    audit.record(
        db,
        actor=actor,
        action="resolution.promote",
        entity_type="resolution_guide",
        entity_id=guide.id,
        project_id=proposal.project_id,
        details={
            "cwe": guide.cwe,
            "stack": guide.stack.value,
            "ai_proposal": str(proposal.id),
            "finding": str(proposal.subject_id),
            "replaced": previous is not None,
            "previous": previous,
        },
    )
    db.commit()
    db.refresh(proposal)
    return proposal, guide


def _library_entry(
    db: Session, agent: RemediationAgent, proposal: AiProposal
) -> ResolutionGuide | None:
    state = agent.subject_state(db, proposal.subject_id)
    if state is None or not state["cwe"]:
        return None
    return db.scalar(
        select(ResolutionGuide).where(
            ResolutionGuide.cwe == state["cwe"],
            ResolutionGuide.stack == ResolutionStack(state["stack"]),
        )
    )


def reject(db: Session, proposal: AiProposal, actor: User, note: str = "") -> AiProposal:
    try:
        proposal = _locked(db, proposal)
        if proposal.status != ProposalStatus.PENDING:
            raise AgentError("this proposal has already been decided")
    except AgentError:
        db.rollback()
        raise
    proposal.status = ProposalStatus.REJECTED
    proposal.reviewed_by = actor.id
    proposal.reviewed_at = datetime.now(UTC)
    proposal.decision_note = storable(note)[:2000]
    audit.record(
        db,
        actor=actor,
        action="ai.reject",
        entity_type="ai_proposal",
        entity_id=proposal.id,
        project_id=proposal.project_id,
        details={"agent": str(proposal.agent)},
    )
    db.commit()
    db.refresh(proposal)
    return proposal
