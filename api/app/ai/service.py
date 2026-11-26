"""AI proposal service — propose, list, approve, reject.

Dispatches between a model backend and the built-in deterministic proposer, persists
the proposal, and (on approval) applies it through the agent, recording every step in
the hash-chained audit log. Nothing here sends scan traffic.
"""

from __future__ import annotations

import statistics
import time
import uuid
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit, entitlements
from app.ai import settings as ai_settings
from app.ai.agents import Agent, AgentError, AgentInput, get_agent
from app.ai.agents.remediation import RemediationAgent
from app.ai.providers import (
    MODEL_MODES,
    AiConfigError,
    AiDisabled,
    AiMode,
    InvalidModelOutput,
    ModelRefused,
    Provider,
    ProviderError,
    current_mode,
    model_provider,
)
from app.ai.redaction import credential_scrubber, scrub_input, scrub_text
from app.ai.types import AgentKind, ProposalStatus
from app.config import Settings, get_settings
from app.enums import ResolutionStack
from app.models import AiProposal, Project, ResolutionGuide, User
from app.reporting.textsafe import scrub as storable
from app.scanning.auth import Scrubber
from app.scoping import can_see_organization, is_restricted, visible_projects


class NotVisible(Exception):
    """The subject belongs to an organization the person may not see."""


def _require_visible(db: Session, user: User | None, project_id: uuid.UUID | None) -> None:
    """A person pinned to one organization proposes and reads only within it."""
    if user is None or not is_restricted(user):
        return
    project = db.get(Project, project_id) if project_id is not None else None
    if project is None or not can_see_organization(user, project.organization_id):
        raise NotVisible("not found")


def visible_to(db: Session, proposal: AiProposal, user: User) -> bool:
    try:
        _require_visible(db, user, proposal.project_id)
    except NotVisible:
        return False
    return True


def settings_for(db: Session) -> Settings:
    """What the layer runs on now: the environment's settings, with what an
    administrator saved on the AI settings screen on top (app/ai/settings.py)."""
    return ai_settings.effective(db, get_settings())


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
    agent: Agent,
    inp: AgentInput,
    provider: Provider,
    scrubber: Scrubber,
    settings: Settings,
    deadline: float | None = None,
) -> tuple[dict, str, dict, int]:
    """Ask the model for each of the agent's batches and merge the validated
    answers. Returns (payload, model name, usage, credentials masked in prompts).

    The whole exchange is bounded by ``ai_total_timeout_s`` and each call by
    ``ai_timeout_s``. If the model fails or time runs out after some batches
    were answered, what was answered is kept and the proposal says so; if
    nothing was, the error is raised. A caller that is itself working through
    several proposals passes the ``deadline`` they share.
    """
    own = time.monotonic() + settings.ai_total_timeout_s
    deadline = own if deadline is None else min(own, deadline)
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


def propose(
    db: Session,
    agent_kind: AgentKind,
    subject_id: uuid.UUID,
    actor: User,
    *,
    deadline: float | None = None,
) -> AiProposal:
    """Produce one proposal (model- or heuristic-backed) and store it as PENDING."""
    settings = settings_for(db)
    mode = current_mode(settings)  # raises AiConfigError
    if mode == AiMode.DISABLED:
        raise AiDisabled("the AI layer is disabled")

    agent = get_agent(agent_kind)
    inp = agent.gather(db, subject_id)  # AgentError if the subject is missing/unsuitable
    _require_visible(db, actor, inp.project_id)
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
            agent, inp, provider, scrubber, settings, deadline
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


def _effective_mode(db: Session, settings: Settings) -> AiMode:
    """The mode a proposal made now would be answered in: what is configured,
    unless the license leaves model-backed proposals out. Raises AiConfigError
    for a broken configuration and AiDisabled when the layer is off."""
    mode = current_mode(settings)
    if mode == AiMode.DISABLED:
        raise AiDisabled("the AI layer is disabled")
    if mode in MODEL_MODES and not entitlements.current(db).has(entitlements.Feature.AI_MODELS):
        return AiMode.HEURISTIC
    return mode


def preview(
    db: Session, agent_kind: AgentKind, subject_id: uuid.UUID, viewer: User | None = None
) -> dict:
    """What a proposal for this subject would hand a model, as it would be sent:
    gathered, redacted, stored credentials masked, fenced as data.

    It runs the same steps as ``propose`` up to the model call and stops there:
    no model is asked and nothing is stored. An agent that asks in several
    calls shows the first, and says how many there would be.
    """
    settings = settings_for(db)
    mode = _effective_mode(db, settings)
    agent = get_agent(agent_kind)
    inp = agent.gather(db, subject_id)
    _require_visible(db, viewer, inp.project_id)
    scrubber = credential_scrubber(db, inp.project_id)
    masked = scrub_input(inp, scrubber)
    batches = agent.batches(inp) or [inp]
    prompt = agent.build_prompt(batches[0])
    system, in_system = scrub_text(prompt.system, scrubber)
    user, in_user = scrub_text(prompt.user, scrubber)
    masked += in_system + in_user
    redaction = dict(inp.redaction)
    if masked:
        redaction["credential"] = masked
    return {
        "agent": agent_kind,
        "mode": mode.value,
        "model_called": mode in MODEL_MODES,
        "leaves_installation": mode == AiMode.ANTHROPIC,
        "system": system,
        "user": user,
        "calls": len(batches),
        "redaction": redaction,
    }


# ── a whole project at once ────────────────────────────────────────────────────

# The most proposals one batch request makes. Each still waits, on its own, for
# a person's decision.
BATCH_MAX = 50


def batch_eligible(db: Session, agent_kind: AgentKind, project_id: uuid.UUID) -> list[uuid.UUID]:
    """The subjects in a project a batch would propose for, most urgent first:
    the agent's candidates, less those that already have a proposal waiting."""
    agent = get_agent(agent_kind)
    if not agent.batchable:
        raise AgentError(f"the {agent.title.lower()} agent proposes for one subject at a time")
    if db.get(Project, project_id) is None:
        raise AgentError("project not found")
    waiting = set(
        db.scalars(
            select(AiProposal.subject_id).where(
                AiProposal.agent == agent_kind,
                AiProposal.status == ProposalStatus.PENDING,
                AiProposal.project_id == project_id,
            )
        )
    )
    return [i for i in agent.candidates(db, project_id) if i not in waiting]


def propose_batch(
    db: Session, agent_kind: AgentKind, project_id: uuid.UUID, actor: User, *, limit: int
) -> dict:
    """Make a proposal for each eligible subject in a project, up to ``limit``.

    Every one is an ordinary proposal: stored as PENDING, audited, and decided
    by a person one at a time. The whole request shares one time budget
    (``ai_total_timeout_s``); what did not fit is reported as ``remaining`` and
    a second request picks up there. A subject that cannot be proposed for is
    reported and skipped; a model that stops answering ends the batch.
    """
    settings = settings_for(db)
    _effective_mode(db, settings)  # off or misconfigured: say so once, not per subject
    eligible = batch_eligible(db, agent_kind, project_id)
    deadline = time.monotonic() + settings.ai_total_timeout_s
    created: list[AiProposal] = []
    failed: list[dict] = []
    stopped = ""
    for subject_id in eligible[: max(1, min(limit, BATCH_MAX))]:
        if deadline - time.monotonic() < _MIN_CALL_S:
            stopped = f"the {settings.ai_total_timeout_s}s time budget ran out"
            break
        try:
            created.append(propose(db, agent_kind, subject_id, actor, deadline=deadline))
        except (AgentError, InvalidModelOutput, ModelRefused) as e:
            # About this subject: it changed, or the model's answer for it was
            # unusable or withheld.
            db.rollback()
            failed.append({"subject_id": subject_id, "error": str(e)})
        except ProviderError as e:
            # About the model: the next subject would meet the same failure.
            db.rollback()
            failed.append({"subject_id": subject_id, "error": str(e)})
            stopped = "the model stopped answering"
            break
    return {
        "created": created,
        "failed": failed,
        "eligible": len(eligible),
        "remaining": len(eligible) - len(created),
        "stopped": stopped,
    }


# ── what the layer has done ────────────────────────────────────────────────────

_ACCEPTED = (ProposalStatus.APPLIED, ProposalStatus.APPROVED)


def minutes_for(agent: Agent, settings: Settings) -> int:
    """Minutes of a person's work one accepted proposal of this agent stands in
    for: the installation's own figure when it set one, else the agent's."""
    own = settings.ai_minutes_saved.get(agent.kind.value)
    return (
        own
        if isinstance(own, int) and not isinstance(own, bool) and own >= 0
        else (agent.minutes_saved)
    )


def _count(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _minutes_between(start: datetime, end: datetime | None) -> float | None:
    if end is None:
        return None
    return max(0.0, (end - start).total_seconds() / 60)


def stats(db: Session, *, days: int, settings: Settings | None = None) -> dict:
    """What the AI layer did with the proposals made in the last ``days`` days.

    Everything but ``minutes_saved`` is counted from stored proposals. That one
    is an estimate — accepted proposals times ``minutes_for`` their agent — and
    the response carries the minutes it assumed, so the figure can be checked.
    """
    s = settings or get_settings()
    since = datetime.now(UTC) - timedelta(days=days)
    rows = db.execute(
        select(
            AiProposal.agent,
            AiProposal.status,
            AiProposal.mode,
            AiProposal.redaction,
            AiProposal.usage,
            AiProposal.created_at,
            AiProposal.reviewed_at,
        ).where(AiProposal.created_at >= since)
    ).all()

    per_agent: dict[AgentKind, Counter[str]] = {kind: Counter() for kind in AgentKind}
    decision_minutes: list[float] = []
    masked = hosted = tokens_in = tokens_out = 0
    for agent, status_, mode, redaction, usage, created_at, reviewed_at in rows:
        c = per_agent[AgentKind(agent)]
        c["proposed"] += 1
        if status_ in _ACCEPTED:
            c["accepted"] += 1
        elif status_ == ProposalStatus.REJECTED:
            c["rejected"] += 1
        else:
            c["pending"] += 1
        if status_ != ProposalStatus.PENDING:
            took = _minutes_between(created_at, reviewed_at)
            if took is not None:
                decision_minutes.append(took)
        masked += sum(_count(v) for v in (redaction or {}).values())
        hosted += mode == AiMode.ANTHROPIC.value
        tokens_in += _count((usage or {}).get("input_tokens"))
        tokens_out += _count((usage or {}).get("output_tokens"))

    def rate(c: Counter[str]) -> float | None:
        decided = c["accepted"] + c["rejected"]
        return round(c["accepted"] / decided, 4) if decided else None

    agents = []
    total: Counter[str] = Counter()
    minutes_saved = 0
    for kind, c in per_agent.items():
        each = minutes_for(get_agent(kind), s)
        saved = c["accepted"] * each
        minutes_saved += saved
        total.update(c)
        agents.append(
            {
                "kind": kind,
                "proposed": c["proposed"],
                "pending": c["pending"],
                "accepted": c["accepted"],
                "rejected": c["rejected"],
                "acceptance_rate": rate(c),
                "minutes_each": each,
                "minutes_saved": saved,
            }
        )
    return {
        "days": days,
        "since": since,
        "proposed": total["proposed"],
        "pending": total["pending"],
        "accepted": total["accepted"],
        "rejected": total["rejected"],
        "acceptance_rate": rate(total),
        "median_decision_minutes": (
            round(statistics.median(decision_minutes), 1) if decision_minutes else None
        ),
        "masked": masked,
        "kept_local": total["proposed"] - hosted,
        "sent_hosted": hosted,
        "input_tokens": tokens_in,
        "output_tokens": tokens_out,
        "minutes_saved": minutes_saved,
        "agents": agents,
    }


# The most rows one oversight export holds (newest first).
OVERSIGHT_MAX = 5000


def oversight(db: Session, *, days: int) -> list[dict]:
    """One row per proposal made in the last ``days`` days, newest first: who
    asked, which model answered and where it ran, how much was masked before
    it, and who decided what, when. The record of human oversight an auditor
    asks for; it holds no proposal content beyond the title."""
    since = datetime.now(UTC) - timedelta(days=days)
    rows = db.execute(
        select(AiProposal, Project.name)
        .outerjoin(Project, Project.id == AiProposal.project_id)
        .where(AiProposal.created_at >= since)
        .order_by(AiProposal.created_at.desc(), AiProposal.id)
        .limit(OVERSIGHT_MAX)
    ).all()
    out = []
    for p, project_name in rows:
        redaction = {k: _count(v) for k, v in (p.redaction or {}).items()}
        took = (
            _minutes_between(p.created_at, p.reviewed_at)
            if p.status != ProposalStatus.PENDING
            else None
        )
        out.append(
            {
                "id": p.id,
                "created_at": p.created_at,
                "agent": p.agent,
                "subject_type": p.subject_type,
                "subject_id": p.subject_id,
                "project": project_name or "",
                "title": p.title,
                "mode": p.mode,
                "model": p.model,
                "left_installation": p.mode == AiMode.ANTHROPIC.value,
                "masked": sum(redaction.values()),
                "masked_kinds": ", ".join(f"{k}: {v}" for k, v in sorted(redaction.items()) if v),
                "requested_by": _person(p.creator),
                "status": p.status,
                "decided_by": _person(p.reviewer),
                "decided_at": p.reviewed_at,
                "minutes_to_decision": None if took is None else round(took, 1),
                "decision_note": p.decision_note,
                "applied_as": p.apply_ref,
            }
        )
    return out


def _person(user: User | None) -> str:
    return (user.name or user.email) if user is not None else ""


def get(db: Session, proposal_id: uuid.UUID) -> AiProposal | None:
    return db.get(AiProposal, proposal_id)


def list_proposals(
    db: Session,
    *,
    status_filter: ProposalStatus | None = None,
    agent_filter: AgentKind | None = None,
    project_id: uuid.UUID | None = None,
    limit: int = 100,
    viewer: User | None = None,
    subject_id: uuid.UUID | None = None,
) -> list[AiProposal]:
    stmt = select(AiProposal).order_by(AiProposal.created_at.desc())
    if viewer is not None and is_restricted(viewer):
        # Only proposals about the organization a pinned person may see.
        stmt = stmt.where(AiProposal.project_id.in_(visible_projects(select(Project.id), viewer)))
    if status_filter is not None:
        stmt = stmt.where(AiProposal.status == status_filter)
    if agent_filter is not None:
        stmt = stmt.where(AiProposal.agent == agent_filter)
    if project_id is not None:
        stmt = stmt.where(AiProposal.project_id == project_id)
    if subject_id is not None:
        # What was proposed about one object: a finding's page lists its own.
        stmt = stmt.where(AiProposal.subject_id == subject_id)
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
    "cve": "CVE",
    "owasp_category": "OWASP category",
    "compliance": "compliance mapping",
    "title": "title",
    "stack": "technology stack",
    "catalog_approved": "catalog approval",
    "pentest": "the pentest's status",
    "rounds": "its rounds",
    "last_round": "its last round",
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


def assert_fresh(db: Session, proposal: AiProposal) -> None:
    """Raise AgentError if ``proposal`` is decided, or describes a subject
    that is no longer what it was written about."""
    if proposal.status != ProposalStatus.PENDING:
        raise AgentError("this proposal has already been decided")
    _assert_fresh(db, get_agent(AgentKind(proposal.agent)), proposal)


def approve(
    db: Session,
    proposal: AiProposal,
    actor: User,
    *,
    before_commit: Callable[[str], None] | None = None,
) -> AiProposal:
    """Apply an approved proposal through its agent, then record the decision.

    ``before_commit`` is handed what applying made (the reference ``apply``
    returns) while nothing is committed yet: raising AgentError there undoes
    the approval, as a refusal by the agent does."""
    try:
        proposal = _locked(db, proposal)
        if proposal.status != ProposalStatus.PENDING:
            raise AgentError("this proposal has already been decided")
        agent = get_agent(AgentKind(proposal.agent))
        _assert_fresh(db, agent, proposal)
        ref = agent.apply(db, proposal, actor)  # mutates within this transaction
        if before_commit is not None:
            before_commit(ref)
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
