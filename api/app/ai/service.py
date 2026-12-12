"""AI proposal service — propose, list, approve, reject.

Dispatches between a model backend and the built-in deterministic proposer, persists
the proposal, and (on approval) applies it through the agent, recording every step in
the hash-chained audit log. Nothing here sends scan traffic.
"""

from __future__ import annotations

import hashlib
import statistics
import time
import uuid
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit, entitlements, triage
from app import config as app_config
from app.ai import boundary, levels, pricing, prompt_versions, routing
from app.ai import settings as ai_settings
from app.ai.agents import Agent, AgentError, AgentInput, get_agent
from app.ai.agents.remediation import RemediationAgent
from app.ai.providers import (
    MODEL_MODE_NAMES,
    MODEL_MODES,
    AiConfigError,
    AiDisabled,
    AiMode,
    InvalidModelOutput,
    ModelRefused,
    ProviderError,
    current_mode,
    is_hosted,
    leaves,
    masks_pii,
    mode_name,
    model_provider,
)
from app.ai.redaction import credential_scrubber, scrub_input, scrub_text
from app.ai.types import AgentKind, ProposalStatus
from app.config import Settings, get_settings
from app.enums import ResolutionStack, Severity
from app.models import (
    AiDecision,
    AiProposal,
    AiStep,
    AuditLog,
    Finding,
    Project,
    ResolutionGuide,
    User,
)
from app.reporting.textsafe import scrub as storable
from app.scanning.auth import Scrubber
from app.scoping import can_see_project, is_restricted, readable


class NotVisible(Exception):
    """The subject belongs to an organization the person may not see."""


def _require_visible(db: Session, user: User | None, project_id: uuid.UUID | None) -> None:
    """A person proposes and reads only within the projects they may open:
    their organization's where they are pinned to one, and not a restricted
    project they are not a member of (app/scoping.py)."""
    if user is None:
        return
    project = db.get(Project, project_id) if project_id is not None else None
    if project is None:
        if is_restricted(user):
            raise NotVisible("not found")
        return
    if not can_see_project(user, project, db):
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
        "configured_mode": mode_name(s.ai_mode),
        "air_gapped": s.air_gapped,
        "redact_pii": s.ai_redact_pii,
        "base_url_set": bool(s.ai_base_url),
        "models_licensed": models_licensed,
        "level": levels.parse(getattr(s, "ai_level", None)).value,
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
        info["offline"] = mode != AiMode.HOSTED
        if mode == AiMode.SELF_HOSTED:
            info["model_label"] = f"{s.ai_model} (self-hosted)"
        elif mode == AiMode.HOSTED:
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


# The most of one text a proposal keeps of an exchange. Its digest is of the
# whole, so a text that was cut can still be held against it by whoever has
# the whole.
MAX_EXCHANGE_CHARS = 200_000
_NEXT_CALL = "\n\n───── call {n} of this proposal ─────\n\n"


@dataclass
class Exchange:
    """What a model was sent for one proposal and what it answered, call by
    call: the record a proposal keeps (``ai_proposals.prompt``, ``answer``,
    ``prompt_sha256``). What was sent is the text after the step that masks
    secrets and personal data (app/ai/providers/guard.py), never before it."""

    sent: list[tuple[str, str]] = field(default_factory=list)
    answers: list[str] = field(default_factory=list)

    def add(self, sent: tuple[str, str], answer: str) -> None:
        self.sent.append(sent)
        self.answers.append(answer or "")

    @staticmethod
    def _joined(texts: list[str]) -> str:
        out = texts[0] if texts else ""
        for n, text in enumerate(texts[1:], start=2):
            out += _NEXT_CALL.format(n=n) + text
        if len(out) > MAX_EXCHANGE_CHARS:
            out = (
                out[:MAX_EXCHANGE_CHARS]
                + f"\n\n(cut here: {len(out):,} characters in all; the digest is of the whole)"
            )
        return out

    def prompt(self) -> str:
        """The data part of each call (the rules before it are the prompt
        version's: app/ai/prompt_versions.py)."""
        return self._joined([user for _, user in self.sent])

    def answer(self) -> str:
        return self._joined(self.answers)

    def sha256(self) -> str:
        """The digest of the whole prompt: of ``system + "\\n" + user`` for
        one call, as a director's decision has it; for several calls, of
        their digests one to a line."""
        if not self.sent:
            return ""
        each = [
            hashlib.sha256((system + "\n" + user).encode()).hexdigest()
            for system, user in self.sent
        ]
        return each[0] if len(each) == 1 else hashlib.sha256("\n".join(each).encode()).hexdigest()


def _ask_model(
    agent: Agent,
    inp: AgentInput,
    role: str,
    scrubber: Scrubber,
    settings: Settings,
    deadline: float | None = None,
    *,
    bound: boundary.Boundary,
    exchange: Exchange | None = None,
) -> tuple[dict, str, dict, int, str]:
    """Ask the model of ``role``'s seat (app/ai/routing.py) for each of the
    agent's batches and merge the validated answers. Returns (payload, model
    name, usage, credentials masked in prompts, the seat that answered).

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
    first = routing.route(settings, role)
    model_name, seat = first.model, first.seat.value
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
        # (The part of the system text that never changes is scrubbed by
        # itself, so that it is still the same text in the next call.)
        head, in_head = scrub_text(prompt.system[: prompt.fixed], scrubber)
        tail, in_tail = scrub_text(prompt.system[prompt.fixed :], scrubber)
        system = head + tail
        user, in_user = scrub_text(prompt.user, scrubber)
        masked += in_head + in_tail + in_user
        try:
            asked = routing.ask(
                settings,
                role,
                # Looked up when it is called: the provider a test put in
                # this module's place is the one that is asked.
                lambda at: model_provider(at),
                system,
                user,
                # Cleaned once more inside the provider call, by the one
                # step no caller leaves out (app/ai/providers/guard.py).
                boundary=bound,
                max_tokens=agent.output_budget(batch),
                timeout_s=max(1, int(remaining)),
                schema=agent.output_schema(),
                fixed=len(head) if prompt.fixed else 0,
            )
            gen = asked.gen
            if exchange is not None:
                # Kept whether or not the answer fits: an answer in the wrong
                # shape is the one somebody will want to read.
                exchange.add(asked.sent, gen.raw_text)
            parts.append(_validated(agent, gen.data))
        except ProviderError as e:
            if not parts:
                raise
            stopped = str(e)
            break
        usage.update(asked.usage())
        usage["requests"] += 1
        # What the boundary masked on the way out is on the proposal's record
        # beside what the agent masked when it gathered.
        for kind, n in asked.masked.items():
            if kind != "credential":
                inp.redaction = {**inp.redaction, kind: inp.redaction.get(kind, 0) + n}
            else:
                masked += n
        model_name, seat = gen.model or asked.route.model, asked.route.seat.value
    if not parts:
        raise ProviderError(f"{stopped or 'the model was not asked'}; nothing was proposed")
    merged = agent.merge(parts, inp, total=len(batches), stopped=stopped)
    return merged, model_name, dict(usage), masked, seat


class TooManyProposals(AgentError):
    """One user asked for more model-backed proposals in an hour than the
    installation lets one user ask for."""


def level_for(db: Session, settings: Settings, project_id: uuid.UUID | None) -> levels.AiLevel:
    """How much of the layer's work a model does for a subject of this
    project: the installation's level, or the project's own where that is
    lower. A project never has more than the installation allows."""
    # (A stand-in for the settings that does not say — a test's — runs at the
    # process's own.)
    most = levels.parse(getattr(settings, "ai_level", None) or app_config.get_settings().ai_level)
    project = db.get(Project, project_id) if project_id is not None else None
    own = getattr(project, "ai_level", None) if project is not None else None
    return levels.lower(most, levels.parse(own, most)) if own else most


def _month_start(now: datetime | None = None) -> datetime:
    now = now or datetime.now(UTC)
    return now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)


def month_spend(db: Session, settings: Settings, project_id: uuid.UUID | None = None) -> dict:
    """What models were asked this calendar month (UTC), from what is stored:
    how many proposals a model answered, the tokens they took in and gave
    out, what that cost at each model's price (app/ai/pricing.py), by role
    and by seat — and how it stands against the month's caps, in tokens and
    in money (0: none).

    With ``project_id`` the answer also says how that one project stands
    against the caps a project has (``project``), and ``reached`` is true
    where either the installation's or the project's is used up."""
    out = _spend(db, settings, None)
    cap = int(getattr(settings, "ai_monthly_token_cap", 0) or 0)
    cost_cap = float(getattr(settings, "ai_monthly_cost_cap", 0) or 0)
    out["cap"], out["cost_cap"] = cap, cost_cap
    out["reached"] = (bool(cap) and out["tokens"] >= cap) or (
        bool(cost_cap) and out["cost"] >= cost_cap
    )
    own_cap = int(getattr(settings, "ai_project_monthly_token_cap", 0) or 0)
    own_cost_cap = float(getattr(settings, "ai_project_monthly_cost_cap", 0) or 0)
    out["project_cap"], out["project_cost_cap"] = own_cap, own_cost_cap
    if project_id is not None and (own_cap or own_cost_cap):
        own = _spend(db, settings, project_id)
        used_up = (bool(own_cap) and own["tokens"] >= own_cap) or (
            bool(own_cost_cap) and own["cost"] >= own_cost_cap
        )
        out["project"] = {
            "tokens": own["tokens"],
            "cost": own["cost"],
            "cap": own_cap,
            "cost_cap": own_cost_cap,
            "reached": used_up,
        }
        out["reached"] = out["reached"] or used_up
    return out


def _spend(db: Session, settings: Settings, project_id: uuid.UUID | None) -> dict:
    """The month's sum: the installation's, or one project's."""
    since = _month_start()
    tokens = 0
    cost = 0.0
    by_role: Counter[str] = Counter()
    cost_by_role: defaultdict[str, float] = defaultdict(float)
    cost_by_seat: defaultdict[str, float] = defaultdict(float)
    unpriced: set[str] = set()

    def add(role: str, seat: str, model: str, usage: object) -> None:
        nonlocal tokens, cost
        spent = pricing.tokens(usage)
        tokens += spent
        by_role[role] += spent
        if spent and model and not pricing.price_of(settings, model).known:
            unpriced.add(model)
        money = pricing.cost(settings, model, usage)
        cost += money
        cost_by_role[role] += money
        cost_by_seat[seat or routing.Seat.PLANNING.value] += money

    def of(model: Any) -> tuple[Any, ...]:
        return (model.project_id == project_id,) if project_id is not None else ()

    rows = db.execute(
        select(AiProposal.agent, AiProposal.usage, AiProposal.model, AiProposal.seat).where(
            AiProposal.created_at >= since,
            AiProposal.mode.in_(sorted(MODEL_MODE_NAMES)),
            *of(AiProposal),
        )
    ).all()
    for agent, usage, model, seat in rows:
        add(levels.ROLE.get(AgentKind(agent), "plans"), seat, model, usage)
    # …and what a run's director asked a model (app/ai/director.py).
    for usage, model, seat in db.execute(
        select(AiDecision.usage, AiDecision.model, AiDecision.seat).where(
            AiDecision.created_at >= since, AiDecision.by == "model", *of(AiDecision)
        )
    ):
        add("directs", seat or routing.Seat.RUN.value, model, usage)
    # …and what a run's composer asked one (app/ai/composer.py).
    for usage, model, seat in db.execute(
        select(AiStep.usage, AiStep.model, AiStep.seat).where(
            AiStep.created_at >= since, AiStep.model != "", *of(AiStep)
        )
    ):
        add("writes", seat or routing.Seat.RUN.value, model, usage)
    # …and what read a design document (app/design/reader.py).
    from app.design import documents as design_documents

    for role, seat, model, usage in design_documents.month_usage(db, since, project_id):
        add(role, seat, model, usage)
    # …and what answered a question asked in words (app/ai/ask).
    from app.ai.ask import service as ask_service

    for role, seat, model, usage in ask_service.month_usage(db, since, project_id):
        add(role, seat, model, usage)
    return {
        "since": since,
        "proposals": len(rows),
        "tokens": tokens,
        "by_role": {k: v for k, v in by_role.items() if v},
        "cost": round(cost, 4),
        "cost_by_role": {k: round(v, 4) for k, v in cost_by_role.items() if v},
        "cost_by_seat": {k: round(v, 4) for k, v in cost_by_seat.items() if v},
        # Models that were asked and have no price: their tokens cost nothing
        # here, and the screen says so.
        "unpriced": sorted(unpriced),
    }


def cap_says(month: dict) -> str:
    """Why the month's cap stops a model from answering, in words a proposal
    carries ("" = it does not)."""
    if not month.get("reached"):
        return ""
    own = month.get("project") or {}
    if own.get("reached"):
        if own.get("cost_cap") and own.get("cost", 0) >= own["cost_cap"]:
            return (
                f"this project's cap of US${own['cost_cap']:,.2f} a month is used up "
                f"(US${own['cost']:,.2f} spent): the built-in form answers for this "
                "project until the month ends"
            )
        return (
            f"this project's token cap of {own.get('cap', 0):,} a month is used up "
            f"({own.get('tokens', 0):,} spent): the built-in form answers for this "
            "project until the month ends"
        )
    cap, cost_cap = month.get("cap") or 0, month.get("cost_cap") or 0
    if cost_cap and month.get("cost", 0) >= cost_cap:
        return (
            f"the month's cap of US${cost_cap:,.2f} is used up "
            f"(US${month['cost']:,.2f} spent): the built-in form answers until the month ends"
        )
    return (
        f"the month's token cap of {cap:,} is used up "
        f"({month['tokens']:,} spent): the built-in form answers until the month ends"
    )


def _asked_this_hour(db: Session, user_id: uuid.UUID) -> int:
    since = datetime.now(UTC) - timedelta(hours=1)
    return int(
        db.scalar(
            select(func.count())
            .select_from(AiProposal)
            .where(
                AiProposal.created_by == user_id,
                AiProposal.created_at >= since,
                AiProposal.mode.in_(sorted(MODEL_MODE_NAMES)),
            )
        )
        or 0
    )


def _finding_facts(db: Session, agent_kind: AgentKind, subject_id: uuid.UUID):
    """What of the finding a proposal is about decides its level (triage at
    Half): its rating, and whether it is a lead. None for an agent that reads
    no finding, or a finding that is gone."""
    if agent_kind not in levels.READS_FINDINGS:
        return None
    finding = db.get(Finding, subject_id)
    if finding is None:
        return None
    return levels.FindingFacts(finding.severity, triage.lead(finding))


def model_answers(
    db: Session,
    settings: Settings,
    agent_kind: AgentKind,
    subject_id: uuid.UUID,
    project_id: uuid.UUID | None,
    actor: User | None,
    *,
    batch: bool = False,
) -> tuple[levels.AiLevel, levels.Answer]:
    """Whether a model answers this proposal, where one is configured and
    licensed: the level says (app/ai/levels.py), then the month's token cap.
    Returns the level in force with the answer. Raises TooManyProposals where
    this user has asked for more in the last hour than one user may."""
    level = level_for(db, settings, project_id)
    answer = levels.decide(
        level, agent_kind, finding=_finding_facts(db, agent_kind, subject_id), batch=batch
    )
    if not answer.model:
        return level, answer
    month = month_spend(db, settings, project_id)
    if month["reached"]:
        return level, levels.Answer(False, cap_says(month))
    per_hour = int(getattr(settings, "ai_proposals_per_user_per_hour", 0) or 0)
    if per_hour and actor is not None and _asked_this_hour(db, actor.id) >= per_hour:
        raise TooManyProposals(
            f"this account has asked a model for {per_hour} proposals in the last hour, which "
            "is as many as one account may; try again later"
        )
    return level, answer


def role_for(db: Session, agent_kind: AgentKind, subject_id: uuid.UUID) -> str:
    """The role a proposal of this agent about this subject is
    (app/ai/routing.py): the agent's own kind, but for the triage of what
    matters most — a finding rated High or Critical, or a lead."""
    if agent_kind != AgentKind.TRIAGE:
        return routing.role_of(agent_kind)
    facts = _finding_facts(db, agent_kind, subject_id)
    urgent = facts is not None and (
        facts.lead or facts.severity in (Severity.HIGH, Severity.CRITICAL)
    )
    return routing.role_of(agent_kind, urgent=urgent)


def propose(
    db: Session,
    agent_kind: AgentKind,
    subject_id: uuid.UUID,
    actor: User,
    *,
    deadline: float | None = None,
    batch: bool = False,
    level_cap: str | None = None,
) -> AiProposal:
    """Produce one proposal (model- or heuristic-backed) and store it as PENDING.

    ``level_cap``: the most a model does for whoever asks here, where that
    is less than the project's level (an engagement states its own:
    app/engagements.py).

    ``batch``: it is one of many asked for at once. Which of the two answers
    is the mode's, the license's and the AI level's to say (see
    :func:`model_answers`); where a model is configured and the built-in form
    answers all the same, the proposal carries why."""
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
    level, note = "", ""
    if mode in MODEL_MODES:
        # A model is there to be asked: whether it is, for this one, is the
        # AI level's to say — and the month's cap's.
        in_force, answer = model_answers(
            db, settings, agent_kind, subject_id, inp.project_id, actor, batch=batch
        )
        if level_cap and levels.rank(levels.parse(level_cap, in_force)) < levels.rank(in_force):
            in_force = levels.parse(level_cap, in_force)
            if answer.model:
                answer = levels.decide(
                    in_force,
                    agent_kind,
                    finding=_finding_facts(db, agent_kind, subject_id),
                    batch=batch,
                )
        level = in_force.value
        if not answer.model:
            mode, note = AiMode.HEURISTIC, answer.why
    seat = ""
    exchange = Exchange()
    prompt_version = ""
    if mode in MODEL_MODES:
        role = role_for(db, agent_kind, subject_id)
        prompt_version = prompt_versions.stamp(role)
        try:
            merged, model_name, usage, masked_in_prompt, seat = _ask_model(
                agent,
                inp,
                role,
                scrubber,
                settings,
                deadline,
                bound=boundary.Boundary(
                    scrub=scrubber, names=boundary.names_of(db, inp.project_id)
                ),
                exchange=exchange,
            )
        except ProviderError as e:
            # The prompt was sent, or tried: that a model was asked about this
            # subject is on record whether or not it answered.
            _audit_failed_call(db, actor, agent_kind, subject_id, inp, mode, role, settings, e)
            raise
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
        level=level,
        note=note[:400],
        seat=seat,
        # What the model was sent and what it answered, and which version of
        # the agent's prompt asked ("" where the built-in form answered).
        prompt=storable(exchange.prompt()),
        answer=storable(exchange.answer()),
        prompt_sha256=exchange.sha256(),
        prompt_version=prompt_version,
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
            **({"level": level} if level else {}),
            **({"built_in_because": note} if note else {}),
            **({"prompt_version": prompt_version} if prompt_version else {}),
            **({"prompt_sha256": exchange.sha256()} if exchange.sent else {}),
        },
    )
    db.commit()
    db.refresh(proposal)
    return proposal


def _audit_failed_call(
    db: Session,
    actor: User | None,
    agent_kind: AgentKind,
    subject_id: uuid.UUID,
    inp: AgentInput,
    mode: AiMode,
    role: str,
    settings: Settings,
    error: Exception,
) -> None:
    """A model call that ended in an error left no trace, although what the
    agent gathered had been sent. Recorded in a transaction of its own: the
    caller is about to undo whatever else it had begun."""
    at = routing.route(settings, role)
    try:
        db.rollback()
        audit.record(
            db,
            actor=actor,
            action="ai.propose_failed",
            entity_type=inp_subject_type(agent_kind),
            entity_id=subject_id,
            project_id=inp.project_id,
            details={
                "agent": agent_kind.value,
                "mode": mode.value,
                "role": role,
                "seat": at.seat.value,
                "model": at.model,
                "error": type(error).__name__,
                "says": storable(str(error))[:300],
                # Every model that declined, where the last of them did too.
                "refusals": getattr(error, "refusals", None) or [],
                # A model inside the installation declined, and the request
                # was not put to one outside (app/ai/routing.py).
                "stayed_inside": bool(getattr(error, "stayed_inside", False)),
                "redaction": inp.redaction,
            },
        )
        db.commit()
    except Exception:  # the audit of a failure must not hide the failure
        db.rollback()


def inp_subject_type(agent_kind: AgentKind) -> str:
    return get_agent(agent_kind).subject_type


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
    note = ""
    if mode in MODEL_MODES:
        # (Not about whoever looks: the hourly limit is not asked here.)
        _level, answer = model_answers(db, settings, agent_kind, subject_id, inp.project_id, None)
        if not answer.model:
            mode, note = AiMode.HEURISTIC, answer.why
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
    # What is shown is what would be sent: the step every call goes through
    # (app/ai/boundary.py) is applied here as it is there.
    at = routing.route(settings, role_for(db, agent_kind, subject_id)).settings
    run = boundary.Pass(
        boundary.Boundary(names=boundary.names_of(db, inp.project_id)), pii=masks_pii(at)
    )
    system, user, _ = run.call(system, user)
    for kind, n in run.hits.items():
        redaction[kind] = redaction.get(kind, 0) + n
    return {
        "agent": agent_kind,
        "mode": mode.value,
        "model_called": mode in MODEL_MODES,
        "leaves_installation": mode in MODEL_MODES and leaves(at),
        "system": system,
        "user": user,
        "calls": len(batches),
        "redaction": redaction,
        "note": note,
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
            created.append(
                propose(db, agent_kind, subject_id, actor, deadline=deadline, batch=True)
            )
        except TooManyProposals as e:
            # About whoever asked: the next subject would be refused the same.
            db.rollback()
            failed.append({"subject_id": subject_id, "error": str(e)})
            stopped = "this account has asked for as many proposals as it may in an hour"
            break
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


def stats(
    db: Session, *, days: int, settings: Settings | None = None, viewer: User | None = None
) -> dict:
    """What the AI layer did with the proposals made in the last ``days`` days:
    those ``viewer`` may read (app/scoping.py ``readable``), so that a person
    pinned to one client is not given counts across the others.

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
        ).where(AiProposal.created_at >= since, *_read_by(viewer, AiProposal.project_id))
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
        hosted += is_hosted(mode)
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


def _read_by(viewer: User | None, column: Any) -> list[Any]:
    """The condition ``readable`` gives for this viewer, as a list to spread
    into a ``where``: empty where there is no viewer or nothing to leave out."""
    mine = readable(viewer, column) if viewer is not None else None
    return [] if mine is None else [mine]


def oversight(db: Session, *, days: int, viewer: User | None = None) -> list[dict]:
    """One row per proposal made in the last ``days`` days, newest first: who
    asked, which model answered and where it ran, how much was masked before
    it, and who decided what, when. The record of human oversight an auditor
    asks for; it holds no proposal content beyond the title.

    And one row per answer an agent tool gave to an outside agent
    (app/agent_tools/record.py): what left through an agent stands beside
    what left to a hosted model.

    And one row per question a model was asked in words (app/ai/ask): who
    asked, about which project, which model read the records to answer."""
    from app.agent_tools import record as agent_record
    from app.ai.ask import service as ask_service

    since = datetime.now(UTC) - timedelta(days=days)
    rows = db.execute(
        select(AiProposal, Project.name)
        .outerjoin(Project, Project.id == AiProposal.project_id)
        .where(AiProposal.created_at >= since, *_read_by(viewer, AiProposal.project_id))
        .order_by(AiProposal.created_at.desc(), AiProposal.id)
        .limit(OVERSIGHT_MAX)
    ).all()
    out: list[dict] = []
    for p, project_name in rows:
        redaction = {k: _count(v) for k, v in (p.redaction or {}).items()}
        took = (
            _minutes_between(p.created_at, p.reviewed_at)
            if p.status != ProposalStatus.PENDING
            else None
        )
        out.append(
            {
                "id": str(p.id),
                "source": "proposal",
                "created_at": p.created_at,
                "agent": AgentKind(p.agent).value,
                "subject_type": p.subject_type,
                "subject_id": str(p.subject_id),
                "project": project_name or "",
                "title": p.title,
                "mode": p.mode,
                "model": p.model,
                "left_installation": is_hosted(p.mode),
                "masked": sum(redaction.values()),
                "masked_kinds": ", ".join(f"{k}: {v}" for k, v in sorted(redaction.items()) if v),
                "requested_by": _person(p.creator),
                "via_token": "",
                "status": ProposalStatus(p.status).value,
                "decided_by": _person(p.reviewer),
                "decided_at": p.reviewed_at,
                "minutes_to_decision": None if took is None else round(took, 1),
                "decision_note": p.decision_note,
                "applied_as": p.apply_ref,
            }
        )
    only = _read_by(viewer, AuditLog.project_id)
    out += agent_record.oversight_rows(db, since=since, limit=OVERSIGHT_MAX, only=only)
    out += ask_service.oversight_rows(db, since=since, limit=OVERSIGHT_MAX, only=only)
    out.sort(key=lambda row: row["created_at"], reverse=True)
    return out[:OVERSIGHT_MAX]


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
    # Only proposals about the organization a pinned person may see; nor, for
    # the team, those of a restricted project a reader is not a member of.
    if viewer is not None and (mine := readable(viewer, AiProposal.project_id)) is not None:
        stmt = stmt.where(mine)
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
