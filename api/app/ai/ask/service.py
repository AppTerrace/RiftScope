"""Asking, and what is kept of it.

:func:`ask` is one question from end to end: whether it may be answered
(rules.py), the exchange with the model (loop.py) through this person's
narrowed tools (front.py), the check of what the answer names
(citations.py), and the record.

**What is kept.** A conversation and its messages (``ai_conversations``,
``ai_messages``) are their owner's: every function here that reads one takes
the person who asks and finds nothing of anybody else's. They go with the
project. The owner may delete one.

**What is recorded.** Each question a model was asked is one line of the
audit log (``ai.ask``): who, about which project, which model, where it ran,
how many readings, how much was masked, what it cost — never the question's
words or the answer's. The oversight record (:func:`oversight_rows`) and the
month's spend (:func:`month_usage`) are made from those lines and not from
the conversations, so that deleting a conversation, or a project, takes
neither a row from the record nor a token from the month.

**What an answer does.** Nothing. Where it suggests work, the suggestion is
data on the message (which agent, about which record it read); the panel
turns it into a button that asks for an ordinary proposal
(``POST /ai/proposals``), which a person decides like any other.
"""

from __future__ import annotations

import uuid
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit
from app.ai import levels, prompt_versions, routing
from app.ai.ask import citations, loop, prompt, rules
from app.ai.ask.citations import Record
from app.ai.ask.front import Front
from app.ai.providers.base import Said
from app.ai.redaction import credential_scrubber, redact, scrub_text
from app.config import get_settings
from app.models import AiConversation, AiMessage, AuditLog, Project, Target, User
from app.reporting.textsafe import scrub as storable

ACTION = "ai.ask"
DELETED = "ai.ask.delete"
# How the oversight record names these rows.
SOURCE = "ask"

# The most one person may ask in an hour: each question is several calls.
MAX_QUESTIONS_PER_USER_PER_HOUR = 60
# The length limit also bounds the number of distinct citations. Keep every
# citation even when it takes the record list past its usual size.
MAX_ANSWER_CHARS = 12_000
MAX_RECORDS_KEPT = 60
TITLE_CHARS = 120

ANSWERED, FAILED, STOPPED = "answered", "failed", "stopped"


class NotAvailable(Exception):
    """No model may answer here and now; ``standing`` says why."""

    def __init__(self, standing: rules.Standing) -> None:
        super().__init__(standing.says)
        self.standing = standing


class TooManyQuestions(Exception):
    """This person asked as much in the last hour as one person may."""


class NoSuchConversation(Exception):
    """Not there, not this person's, or not of this project and target."""


# ── reading one's own ────────────────────────────────────────────────────────


def conversation(db: Session, user: User, conversation_id: uuid.UUID) -> AiConversation | None:
    """A conversation, for its owner. Nobody else's is ever returned."""
    row = db.get(AiConversation, conversation_id)
    return row if row is not None and row.user_id == user.id else None


def conversations(
    db: Session, user: User, project_id: uuid.UUID, target_id: uuid.UUID | None
) -> list[AiConversation]:
    """This person's conversations on a project's page (``target_id`` None)
    or on one target's, the latest first."""
    where = [AiConversation.user_id == user.id, AiConversation.project_id == project_id]
    where.append(
        AiConversation.target_id.is_(None)
        if target_id is None
        else AiConversation.target_id == target_id
    )
    return list(
        db.scalars(select(AiConversation).where(*where).order_by(AiConversation.updated_at.desc()))
    )


def delete(db: Session, user: User, row: AiConversation, *, ip: str = "") -> None:
    """Delete one's own conversation with its messages. Commits. The audit
    log's lines of its questions stay."""
    audit.record(
        db,
        actor=user,
        action=DELETED,
        entity_type="ai_conversation",
        entity_id=row.id,
        project_id=row.project_id,
        target_id=row.target_id,
        ip=ip,
        details={"messages": len(row.messages)},
    )
    db.delete(row)
    db.commit()


# ── one question ─────────────────────────────────────────────────────────────


def _mask(db: Session, project_id: uuid.UUID, question: str) -> tuple[str, Counter[str]]:
    """The question as a model may read it: secret shapes and personal
    values masked, then the credentials stored for the project's targets."""
    cut = storable(question).strip()[: prompt.MAX_QUESTION_CHARS]
    result = redact(cut, redact_pii=get_settings().ai_redact_pii)
    masked: Counter[str] = Counter(result.hits)
    text, hits = scrub_text(result.text, credential_scrubber(db, project_id))
    if hits:
        masked["credential"] += hits
    return text, masked


def _so_far(row: AiConversation | None) -> tuple[list[tuple[str, str]], set[Record]]:
    """(the answered questions of a conversation with their answers, the
    records its answers were shown with)."""
    pairs: list[tuple[str, str]] = []
    records: set[Record] = set()
    question = ""
    for message in row.messages if row is not None else []:
        if message.role == "user":
            question = message.text
        elif message.status == ANSWERED and question:
            pairs.append((question, message.text))
            for record in message.records or []:
                if isinstance(record, dict) and record.get("kind") in citations.KINDS:
                    records.add((str(record["kind"]), str(record.get("id", "")).lower()))
    return pairs, records


def _asked_this_hour(db: Session, user: User) -> int:
    since = datetime.now(UTC) - timedelta(hours=1)
    return int(
        db.scalar(
            select(func.count())
            .select_from(AuditLog)
            .where(
                AuditLog.action == ACTION,
                AuditLog.actor_id == user.id,
                AuditLog.created_at >= since,
            )
        )
        or 0
    )


def _own_conversation(
    db: Session, user: User, project: Project, target: Target | None, given: uuid.UUID | None
) -> AiConversation | None:
    if given is None:
        return None
    row = conversation(db, user, given)
    here = target.id if target is not None else None
    if row is None or row.project_id != project.id or row.target_id != here:
        raise NoSuchConversation("Conversation not found")
    return row


def preview(
    db: Session,
    user: User,
    project: Project,
    target: Target | None,
    question: str,
    *,
    conversation_id: uuid.UUID | None = None,
) -> dict[str, Any]:
    """What a question would send, and where: the rules, the conversation so
    far, the question as masked, and the tools the model would be handed.
    Asks no model, calls no tool, stores nothing."""
    standing = rules.stand(db, project)
    row = _own_conversation(db, user, project, target, conversation_id)
    sent, masked = _mask(db, project.id, question)
    pairs, _ = _so_far(row)
    front = Front(db, user, project.id, design_withheld=standing.design_withheld)
    return {
        "state": standing.state,
        "says": standing.says,
        "setting": standing.setting,
        "model_called": standing.ready,
        "mode": standing.mode,
        "model": standing.model,
        "leaves_installation": standing.leaves_installation,
        "design_withheld": standing.design_withheld,
        "system": prompt.SYSTEM,
        "history": [{"role": said.role, "text": said.text} for said in prompt.history(pairs)],
        "user": prompt.opening(project.id, target.id if target is not None else None, sent),
        "tools": [{"name": t.name, "description": t.description} for t in front.tools()],
        "turns_at_most": loop.MAX_ROUNDS,
        "tool_calls_at_most": loop.MAX_TOOL_CALLS,
        "redaction": dict(masked),
    }


def _answer_records(
    cited: list[Record],
    read: list[Record],
    known: dict[Record, str],
    on_target: dict[str, str],
) -> list[dict[str, Any]]:
    """Keep the evidence for the whole answer. Only extra links may be clipped."""
    named = set(cited)
    room = max(0, MAX_RECORDS_KEPT - len(cited))
    extras = sorted((r for r in read if r not in named), key=lambda r: (r[0], known[r], r[1]))
    records: list[dict[str, Any]] = []
    for kind, given in [*cited, *extras[:room]]:
        key = (kind, given)
        row = {"kind": kind, "id": given, "label": known[key], "cited": key in named}
        if given in on_target:
            row["target_id"] = on_target[given]
        records.append(row)
    return records


def ask(
    db: Session,
    user: User,
    project: Project,
    target: Target | None,
    question: str,
    *,
    conversation_id: uuid.UUID | None = None,
    ip: str = "",
) -> tuple[AiConversation, AiMessage]:
    """Answer one question about ``project`` (asked on ``target``'s page,
    where given) as ``user``, and keep it. Returns the conversation and the
    answer's message. Commits.

    Raises NotAvailable where no model may answer (nothing is asked, nothing
    kept), TooManyQuestions, NoSuchConversation. A model that fails or
    declines is not an exception: the message says so, and the question is
    on record all the same."""
    standing = rules.stand(db, project)
    if not standing.ready or standing.route is None:
        raise NotAvailable(standing)
    if _asked_this_hour(db, user) >= MAX_QUESTIONS_PER_USER_PER_HOUR:
        raise TooManyQuestions(
            f"this account has asked {MAX_QUESTIONS_PER_USER_PER_HOUR} questions in the last "
            "hour, which is as many as one account may; try again later"
        )
    row = _own_conversation(db, user, project, target, conversation_id)
    project_id, target_id = project.id, (target.id if target is not None else None)
    sent, masked = _mask(db, project_id, question)
    pairs, earlier = _so_far(row)

    front = Front(db, user, project_id, design_withheld=standing.design_withheld, ip=ip)
    front.add("project", project_id)
    if target_id is not None:
        front.add("target", target_id)
    messages = [*prompt.history(pairs), Said("user", prompt.opening(project_id, target_id, sent))]
    outcome = loop.run(front, standing.route, messages)
    masked.update(front.masked)

    # Everything the answer may name: what the tools returned for this
    # question, and what the conversation's earlier answers were shown with.
    known = front.known(more=earlier)
    checked = citations.check(storable(outcome.text)[:MAX_ANSWER_CHARS], set(known))
    note = ""
    if outcome.error:
        status = FAILED
        note = (
            "The model declined the question." if outcome.refused else "The model did not answer."
        )
    elif not checked.text:
        status = STOPPED if outcome.stopped else FAILED
        note = (
            f"Nothing was answered: {loop.STOPPED[outcome.stopped]}. Ask about less at once."
            if outcome.stopped
            else "The model gave no answer."
        )
    else:
        status = ANSWERED
        if outcome.stopped:
            note = f"The answer may be incomplete: {loop.STOPPED[outcome.stopped]}."

    # Where the question was asked is not something that was read for it.
    scope = {("project", str(project_id)), ("target", str(target_id))}
    read = [r for r in front.known() if r not in scope or r in checked.cited]
    records = _answer_records(checked.cited, read, known, front.on_target)
    suggestions = [
        {
            "agent": agent,
            "subject_type": kind,
            "subject_id": given,
            "label": known[(kind, given)],
            **({"target_id": front.on_target[given]} if given in front.on_target else {}),
        }
        for agent, kind, given in checked.suggestions
    ]

    if row is None:
        row = AiConversation(
            project_id=project_id,
            target_id=target_id,
            user_id=user.id,
            title=" ".join(sent.split())[:TITLE_CHARS],
        )
        db.add(row)
        db.flush()
        position = 0
    else:
        # Two questions sent at once to one conversation: the second waits.
        db.execute(select(AiConversation.id).where(AiConversation.id == row.id).with_for_update())
        last = db.scalar(
            select(func.max(AiMessage.position)).where(AiMessage.conversation_id == row.id)
        )
        position = 0 if last is None else int(last) + 1
        row.updated_at = datetime.now(UTC)
    db.add(AiMessage(conversation_id=row.id, position=position, role="user", text=sent))
    answer = AiMessage(
        conversation_id=row.id,
        position=position + 1,
        role="assistant",
        text=checked.text if status == ANSWERED else "",
        status=status,
        note=note[:400],
        records=records,
        suggestions=suggestions if status == ANSWERED else [],
        left_out=checked.left_out,
        records_read=len(read),
        withheld=front.withheld,
        mode=standing.mode,
        model=outcome.model[:120],
        seat=standing.seat,
        level=standing.level,
        left_installation=standing.leaves_installation,
        redaction=dict(sorted(masked.items())),
        usage=outcome.usage,
        tool_calls=front.calls,
    )
    db.add(answer)
    db.flush()
    audit.record(
        db,
        actor=user,
        action=ACTION,
        entity_type="ai_conversation",
        entity_id=row.id,
        project_id=project_id,
        target_id=target_id,
        ip=ip,
        details={
            "status": status,
            "mode": standing.mode,
            "model": outcome.model[:120],
            "seat": standing.seat,
            # Which version of Ask's prompt asked (app/ai/prompt_versions.py).
            "prompt_version": prompt_versions.stamp(routing.ASK),
            "level": standing.level,
            "left_installation": standing.leaves_installation,
            "turns": outcome.rounds,
            "tool_calls": front.calls,
            "tools": dict(sorted(Counter(front.called).items())),
            "calls_refused": front.refused,
            "records_read": len(read),
            "left_out": checked.left_out,
            "design_withheld": front.withheld,
            # How many values were masked before the model read them, by kind.
            "masked": dict(sorted(masked.items())),
            "usage": outcome.usage,
            **({"stopped": outcome.stopped} if outcome.stopped else {}),
            **({"error": storable(outcome.error)} if outcome.error else {}),
        },
    )
    db.commit()
    db.refresh(row)
    db.refresh(answer)
    return row, answer


# ── the record ───────────────────────────────────────────────────────────────


def _lines(
    db: Session, since: datetime, limit: int | None = None, only: Sequence[Any] = ()
) -> list[AuditLog]:
    query = (
        select(AuditLog)
        .where(AuditLog.action == ACTION, AuditLog.created_at >= since, *only)
        .order_by(AuditLog.id.desc())
    )
    return list(db.scalars(query.limit(limit) if limit else query))


def month_usage(
    db: Session, since: datetime, project_id: Any = None
) -> list[tuple[str, str, str, Any]]:
    """(role, seat, model, usage) of each question asked since ``since``,
    for the month's spend (app/ai/service.py ``month_spend``). With
    ``project_id``, one project's."""
    out = []
    only = (AuditLog.project_id == project_id,) if project_id is not None else ()
    for line in _lines(db, since, only=only):
        details = line.details if isinstance(line.details, dict) else {}
        out.append(
            (
                levels.ANSWERS,
                str(details.get("seat") or ""),
                str(details.get("model") or ""),
                details.get("usage"),
            )
        )
    return out


def oversight_rows(
    db: Session, *, since: datetime, limit: int, only: Sequence[Any] = ()
) -> list[dict[str, Any]]:
    """One row per question a model was asked since ``since``, newest first,
    in the shape of the oversight record's rows: who asked, about which
    project, which model, whether what it read left the installation, how
    much was masked. No word of the question or the answer."""
    lines = _lines(db, since, limit, only)
    people = {
        u.id: u.name or u.email
        for u in db.scalars(
            select(User).where(User.id.in_({line.actor_id for line in lines if line.actor_id}))
        )
    }
    names = {
        p.id: p.name
        for p in db.scalars(
            select(Project).where(
                Project.id.in_({line.project_id for line in lines if line.project_id})
            )
        )
    }
    out: list[dict[str, Any]] = []
    for line in lines:
        details = line.details if isinstance(line.details, dict) else {}
        masked = details.get("masked")
        counts = (
            {str(k): int(v) for k, v in masked.items() if isinstance(v, int)}
            if isinstance(masked, dict)
            else {}
        )
        on_target = line.target_id is not None
        out.append(
            {
                "id": f"ask-{line.id}",
                "source": SOURCE,
                "created_at": line.created_at,
                "agent": SOURCE,
                "subject_type": "target" if on_target else "project",
                "subject_id": str(line.target_id if on_target else line.project_id or ""),
                "project": names.get(line.project_id, "") if line.project_id else "",
                # Nothing of what was asked or answered is repeated here.
                "title": "",
                "mode": str(details.get("mode") or ""),
                "model": str(details.get("model") or ""),
                "left_installation": bool(details.get("left_installation")),
                "masked": sum(counts.values()),
                "masked_kinds": ", ".join(f"{k}: {v}" for k, v in sorted(counts.items()) if v),
                "requested_by": (people.get(line.actor_id) if line.actor_id else None)
                or line.actor_email,
                "via_token": str(details.get("via_token") or ""),
                # An answer decides nothing and waits for nobody.
                "status": str(details.get("status") or ANSWERED),
                "decided_by": "",
                "decided_at": None,
                "minutes_to_decision": None,
                "decision_note": "",
                "applied_as": "",
            }
        )
    return out
