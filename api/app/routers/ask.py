"""Ask: a question about a project, answered by the installation's model from
the project's stored records (app/ai/ask).

Asking needs ai:propose — the permission that lets a person have a model
read a record — and the licence's ai.models. The project (and the target, on
a target's page) is looked up as the person who asks, so somebody pinned to
an organization can ask only about what they see; the tools the model reads
with are that person's own calls.

Nothing here changes a project. An answer is text and links; a suggestion in
it becomes a proposal only when a person asks for one (``POST
/ai/proposals``), and a proposal changes something only when a person
approves it.

A conversation is its owner's: nobody else reads or deletes it, whatever
their role (404, as for a record that is not there).
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import ValidationError

from app.ai import ask
from app.ai.ask import citations, loop, prompt, rules
from app.ai.ask import service as ask_service
from app.deps import DbSession, client_ip, require
from app.entitlements import Feature, require_feature
from app.models import AiConversation, AiMessage, Project, Target, User
from app.rbac import Permission
from app.schemas import (
    AskConversationOut,
    AskConversationRowOut,
    AskIn,
    AskMessageOut,
    AskPreviewIn,
    AskPreviewOut,
    AskRecordOut,
    AskStatusOut,
)
from app.scoping import get_project_or_404, get_target_or_404

router = APIRouter(prefix="/ai/ask", tags=["ai"])

Asker = Annotated[User, Depends(require(Permission.AI_PROPOSE))]


def _where(
    db: DbSession, user: User, project_id: uuid.UUID, target_id: uuid.UUID | None
) -> tuple[Project, Target | None]:
    """The project a question is about and the target it is asked on, as
    ``user`` may see them. A target of another project is not found."""
    project = get_project_or_404(db, user, project_id)
    if target_id is None:
        return project, None
    target = get_target_or_404(db, user, target_id)
    if target.project_id != project.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Target not found")
    return project, target


def _message(m: AiMessage) -> AskMessageOut:
    counts = m.redaction if isinstance(m.redaction, dict) else {}
    text, left_out, records = m.text, m.left_out, m.records or []
    note = m.note
    if m.role == "assistant" and m.status == ask_service.ANSWERED:
        # Older answers may have passed a less strict check. Use only the
        # records saved with this answer, without rewriting the conversation.
        available: dict[citations.Record, AskRecordOut] = {}
        for raw in records:
            try:
                record = AskRecordOut.model_validate(raw)
            except ValidationError:
                continue
            available[(record.kind, str(record.id))] = record
        # Older versions also clipped citations at the record limit.
        partial = len(records) >= ask_service.MAX_RECORDS_KEPT or m.records_read > len(records)
        checked = citations.check(
            text, set(available), previous_left_out=left_out, partial_records=partial
        )
        text, left_out = checked.text, checked.left_out
        if citations.mentions_total(text):
            note = f"{note} Verify totals at the source. Links may cover a subset.".strip()
        cited = set(checked.cited)
        records = [
            available[key].model_copy(update={"cited": key in cited})
            for key in [*checked.cited, *(k for k in available if k not in cited)]
        ]
    return AskMessageOut(
        id=m.id,
        role=m.role,
        text=text,
        created_at=m.created_at,
        status=m.status,
        note=note,
        records=records,
        records_read=m.records_read,
        suggestions=m.suggestions or [],
        left_out=left_out,
        withheld=m.withheld,
        mode=m.mode,
        model=m.model,
        left_installation=m.left_installation,
        masked=sum(v for v in counts.values() if isinstance(v, int)),
        tool_calls=m.tool_calls,
    )


def _row(c: AiConversation) -> AskConversationRowOut:
    return AskConversationRowOut(
        id=c.id,
        project_id=c.project_id,
        target_id=c.target_id,
        title=c.title,
        questions=sum(1 for m in c.messages if m.role == "user"),
        created_at=c.created_at,
        updated_at=c.updated_at,
    )


def _conversation(c: AiConversation) -> AskConversationOut:
    return AskConversationOut(**_row(c).model_dump(), messages=[_message(m) for m in c.messages])


def _own(db: DbSession, user: User, conversation_id: uuid.UUID) -> AiConversation:
    """The conversation, for its owner, where they still see its project."""
    row = ask.conversation(db, user, conversation_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Conversation not found")
    get_project_or_404(db, user, row.project_id)
    return row


@router.get("/status", response_model=AskStatusOut)
def ask_status(project_id: uuid.UUID, user: Asker, db: DbSession) -> AskStatusOut:
    """Whether a question about this project would be answered now, and by
    which model. Where not: why, and the setting that would change it."""
    project = get_project_or_404(db, user, project_id)
    standing = rules.stand(db, project)
    return AskStatusOut(
        state=standing.state,
        says=standing.says,
        setting=standing.setting,
        mode=standing.mode,
        model=standing.model,
        level=standing.level,
        leaves_installation=standing.leaves_installation,
        design_withheld=standing.design_withheld,
        turns_at_most=loop.MAX_ROUNDS,
        tool_calls_at_most=loop.MAX_TOOL_CALLS,
        seconds_at_most=loop.MAX_WALL_S,
        questions_an_hour=ask_service.MAX_QUESTIONS_PER_USER_PER_HOUR,
        question_chars=prompt.MAX_QUESTION_CHARS,
    )


@router.post(
    "",
    response_model=AskConversationOut,
    dependencies=[require_feature(Feature.AI_MODELS)],
)
def ask_question(body: AskIn, request: Request, user: Asker, db: DbSession) -> AskConversationOut:
    """Ask one question. Returns the conversation with the answer as its last
    message. A model that failed, declined or ran into a cap is not an error
    here: the last message says so, and the question is on record.

    403 where the AI layer is off, 409 where no model may answer (the detail
    says which setting would change it), 429 past one person's hour."""
    project, target = _where(db, user, body.project_id, body.target_id)
    try:
        row, _ = ask.ask(
            db,
            user,
            project,
            target,
            body.question,
            conversation_id=body.conversation_id,
            ip=client_ip(request),
        )
    except ask.NotAvailable as e:
        at = e.standing
        code = status.HTTP_403_FORBIDDEN if at.state == rules.DISABLED else status.HTTP_409_CONFLICT
        raise HTTPException(
            code,
            {
                "code": "ask_unavailable",
                "state": at.state,
                "message": at.says,
                "setting": at.setting,
            },
        ) from e
    except ask.NoSuchConversation as e:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(e)) from e
    except ask.TooManyQuestions as e:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, str(e)) from e
    return _conversation(row)


@router.post("/preview", response_model=AskPreviewOut)
def preview_question(body: AskPreviewIn, user: Asker, db: DbSession) -> AskPreviewOut:
    """Exactly what a question would hand the model first — the rules, the
    conversation so far, the question as masked, the tools — and where it
    would go. Asks no model, calls no tool, stores nothing."""
    project, target = _where(db, user, body.project_id, body.target_id)
    try:
        return AskPreviewOut(
            **ask.preview(
                db, user, project, target, body.question, conversation_id=body.conversation_id
            )
        )
    except ask.NoSuchConversation as e:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(e)) from e


@router.get("/conversations", response_model=list[AskConversationRowOut])
def list_conversations(
    project_id: uuid.UUID, user: Asker, db: DbSession, target_id: uuid.UUID | None = None
) -> list[AskConversationRowOut]:
    """One's own conversations on a project's page, or — with ``target_id``
    — on one target's. The latest first."""
    project, target = _where(db, user, project_id, target_id)
    rows = ask.conversations(db, user, project.id, target.id if target is not None else None)
    return [_row(c) for c in rows]


@router.get("/conversations/{conversation_id}", response_model=AskConversationOut)
def read_conversation(conversation_id: uuid.UUID, user: Asker, db: DbSession) -> AskConversationOut:
    return _conversation(_own(db, user, conversation_id))


@router.delete("/conversations/{conversation_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_conversation(
    conversation_id: uuid.UUID, request: Request, user: Asker, db: DbSession
) -> Response:
    """Delete one's own conversation — also one about a project its owner no
    longer sees. The audit log keeps that its questions were asked; their
    words go."""
    row = ask.conversation(db, user, conversation_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Conversation not found")
    ask.delete(db, user, row, ip=client_ip(request))
    return Response(status_code=status.HTTP_204_NO_CONTENT)
