"""Drafts of findings written through an agent: read, confirm, discard.

An agent's ``draft_finding`` tool (app/agent_tools/proposes.py) writes a
``FindingDraft``. A draft is not a finding: it is in no list, no count, no
report and no notification. Only the person whose token the agent used sees
it, here, marked as written through an agent.

That person decides, signed in — a token cannot, so the agent that wrote a
draft cannot confirm it:

- **confirm** makes the finding, by the function a finding typed by hand is
  made with (``POST /targets/{id}/findings``): the same permission, the same
  checks, the same line in the audit log under the person's name. From then
  on it is that person's manual finding.
- **discard** throws the draft away. What it said is not kept.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ValidationError
from sqlalchemy import select

from app import audit
from app.deps import DbSession, HumanOnly, client_ip, require
from app.enums import Confidence, Severity
from app.models import FindingDraft, Project, Target, User
from app.rbac import Permission
from app.routers import findings as finding_routes
from app.schemas import FindingOut, ManualFindingIn

router = APIRouter(tags=["findings"])

Reader = Annotated[User, Depends(require(Permission.FINDINGS_READ))]
Writer = Annotated[User, Depends(require(Permission.FINDINGS_WRITE))]

PENDING, CONFIRMED, DISCARDED = "pending", "confirmed", "discarded"


class FindingDraftOut(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID
    project_name: str
    target_id: uuid.UUID
    target_label: str
    target_hostname: str
    # The display prefix of the token the agent used (never the token).
    via_token: str
    created_at: datetime
    # What the draft says: the body of a manual finding.
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    cwe: str
    cve: str
    owasp_category: str
    endpoint: str
    param: str
    evidence: str
    steps_to_reproduce: str
    impact: str
    tester_remediation: str


def _body(draft: FindingDraft) -> ManualFindingIn:
    payload: dict[str, Any] = draft.payload if isinstance(draft.payload, dict) else {}
    try:
        return ManualFindingIn(**payload)
    except ValidationError as e:
        # Written by this version's tool it always reads; an older draft
        # that no longer does can only be discarded.
        raise HTTPException(
            status.HTTP_409_CONFLICT, "This draft can no longer be read; discard it"
        ) from e


def _out(draft: FindingDraft, target: Target, project_name: str) -> FindingDraftOut:
    body = _body(draft)
    return FindingDraftOut(
        id=draft.id,
        project_id=draft.project_id,
        project_name=project_name,
        target_id=draft.target_id,
        target_label=target.label,
        target_hostname=target.hostname,
        via_token=draft.via_token,
        created_at=draft.created_at,
        **body.model_dump(
            include={
                "title",
                "description",
                "severity",
                "confidence",
                "cwe",
                "cve",
                "owasp_category",
                "endpoint",
                "param",
                "evidence",
                "steps_to_reproduce",
                "impact",
                "tester_remediation",
            }
        ),
    )


@router.get("/finding-drafts", response_model=list[FindingDraftOut])
def list_my_drafts(user: Reader, db: DbSession) -> list[FindingDraftOut]:
    """The caller's own drafts that wait for them, newest first. Nobody
    reads another person's drafts."""
    rows = db.execute(
        select(FindingDraft, Target, Project.name)
        .join(Target, Target.id == FindingDraft.target_id)
        .join(Project, Project.id == FindingDraft.project_id)
        .where(FindingDraft.owner_id == user.id, FindingDraft.status == PENDING)
        .order_by(FindingDraft.created_at.desc(), FindingDraft.id)
        .limit(200)
    ).all()
    out = []
    for draft, target, project_name in rows:
        try:
            out.append(_out(draft, target, project_name))
        except HTTPException:
            continue
    return out


def _mine(db: DbSession, user: User, draft_id: uuid.UUID) -> FindingDraft:
    """The caller's own waiting draft, locked for the decision — or 404 for
    one that is not there or is somebody else's, 409 for one already decided."""
    draft = db.scalar(select(FindingDraft).where(FindingDraft.id == draft_id).with_for_update())
    if draft is None or draft.owner_id != user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Draft not found")
    if draft.status != PENDING:
        raise HTTPException(status.HTTP_409_CONFLICT, f"This draft was already {draft.status}")
    return draft


@router.post(
    "/finding-drafts/{draft_id}/confirm",
    response_model=FindingOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[HumanOnly],
)
def confirm_draft(
    draft_id: uuid.UUID, actor: Writer, db: DbSession, request: Request
) -> FindingOut:
    """Make the finding the draft describes, as its owner's manual finding."""
    draft = _mine(db, actor, draft_id)
    body = _body(draft)
    via, front, target_id = draft.via_token, draft.front, draft.target_id
    draft.status = CONFIRMED
    draft.decided_at = datetime.now(UTC)
    # Kept in the finding from here on, not twice.
    draft.payload = {}
    # Commits the finding, its line in the audit log and the draft's new
    # state together; a refusal (the target is gone, or no longer this
    # person's to see) leaves the draft as it was.
    try:
        finding = finding_routes.create_manual_finding(target_id, body, actor, db, request)
    except HTTPException:
        db.rollback()
        raise
    draft.finding_id = finding.id
    audit.record(
        db,
        actor=actor,
        action="finding_draft.confirm",
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        target_id=finding.target_id,
        ip=client_ip(request),
        # That the finding began as a draft written through an agent, and
        # through which token.
        details={"draft_id": str(draft.id), "drafted_through": front, "drafted_via_token": via},
    )
    db.commit()
    return finding


@router.post(
    "/finding-drafts/{draft_id}/discard",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[HumanOnly],
)
def discard_draft(draft_id: uuid.UUID, actor: Reader, db: DbSession, request: Request) -> None:
    """Throw the draft away. What it said is not kept."""
    draft = _mine(db, actor, draft_id)
    draft.status = DISCARDED
    draft.decided_at = datetime.now(UTC)
    draft.payload = {}
    audit.record(
        db,
        actor=actor,
        action="finding_draft.discard",
        entity_type="finding_draft",
        entity_id=draft.id,
        project_id=draft.project_id,
        target_id=draft.target_id,
        ip=client_ip(request),
        details={"drafted_through": draft.front, "drafted_via_token": draft.via_token},
    )
    db.commit()
