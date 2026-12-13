"""What people put into a project's reports: the texts a person writes
(executive summary, conclusion, limitations) and the list of who tested.

Both are kept with the project, so a report generated again carries them. A
text is a person's: it is saved by a signed-in person, never by an API token,
and a report prints it with that person's name. The reporter agent's approved
draft can be read here as a text to start from; nothing a model wrote reaches
a report until a person has saved it as theirs.
"""

import hashlib
import uuid
from datetime import UTC
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app import audit, entitlements
from app.ai.types import AgentKind, ProposalStatus
from app.deps import DbSession, HumanOnly, client_ip, require
from app.enums import ReportLang
from app.models import AiProposal, Project, ProjectReportText, ProjectTester, User
from app.rbac import Permission
from app.reporting import firm
from app.schemas import (
    ProjectTesterIn,
    ProjectTesterOut,
    ProjectTesterUpdate,
    ReportDraftOut,
    ReportTextIn,
    ReportTextOut,
    TesterCandidateOut,
)
from app.scoping import get_project_or_404

router = APIRouter(tags=["reports"])

# Whoever writes the reports: the roles that generate them.
Writer = Annotated[User, Depends(require(Permission.REPORTS_GENERATE))]


def _name(user: User | None) -> str:
    return (user.name or user.email) if user is not None else ""


def _revision(row: ProjectReportText) -> str:
    # Include identity so a deleted and recreated text has a new revision.
    updated = row.updated_at.astimezone(UTC).isoformat()
    return hashlib.sha256(f"{row.id}:{updated}:{row.written_by}:{row.text}".encode()).hexdigest()


def _text_out(row: ProjectReportText) -> ReportTextOut:
    return ReportTextOut(
        revision=_revision(row),
        section=row.section,
        lang=ReportLang(row.lang),
        text=row.text,
        written_by_name=_name(row.writer),
        updated_at=row.updated_at,
        from_proposal_id=row.from_proposal_id,
    )


@router.get("/projects/{project_id}/report-texts", response_model=list[ReportTextOut])
def list_texts(project_id: uuid.UUID, user: Writer, db: DbSession) -> list[ReportTextOut]:
    """What was written for the project's reports, in every language."""
    get_project_or_404(db, user, project_id)
    rows = db.scalars(
        select(ProjectReportText)
        .where(ProjectReportText.project_id == project_id)
        .order_by(ProjectReportText.section, ProjectReportText.lang)
    ).all()
    return [_text_out(row) for row in rows]


@router.get("/projects/{project_id}/report-texts/ai-draft", response_model=ReportDraftOut | None)
def reporter_draft(project_id: uuid.UUID, user: Writer, db: DbSession) -> ReportDraftOut | None:
    """The newest executive summary the reporter agent proposed and a person
    approved, as a text to start from; nothing where there is none. Reading it
    changes nothing: the person edits it and saves it as their own text."""
    get_project_or_404(db, user, project_id)
    proposal = db.scalar(
        select(AiProposal)
        .where(
            AiProposal.project_id == project_id,
            AiProposal.agent == AgentKind.REPORTER,
            AiProposal.status.in_((ProposalStatus.APPROVED, ProposalStatus.APPLIED)),
        )
        .order_by(AiProposal.reviewed_at.desc().nulls_last(), AiProposal.created_at.desc())
        .limit(1)
    )
    if proposal is None:
        return None
    proposed = proposal.proposed or {}
    parts = [str(proposed.get("executive_summary") or "").strip()]
    for key in ("key_risks", "recommended_next_steps"):
        items = [str(x).strip() for x in proposed.get(key) or [] if str(x).strip()]
        if items:
            parts.append("\n".join(f"- {item}" for item in items))
    return ReportDraftOut(
        proposal_id=proposal.id,
        text="\n\n".join(p for p in parts if p),
        approved_by_name=_name(proposal.reviewer),
        approved_at=proposal.reviewed_at,
        mode=proposal.mode,
    )


@router.put(
    "/projects/{project_id}/report-texts/{section}/{lang}",
    response_model=ReportTextOut | None,
    dependencies=[HumanOnly],
)
def save_text(
    project_id: uuid.UUID,
    section: str,
    lang: ReportLang,
    body: ReportTextIn,
    actor: Writer,
    db: DbSession,
    request: Request,
) -> ReportTextOut | None:
    """Save what a person wrote for one section in one language. The person
    saving it is the one a report names. An empty text removes it, and the
    generated text, where there is one, stands again. Reports already
    generated keep what they were generated with. Supply the revision read
    for an edit or removal. A stale write returns 409 without changing it."""
    eng = get_project_or_404(db, actor, project_id)
    if section not in firm.SECTIONS:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such section of a report")
    text = body.text.strip()
    if body.from_proposal_id is not None:
        proposal = db.get(AiProposal, body.from_proposal_id)
        if proposal is None or proposal.project_id != eng.id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Proposal not found in this project")
    # Serialize the read/check/write, including two authors creating the
    # same section when there is no text row yet to lock.
    lock = select(Project.id).where(Project.id == eng.id).with_for_update(key_share=True)
    if db.scalar(lock) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Project not found")
    row = db.scalar(
        select(ProjectReportText).where(
            ProjectReportText.project_id == eng.id,
            ProjectReportText.section == section,
            ProjectReportText.lang == lang.value,
        )
    )
    if body.revision != (_revision(row) if row else None) or (not text and row is None):
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "This section has changed. Compare your draft with the latest text before saving.",
        )
    if not text:
        db.delete(row)
    elif row is None:
        row = ProjectReportText(
            project_id=eng.id,
            section=section,
            lang=lang.value,
            text=text,
            written_by=actor.id,
            from_proposal_id=body.from_proposal_id,
        )
        db.add(row)
    else:
        row.text = text
        row.writer = actor
        if body.from_proposal_id is not None:
            row.from_proposal_id = body.from_proposal_id
    audit.record(
        db,
        actor=actor,
        action="project.report_text" if text else "project.report_text_remove",
        entity_type="project",
        entity_id=eng.id,
        project_id=eng.id,
        ip=client_ip(request),
        details={
            "section": section,
            "lang": lang.value,
            "characters": len(text),
            "sha256": hashlib.sha256(text.encode()).hexdigest() if text else "",
            **(
                {"from_proposal": str(body.from_proposal_id)}
                if body.from_proposal_id is not None and text
                else {}
            ),
        },
    )
    # Return the revision we saved, even if a second transaction writes
    # immediately after this one commits.
    db.flush()
    result = _text_out(row) if text and row is not None else None
    db.commit()
    return result


# ── testers ──────────────────────────────────────────────────────────────────


def _tester_out(row: ProjectTester) -> ProjectTesterOut:
    return ProjectTesterOut(
        id=row.id,
        user_id=row.user_id,
        name=_name(row.user),
        account_role=row.user.role.value,
        role_in_test=row.role_in_test,
        qualifications=row.qualifications,
    )


def _tester_or_404(db: DbSession, project_id: uuid.UUID, tester_id: uuid.UUID) -> ProjectTester:
    row = db.get(ProjectTester, tester_id)
    if row is None or row.project_id != project_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Tester not found in this project")
    return row


@router.get("/projects/{project_id}/testers", response_model=list[ProjectTesterOut])
def list_testers(project_id: uuid.UUID, user: Writer, db: DbSession) -> list[ProjectTesterOut]:
    get_project_or_404(db, user, project_id)
    rows = db.scalars(
        select(ProjectTester)
        .where(ProjectTester.project_id == project_id)
        .order_by(ProjectTester.created_at, ProjectTester.id)
    ).all()
    return [_tester_out(row) for row in rows]


@router.get("/projects/{project_id}/testers/candidates", response_model=list[TesterCandidateOut])
def tester_candidates(
    project_id: uuid.UUID, user: Writer, db: DbSession
) -> list[TesterCandidateOut]:
    """The accounts that can be listed as a tester: the active accounts of
    the roles that test (Admin, Lead, Tester). The client's accounts are not
    among them."""
    get_project_or_404(db, user, project_id)
    rows = db.scalars(
        select(User)
        .where(User.is_active.is_(True), User.role.in_(entitlements.SEAT_ROLES))
        .order_by(User.name, User.email)
    ).all()
    return [TesterCandidateOut(id=u.id, name=_name(u), role=u.role.value) for u in rows]


@router.post(
    "/projects/{project_id}/testers",
    response_model=ProjectTesterOut,
    status_code=status.HTTP_201_CREATED,
)
def add_tester(
    project_id: uuid.UUID, body: ProjectTesterIn, actor: Writer, db: DbSession, request: Request
) -> ProjectTesterOut:
    """List an account of the installation as a tester of the project, with
    their part in the test and their qualifications."""
    eng = get_project_or_404(db, actor, project_id)
    user = db.get(User, body.user_id)
    if user is None or user.role not in entitlements.SEAT_ROLES:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND, "No such account among those who test (Admin, Lead, Tester)"
        )
    row = ProjectTester(
        project_id=eng.id,
        user_id=user.id,
        role_in_test=body.role_in_test,
        qualifications=body.qualifications,
        added_by=actor.id,
    )
    try:
        with db.begin_nested():
            db.add(row)
            db.flush()
    except IntegrityError as e:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "This person is already listed as a tester"
        ) from e
    audit.record(
        db,
        actor=actor,
        action="project.tester_add",
        entity_type="project",
        entity_id=eng.id,
        project_id=eng.id,
        ip=client_ip(request),
        details={"user": str(user.id), "role_in_test": body.role_in_test},
    )
    db.commit()
    db.refresh(row)
    return _tester_out(row)


@router.patch("/projects/{project_id}/testers/{tester_id}", response_model=ProjectTesterOut)
def update_tester(
    project_id: uuid.UUID,
    tester_id: uuid.UUID,
    body: ProjectTesterUpdate,
    actor: Writer,
    db: DbSession,
    request: Request,
) -> ProjectTesterOut:
    eng = get_project_or_404(db, actor, project_id)
    row = _tester_or_404(db, eng.id, tester_id)
    row.role_in_test = body.role_in_test
    row.qualifications = body.qualifications
    audit.record(
        db,
        actor=actor,
        action="project.tester_update",
        entity_type="project",
        entity_id=eng.id,
        project_id=eng.id,
        ip=client_ip(request),
        details={"user": str(row.user_id), "role_in_test": body.role_in_test},
    )
    db.commit()
    db.refresh(row)
    return _tester_out(row)


@router.delete("/projects/{project_id}/testers/{tester_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_tester(
    project_id: uuid.UUID, tester_id: uuid.UUID, actor: Writer, db: DbSession, request: Request
) -> None:
    eng = get_project_or_404(db, actor, project_id)
    row = _tester_or_404(db, eng.id, tester_id)
    user_id = row.user_id
    db.delete(row)
    audit.record(
        db,
        actor=actor,
        action="project.tester_remove",
        entity_type="project",
        entity_id=eng.id,
        project_id=eng.id,
        ip=client_ip(request),
        details={"user": str(user_id)},
    )
    db.commit()
