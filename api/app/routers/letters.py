"""Authorization letters waiting for a second reviewer, for the Approvals inbox.

A signed letter is how a network target's owner says it may be tested. Its
approval is four-eyes (``_require_independent_reviewer`` in targets.py): not
whoever uploaded the letter, nor whoever added a target it covers. This lists
the letters in review one by one, each with every target of its project it
covers, and says whether the reader may approve it and, when not, why — so a
reviewer is shown what waits for them, and the uploader that it waits for
someone else. Approving and uploading stay where they are (targets.py).
"""

import uuid
from collections.abc import Sequence
from typing import Annotated, Literal

from fastapi import APIRouter, Depends
from sqlalchemy import select

from app.deps import DbSession, require
from app.enums import VerificationStatus
from app.models import Document, Organization, Project, Target, User
from app.rbac import Permission
from app.scanning import settings as scan_settings
from app.schemas import LetterReviewOut, LetterTargetOut
from app.scoping import visible_projects

router = APIRouter(prefix="/letters", tags=["letters"])

Verifier = Annotated[User, Depends(require(Permission.TARGETS_VERIFY))]


def own_letter(reader: User, uploader: uuid.UUID, targets: Sequence[Target]) -> bool:
    """Whether ``reader`` uploaded the letter or added a target it covers:
    approving it would be approving their own submission."""
    return uploader == reader.id or any(t.created_by == reader.id for t in targets)


def reviewer_problem(
    reader: User, uploader: uuid.UUID, targets: Sequence[Target], *, second_approver: bool = True
) -> str:
    """Why ``reader`` may not approve the letter ``uploader`` uploaded for
    ``targets`` ("" when they may): the rule the approval endpoints enforce.
    ``second_approver`` is the approval policy's: off, nobody is refused."""
    if not second_approver:
        return ""
    if uploader == reader.id:
        return "You uploaded this letter: another Lead or Admin approves it."
    added = [t for t in targets if t.created_by == reader.id]
    if added:
        name = added[0].label or added[0].hostname
        more = f" and {len(added) - 1} more" if len(added) > 1 else ""
        return f"You added {name}{more}: another Lead or Admin approves its letter."
    return ""


@router.get("", response_model=list[LetterReviewOut])
def list_letters(
    user: Verifier,
    db: DbSession,
    state: Literal["in_review"] = "in_review",
) -> list[LetterReviewOut]:
    """The letters in review on the targets ``user`` can see, the latest
    uploaded first. One letter can cover several targets of a project: it is
    listed once per project, with all of them, as it is approved."""
    del state  # the one state there is; named so the list can grow others
    eng_ids = select(visible_projects(select(Project.id), user).subquery().c.id)
    targets = db.scalars(
        select(Target)
        .where(
            Target.project_id.in_(eng_ids),
            Target.verification_status == VerificationStatus.PENDING_REVIEW,
            Target.letter_document_id.is_not(None),
        )
        .order_by(Target.created_at, Target.id)
    ).all()
    groups: dict[tuple[uuid.UUID, uuid.UUID], list[Target]] = {}
    for t in targets:
        if t.letter_document_id is not None:
            groups.setdefault((t.project_id, t.letter_document_id), []).append(t)
    if not groups:
        return []

    docs = {
        d.id: d
        for d in db.scalars(select(Document).where(Document.id.in_({doc for _, doc in groups})))
    }
    people = {d.uploaded_by for d in docs.values()} | {t.created_by for t in targets}
    names = {
        uid: name or email
        for uid, name, email in db.execute(
            select(User.id, User.name, User.email).where(User.id.in_(people))
        )
    }
    projects = {t.project_id: t.project for t in targets}
    orgs = dict(
        db.execute(
            select(Organization.id, Organization.name).where(
                Organization.id.in_({p.organization_id for p in projects.values()})
            )
        ).all()
    )

    second = scan_settings.load(db).letter_second_approver
    out: list[LetterReviewOut] = []
    for (project_id, doc_id), covered in groups.items():
        doc = docs.get(doc_id)
        if doc is None:  # nothing to review: the approval refuses it too
            continue
        project = projects[project_id]
        problem = reviewer_problem(user, doc.uploaded_by, covered, second_approver=second)
        out.append(
            LetterReviewOut(
                document_id=doc.id,
                filename=doc.filename,
                uploaded_at=doc.uploaded_at,
                uploaded_by_name=names.get(doc.uploaded_by, ""),
                project_id=project.id,
                project_name=project.name,
                organization_name=orgs.get(project.organization_id, ""),
                window_end=project.window_end,
                targets=[
                    LetterTargetOut(
                        id=t.id,
                        type=t.type,
                        label=t.label,
                        hostname=t.hostname,
                        base_url=t.base_url,
                        registered_by_name=names.get(t.created_by, ""),
                    )
                    for t in covered
                ],
                can_approve=not problem,
                cannot_approve_reason=problem,
            )
        )
    return sorted(out, key=lambda letter: letter.uploaded_at, reverse=True)
