"""The coverage matrix of a target (app/methodology.py): which test cases of
a penetration test its scans ran, what they found, and what a person recorded
by hand.

Reading it derives it — nothing a scan says of a case is stored. What a
person records is: *tested by hand*, or *not applicable* here, with a note. A
mark is a statement someone signs for in a report, so it is made by a
signed-in person (not a token), is audited, and stops with the project.
"""

import uuid
from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select

from app import audit, finding_text, methodology
from app.deps import DbSession, HumanOnly, client_ip, require
from app.enums import ProjectStatus
from app.models import Finding, MethodologyMark, Project, Target, User
from app.rbac import Permission
from app.scoping import get_target_or_404

router = APIRouter(tags=["methodology"])

Reader = Annotated[User, Depends(require(Permission.TARGETS_READ))]
Writer = Annotated[User, Depends(require(Permission.FINDINGS_WRITE))]

MAX_NOTE = 2000


class MethodologyMarkIn(BaseModel):
    status: Literal["tested", "not_applicable"]
    note: str = Field(default="", max_length=MAX_NOTE)
    # The finding testing it by hand led to, if any: one of this target's.
    finding_id: uuid.UUID | None = None


def _review_reasons(row: dict) -> list[str]:
    """Review documentation only. These flags never change a result or sign for a person."""
    mark = row["mark"]
    if not mark:
        return []
    reasons = []
    if not mark["note"].strip():
        reasons.append("missing_note")
    if mark["status"] == "not_applicable" and (mark["finding_id"] or row["finding_count"]):
        reasons.append("finding_conflict")
    if mark["marked_at"] and any(
        source["state"] == "ran"
        and source["at"]
        and datetime.fromisoformat(source["at"]) > datetime.fromisoformat(mark["marked_at"])
        for source in row["sources"]
    ):
        reasons.append("newer_record")
    return reasons


def _matrix(db: DbSession, target: Target) -> dict:
    rows = methodology.status_for(db, target, include_revisions=True)
    for row in rows:
        if row["mark"]:
            row["mark"]["review_reasons"] = _review_reasons(row)
    return {
        "target_id": str(target.id),
        "applies": methodology.applies(target),
        "frameworks": {
            key: label
            for key, label in methodology.frameworks().items()
            if any(r["framework"] == key for r in rows)
        },
        "summary": methodology.summary(rows),
        "items": rows,
    }


@router.get("/targets/{target_id}/methodology")
def get_methodology(target_id: uuid.UUID, user: Reader, db: DbSession) -> dict:
    """The target's coverage matrix: one row per test case, with where it
    stands, what tested it and when, its findings, and any mark."""
    return _matrix(db, get_target_or_404(db, user, target_id))


def _item_or_404(target: Target, item_id: str) -> methodology.Item:
    item = methodology.by_id().get(item_id)
    if item is None or not methodology.applies(target):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such test case for this target")
    return item


# Existing integrations can omit this precondition. The editor always supplies it,
# including "absent" to prevent two first saves from silently overwriting each other.
Revision = Annotated[str | None, Query(pattern=r"^(absent|[0-9a-f]{64})$")]


def _lock_mark(
    db: DbSession, target: Target, item_id: str, if_revision: str | None
) -> MethodologyMark | None:
    # A row lock on a mark alone cannot protect the first insert. The project
    # lock also serializes against closing a project after the initial read.
    project_status = db.scalar(
        select(Project.status)
        .where(Project.id == target.project_id)
        .with_for_update(key_share=True)
    )
    if project_status is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Project not found")
    if project_status == ProjectStatus.CLOSED:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "The coverage of a closed project's targets is frozen"
        )
    mark = db.scalar(
        select(MethodologyMark)
        .where(MethodologyMark.target_id == target.id, MethodologyMark.item_id == item_id)
        .with_for_update(of=MethodologyMark)
    )
    if if_revision is not None and methodology.mark_revision(mark) != if_revision:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "This mark changed. Compare your note with the latest record."
        )
    return mark


@router.put("/targets/{target_id}/methodology/{item_id}", dependencies=[HumanOnly])
def mark_item(
    target_id: uuid.UUID,
    item_id: str,
    body: MethodologyMarkIn,
    actor: Writer,
    db: DbSession,
    request: Request,
    if_revision: Revision = None,
) -> dict:
    """Record that a test case was tested by hand, or does not apply to this
    target. Replaces an earlier mark of the same case."""
    target = get_target_or_404(db, actor, target_id)
    _item_or_404(target, item_id)
    mark = _lock_mark(db, target, item_id, if_revision)
    if body.finding_id is not None:
        finding = db.get(Finding, body.finding_id)
        if finding is None or finding.target_id != target.id:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY, "The finding is not one of this target's"
            )
    # Notes can contain pasted evidence and also reach reports and audit history.
    note = finding_text.mask(body.note.strip())
    before = mark.status if mark is not None else None
    if mark is None:
        mark = MethodologyMark(project_id=target.project_id, target_id=target.id, item_id=item_id)
        db.add(mark)
    mark.status = body.status
    mark.note = note
    mark.finding_id = body.finding_id
    mark.marked_by = actor.id
    # An explicit re-confirmation after newer evidence is itself a new review.
    mark.updated_at = datetime.now(UTC)
    db.flush()
    audit.record(
        db,
        actor=actor,
        action="methodology.mark",
        entity_type="target",
        entity_id=target.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=client_ip(request),
        details={
            "item": item_id,
            "status": body.status,
            "before": before,
            "note": note[:300],
            "finding_id": str(body.finding_id) if body.finding_id else None,
        },
    )
    db.commit()
    db.expire_all()
    return _matrix(db, target)


@router.delete("/targets/{target_id}/methodology/{item_id}", dependencies=[HumanOnly])
def unmark_item(
    target_id: uuid.UUID,
    item_id: str,
    actor: Writer,
    db: DbSession,
    request: Request,
    if_revision: Revision = None,
) -> dict:
    """Take a mark back: the case stands again as the scans leave it."""
    target = get_target_or_404(db, actor, target_id)
    _item_or_404(target, item_id)
    mark = _lock_mark(db, target, item_id, if_revision)
    if mark is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "This test case carries no mark")
    was = mark.status
    db.delete(mark)
    db.flush()
    audit.record(
        db,
        actor=actor,
        action="methodology.unmark",
        entity_type="target",
        entity_id=target.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=client_ip(request),
        details={"item": item_id, "before": was},
    )
    db.commit()
    db.expire_all()
    return _matrix(db, target)
