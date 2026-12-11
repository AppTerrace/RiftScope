"""A project's findings and the tables they are filed by.

A finding keeps the mappings it was issued under (app/mappings.py): a change
to a mapping table moves none. Here a person sees what today's tables would
move, and asks for it: each finding that moves is filed again, and the audit
log says from what to what. A signed-in person asks, never an API token.
"""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select

from app import audit, mappings
from app.deps import DbSession, HumanOnly, client_ip, require
from app.enums import TargetType
from app.models import Finding, Target, User
from app.rbac import Permission
from app.schemas import MappingDriftOut, MappingMoveOut
from app.scoping import get_project_or_404

router = APIRouter(tags=["standards"])

# Whoever releases a project's reports decides what its findings are read by.
Releaser = Annotated[User, Depends(require(Permission.REPORTS_RELEASE))]
Reader = Annotated[User, Depends(require(Permission.REPORTS_READ))]

# How many moves an answer lists; the counts are whole.
_LISTED = 100


def _drift(db: DbSession, project_id: uuid.UUID, *, apply: bool) -> tuple[MappingDriftOut, list]:
    stmt = select(Finding).where(Finding.project_id == project_id).order_by(Finding.id)
    if apply:
        stmt = stmt.with_for_update(of=Finding)
    findings = list(db.scalars(stmt))
    api = {
        t.id: t.type == TargetType.API
        for t in db.scalars(select(Target).where(Target.project_id == project_id))
    }
    issued = mappings.of(db, [f.id for f in findings])
    out = MappingDriftOut(findings=len(findings))
    events: list[dict] = []
    for f in findings:
        on_api = api.get(f.target_id, False)
        if not mappings.issued(issued[f.id]):
            # Never filed on record: filed now, under today's tables. Nothing
            # it was filed under before is lost.
            computed = mappings.listed(issued[f.id], f, api=on_api)
            if any(m["origin"] == mappings.COMPUTED for m in computed):
                out.never_issued += 1
                if apply:
                    mappings.issue(db, f, api=on_api)
            continue
        moved = mappings.reissue(db, f, api=on_api, dry_run=not apply)
        if moved is None:
            continue
        out.moved += 1
        if len(out.moves) < _LISTED:
            out.moves.append(
                MappingMoveOut(
                    id=f.id, title=f.shown_title, before=moved["before"], after=moved["after"]
                )
            )
        events.append(mappings.audit_event(f, moved, "tables"))
    return out, events


@router.get("/projects/{project_id}/mappings/drift", response_model=MappingDriftOut)
def mapping_drift(project_id: uuid.UUID, user: Reader, db: DbSession) -> MappingDriftOut:
    """What today's tables would move: the findings whose category of a list
    would be another than the one on record, each with both. Nothing is
    changed."""
    project = get_project_or_404(db, user, project_id)
    return _drift(db, project.id, apply=False)[0]


@router.post(
    "/projects/{project_id}/mappings/reissue",
    response_model=MappingDriftOut,
    dependencies=[HumanOnly],
)
def reissue_mappings(
    project_id: uuid.UUID, actor: Releaser, db: DbSession, request: Request
) -> MappingDriftOut:
    """File the project's findings again under today's tables. Each finding
    that moves has its own entry in the audit log, with what it was filed
    under and what it is filed under now. Reports already stored are not
    changed: generate a report again to issue it under the new mappings."""
    project = get_project_or_404(db, actor, project_id)
    out, events = _drift(db, project.id, apply=True)
    ip = client_ip(request)
    for event in events:
        audit.record(db, actor=actor, ip=ip, **event)
    audit.record(
        db,
        actor=actor,
        action="project.mappings_reissue",
        entity_type="project",
        entity_id=project.id,
        project_id=project.id,
        ip=ip,
        details={"findings": out.findings, "moved": out.moved, "never_issued": out.never_issued},
    )
    db.commit()
    return out
