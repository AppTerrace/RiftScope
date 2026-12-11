"""Authorization records across projects, for whoever reads the audit log.

A project's own page lists its versions (``GET /projects/{id}/authorizations``).
This is the other way in: every record of the installation, the ones of
deleted projects included, which is where they are still to be found
(app/authorization.py, docs/adr/0005).
"""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select

from app.deps import DbSession, require
from app.models import Authorization, Project, User
from app.rbac import Permission
from app.schemas import AuthorizationOut
from app.scoping import is_restricted, not_closed
from app.serializers import authorization_out

router = APIRouter(prefix="/authorizations", tags=["projects"])

AuditReader = Annotated[User, Depends(require(Permission.AUDIT_READ))]


@router.get("", response_model=list[AuthorizationOut])
def list_records(
    user: AuditReader,
    db: DbSession,
    project_id: uuid.UUID | None = None,
    deleted: bool | None = Query(
        default=None, description="true: only records of projects that were deleted"
    ),
    limit: int = Query(default=200, ge=1, le=1000),
) -> list[AuthorizationOut]:
    """Versions of authorization records, newest first. A record whose project
    was deleted has ``project_exists`` false and is otherwise as it was. An
    account pinned to one organization is shown nothing here: a deleted
    project has no organization left to scope it by."""
    if is_restricted(user):
        return []
    stmt = select(Authorization).order_by(Authorization.created_at.desc(), Authorization.id)
    # Not the records of a restricted project this reader is not a member of.
    stmt = stmt.where(*not_closed(user, Authorization.project_id))
    if project_id is not None:
        stmt = stmt.where(Authorization.project_id == project_id)
    living = select(Project.id)
    if deleted is True:
        stmt = stmt.where(Authorization.project_id.not_in(living))
    elif deleted is False:
        stmt = stmt.where(Authorization.project_id.in_(living))
    rows = db.scalars(stmt.limit(limit)).all()
    current = dict(
        db.execute(
            select(Project.id, Project.authorization_id).where(
                Project.id.in_({r.project_id for r in rows})
            )
        ).all()
    )
    return [
        authorization_out(
            r, in_force=current.get(r.project_id) == r.id, project_exists=r.project_id in current
        )
        for r in rows
    ]
