"""Row-level access scoping for projects and their targets.

A user pinned to an organization (``User.organization_id``) sees only that
organization's projects. A ClientViewer must be pinned: one with no
organization sees nothing at all (fail closed), so an account that was never
assigned a client cannot read another client's data. Every other role with no
organization sees all projects. Writes are additionally gated by RBAC
permissions at the route.
"""

import uuid

from fastapi import HTTPException, status
from sqlalchemy import Select, false
from sqlalchemy.orm import Session

from app.models import Project, Target, User
from app.rbac import Role


def is_restricted(user: User) -> bool:
    """True when the user may only see one organization's data (or none)."""
    return user.organization_id is not None or user.role == Role.CLIENT_VIEWER


def can_see_organization(user: User, organization_id: uuid.UUID | None) -> bool:
    if not is_restricted(user):
        return True
    # A restricted user with no organization matches nothing, not everything.
    return user.organization_id is not None and organization_id == user.organization_id


def visible_projects(stmt: Select, user: User) -> Select:
    if not is_restricted(user):
        return stmt
    if user.organization_id is None:
        return stmt.where(false())
    return stmt.where(Project.organization_id == user.organization_id)


def get_project_or_404(db: Session, user: User, project_id: uuid.UUID) -> Project:
    eng = db.get(Project, project_id)
    if eng is None or not can_see_organization(user, eng.organization_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Project not found")
    return eng


def get_target_or_404(db: Session, user: User, target_id: uuid.UUID) -> Target:
    target = db.get(Target, target_id)
    if target is None or not can_see_organization(user, target.project.organization_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Target not found")
    return target
