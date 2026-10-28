"""Row-level access scoping for projects and their targets.

A ClientViewer is pinned to one organization and sees only that organization's
projects. Everyone else with projects:read sees all projects. Writes
are additionally gated by RBAC permissions at the route.
"""

import uuid

from fastapi import HTTPException, status
from sqlalchemy import Select
from sqlalchemy.orm import Session

from app.models import Project, Target, User


def visible_projects(stmt: Select, user: User) -> Select:
    if user.organization_id is not None:
        return stmt.where(Project.organization_id == user.organization_id)
    return stmt


def get_project_or_404(db: Session, user: User, project_id: uuid.UUID) -> Project:
    eng = db.get(Project, project_id)
    if eng is None or (
        user.organization_id is not None and eng.organization_id != user.organization_id
    ):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Project not found")
    return eng


def get_target_or_404(db: Session, user: User, target_id: uuid.UUID) -> Target:
    target = db.get(Target, target_id)
    if target is None or (
        user.organization_id is not None and target.project.organization_id != user.organization_id
    ):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Target not found")
    return target
