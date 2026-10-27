"""Row-level access scoping for engagements and their targets.

A ClientViewer is pinned to one organization and sees only that organization's
engagements. Everyone else with engagements:read sees all engagements. Writes
are additionally gated by RBAC permissions at the route.
"""

import uuid

from fastapi import HTTPException, status
from sqlalchemy import Select
from sqlalchemy.orm import Session

from app.models import Engagement, Target, User


def visible_engagements(stmt: Select, user: User) -> Select:
    if user.organization_id is not None:
        return stmt.where(Engagement.organization_id == user.organization_id)
    return stmt


def get_engagement_or_404(db: Session, user: User, engagement_id: uuid.UUID) -> Engagement:
    eng = db.get(Engagement, engagement_id)
    if eng is None or (
        user.organization_id is not None and eng.organization_id != user.organization_id
    ):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Engagement not found")
    return eng


def get_target_or_404(db: Session, user: User, target_id: uuid.UUID) -> Target:
    target = db.get(Target, target_id)
    if target is None or (
        user.organization_id is not None
        and target.engagement.organization_id != user.organization_id
    ):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Target not found")
    return target
