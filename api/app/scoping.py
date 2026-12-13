"""Row-level access scoping for projects and their targets.

Two rules, and a project must pass both.

**The organization.** A user pinned to an organization
(``User.organization_id``) sees only that organization's projects. A
ClientViewer must be pinned: one with no organization sees nothing at all
(fail closed), so an account that was never assigned a client cannot read
another client's data. Every other role with no organization sees all
organizations.

**The restriction** (roadmap decision 5). A project marked ``restricted`` is
opened only by the people named as its members (``project_members``) and by
administrators. To anyone else it does not exist: the same 404 as for a
project that was never made, and it is absent from every list.

Everything that is reached through a project or a target comes through the
functions here, so both rules hold for findings, scans, reports and the rest
without each of them asking. Writes are additionally gated by RBAC
permissions at the route.
"""

import uuid

from fastapi import HTTPException, status
from sqlalchemy import Select, exists, false, or_, select
from sqlalchemy.orm import InstrumentedAttribute, Session, object_session
from sqlalchemy.sql.elements import ColumnElement

from app.models import Project, ProjectMember, Target, User
from app.rbac import Role


def is_restricted(user: User) -> bool:
    """True when the user may only see one organization's data (or none)."""
    return user.organization_id is not None or user.role == Role.CLIENT_VIEWER


def can_see_organization(user: User, organization_id: uuid.UUID | None) -> bool:
    """The organization rule alone. For a project use :func:`can_see_project`,
    which also holds the restriction."""
    if not is_restricted(user):
        return True
    # A restricted user with no organization matches nothing, not everything.
    return user.organization_id is not None and organization_id == user.organization_id


def passes_restriction(user: User) -> bool:
    """Whether no project is closed to this user by being restricted."""
    return user.role == Role.ADMIN


def is_member(db: Session, user: User, project_id: uuid.UUID) -> bool:
    return (
        db.scalar(
            select(ProjectMember.user_id).where(
                ProjectMember.project_id == project_id, ProjectMember.user_id == user.id
            )
        )
        is not None
    )


def can_see_project(user: User, project: Project, db: Session | None = None) -> bool:
    """Both rules, for one project."""
    if not can_see_organization(user, project.organization_id):
        return False
    if not project.restricted or passes_restriction(user):
        return True
    session = db or object_session(project)
    return session is not None and is_member(session, user, project.id)


def open_to(user: User) -> ColumnElement[bool]:
    """The restriction as a condition on ``Project``, for a query that lists
    across projects."""
    return or_(
        Project.restricted.is_(False),
        exists().where(ProjectMember.project_id == Project.id, ProjectMember.user_id == user.id),
    )


def closed_projects(user: User) -> Select | None:
    """The ids of the projects the restriction closes to this user, for a
    query over records that only name their project (the audit log, the
    authorization records). None where it closes none: an administrator."""
    if passes_restriction(user):
        return None
    return select(Project.id).where(Project.restricted.is_(True), ~open_to(user))


def not_closed(
    user: User,
    project_column: InstrumentedAttribute[uuid.UUID | None],
    target_column: InstrumentedAttribute[uuid.UUID | None] | None = None,
) -> list[ColumnElement[bool]]:
    """Conditions, to spread into a ``where``, that leave out the records
    naming a restricted project this user is not a member of, by the project
    or by one of its targets. A record that names neither stays. Empty for
    an administrator."""
    closed = closed_projects(user)
    if closed is None:
        return []
    out = [or_(project_column.is_(None), project_column.not_in(closed))]
    if target_column is not None:
        of_closed = select(Target.id).where(Target.project_id.in_(closed))
        out.append(or_(target_column.is_(None), target_column.not_in(of_closed)))
    return out


def readable(
    user: User, column: InstrumentedAttribute[uuid.UUID | None]
) -> ColumnElement[bool] | None:
    """For a query over records that name their project in a column of their
    own (a proposal, an audit entry): the condition that leaves out what this
    user may not read. Someone pinned to an organization reads only what
    names a project they can open; the team reads everything but what names a
    restricted project they are not a member of. None where nothing is left
    out: an administrator."""
    if is_restricted(user):
        return column.in_(visible_projects(select(Project.id), user))
    closed = closed_projects(user)
    if closed is None:
        return None
    return or_(column.is_(None), column.not_in(closed))


def visible_projects(stmt: Select, user: User) -> Select:
    """``stmt``, which selects from or joins ``Project``, held to both rules."""
    if is_restricted(user):
        if user.organization_id is None:
            return stmt.where(false())
        stmt = stmt.where(Project.organization_id == user.organization_id)
    if not passes_restriction(user):
        stmt = stmt.where(open_to(user))
    return stmt


def get_project_or_404(
    db: Session, user: User, project_id: uuid.UUID, *, lock_access: bool = False
) -> Project:
    # Membership-only updates must also serialize with decisions that depend
    # on this project. Check visibility after waiting for any earlier editor.
    eng = (
        db.get(
            Project,
            project_id,
            populate_existing=True,
            with_for_update={"of": Project, "key_share": True},
        )
        if lock_access
        else db.get(Project, project_id)
    )
    if eng is None or not can_see_project(user, eng, db):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Project not found")
    return eng


def get_target_or_404(db: Session, user: User, target_id: uuid.UUID) -> Target:
    target = db.get(Target, target_id)
    if target is None or not can_see_project(user, target.project, db):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Target not found")
    return target
