"""The sample project: made, found and removed here (app/practice.py)."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app import audit, practice
from app.deps import DbSession, HumanOnly, client_ip, require
from app.models import Project, Target, User
from app.rbac import Permission, has_permission
from app.routers.projects import remove_project
from app.schemas import SampleOut

router = APIRouter(prefix="/sample", tags=["sample"])

Reader = Annotated[User, Depends(require(Permission.PROJECTS_READ))]
Manager = Annotated[User, Depends(require(Permission.PROJECTS_MANAGE))]


def _out(db, project: Project | None, *, with_problem: bool) -> SampleOut:
    target = (
        db.scalars(select(Target.id).where(Target.project_id == project.id)).first()
        if project is not None
        else None
    )
    return SampleOut(
        available=practice.address() is not None,
        problem=practice.problem() if with_problem else None,
        project_id=project.id if project is not None else None,
        target_id=target,
    )


@router.get("", response_model=SampleOut)
def get_sample(user: Reader, db: DbSession) -> SampleOut:
    """Whether this install can make a sample project, and the one it has."""
    # What is wrong with the install's configuration is its Admin's to read.
    admin = has_permission(user.role, Permission.SYSTEM_MANAGE)
    return _out(db, practice.find(db), with_problem=admin)


@router.post(
    "", response_model=SampleOut, status_code=status.HTTP_201_CREATED, dependencies=[HumanOnly]
)
def create_sample(actor: Manager, db: DbSession, request: Request) -> SampleOut:
    """Make the sample project: one project, active for 30 days, with the
    install's practice target in it, ready to scan. It has no RoE and no
    ownership proof, and the gate holds it to that one address.

    For someone who may manage both projects and targets, signed in: not an
    API token."""
    if not has_permission(actor.role, Permission.TARGETS_MANAGE):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Missing permission: targets:manage")
    try:
        project, _target = practice.create(db, actor, client_ip(request))
        db.commit()
    except practice.NoPracticeTarget as e:
        raise HTTPException(status.HTTP_409_CONFLICT, practice.NOT_CONFIGURED) from e
    except practice.SampleExists as e:
        raise HTTPException(status.HTTP_409_CONFLICT, "The sample project already exists") from e
    except IntegrityError as e:
        # Two people asked at once: the unique index let one through.
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "The sample project already exists") from e
    return _out(db, project, with_problem=False)


@router.delete("", status_code=status.HTTP_204_NO_CONTENT, dependencies=[HumanOnly])
def delete_sample(actor: Manager, db: DbSession, request: Request) -> None:
    """Remove the sample project with everything under it: its target, scans
    and findings, and the organization made for it. Whoever may make it may
    remove it; nothing of a client's is in it. Refused while one of its scans
    is running or queued."""
    project = practice.find(db)
    if project is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "There is no sample project")
    name = project.name
    remove_project(db, project, actor, client_ip(request))
    audit.record(
        db,
        actor=actor,
        action="sample.delete",
        entity_type="project",
        entity_id=project.id,
        ip=client_ip(request),
        details={"name": name},
    )
    db.commit()
