import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app import audit
from app.deps import CurrentUser, DbSession, client_ip, require
from app.entitlements import Limit, assert_limit
from app.models import Organization, User
from app.rbac import Permission
from app.schemas import OrganizationCreateIn, OrganizationOut, OrganizationUpdateIn
from app.scoping import is_restricted
from app.serializers import org_out

router = APIRouter(prefix="/organizations", tags=["organizations"])

OrgManager = Annotated[User, Depends(require(Permission.ORGS_MANAGE))]


@router.get("", response_model=list[OrganizationOut])
def list_orgs(user: CurrentUser, db: DbSession) -> list[OrganizationOut]:
    # Project readers may need the org list to make sense of projects.
    from app.rbac import has_permission

    if not (
        has_permission(user.role, Permission.ORGS_MANAGE)
        or has_permission(user.role, Permission.PROJECTS_READ)
    ):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Missing permission: projects:read")
    # The sample project's organization is no client: it is not listed.
    stmt = select(Organization).where(Organization.is_sample.is_(False)).order_by(Organization.name)
    if not is_restricted(user):
        return [org_out(o) for o in db.scalars(stmt)]
    if user.organization_id is None:
        return []  # a client viewer nobody assigned to an organization
    # Notes are the assessment team's own remarks about the client (contacts,
    # commercial context); the client's users get the name only.
    return [
        org_out(o).model_copy(update={"notes": ""})
        for o in db.scalars(stmt.where(Organization.id == user.organization_id))
    ]


@router.post("", response_model=OrganizationOut, status_code=status.HTTP_201_CREATED)
def create_org(
    body: OrganizationCreateIn, actor: OrgManager, db: DbSession, request: Request
) -> OrganizationOut:
    assert_limit(db, Limit.ORGANIZATIONS)
    org = Organization(name=body.name.strip(), notes=body.notes)
    db.add(org)
    try:
        db.flush()
    except IntegrityError as e:
        db.rollback()
        raise HTTPException(
            status.HTTP_409_CONFLICT, "An organization with that name exists"
        ) from e
    audit.record(
        db,
        actor=actor,
        action="organization.create",
        entity_type="organization",
        entity_id=org.id,
        ip=client_ip(request),
        details={"name": org.name},
    )
    db.commit()
    return org_out(org)


@router.patch("/{org_id}", response_model=OrganizationOut)
def update_org(
    org_id: uuid.UUID,
    body: OrganizationUpdateIn,
    actor: OrgManager,
    db: DbSession,
    request: Request,
) -> OrganizationOut:
    org = db.get(Organization, org_id)
    if org is None or org.is_sample:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Organization not found")
    if body.name is not None:
        org.name = body.name.strip()
    if body.notes is not None:
        org.notes = body.notes
    try:
        db.flush()
    except IntegrityError as e:
        db.rollback()
        raise HTTPException(
            status.HTTP_409_CONFLICT, "An organization with that name exists"
        ) from e
    audit.record(
        db,
        actor=actor,
        action="organization.update",
        entity_type="organization",
        entity_id=org.id,
        ip=client_ip(request),
        details={"name": org.name},
    )
    db.commit()
    return org_out(org)
