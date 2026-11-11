import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app.deps import DbSession, HumanOnly, require
from app.models import User
from app.rbac import ROLE_PERMISSIONS, Permission, Role
from app.schemas import RoleOut, UserCreateIn, UserOut, UserUpdateIn
from app.security import hash_password
from app.serializers import user_out

router = APIRouter(tags=["users"])

UserReader = Annotated[User, Depends(require(Permission.USERS_READ))]
UserManager = Annotated[User, Depends(require(Permission.USERS_MANAGE))]


@router.get("/roles", response_model=list[RoleOut])
def list_roles(_: UserReader) -> list[RoleOut]:
    return [RoleOut(role=r, permissions=sorted(p)) for r, p in ROLE_PERMISSIONS.items()]


@router.get("/users", response_model=list[UserOut])
def list_users(_: UserReader, db: DbSession) -> list[UserOut]:
    users = db.scalars(select(User).order_by(User.created_at)).all()
    return [user_out(u) for u in users]


@router.post(
    "/users", response_model=UserOut, status_code=status.HTTP_201_CREATED, dependencies=[HumanOnly]
)
def create_user(body: UserCreateIn, _: UserManager, db: DbSession) -> UserOut:
    user = User(
        email=body.email,
        name=body.name,
        role=body.role,
        password_hash=hash_password(body.password) if body.password else None,
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError as e:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "A user with that email exists") from e
    return user_out(user)


def _active_admin_count(db: DbSession) -> int:
    return (
        db.scalar(
            select(func.count()).select_from(User).where(User.role == Role.ADMIN, User.is_active)
        )
        or 0
    )


@router.patch("/users/{user_id}", response_model=UserOut, dependencies=[HumanOnly])
def update_user(
    user_id: uuid.UUID, body: UserUpdateIn, actor: UserManager, db: DbSession
) -> UserOut:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")

    loses_admin = (
        user.role == Role.ADMIN
        and user.is_active
        and ((body.role is not None and body.role != Role.ADMIN) or body.is_active is False)
    )
    if loses_admin and _active_admin_count(db) <= 1:
        raise HTTPException(status.HTTP_409_CONFLICT, "Cannot remove the last active admin")
    if user.id == actor.id and (body.is_active is False or body.role not in (None, Role.ADMIN)):
        raise HTTPException(status.HTTP_409_CONFLICT, "You cannot demote or disable yourself")

    if body.name is not None:
        user.name = body.name
    if body.role is not None and body.role != user.role:
        user.role = body.role
        user.session_version += 1
    if body.is_active is not None and body.is_active != user.is_active:
        user.is_active = body.is_active
        user.session_version += 1
    db.commit()
    return user_out(user)
