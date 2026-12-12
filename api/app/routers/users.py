import secrets
import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import (
    audit,
    entitlements,
    password_policy,
    second_factor,
    sessions,
    temporary_passwords,
)
from app.deps import DbSession, HumanOnly, StepUp, client_ip, require
from app.models import Organization, User, UserSession
from app.rbac import ROLE_PERMISSIONS, Permission, Role
from app.schemas import (
    PasswordResetOut,
    RoleOut,
    SessionOut,
    SessionsEndedOut,
    UserCreateIn,
    UserRowOut,
    UserUpdateIn,
)
from app.security import hash_password
from app.serializers import user_row_out

router = APIRouter(tags=["users"])

UserReader = Annotated[User, Depends(require(Permission.USERS_READ))]
UserManager = Annotated[User, Depends(require(Permission.USERS_MANAGE))]

_ORG_REQUIRED = "Choose the organization this client viewer belongs to"
_ORG_NOT_ALLOWED = "Only a client viewer or a developer is assigned to an organization"
# Roles that may be pinned to one organization: a client viewer must be; a
# developer may be (one who works for a client sees that client alone).
_PINNABLE = {Role.CLIENT_VIEWER, Role.DEVELOPER}


@router.get("/roles", response_model=list[RoleOut])
def list_roles(_: UserReader) -> list[RoleOut]:
    return [RoleOut(role=r, permissions=sorted(p)) for r, p in ROLE_PERMISSIONS.items()]


@router.get("/users", response_model=list[UserRowOut])
def list_users(_: UserReader, db: DbSession) -> list[UserRowOut]:
    users = db.scalars(select(User).order_by(User.created_at)).all()
    return [user_row_out(u) for u in users]


def _organization_for(
    db: DbSession, role: Role, organization_id: uuid.UUID | None
) -> uuid.UUID | None:
    """The organization a user of ``role`` is pinned to.

    A client viewer sees exactly one organization, so it must name one that
    exists. A developer may be pinned to one (a developer who works for a
    client), or left unpinned (sees every organization). Admins, leads and
    testers run assessments for every client and are never pinned.
    """
    if role not in _PINNABLE:
        if organization_id is not None:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, _ORG_NOT_ALLOWED)
        return None
    if organization_id is None:
        if role == Role.DEVELOPER:
            return None
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, _ORG_REQUIRED)
    if db.get(Organization, organization_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Organization not found")
    return organization_id


@router.post(
    "/users",
    response_model=UserRowOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[HumanOnly],
)
def create_user(
    body: UserCreateIn, actor: UserManager, db: DbSession, request: Request
) -> UserRowOut:
    entitlements.assert_user_change(db, role=body.role, active=True)
    if body.password and (
        weak := password_policy.problem(body.password, email=body.email, name=body.name)
    ):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, weak)
    user = User(
        email=body.email,
        name=body.name,
        role=body.role,
        organization_id=_organization_for(db, body.role, body.organization_id),
        password_hash=hash_password(body.password) if body.password else None,
        # A password an administrator typed for someone else is known to two
        # people until its owner changes it.
        must_change_password=bool(body.password),
    )
    db.add(user)
    try:
        db.flush()
    except IntegrityError as e:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "A user with that email exists") from e
    audit.record(
        db,
        actor=actor,
        action="user.create",
        entity_type="user",
        entity_id=user.id,
        ip=client_ip(request),
        # The account is named by its id (entity_id), never by its address.
        details={
            "role": user.role.value,
            "organization_id": str(user.organization_id) if user.organization_id else None,
            # Whether a password was set, never the password itself.
            "has_password": user.password_hash is not None,
        },
    )
    db.commit()
    return user_row_out(user)


def _not_erased(user: User) -> None:
    """An account whose personal data was erased is a placeholder for the
    records that refer to it (app/privacy.py): it is not changed, given a
    password or enabled again."""
    if user.erased_at is not None:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "This account was erased and cannot be changed"
        )


def active_admin_count(db: Session) -> int:
    """Active administrators. Nothing may take the role from the last one: not
    an administrator's change here, nor a sign-in's group mapping
    (app/federation.py)."""
    return (
        db.scalar(
            select(func.count()).select_from(User).where(User.role == Role.ADMIN, User.is_active)
        )
        or 0
    )


@router.patch("/users/{user_id}", response_model=UserRowOut, dependencies=[HumanOnly])
def update_user(
    user_id: uuid.UUID, body: UserUpdateIn, actor: UserManager, db: DbSession, request: Request
) -> UserRowOut:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    _not_erased(user)

    loses_admin = (
        user.role == Role.ADMIN
        and user.is_active
        and ((body.role is not None and body.role != Role.ADMIN) or body.is_active is False)
    )
    if loses_admin and active_admin_count(db) <= 1:
        raise HTTPException(status.HTTP_409_CONFLICT, "Cannot remove the last active admin")
    if user.id == actor.id and (body.is_active is False or body.role not in (None, Role.ADMIN)):
        raise HTTPException(status.HTTP_409_CONFLICT, "You cannot demote or disable yourself")

    new_role = body.role if body.role is not None else user.role
    entitlements.assert_user_change(
        db,
        role=new_role,
        active=body.is_active if body.is_active is not None else user.is_active,
        was_role=user.role,
        was_active=user.is_active,
    )
    org_given = "organization_id" in body.model_fields_set
    if org_given:
        new_org = _organization_for(db, new_role, body.organization_id)
    elif new_role != user.role:
        # Becoming a client viewer needs an organization in the same request;
        # moving between client viewer and developer keeps the pin; any other
        # role drops it, since admins, leads and testers see every organization.
        keep = user.organization_id if new_role in _PINNABLE else None
        new_org = _organization_for(db, new_role, keep)
    else:
        # Nothing about the pin was asked for; an account that predates the
        # organization requirement can still be renamed or disabled.
        new_org = user.organization_id

    ip = client_ip(request)

    def log(action: str, details: dict[str, object]) -> None:
        audit.record(
            db,
            actor=actor,
            action=action,
            entity_type="user",
            entity_id=user.id,
            ip=ip,
            details=details,
        )

    revoke = False
    if body.name is not None:
        user.name = body.name
    if new_role != user.role:
        log("user.role_change", {"from": user.role.value, "to": new_role.value})
        user.role = new_role
        revoke = True
    if new_org != user.organization_id:
        log(
            "user.organization_change",
            {
                "from": str(user.organization_id) if user.organization_id else None,
                "to": str(new_org) if new_org else None,
            },
        )
        user.organization_id = new_org
        revoke = True
    if body.is_active is not None and body.is_active != user.is_active:
        log("user.activate" if body.is_active else "user.deactivate", {})
        user.is_active = body.is_active
        revoke = True
    if revoke:
        # What the user may see or do changed: end their outstanding sessions.
        user.session_version += 1
    db.commit()
    return user_row_out(user)


# Letters and digits that cannot be read as one another (no 0/o, 1/l/i).
_READABLE = "abcdefghjkmnpqrstuvwxyz23456789"


def _new_password() -> str:
    """Four groups of five, e.g. ``k7qmz-2xrtw-pa9fh-3ncve``: about 99 bits,
    and easy to read out or type from a screen."""
    groups = ("".join(secrets.choice(_READABLE) for _ in range(5)) for _ in range(4))
    return "-".join(groups)


@router.post(
    "/users/{user_id}/reset-password",
    response_model=PasswordResetOut,
    dependencies=[HumanOnly],
)
def reset_password(
    user_id: uuid.UUID, actor: UserManager, db: DbSession, request: Request
) -> PasswordResetOut:
    """Give an account a new password, for someone who forgot theirs.

    The password is returned this once, to the admin who asked, and stored
    only as a hash; the admin passes it on. The account's sessions end, and a
    lock from failed sign-ins is lifted. An admin's own password is changed
    from their account menu, which asks for the current one.
    """
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    _not_erased(user)
    if user.id == actor.id:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Change your own password from your account menu"
        )
    password = _new_password()
    was_locked = user.locked_until is not None and user.locked_until > datetime.now(UTC)
    user.password_hash = hash_password(password)
    user.must_change_password = True
    user.failed_logins = 0
    user.locked_until = None
    user.session_version += 1
    audit.record(
        db,
        actor=actor,
        action="user.password_reset",
        entity_type="user",
        entity_id=user.id,
        ip=client_ip(request),
        # That it happened, never the password.
        details={"unlocked": was_locked},
    )
    db.commit()
    return PasswordResetOut(password=password, valid_hours=temporary_passwords.valid_hours())


def _session_out(record: UserSession) -> SessionOut:
    return SessionOut(
        id=record.id,
        method=record.method,
        ip=record.ip,
        user_agent=record.user_agent,
        created_at=record.created_at,
        last_seen_at=record.last_seen_at,
        expires_at=record.expires_at,
    )


@router.post(
    "/users/sessions/end-all",
    response_model=SessionsEndedOut,
    dependencies=[HumanOnly, StepUp],
)
def end_everyones_sessions(actor: UserManager, db: DbSession, request: Request) -> SessionsEndedOut:
    """End every open session of every account but the one asking: for when
    a session, a browser or the network may be in the wrong hands and there
    is no time to find out whose. Everyone signs in again."""
    current = getattr(request.state, "session_id", None)
    ended = sessions.end_all(db, sessions.ENDED_BY_ADMIN, keep=current)
    audit.record(
        db,
        actor=actor,
        action="user.sessions_end_all",
        entity_type="user",
        ip=client_ip(request),
        details={"ended": ended},
    )
    db.commit()
    return SessionsEndedOut(ended=ended)


@router.get("/users/{user_id}/sessions", response_model=list[SessionOut], dependencies=[HumanOnly])
def user_sessions(user_id: uuid.UUID, _: UserManager, db: DbSession) -> list[SessionOut]:
    """The open sessions of an account, for an administrator."""
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    return [_session_out(record) for record in sessions.active(db, user)]


@router.post(
    "/users/{user_id}/sessions/end",
    response_model=SessionsEndedOut,
    dependencies=[HumanOnly],
)
def end_user_sessions(
    user_id: uuid.UUID, actor: UserManager, db: DbSession, request: Request
) -> SessionsEndedOut:
    """End every open session of an account: the person signs in again. An
    administrator's own are ended from their own list of sessions, which
    keeps the one they are in."""
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    if user.id == actor.id:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "End your own sessions from your account menu"
        )
    ended = sessions.end_all(db, sessions.ENDED_BY_ADMIN, user=user)
    # A sign-in that is between its two steps ends with them.
    user.session_version += 1
    audit.record(
        db,
        actor=actor,
        action="user.sessions_end",
        entity_type="user",
        entity_id=user.id,
        ip=client_ip(request),
        details={"ended": ended},
    )
    db.commit()
    return SessionsEndedOut(ended=ended)


@router.post(
    "/users/{user_id}/second-factor/reset",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[HumanOnly],
)
def reset_second_factor(
    user_id: uuid.UUID, actor: UserManager, db: DbSession, request: Request
) -> None:
    """Take away an account's second factor, for someone who lost their phone
    and their recovery codes.

    The person signs in with their password alone afterwards, and sets up a
    new factor from their account (at once, where the installation requires
    one). Their sessions end, and a lock from failed sign-ins is lifted. A
    new password (above) leaves the factor in place: losing both is two
    steps, both an administrator's, both in the audit log. An administrator's
    own factor is turned off from their account, with their password and a
    code."""
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    _not_erased(user)
    if user.id == actor.id:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "Turn your own second factor off from your account"
        )
    if not second_factor.enrolled(user) and user.totp_pending_enc is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "This account has no second factor")
    was_locked = user.locked_until is not None and user.locked_until > datetime.now(UTC)
    had_factor = second_factor.enrolled(user)
    second_factor.turn_off(db, user)
    user.failed_logins = 0
    user.locked_until = None
    user.session_version += 1
    audit.record(
        db,
        actor=actor,
        action="user.second_factor_reset",
        entity_type="user",
        entity_id=user.id,
        ip=client_ip(request),
        # That it happened, never the secret or a code.
        details={"had_factor": had_factor, "unlocked": was_locked},
    )
    db.commit()


_HAS_HISTORY = (
    "This account is recorded on work in RiftScope (projects, targets, scans, findings, "
    "reports or settings), so it cannot be deleted. Disable it instead."
)


@router.delete("/users/{user_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=[HumanOnly])
def delete_user(user_id: uuid.UUID, actor: UserManager, db: DbSession, request: Request) -> None:
    """Delete an account no work record points at — typically one invited by
    mistake, or one that never did more than sign in.

    Projects, targets, scans, findings, reports and settings name who created
    or approved them, and that must stay true, so an account that appears on
    any of them is disabled instead (or erased: app/privacy.py). The database
    decides: its foreign keys refuse the delete while such a row exists. The
    audit log keeps no key to users, so its entries stay as they are. Personal
    API tokens go with the account; a finding assigned to it becomes unassigned.
    """
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    if user.id == actor.id:
        raise HTTPException(status.HTTP_409_CONFLICT, "You cannot delete yourself")
    if user.role == Role.ADMIN and user.is_active and active_admin_count(db) <= 1:
        raise HTTPException(status.HTTP_409_CONFLICT, "Cannot remove the last active admin")

    email, role = user.email, user.role
    try:
        with db.begin_nested():
            db.delete(user)
            db.flush()
    except IntegrityError as e:
        raise HTTPException(status.HTTP_409_CONFLICT, _HAS_HISTORY) from e

    audit.record(
        db,
        actor=actor,
        action="user.delete",
        entity_type="user",
        entity_id=user_id,
        ip=client_ip(request),
        # The row is gone, and with it what the id stood for: the entry keeps
        # a pseudonym of the address, not the address (app/audit.py).
        details={"account": audit.pseudonym(email), "role": role.value},
    )
    db.commit()
