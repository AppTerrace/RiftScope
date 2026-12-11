import ipaddress
from collections.abc import Callable
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app import api_tokens, second_factor
from app.config import get_settings
from app.db import get_db
from app.models import User
from app.rbac import Permission, has_permission
from app.security import decode_session_token

DbSession = Annotated[Session, Depends(get_db)]

# The refusal a session gets everywhere while its account must still set up
# a second factor; the web app shows the enrolment when it sees this code.
SECOND_FACTOR_REQUIRED = "second_factor_required"
# The same for an account whose password was made for it and not yet changed
# by its owner; the web app shows the change of password.
PASSWORD_CHANGE_REQUIRED = "password_change_required"  # noqa: S105  (a code, not a password)


def get_signed_in_user(request: Request, db: DbSession) -> User:
    """Whoever this request is authenticated as, by an API token or a session.

    Only the routes that set up a second factor take this directly (and
    ``/auth/me``); everything else takes :func:`get_current_user`, which also
    holds an account to the installation's second-factor rule."""
    # API tokens (app/api_tokens.py): `Authorization: Bearer rs_…` authenticates
    # as the token's user. A request that presents one is judged by it alone.
    bearer = api_tokens.bearer_token(request)
    if bearer is not None:
        return api_tokens.authenticate(request, db, bearer)

    token = request.cookies.get(get_settings().session_cookie)
    decoded = decode_session_token(token) if token else None
    if decoded is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated")
    user_id, version = decoded
    user = db.get(User, user_id)
    if user is None or not user.is_active or user.session_version != version:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session is no longer valid")
    return user


SignedInUser = Annotated[User, Depends(get_signed_in_user)]


def get_enrolled_user(request: Request, user: SignedInUser) -> User:
    """The signed-in user, held to ``RS_REQUIRE_SECOND_FACTOR``: an account
    with a password and no second factor can do nothing until it sets one up.
    An API token is not a sign-in and is not held to it (a new one cannot be
    made meanwhile: making one needs a session, which this refuses).

    Only the route that changes one's own password takes this directly;
    everything else takes :func:`get_current_user`."""
    if api_tokens.request_token(request) is None and second_factor.must_enrol(user):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            {
                "code": SECOND_FACTOR_REQUIRED,
                "message": "Set up a second factor first: this installation requires one",
            },
        )
    return user


EnrolledUser = Annotated[User, Depends(get_enrolled_user)]


def get_current_user(request: Request, user: EnrolledUser) -> User:
    """The signed-in user, held to both rules: the second factor (above), and
    a password that was made for the account by someone else, which its
    owner changes before anything else (``users.must_change_password``). An
    API token made before keeps working, as it does while a second factor is
    being set up; a new one needs a session, which this refuses."""
    if api_tokens.request_token(request) is None and user.must_change_password:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            {
                "code": PASSWORD_CHANGE_REQUIRED,
                "message": "Change your password first: the one you signed in with was set for you",
            },
        )
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


def require(permission: Permission) -> Callable[[User], User]:
    def checker(user: CurrentUser) -> User:
        if not has_permission(user.role, permission):
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Missing permission: {permission}")
        return user

    # What the route asks for, readable from the route: the tool layer's
    # tests hold each agent tool to the permission of the route it stands for.
    checker.__rs_permissions__ = (permission,)  # type: ignore[attr-defined]
    return checker


def require_any(*permissions: Permission) -> Callable[[User], User]:
    """Holding any one of ``permissions`` is enough; the route decides the rest."""

    def checker(user: CurrentUser) -> User:
        if not any(has_permission(user.role, p) for p in permissions):
            names = " or ".join(str(p) for p in permissions)
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Missing permission: {names}")
        return user

    checker.__rs_any_permissions__ = permissions  # type: ignore[attr-defined]
    return checker


def require_human(request: Request, _: SignedInUser) -> None:
    """A human approves: refuse a request authenticated by an API token.

    Applied to every approval and grant route — approving or rejecting a scan
    plan, an ownership letter or an AI proposal, accepting a risk, granting
    destructive testing, resuming after the kill switch, managing users, and
    creating API tokens — so a pipeline can plan and read but never approve.
    Deleting a project, which cannot be undone, is kept to a person too."""
    if api_tokens.request_token(request) is not None:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "This action needs a signed-in person: API tokens cannot approve or grant",
        )


# Use as `dependencies=[HumanOnly]` on a route.
HumanOnly = Depends(require_human)


def client_ip(request: Request) -> str:
    """Client IP for audit records.

    The reverse proxy in front of the API (web/nginx.conf, deploy/nginx.conf)
    sets ``X-Real-IP`` to the address it accepted the connection from and
    overwrites whatever the client sent. ``X-Forwarded-For`` is NOT used: the
    proxy only appends to it, so its first hop is whatever the client typed and
    would let anyone write a false address into the audit log. Without a proxy
    (or with a value that is not an address) the socket peer is used.
    """
    real = (request.headers.get("x-real-ip") or "").strip()
    if real:
        try:
            return str(ipaddress.ip_address(real))
        except ValueError:
            pass
    return (request.client.host if request.client else "")[:64]
