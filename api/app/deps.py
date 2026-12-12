import ipaddress
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app import api_tokens, second_factor, sessions
from app.config import get_settings
from app.db import get_db
from app.models import User
from app.rbac import Permission, has_permission
from app.security import decode_session_token, session_issued_at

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

    token = sessions.session_token(request)
    decoded = decode_session_token(token) if token else None
    if decoded is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated")
    ended = HTTPException(status.HTTP_401_UNAUTHORIZED, "Session is no longer valid")
    user = db.get(User, decoded.user_id)
    if user is None or not user.is_active or user.session_version != decoded.version:
        raise ended
    # The token is good while its record is: open, this account's, not past
    # its end, and used within the inactivity limit (app/sessions.py).
    record = sessions.find(db, user, decoded.session_id)
    if record is None:
        sessions.lapse(decoded.session_id)
        raise ended
    sessions.seen(record, request)
    request.state.session_id = record.id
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


# The refusal of an action that asks for a recent proof of who is acting;
# the web app asks for a code or the password and sends the action again.
STEP_UP_REQUIRED = "step_up_required"


def require_recent_sign_in(request: Request, user: CurrentUser) -> None:
    """A person confirms who they are before an action that cannot be taken
    back or that hands out access: deleting a project, granting destructive
    testing, making an API token (roadmap decision 4).

    Passed by a session issued in the last ``RS_STEP_UP_MINUTES``: a session
    is issued when its holder proves who they are, and at no other time
    (app/security.py ``session_issued_at``). An older one is refused with
    ``step_up_required`` and how this account confirms: a code where it has
    a second factor, its password where it has none, a new sign-in where it
    has neither here (an account of an identity provider).

    An API token is not a sign-in: the routes this guards refuse one already
    (``HumanOnly``), and this does not let one through either."""
    if api_tokens.request_token(request) is not None:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "This action needs a signed-in person: API tokens cannot approve or grant",
        )
    token = sessions.session_token(request)
    issued = session_issued_at(token) if token else None
    window = timedelta(minutes=get_settings().step_up_minutes)
    if issued is not None and datetime.now(UTC) - issued <= window:
        return
    if second_factor.enrolled(user):
        method = "code"
    elif second_factor.is_local(user):
        method = "password"
    else:
        method = "sign_in"
    raise HTTPException(
        status.HTTP_403_FORBIDDEN,
        {
            "code": STEP_UP_REQUIRED,
            "method": method,
            "message": "Confirm that it is you: this action asks for it when the sign-in is "
            f"more than {get_settings().step_up_minutes} minutes old",
        },
    )


# Use as `dependencies=[StepUp]` on a route.
StepUp = Depends(require_recent_sign_in)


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
