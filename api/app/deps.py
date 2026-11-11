from collections.abc import Callable
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app import api_tokens
from app.config import get_settings
from app.db import get_db
from app.models import User
from app.rbac import Permission, has_permission
from app.security import decode_session_token

DbSession = Annotated[Session, Depends(get_db)]


def get_current_user(request: Request, db: DbSession) -> User:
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


CurrentUser = Annotated[User, Depends(get_current_user)]


def require(permission: Permission) -> Callable[[User], User]:
    def checker(user: CurrentUser) -> User:
        if not has_permission(user.role, permission):
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Missing permission: {permission}")
        return user

    return checker


def require_human(request: Request, _: CurrentUser) -> None:
    """ "A human approves": refuse a request authenticated by an API token.

    Applied to every approval and grant route — approving or rejecting a scan
    plan, an ownership letter or an AI proposal, accepting a risk, granting
    destructive testing, resuming after the kill switch, managing users, and
    creating API tokens — so a pipeline can plan and read but never approve."""
    if api_tokens.request_token(request) is not None:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "This action needs a signed-in person: API tokens cannot approve or grant",
        )


# Use as `dependencies=[HumanOnly]` on a route.
HumanOnly = Depends(require_human)


def client_ip(request: Request) -> str:
    """Best-effort client IP for audit records (first X-Forwarded-For hop)."""
    fwd = request.headers.get("x-forwarded-for")
    if fwd:
        return fwd.split(",")[0].strip()[:64]
    return (request.client.host if request.client else "")[:64]
