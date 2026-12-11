"""Personal API tokens: create (shown once), list, revoke.

Any signed-in user can manage their own tokens; an Admin (``users:manage``) can
list and revoke anyone's. Creating a token needs a person at a browser — a
token cannot mint another token. Create and revoke are audited with the token's
name and display prefix, never the token.
"""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select

from app import api_tokens, audit
from app.deps import CurrentUser, DbSession, HumanOnly, StepUp, client_ip, require
from app.entitlements import Feature, require_feature
from app.models import ApiToken, User
from app.rbac import Permission, has_permission

router = APIRouter(prefix="/tokens", tags=["api tokens"])

UserManager = Annotated[User, Depends(require(Permission.USERS_MANAGE))]


class ApiTokenCreateIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    expires_in_days: int = Field(
        default=api_tokens.DEFAULT_EXPIRY_DAYS, ge=1, le=api_tokens.MAX_EXPIRY_DAYS
    )
    read_only: bool = False

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        v = " ".join(v.split())
        if not v:
            raise ValueError("Name is required")
        return v


class ApiTokenOut(BaseModel):
    id: uuid.UUID
    name: str
    prefix: str
    read_only: bool
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None
    last_used_at: datetime | None
    # active | expired | revoked
    status: str
    user_id: uuid.UUID
    user_email: str
    user_name: str


class ApiTokenCreatedOut(ApiTokenOut):
    # The token itself. Returned by this one response and never again.
    token: str


def _status(token: ApiToken, now: datetime) -> str:
    if token.revoked_at is not None:
        return "revoked"
    return "expired" if token.expires_at <= now else "active"


def _out(token: ApiToken) -> ApiTokenOut:
    return ApiTokenOut(
        id=token.id,
        name=token.name,
        prefix=token.prefix,
        read_only=token.read_only,
        created_at=token.created_at,
        expires_at=token.expires_at,
        revoked_at=token.revoked_at,
        last_used_at=token.last_used_at,
        status=_status(token, datetime.now(UTC)),
        user_id=token.user_id,
        user_email=token.user.email,
        user_name=token.user.name,
    )


@router.get("", response_model=list[ApiTokenOut])
def list_my_tokens(user: CurrentUser, db: DbSession) -> list[ApiTokenOut]:
    rows = db.scalars(
        select(ApiToken).where(ApiToken.user_id == user.id).order_by(ApiToken.created_at.desc())
    )
    return [_out(t) for t in rows]


@router.get("/all", response_model=list[ApiTokenOut])
def list_all_tokens(_: UserManager, db: DbSession) -> list[ApiTokenOut]:
    """Every user's tokens, for an administrator's review."""
    rows = db.scalars(select(ApiToken).order_by(ApiToken.created_at.desc()))
    return [_out(t) for t in rows]


@router.post(
    "",
    response_model=ApiTokenCreatedOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[HumanOnly, StepUp, require_feature(Feature.API_TOKENS)],
)
def create_token(
    body: ApiTokenCreateIn, user: CurrentUser, db: DbSession, request: Request
) -> ApiTokenCreatedOut:
    """Create a token for yourself. The response is the only time it is shown.

    Where the installation requires a second factor, an account that has not
    set one up is refused here as everywhere (``CurrentUser``, app/deps.py):
    a token must not be the way to work without it."""
    now = datetime.now(UTC)
    active = db.scalar(
        select(func.count())
        .select_from(ApiToken)
        .where(
            ApiToken.user_id == user.id,
            ApiToken.revoked_at.is_(None),
            ApiToken.expires_at > now,
        )
    )
    if (active or 0) >= api_tokens.MAX_ACTIVE_PER_USER:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"You already have {api_tokens.MAX_ACTIVE_PER_USER} active tokens; revoke one first",
        )
    raw, digest, prefix = api_tokens.generate()
    token = ApiToken(
        user_id=user.id,
        name=body.name,
        token_hash=digest,
        prefix=prefix,
        read_only=body.read_only,
        expires_at=now + timedelta(days=body.expires_in_days),
    )
    token.user = user
    db.add(token)
    db.flush()
    audit.record(
        db,
        actor=user,
        action="api_token.create",
        entity_type="api_token",
        entity_id=token.id,
        ip=client_ip(request),
        details={
            "name": token.name,
            "prefix": prefix,
            "read_only": token.read_only,
            "expires_at": token.expires_at.isoformat(),
        },
    )
    db.commit()
    return ApiTokenCreatedOut(**_out(token).model_dump(), token=raw)


@router.delete("/{token_id}", response_model=ApiTokenOut)
def revoke_token(
    token_id: uuid.UUID, user: CurrentUser, db: DbSession, request: Request
) -> ApiTokenOut:
    """Revoke a token: your own, or anyone's with ``users:manage``. It stops
    working at once and stays in the list as revoked."""
    token = db.get(ApiToken, token_id)
    is_admin = has_permission(user.role, Permission.USERS_MANAGE)
    if token is None or (token.user_id != user.id and not is_admin):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "API token not found")
    if token.revoked_at is None:
        token.revoked_at = datetime.now(UTC)
        audit.record(
            db,
            actor=user,
            action="api_token.revoke",
            entity_type="api_token",
            entity_id=token.id,
            ip=client_ip(request),
            details={
                "name": token.name,
                "prefix": token.prefix,
                "owner": str(token.user_id),
                "own": token.user_id == user.id,
            },
        )
        db.commit()
    return _out(token)
