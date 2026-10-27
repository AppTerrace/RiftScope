import uuid
from datetime import datetime
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from app.rbac import Permission, Role
from app.security import MIN_PASSWORD_LENGTH


def _normalise_email(v: str) -> str:
    # Deliberately permissive: internal domains (.local, .corp) are common for
    # assessment teams, and the IdP or an admin is the authority on addresses.
    v = v.strip().lower()
    local, sep, domain = v.partition("@")
    if not sep or not local or not domain or " " in v:
        raise ValueError("Enter a valid email address")
    return v


Email = Annotated[str, Field(max_length=320), AfterValidator(_normalise_email)]


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: Email
    name: str
    role: Role
    is_active: bool
    has_password: bool
    sso_linked: bool
    last_login_at: datetime | None
    created_at: datetime


class MeOut(UserOut):
    permissions: list[Permission]


class LoginIn(BaseModel):
    email: Email
    password: str = Field(min_length=1, max_length=1024)


class PasswordChangeIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=1024)


class UserCreateIn(BaseModel):
    email: Email
    name: str = Field(default="", max_length=200)
    role: Role
    # Omit for SSO-only accounts.
    password: str | None = Field(default=None, min_length=MIN_PASSWORD_LENGTH, max_length=1024)


class UserUpdateIn(BaseModel):
    name: str | None = Field(default=None, max_length=200)
    role: Role | None = None
    is_active: bool | None = None


class AuthConfigOut(BaseModel):
    password_login_enabled: bool
    oidc_enabled: bool
    oidc_provider_name: str


class RoleOut(BaseModel):
    role: Role
    permissions: list[Permission]
