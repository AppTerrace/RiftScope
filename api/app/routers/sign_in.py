"""How people sign in to this installation, for the Admin › Sign-in screen:
the settings that come from the environment (password sign-in, OpenID
Connect, SAML, the second-factor rule), shown, and the group mapping an
administrator sets here (app/sign_in_settings.py)."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from app import audit, saml, sign_in_settings
from app.config import get_settings
from app.deps import DbSession, HumanOnly, client_ip, require
from app.models import Organization, User
from app.rbac import Permission, Role

router = APIRouter(prefix="/sign-in", tags=["sign-in"])

UserManager = Annotated[User, Depends(require(Permission.USERS_MANAGE))]


class GroupRoleIn(BaseModel):
    group: str = Field(min_length=1, max_length=sign_in_settings.MAX_GROUP_LENGTH)
    role: Role
    # A client viewer's organization (required), or a pinned developer's.
    organization_id: uuid.UUID | None = None


class GroupMappingIn(BaseModel):
    enabled: bool
    claim: str = Field(default=sign_in_settings.DEFAULT_CLAIM, min_length=1, max_length=200)
    # In order: the first group a person is in decides their role.
    entries: list[GroupRoleIn] = Field(
        default_factory=list, max_length=sign_in_settings.MAX_ENTRIES
    )


class GroupRoleOut(GroupRoleIn):
    organization_name: str | None = None


class GroupMappingOut(BaseModel):
    enabled: bool
    claim: str
    entries: list[GroupRoleOut]


class OidcSettingsOut(BaseModel):
    enabled: bool
    provider_name: str
    issuer: str | None
    callback_url: str
    auto_provision: bool
    default_role: str


class SamlCertificateOut(BaseModel):
    subject: str
    not_after: str
    sha256: str


class SamlSettingsOut(BaseModel):
    enabled: bool
    provider_name: str
    idp_entity_id: str | None
    idp_sso_url: str | None
    certificates: list[SamlCertificateOut]
    # What the provider's administrator is given.
    sp_entity_id: str
    acs_url: str
    metadata_url: str
    auto_provision: bool
    default_role: str


class SignInSettingsOut(BaseModel):
    password_login_enabled: bool
    require_second_factor: bool
    # The roles a second factor is required of (RS_SECOND_FACTOR_ROLES).
    second_factor_roles: list[str] = []
    max_failed_logins: int
    lockout_minutes: int
    # Accounts that have a password, and how many of them have a second factor.
    local_accounts: int
    local_accounts_with_second_factor: int
    oidc: OidcSettingsOut
    saml: SamlSettingsOut
    group_mapping: GroupMappingOut


def _mapping_out(db: DbSession, mapping: sign_in_settings.GroupMapping) -> GroupMappingOut:
    ids = {e.organization_id for e in mapping.entries if e.organization_id}
    names = (
        dict(
            db.execute(select(Organization.id, Organization.name).where(Organization.id.in_(ids)))
            .tuples()
            .all()
        )
        if ids
        else {}
    )
    return GroupMappingOut(
        enabled=mapping.enabled,
        claim=mapping.claim,
        entries=[
            GroupRoleOut(
                group=e.group,
                role=e.role,
                organization_id=e.organization_id,
                organization_name=names.get(e.organization_id) if e.organization_id else None,
            )
            for e in mapping.entries
        ],
    )


@router.get("/settings", response_model=SignInSettingsOut)
def sign_in_settings_view(_: UserManager, db: DbSession) -> SignInSettingsOut:
    s = get_settings()
    local = User.password_hash.is_not(None)
    local_accounts = db.scalar(select(func.count()).select_from(User).where(local)) or 0
    with_factor = (
        db.scalar(
            select(func.count()).select_from(User).where(local, User.totp_enabled_at.is_not(None))
        )
        or 0
    )
    return SignInSettingsOut(
        password_login_enabled=s.password_login_enabled,
        require_second_factor=s.require_second_factor,
        second_factor_roles=sorted(s.second_factor_role_names),
        max_failed_logins=s.max_failed_logins,
        lockout_minutes=s.lockout_minutes,
        local_accounts=local_accounts,
        local_accounts_with_second_factor=with_factor,
        oidc=OidcSettingsOut(
            enabled=s.oidc_enabled,
            provider_name=s.oidc_provider_name,
            issuer=s.oidc_issuer,
            callback_url=f"{s.public_url.rstrip('/')}/api/auth/oidc/callback",
            auto_provision=s.oidc_auto_provision,
            default_role=s.oidc_default_role,
        ),
        saml=SamlSettingsOut(
            enabled=s.saml_enabled,
            provider_name=s.saml_provider_name,
            idp_entity_id=s.saml_idp_entity_id,
            idp_sso_url=s.saml_idp_sso_url,
            certificates=[SamlCertificateOut(**c) for c in saml.certificate_summary()],
            sp_entity_id=saml.sp_entity_id(),
            acs_url=saml.acs_url(),
            metadata_url=saml.metadata_url(),
            auto_provision=s.saml_auto_provision,
            default_role=s.saml_default_role,
        ),
        group_mapping=_mapping_out(db, sign_in_settings.load(db)),
    )


@router.put("/group-mapping", response_model=GroupMappingOut, dependencies=[HumanOnly])
def set_group_mapping(
    body: GroupMappingIn, actor: UserManager, db: DbSession, request: Request
) -> GroupMappingOut:
    """Set which groups give which role at a sign-in through the identity
    provider. Applies from each person's next sign-in. A person's own changes
    by hand on the Users screen last until then."""
    before = sign_in_settings.load(db)
    try:
        mapping = sign_in_settings.validate(
            db,
            sign_in_settings.GroupMapping(
                enabled=body.enabled,
                claim=body.claim,
                entries=tuple(
                    sign_in_settings.GroupRole(e.group, e.role, e.organization_id)
                    for e in body.entries
                ),
            ),
        )
    except sign_in_settings.MappingInvalid as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
    sign_in_settings.save(db, mapping, actor)
    audit.record(
        db,
        actor=actor,
        action="sign_in.group_mapping_change",
        entity_type="sign_in_settings",
        entity_id="group_mapping",
        ip=client_ip(request),
        details={
            "before": sign_in_settings.as_stored(before),
            "after": sign_in_settings.as_stored(mapping),
        },
    )
    db.commit()
    return _mapping_out(db, mapping)
