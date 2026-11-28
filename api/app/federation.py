"""A person signing in through an identity provider — OpenID Connect
(app/routers/oidc.py) or SAML (app/routers/saml.py): which account they are,
and with which role.

An identity is found by the provider's issuer and its subject. A first
sign-in links to an existing account by its address when the provider vouches
for the address (an OpenID Connect ``email_verified``; a SAML assertion is
signed by the one provider the installation trusts). An unknown person gets
an account only where the provider's auto-provisioning is switched on and the
license allows it.

Roles. Without the group mapping (app/sign_in_settings.py) nothing here ever
changes an existing account's role, and a new account gets the provider's
default role. With it, the role (and a client viewer's or pinned developer's
organization) follows the person's groups at each sign-in, and a person in
none of the mapped groups is refused. The last active administrator is never
lowered by it: they keep the role, and the audit log says why.

An account found here may also have a password, and a second factor: the
caller asks for its code before it starts a session (app/second_factor.py).
And an identity is linked to an account that has a second factor only once
that factor's code is right as well: until then nothing is linked and no role
changes (:class:`SecondStepFirst`). A provider's word alone never makes an
identity the owner of such an account — not now, and not later, after its
factor was reset.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit, entitlements, second_factor, sign_in_settings
from app.config import get_settings
from app.models import User
from app.offline.service import LicenseBlock
from app.rbac import Role
from app.routers.users import active_admin_count

PROVIDERS = frozenset({"oidc", "saml"})


class SsoRejected(Exception):
    """A sign-in through a provider refused. ``code`` goes back to the sign-in
    page; ``user_id`` names an existing account it was refused for, whose
    refusal the caller writes to the audit log after rolling back."""

    def __init__(self, code: str, user_id: uuid.UUID | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.user_id = user_id


class SecondStepFirst(Exception):
    """Not an error: the identity names, by its address, an account that has a second factor
    and is not linked to it yet: nothing was changed. The caller asks for the
    account's code, and links the identity (:func:`resolve` with
    ``second_factor_passed``) only once the code is right. ``group`` is the
    mapped group the person is in, kept for that moment."""

    def __init__(self, user: User, group: str | None) -> None:
        super().__init__(str(user.id))
        self.user = user
        self.group = group


@dataclass(frozen=True)
class FederatedIdentity:
    provider: str  # "oidc" | "saml"
    issuer: str
    subject: str
    email: str = ""
    email_verified: bool = False
    name: str = ""
    # Every claim (OpenID Connect) or attribute (SAML) the provider sent; the
    # group mapping reads its claim from here.
    claims: Mapping[str, Any] = field(default_factory=dict)


def _via(identity: FederatedIdentity) -> str:
    """How the audit log names the way in: "sso" for OpenID Connect, as it
    always has, "saml" for SAML."""
    return "saml" if identity.provider == "saml" else "sso"


def _linked(db: Session, identity: FederatedIdentity) -> User | None:
    if identity.provider == "saml":
        where = (User.saml_issuer == identity.issuer, User.saml_subject == identity.subject)
    else:
        where = (User.oidc_issuer == identity.issuer, User.oidc_subject == identity.subject)
    return db.scalar(select(User).where(*where))


def _subject_of(user: User, provider: str) -> str | None:
    return user.saml_subject if provider == "saml" else user.oidc_subject


def _link(user: User, identity: FederatedIdentity) -> None:
    if identity.provider == "saml":
        user.saml_issuer, user.saml_subject = identity.issuer, identity.subject
    else:
        user.oidc_issuer, user.oidc_subject = identity.issuer, identity.subject


def _license_code(e: LicenseBlock) -> str:
    return "sso_seat_limit" if e.code == "limit" else "sso_license"


def _keeps_admin(db: Session, user: User, entry: sign_in_settings.GroupRole | None) -> bool:
    """The account is the last active administrator and the mapping would
    take the role from it: it keeps the role."""
    return (
        user.role == Role.ADMIN
        and user.is_active
        and (entry is None or entry.role != Role.ADMIN)
        and active_admin_count(db) <= 1
    )


def resolve(
    db: Session,
    identity: FederatedIdentity,
    ip: str = "",
    *,
    second_factor_passed: bool = False,
) -> User:
    """The account ``identity`` signs in as, or :class:`SsoRejected`, or
    :class:`SecondStepFirst` (nothing changed) for an account with a second
    factor that this identity is not linked to yet, unless that account's
    code has just passed (``second_factor_passed``)."""
    if identity.provider not in PROVIDERS or not identity.subject:
        raise SsoRejected("sso_invalid_token")
    mapping = sign_in_settings.load(db)
    entry = (
        mapping.entry_for(sign_in_settings.groups_from(identity.claims.get(mapping.claim)))
        if mapping.enabled
        else None
    )

    user = _linked(db, identity)
    email = identity.email.strip()
    if user is None and email:
        # Link to an existing account only when the provider vouches for the address.
        if not identity.email_verified:
            raise SsoRejected("sso_email_unverified")
        user = db.scalar(select(User).where(func.lower(User.email) == email.lower()))
        if user is not None:
            if _subject_of(user, identity.provider) is not None:
                raise SsoRejected("sso_account_conflict")
            if second_factor.enrolled(user) and not second_factor_passed:
                # The account's own factor decides whether this identity becomes
                # its own. What can be refused now is refused now; nothing is
                # changed before the code.
                if not user.is_active:
                    raise SsoRejected("account_disabled")
                if mapping.enabled and entry is None and not _keeps_admin(db, user, None):
                    raise SsoRejected("sso_no_group", user_id=user.id)
                raise SecondStepFirst(user, entry.group if entry else None)
            _link(user, identity)
            # From now on this identity signs in as that account: say so.
            audit.record(
                db,
                actor=user,
                action="user.sso_link",
                entity_type="user",
                entity_id=user.id,
                ip=ip,
                details={"email": user.email, "issuer": identity.issuer, "via": _via(identity)},
            )

    if user is None:
        return _provision(db, identity, mapping, entry, ip)
    if not user.is_active:
        raise SsoRejected("account_disabled")
    if mapping.enabled:
        _follow_groups(db, user, entry, identity, ip)
    return user


def _provision(
    db: Session,
    identity: FederatedIdentity,
    mapping: sign_in_settings.GroupMapping,
    entry: sign_in_settings.GroupRole | None,
    ip: str,
) -> User:
    settings = get_settings()
    saml = identity.provider == "saml"
    auto = settings.saml_auto_provision if saml else settings.oidc_auto_provision
    email = identity.email.strip()
    if not auto or not email:
        raise SsoRejected("sso_not_provisioned")
    organization_id: uuid.UUID | None = None
    if mapping.enabled:
        if entry is None:
            raise SsoRejected("sso_no_group")
        role, organization_id = entry.role, entry.organization_id
    else:
        role = Role(settings.saml_default_role if saml else settings.oidc_default_role)
        if role == Role.CLIENT_VIEWER:
            # A client viewer is pinned to one organization, and without the
            # mapping nothing the provider sends says which. An administrator
            # creates the account (with its organization) first; a sign-in
            # then links to it by address.
            raise SsoRejected("sso_not_provisioned")
    # Creating users at their first sign-in is a licensed feature, and the new
    # user takes a tester seat when the role is a testing one. Signing in to
    # an account that exists is never gated.
    if not entitlements.current(db).has(entitlements.Feature.SSO_PROVISIONING):
        raise SsoRejected("sso_not_provisioned")
    try:
        entitlements.assert_user_change(db, role=role, active=True)
    except LicenseBlock as e:
        raise SsoRejected(_license_code(e)) from e
    user = User(
        email=email.lower(),
        name=identity.name or "",
        role=role,
        organization_id=organization_id,
        is_active=True,
    )
    _link(user, identity)
    db.add(user)
    # Assign the id and column defaults now: the session token is built from
    # user.id and user.session_version, which are unset until the INSERT.
    db.flush()
    details: dict[str, Any] = {
        "email": user.email,
        "role": user.role.value,
        "via": f"{_via(identity)}_auto_provision",
    }
    if entry is not None:
        details["group"] = entry.group
        if organization_id is not None:
            details["organization_id"] = str(organization_id)
    audit.record(
        db, action="user.create", entity_type="user", entity_id=user.id, ip=ip, details=details
    )
    return user


def _follow_groups(
    db: Session,
    user: User,
    entry: sign_in_settings.GroupRole | None,
    identity: FederatedIdentity,
    ip: str,
) -> None:
    """Give an existing account the role its groups give it now."""
    last_admin = _keeps_admin(db, user, entry)

    def log(action: str, details: dict[str, Any]) -> None:
        # Nobody acted: the mapping did, at this sign-in.
        audit.record(
            db,
            action=action,
            entity_type="user",
            entity_id=user.id,
            ip=ip,
            details={"email": user.email, "via": "group_mapping", "provider": identity.provider}
            | details,
        )

    if last_admin:
        log(
            "user.role_kept",
            {
                "reason": "last_admin",
                "group": entry.group if entry else None,
                "mapped_role": entry.role.value if entry else None,
            },
        )
        return
    if entry is None:
        raise SsoRejected("sso_no_group", user_id=user.id)
    role = entry.role
    organization_id = entry.organization_id if role in sign_in_settings.PINNABLE else None
    if role == user.role and organization_id == user.organization_id:
        return
    try:
        entitlements.assert_user_change(
            db, role=role, active=True, was_role=user.role, was_active=user.is_active
        )
    except LicenseBlock as e:
        raise SsoRejected(_license_code(e), user_id=user.id) from e
    if role != user.role:
        log("user.role_change", {"from": user.role.value, "to": role.value, "group": entry.group})
        user.role = role
    if organization_id != user.organization_id:
        log(
            "user.organization_change",
            {
                "from": str(user.organization_id) if user.organization_id else None,
                "to": str(organization_id) if organization_id else None,
                "group": entry.group,
            },
        )
        user.organization_id = organization_id
    # What the person may see or do changed: end their other sessions, as an
    # administrator's change does.
    user.session_version += 1


_NOTE_FIELDS = ("provider", "issuer", "subject", "email", "name", "group")


def link_note(identity: FederatedIdentity, group: str | None) -> dict[str, str]:
    """What the note between the two steps keeps of an identity that is to be
    linked once the code passes: who it is, and the mapped group it is in."""
    note = {
        "provider": identity.provider,
        "issuer": identity.issuer,
        "subject": identity.subject,
        "email": identity.email,
        "name": identity.name,
    }
    if group:
        note["group"] = group
    return note


def valid_note(value: Any) -> dict[str, str] | None:
    """A note's link as :func:`link_note` wrote it, or None."""
    if not isinstance(value, dict) or set(value) - set(_NOTE_FIELDS):
        return None
    if not all(isinstance(v, str) and len(v) <= 600 for v in value.values()):
        return None
    if value.get("provider") not in PROVIDERS or not value.get("subject"):
        return None
    return dict(value)


def identity_from_note(db: Session, note: Mapping[str, str]) -> FederatedIdentity:
    """The identity again, at the second step. Its address was vouched for at
    the first; its groups are the one mapped group it was found in."""
    group = note.get("group")
    claim = sign_in_settings.load(db).claim
    return FederatedIdentity(
        provider=note["provider"],
        issuer=note.get("issuer", ""),
        subject=note["subject"],
        email=note.get("email", ""),
        email_verified=True,
        name=note.get("name", ""),
        claims={claim: [group]} if group else {},
    )


def record_refusal(db: Session, error: SsoRejected, identity: FederatedIdentity, ip: str) -> None:
    """Write down a refused sign-in of an existing account (after the caller
    rolled back what the attempt had changed). The caller commits."""
    if error.user_id is None:
        return
    user = db.get(User, error.user_id)
    if user is None:
        return
    audit.record(
        db,
        action="auth.login_refused",
        entity_type="user",
        entity_id=user.id,
        ip=ip,
        details={"email": user.email, "method": _via(identity), "reason": error.code},
    )
