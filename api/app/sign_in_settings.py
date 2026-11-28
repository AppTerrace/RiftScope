"""Roles by the groups an identity provider names (OpenID Connect and SAML).

An administrator sets, on the Admin › Sign-in screen: whether it is on, the
claim (or SAML attribute) that lists a person's groups (``groups`` unless
told otherwise), and an ordered list of group → role. A client viewer's
entry names the organization it may see, as an account an administrator
creates must; a developer's entry may name one (a developer pinned to a
client) or not; other roles are never pinned.

At each sign-in through the provider the first entry whose group the person
is in decides their role (app/federation.py): taken out of the group, a
person is lowered at their next sign-in. With the mapping on, a person in
none of the groups is refused — there is no default role. The last active
administrator is never lowered by it.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.orm import Session

from app.models import Organization, SignInSettingsRow, User
from app.rbac import Role

DEFAULT_CLAIM = "groups"
MAX_ENTRIES = 200
MAX_GROUP_LENGTH = 256
# Roles an entry may pin to an organization (as app/routers/users.py does).
PINNABLE = frozenset({Role.CLIENT_VIEWER, Role.DEVELOPER})


@dataclass(frozen=True)
class GroupRole:
    group: str
    role: Role
    organization_id: uuid.UUID | None = None


@dataclass(frozen=True)
class GroupMapping:
    enabled: bool = False
    claim: str = DEFAULT_CLAIM
    entries: tuple[GroupRole, ...] = field(default_factory=tuple)

    def entry_for(self, groups: list[str]) -> GroupRole | None:
        """The first entry, in the administrator's order, whose group the
        person is in."""
        have = set(groups)
        return next((e for e in self.entries if e.group in have), None)


class MappingInvalid(ValueError):
    """What is wrong with a mapping an administrator sent (said to them)."""


def _row(db: Session) -> SignInSettingsRow | None:
    return db.get(SignInSettingsRow, 1)


def _entries(raw: Any) -> tuple[GroupRole, ...]:
    out: list[GroupRole] = []
    for item in raw if isinstance(raw, list) else []:
        try:
            org = item.get("organization_id")
            out.append(
                GroupRole(
                    group=str(item["group"]),
                    role=Role(item["role"]),
                    organization_id=uuid.UUID(org) if org else None,
                )
            )
        except (KeyError, ValueError, TypeError, AttributeError):
            continue  # a stored entry this code cannot read gives nothing
    return tuple(out)


def load(db: Session) -> GroupMapping:
    row = _row(db)
    if row is None:
        return GroupMapping()
    return GroupMapping(
        enabled=row.group_mapping_enabled,
        claim=row.group_claim or DEFAULT_CLAIM,
        entries=_entries(row.group_roles),
    )


def validate(db: Session, mapping: GroupMapping) -> GroupMapping:
    """The mapping as it will be stored, or :class:`MappingInvalid`."""
    claim = mapping.claim.strip()
    if not claim:
        raise MappingInvalid("Name the claim that lists a person's groups")
    if len(mapping.entries) > MAX_ENTRIES:
        raise MappingInvalid(f"At most {MAX_ENTRIES} groups")
    seen: set[str] = set()
    entries: list[GroupRole] = []
    for entry in mapping.entries:
        group = entry.group.strip()
        if not group:
            raise MappingInvalid("Every row needs a group")
        if len(group) > MAX_GROUP_LENGTH:
            raise MappingInvalid(f"A group name is at most {MAX_GROUP_LENGTH} characters")
        if group in seen:
            raise MappingInvalid(f"The group {group!r} is listed twice")
        seen.add(group)
        if entry.role not in PINNABLE and entry.organization_id is not None:
            raise MappingInvalid(
                "Only a client viewer or a developer is assigned to an organization"
            )
        if entry.role == Role.CLIENT_VIEWER and entry.organization_id is None:
            raise MappingInvalid(f"Choose the organization the group {group!r} may see")
        if (
            entry.organization_id is not None
            and db.get(Organization, entry.organization_id) is None
        ):
            raise MappingInvalid("Organization not found")
        entries.append(GroupRole(group, entry.role, entry.organization_id))
    if mapping.enabled and not entries:
        raise MappingInvalid(
            "Add at least one group before switching this on: nobody could sign in"
        )
    return GroupMapping(enabled=mapping.enabled, claim=claim, entries=tuple(entries))


def as_stored(mapping: GroupMapping) -> dict[str, Any]:
    return {
        "enabled": mapping.enabled,
        "claim": mapping.claim,
        "entries": [
            {
                "group": e.group,
                "role": e.role.value,
                "organization_id": str(e.organization_id) if e.organization_id else None,
            }
            for e in mapping.entries
        ],
    }


def save(db: Session, mapping: GroupMapping, actor: User) -> None:
    """Store a mapping :func:`validate` returned. The caller audits and commits."""
    row = _row(db)
    if row is None:
        row = SignInSettingsRow(id=1)
        db.add(row)
    stored = as_stored(mapping)
    row.group_mapping_enabled = mapping.enabled
    row.group_claim = mapping.claim
    row.group_roles = stored["entries"]
    row.updated_by = actor.id


def groups_from(value: Any) -> list[str]:
    """A claim's or an attribute's groups as a list of names: a list of
    strings, or one string. Anything else names no group."""
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return []
    return [v.strip() for v in value[:1000] if isinstance(v, str) and v.strip()]
