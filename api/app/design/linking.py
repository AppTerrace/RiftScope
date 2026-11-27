"""Joining what a design document says to what RiftScope knows of the target.

Code, no model. An item that names an address is matched to the Function
Catalog by method and path, then by path, then by the name the document
gives the function. A role the document names is matched to the accounts
the target was given (app/target_identities.py) by its name — as a
*suggestion*: which account stands for "Desk staff" is a person's to
confirm, on the screen, and only a confirmed match lets a rule about that
role be tested as that account (app/design/rules.py).

A role that a rule names and no item introduces gets a role item of its own,
so that the list a person confirms is the whole list.
"""

from __future__ import annotations

import re
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.design import items as design_items
from app.enums import CatalogFunctionStatus
from app.models import CatalogFunction, DesignItem, Target, TargetIdentity

# The account a visitor without a session is, and the target's own.
NOBODY = "nobody"
PRIMARY = "primary"
# What a person says of a role no account was given for: every account of
# the run is then known not to be of that role, which is worth knowing — a
# function kept for that role must refuse them all.
NO_ACCOUNT = "none"

_WORD = re.compile(r"[a-z0-9]+")
_ROLE_NOISE = frozenset(
    {"the", "a", "an", "user", "users", "account", "accounts", "member", "members", "role", "of"}
)
_NAME_NOISE = frozenset(
    {"the", "a", "an", "of", "to", "for", "and", "or", "in", "on", "by", "page", "screen", "api"}
)
_VISITOR = frozenset(
    {
        "anonymous",
        "guest",
        "visitor",
        "public",
        "unauthenticated",
        "anyone",
        "everyone",
        "nobody",
        "unregistered",
    }
)
_TEMPLATE = re.compile(r"\{[^}/]*\}|:[A-Za-z_][A-Za-z0-9_]*|<[^>/]*>")


def _singular(word: str) -> str:
    if len(word) > 4 and word.endswith("ies"):
        return word[:-3] + "y"
    if len(word) > 3 and word.endswith("s") and not word.endswith("ss"):
        return word[:-1]
    return word


def role_key(name: str) -> str:
    """A role's name as two spellings of it are compared: "Customers", "the
    customer" and "customer accounts" are one role."""
    words = [_singular(w) for w in _WORD.findall(name.casefold())]
    kept = [w for w in words if w not in _ROLE_NOISE]
    return " ".join(kept or words)


def path_key(path: str) -> str:
    """A path as two spellings of it are compared: ``/parcels/{id}``,
    ``/parcels/:id`` and ``/parcels/<parcel>`` are one path."""
    path = _TEMPLATE.sub("{}", path.split("?")[0].split("#")[0]).rstrip("/")
    return (path or "/").casefold()


def same_path(a: str, b: str) -> bool:
    """Whether two path keys are one path: equal part by part, a placeholder
    in either standing for whatever the other holds there
    (``/track/{}`` and ``/track/ab12``)."""
    if a == b:
        return True
    left, right = a.split("/"), b.split("/")
    return len(left) == len(right) and all(
        x == y or "{}" in (x, y) for x, y in zip(left, right, strict=True)
    )


def among(key: str, keys: set[str] | dict[str, Any]) -> bool:
    """Whether a path key is one of ``keys``, as :func:`same_path` compares."""
    return (
        key in keys
        or ("{}" in key or any("{}" in k for k in keys))
        and any(same_path(key, other) for other in keys)
    )


def _name_words(name: str) -> set[str]:
    return {_singular(w) for w in _WORD.findall(name.casefold())} - _NAME_NOISE


def _functions(db: Session, target_id: uuid.UUID) -> list[CatalogFunction]:
    return list(
        db.scalars(
            select(CatalogFunction).where(
                CatalogFunction.target_id == target_id,
                CatalogFunction.status != CatalogFunctionStatus.EXCLUDED,
            )
        )
    )


def match_functions(
    attributes: dict[str, Any], functions: list[CatalogFunction]
) -> tuple[list[str], str]:
    """(the catalog functions an item is about, how they were found: by its
    address, by its path alone, or by the name it gives). ([], "") where
    nothing matches."""
    path = str(attributes.get("path") or "")
    method = str(attributes.get("method") or "")
    if path:
        wanted = path_key(path)
        same_path = [fn for fn in functions if path_key(fn.path) == wanted]
        exact = [fn for fn in same_path if fn.method.upper() == method] if method else []
        if exact:
            return [str(fn.id) for fn in exact], "address"
        if same_path:
            return [str(fn.id) for fn in same_path], "path"
    named = _name_words(str(attributes.get("function") or ""))
    if len(named) >= 2:
        best: list[tuple[float, CatalogFunction]] = []
        for fn in functions:
            words = _name_words(fn.name) | _name_words(fn.path.replace("/", " "))
            shared = named & words
            if len(shared) >= 2 and len(shared) / len(named) >= 0.6:
                best.append((len(shared) / len(named | words), fn))
        if best:
            best.sort(key=lambda pair: -pair[0])
            top = best[0][0]
            return [str(fn.id) for score, fn in best if score >= top * 0.9][:5], "name"
    return [], ""


def accounts_of(db: Session, target_id: uuid.UUID) -> list[dict[str, Any]]:
    """The accounts a role may be matched to: nobody, the target's own
    where it has a login, and each of its identities."""
    out: list[dict[str, Any]] = [
        {"label": NO_ACCOUNT, "title": "No account of this role was given", "rank": -2},
        {"label": NOBODY, "title": "Nobody (no session)", "rank": -1},
    ]
    target = db.get(Target, target_id)
    if target is not None and target.auth_kind is not None and target.auth_kind.value != "none":
        name = str((target.auth_config or {}).get("username") or "")
        out.append({"label": PRIMARY, "title": "The scan's own account", "rank": 50, "name": name})
    for identity in db.scalars(
        select(TargetIdentity)
        .where(TargetIdentity.target_id == target_id)
        .order_by(TargetIdentity.rank.desc(), TargetIdentity.label.asc())
    ):
        name = str((identity.auth_config or {}).get("username") or "")
        out.append(
            {"label": identity.label, "title": identity.label, "rank": identity.rank, "name": name}
        )
    return out


def suggest_account(role: str, accounts: list[dict[str, Any]]) -> str:
    """The account whose label or user name is this role's name ("" where
    none is): a suggestion for a person to confirm."""
    key = role_key(role)
    if not key:
        return ""
    if set(key.split()) & _VISITOR:
        return NOBODY
    for account in accounts:
        if account["label"] in (NOBODY, PRIMARY, NO_ACCOUNT):
            continue
        for candidate in (account["label"], account.get("name") or ""):
            other = role_key(str(candidate))
            if other and (other == key or other in key.split() or key in other.split()):
                return str(account["label"])
    return ""


def _roles_named(item: DesignItem) -> list[str]:
    a = item.attributes or {}
    named = [str(a.get("role") or "")]
    if item.kind == design_items.INPUT_RULE and a.get("rule") == "set_only_by":
        named.append(str(a.get("value") or ""))
    return [n for n in named if n.strip()]


def link_target(db: Session, target_id: uuid.UUID) -> dict[str, int]:
    """Match every item of a target that is not excluded: its functions to
    the catalog, its roles to accounts. A match a person confirmed or chose
    is never changed. Returns counts. Flushes; the caller commits."""
    rows = list(
        db.scalars(
            select(DesignItem)
            .where(DesignItem.target_id == target_id, DesignItem.status != design_items.EXCLUDED)
            .order_by(DesignItem.number)
        )
    )
    functions = _functions(db, target_id)
    accounts = accounts_of(db, target_id)
    linked = 0
    for item in rows:
        links = dict(item.links or {})
        if not links.get("functions_by_person"):
            ids, how = match_functions(item.attributes or {}, functions)
            if ids:
                links["function_ids"], links["functions_by"] = ids, how
                linked += 1
            else:
                links.pop("function_ids", None)
                links.pop("functions_by", None)
        item.links = links

    # Every role a rule names has a role item, so the list to confirm is whole.
    known = {role_key(str((r.attributes or {}).get("role") or r.statement)): r for r in rows
             if r.kind == design_items.ROLE}  # fmt: skip
    number = max((r.number for r in rows), default=0)
    added = 0
    for item in list(rows):
        if item.kind == design_items.ROLE:
            continue
        for name in _roles_named(item):
            key = role_key(name)
            if not key or key in known:
                continue
            number += 1
            role_item = DesignItem(
                project_id=item.project_id,
                target_id=item.target_id,
                document_id=item.document_id,
                section_id=item.section_id,
                number=number,
                kind=design_items.ROLE,
                statement=f"{name.strip()[:200]} — a role that rule {item.number} names",
                quote=item.quote,
                section_title=item.section_title,
                page=item.page,
                attributes={"role": name.strip()[: design_items.MAX_PART]},
                links={},
                status=design_items.PENDING,
                source=design_items.BY_BUILT_IN,
            )
            db.add(role_item)
            rows.append(role_item)
            known[key] = role_item
            added += 1
    matched = 0
    for item in rows:
        if item.kind != design_items.ROLE:
            continue
        links = dict(item.links or {})
        if links.get("account_confirmed"):
            continue
        name = str((item.attributes or {}).get("role") or "")
        suggestion = suggest_account(name, accounts)
        if suggestion:
            links["account"], links["account_by"] = suggestion, "name"
            matched += 1
        else:
            links.pop("account", None)
            links.pop("account_by", None)
        item.links = links
    db.flush()
    return {"functions": linked, "roles_added": added, "roles_matched": matched}


def role_accounts(db: Session, target_id: uuid.UUID) -> dict[str, str]:
    """{a role's key: the account that stands for it}, for the roles a
    person approved and whose account a person confirmed. What a check may
    rely on."""
    out: dict[str, str] = {}
    for item in db.scalars(
        select(DesignItem).where(
            DesignItem.target_id == target_id,
            DesignItem.kind == design_items.ROLE,
            DesignItem.status == design_items.APPROVED,
        )
    ):
        links = item.links or {}
        account = str(links.get("account") or "")
        if account and links.get("account_confirmed"):
            out[role_key(str((item.attributes or {}).get("role") or ""))] = account
    return out
