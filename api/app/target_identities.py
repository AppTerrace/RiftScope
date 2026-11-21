"""The accounts of a target beside the one its scans sign in with.

A target has one login of its own (the columns on ``Target``, set under
*Login*): the account every scan runs as. An **identity** is a further
account of the same application — another role, or another user of the same
role — kept the same way: non-secret settings as plain configuration, the
secret encrypted (app/crypto.py), never returned by the API and never shown
to a model (app/ai/redaction.py).

What they are for is asking as someone else: what a lower account, another
account of the same rank, or nobody reaches of what a higher one is shown
(app/scanning/access_matrix.py), and how a session is renewed and ended
(app/scanning/session_checks.py). Nothing else uses them: the checks, the
crawl, the input tests, the destructive classes and the engines run as the
target's own account, as they always did.

``rank`` orders accounts by what they may do: a higher number is more. The
target's own account has one too (its login settings; :data:`PRIMARY_RANK`
when it was given none).
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import target_auth
from app.enums import TargetAuthKind
from app.models import Target, TargetIdentity
from app.scanning.access_matrix import PRIMARY_LABEL, Account
from app.scanning.auth import AuthSession

# How many further accounts a target may have. Each is crawled as once a
# scan: the bound is on traffic as much as on bookkeeping.
MAX_IDENTITIES = 5
# The rank of the target's own account, and of a new identity, when nobody
# said: the own account is taken for the higher.
PRIMARY_RANK = 100
IDENTITY_RANK = 50
MAX_RANK = 1000
# Labels no account is given: they name who a request was sent as when it
# was sent as no account at all.
RESERVED_LABELS = frozenset({"nobody", "anonymous"})


def all_for(db: Session, target_id: uuid.UUID) -> list[TargetIdentity]:
    """The target's identities, the highest first."""
    return list(
        db.scalars(
            select(TargetIdentity)
            .where(TargetIdentity.target_id == target_id)
            .order_by(TargetIdentity.rank.desc(), TargetIdentity.label.asc())
        ).all()
    )


def count(db: Session, target: Target) -> int:
    """How many identities of ``target`` have a login configured."""
    return int(
        db.scalar(
            select(func.count(TargetIdentity.id)).where(
                TargetIdentity.target_id == target.id,
                TargetIdentity.auth_kind != TargetAuthKind.NONE,
            )
        )
        or 0
    )


def primary_rank(target: Target) -> int:
    rank = (target.auth_config or {}).get("rank")
    return rank if isinstance(rank, int) and 0 <= rank <= MAX_RANK else PRIMARY_RANK


def name_of(holder: Any) -> str:
    """The user name an account signs in with, lower-cased ("" where its
    login has none)."""
    return str((holder.auth_config or {}).get("username") or "").strip().lower()


def own_account(target: Target, session: AuthSession | None) -> Account | None:
    """The scan's own account, as one of the accounts of a run."""
    if session is None:
        return None
    return Account(PRIMARY_LABEL, primary_rank(target), session, own=True, name=name_of(target))


def sessions(
    db: Session, target: Target
) -> tuple[list[tuple[TargetIdentity, AuthSession]], list[str]]:
    """A session, not yet signed in, for each identity whose stored login can
    be used; and, for each that cannot, a sentence saying so."""
    usable: list[tuple[TargetIdentity, AuthSession]] = []
    unusable: list[str] = []
    for identity in all_for(db, target.id):
        if identity.auth_kind in (None, TargetAuthKind.NONE):
            continue
        try:
            spec = target_auth.spec_from_target(identity)  # the same shapes
        except ValueError as e:
            unusable.append(f"the login of account '{identity.label}' cannot be used: {e}")
            continue
        usable.append((identity, AuthSession(spec, target.base_url)))
    return usable, unusable


def account_of(identity: TargetIdentity, session: AuthSession) -> Account:
    return Account(identity.label, identity.rank, session, name=name_of(identity))
