"""A password that someone else made for an account does not last.

Such a password (the first administrator's; one an administrator typed for a
new account or had generated in a reset; one made from the server's shell)
is known to two people, or stands in a file or on a screen. Its owner is
asked for one of their own at the first sign-in (``users.must_change_password``,
app/deps.py). This module adds the time: one that has not been used within
``RS_TEMPORARY_PASSWORD_HOURS`` is refused at sign-in, and a new one has to
be made.

When a temporary password was made is read from the audit log (the entry
for the account being made, or for the reset), which is where it is already
written; an account the log says nothing of (the first administrator) counts
from its own creation. A password its owner chose never expires by time.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import AuditLog, User

# The audit entries that record a password being made for someone else.
_MADE = ("user.create", "user.password_reset")

EXPIRED = "That password was a temporary one and has expired. Ask an administrator for a new one."


def valid_hours() -> int:
    return get_settings().temporary_password_hours


def made_at(db: Session, user: User) -> datetime:
    """When the account's temporary password was made."""
    recorded = db.scalar(
        select(func.max(AuditLog.created_at)).where(
            AuditLog.action.in_(_MADE),
            AuditLog.entity_type == "user",
            AuditLog.entity_id == str(user.id),
        )
    )
    return max(recorded, user.created_at) if recorded is not None else user.created_at


def expired(db: Session, user: User, now: datetime | None = None) -> bool:
    """Whether the account is on a temporary password that was not used in
    time. Never true for a password its owner chose."""
    if not user.must_change_password:
        return False
    now = now or datetime.now(UTC)
    return now - made_at(db, user) > timedelta(hours=valid_hours())
