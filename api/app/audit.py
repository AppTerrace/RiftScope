"""Append-only, hash-chained audit log.

Every row's hash covers its own content plus the previous row's hash, so the
log is a tamper-evident chain. The database also blocks UPDATE/DELETE/TRUNCATE
(see migration 0002), so bypassing this requires superuser DDL, which
/api/audit/verify would still detect as a broken chain.
"""

import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import AuditLog, User

GENESIS = "genesis"
# Serialises concurrent audit writes within a transaction so the chain stays linear.
_LOCK_KEY = 0x52696674  # "Rift"


def _canonical(content: dict[str, Any]) -> str:
    return json.dumps(content, sort_keys=True, separators=(",", ":"), default=str)


def _content(entry_fields: dict[str, Any]) -> dict[str, Any]:
    """The exact, ordered field set the hash is computed over."""
    return {
        "created_at": entry_fields["created_at"].astimezone(UTC).isoformat(),
        "actor_id": str(entry_fields["actor_id"]) if entry_fields["actor_id"] else None,
        "actor_email": entry_fields["actor_email"],
        "action": entry_fields["action"],
        "entity_type": entry_fields["entity_type"],
        "entity_id": entry_fields["entity_id"],
        "engagement_id": str(entry_fields["engagement_id"])
        if entry_fields["engagement_id"]
        else None,
        "target_id": str(entry_fields["target_id"]) if entry_fields["target_id"] else None,
        "ip": entry_fields["ip"],
        "details": entry_fields["details"],
    }


def _hash(prev_hash: str, content: dict[str, Any]) -> str:
    return hashlib.sha256(f"{prev_hash}\n{_canonical(content)}".encode()).hexdigest()


def record(
    db: Session,
    *,
    action: str,
    entity_type: str,
    entity_id: str | uuid.UUID = "",
    actor: User | None = None,
    engagement_id: uuid.UUID | None = None,
    target_id: uuid.UUID | None = None,
    ip: str = "",
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Append one entry. Must run inside a transaction; the caller commits."""
    db.execute(select(func.pg_advisory_xact_lock(_LOCK_KEY)))
    last = db.scalar(select(AuditLog).order_by(AuditLog.id.desc()).limit(1))
    prev_hash = last.hash if last else GENESIS

    fields: dict[str, Any] = {
        "created_at": datetime.now(UTC),
        "actor_id": actor.id if actor else None,
        "actor_email": actor.email if actor else "",
        "action": action,
        "entity_type": entity_type,
        "entity_id": str(entity_id),
        "engagement_id": engagement_id,
        "target_id": target_id,
        "ip": ip,
        "details": details or {},
    }
    row_hash = _hash(prev_hash, _content(fields))
    entry = AuditLog(**fields, prev_hash=prev_hash, hash=row_hash)
    db.add(entry)
    db.flush()
    return entry


def verify_chain(db: Session) -> tuple[bool, int | None]:
    """Recompute the whole chain. Returns (ok, first_bad_id)."""
    prev = GENESIS
    for entry in db.scalars(select(AuditLog).order_by(AuditLog.id)):
        expected = _hash(prev, _content(_entry_to_fields(entry)))
        if entry.prev_hash != prev or entry.hash != expected:
            return False, entry.id
        prev = entry.hash
    return True, None


def _entry_to_fields(e: AuditLog) -> dict[str, Any]:
    return {
        "created_at": e.created_at,
        "actor_id": e.actor_id,
        "actor_email": e.actor_email,
        "action": e.action,
        "entity_type": e.entity_type,
        "entity_id": e.entity_id,
        "engagement_id": e.engagement_id,
        "target_id": e.target_id,
        "ip": e.ip,
        "details": e.details,
    }
