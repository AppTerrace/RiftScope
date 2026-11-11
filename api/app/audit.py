"""Append-only, hash-chained audit log.

Every row's hash covers its own content plus the previous row's hash, so the
log is a tamper-evident chain. The database also blocks UPDATE/DELETE/TRUNCATE
(see migration 0002), so bypassing this requires superuser DDL, which
/api/audit/verify would still detect as a broken chain.
"""

import hashlib
import json
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import ColumnElement, String, Text, cast, func, literal_column, select
from sqlalchemy.orm import Session

from app import api_tokens, scan_config_history
from app.models import AuditLog, User

GENESIS = "genesis"
# Serialises concurrent audit writes within a transaction so the chain stays linear.
_LOCK_KEY = 0x52696674  # "Rift"
# Rows per round trip when walking the chain; keeps memory flat however long the log is.
_VERIFY_BATCH = 5000


def _canonical(content: dict[str, Any]) -> str:
    return json.dumps(content, sort_keys=True, separators=(",", ":"), default=str)


def _content(entry_fields: Mapping[Any, Any]) -> dict[str, Any]:
    """The exact, ordered field set the hash is computed over."""
    return {
        "created_at": entry_fields["created_at"].astimezone(UTC).isoformat(),
        "actor_id": str(entry_fields["actor_id"]) if entry_fields["actor_id"] else None,
        "actor_email": entry_fields["actor_email"],
        "action": entry_fields["action"],
        "entity_type": entry_fields["entity_type"],
        "entity_id": entry_fields["entity_id"],
        # Hashed under the column's original name: renaming the key would change
        # every existing row's hash and break the chain. Do not rename.
        "engagement_id": str(entry_fields["project_id"]) if entry_fields["project_id"] else None,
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
    project_id: uuid.UUID | None = None,
    target_id: uuid.UUID | None = None,
    ip: str = "",
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Append one entry. Must run inside a transaction; the caller commits."""
    # An action taken through an API token says so (the token's display prefix,
    # never the token). Done here so no route has to remember it.
    via = api_tokens.via_token(actor)
    if via:
        details = {**(details or {}), "via_token": via}
    db.execute(select(func.pg_advisory_xact_lock(_LOCK_KEY)))
    prev_hash = db.scalar(select(AuditLog.hash).order_by(AuditLog.id.desc()).limit(1)) or GENESIS

    fields: dict[str, Any] = {
        "created_at": datetime.now(UTC),
        "actor_id": actor.id if actor else None,
        "actor_email": actor.email if actor else "",
        "action": action,
        "entity_type": entity_type,
        "entity_id": str(entity_id),
        "project_id": project_id,
        "target_id": target_id,
        "ip": ip,
        "details": details or {},
    }
    row_hash = _hash(prev_hash, _content(fields))
    entry = AuditLog(**fields, prev_hash=prev_hash, hash=row_hash)
    db.add(entry)
    db.flush()
    # A change to the scan configuration leaves a version when this commits.
    scan_config_history.note_audit(db, entry)
    return entry


# The columns _content reads; verify_chain fetches only these plus the hashes.
_HASHED_COLUMNS = (
    AuditLog.created_at,
    AuditLog.actor_id,
    AuditLog.actor_email,
    AuditLog.action,
    AuditLog.entity_type,
    AuditLog.entity_id,
    AuditLog.project_id,
    AuditLog.target_id,
    AuditLog.ip,
    AuditLog.details,
)


def verify_chain(db: Session) -> tuple[bool, int | None, int]:
    """Recompute the whole chain. Returns (ok, first_bad_id, entries).

    Walks the log in id-ordered batches of plain rows (keyset, not OFFSET) rather
    than loading every entry as an ORM object: the log only grows, and holding
    it all in the session made this the slowest request in the app.
    """
    cols = select(AuditLog.id, AuditLog.prev_hash, AuditLog.hash, *_HASHED_COLUMNS)
    prev = GENESIS
    entries = 0
    last_id = 0
    while batch := db.execute(
        cols.where(AuditLog.id > last_id).order_by(AuditLog.id).limit(_VERIFY_BATCH)
    ).all():
        for row in batch:
            expected = _hash(prev, _content(row._mapping))
            if row.prev_hash != prev or row.hash != expected:
                total = db.scalar(select(func.count()).select_from(AuditLog)) or 0
                return False, row.id, total
            prev = row.hash
        entries += len(batch)
        last_id = batch[-1].id
    return True, None, entries


def search_text() -> ColumnElement[str]:
    """The text the audit list's free-text search matches against.

    Must stay identical to the expression migration 0017 indexes with pg_trgm,
    or substring searches fall back to scanning the whole table.
    """
    # A literal, not a bind parameter: the planner only matches an expression
    # index when the query's expression is the same tree, constants included.
    sep = literal_column("' '", String)
    return (
        AuditLog.action
        + sep
        + AuditLog.actor_email
        + sep
        + AuditLog.entity_type
        + sep
        + AuditLog.entity_id
        + sep
        + cast(AuditLog.details, Text)
    )
