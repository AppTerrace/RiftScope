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
from datetime import UTC, datetime, timedelta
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


# Reads of weight, as the log records them: a finding opened, its proof or an
# attached file read, findings or the request log taken away as a file, a
# report downloaded. A read is a line of the log like any act, and is left
# out of a finding's history, which is about what changed.
READ_ACTIONS = frozenset(
    {
        "finding.read",
        "finding.proof_read",
        "finding.attachment_read",
        "findings.export",
        "requests.export",
        "report.download",
        "report.manifest",
    }
)
# The same reader reading the same thing again within this long is not written
# again: the log says who saw what without a line for every page view.
READ_EVERY = timedelta(hours=1)


def record_read(
    db: Session,
    *,
    actor: User | None,
    action: str,
    entity_type: str,
    entity_id: str | uuid.UUID,
    project_id: uuid.UUID | None = None,
    target_id: uuid.UUID | None = None,
    ip: str = "",
    details: dict[str, Any] | None = None,
    every: timedelta | None = READ_EVERY,
) -> bool:
    """Write that ``actor`` read something of weight, and commit. Not written
    where the same reader read the same thing in the last ``every`` (None:
    written each time). Returns whether a line was written."""
    if actor is None:
        return False
    if every is not None:
        seen = db.scalar(
            select(AuditLog.id)
            .where(
                AuditLog.action == action,
                AuditLog.actor_id == actor.id,
                AuditLog.entity_type == entity_type,
                AuditLog.entity_id == str(entity_id),
                AuditLog.created_at >= datetime.now(UTC) - every,
            )
            .limit(1)
        )
        if seen is not None:
            return False
    record(
        db,
        actor=actor,
        action=action,
        entity_type=entity_type,
        entity_id=entity_id,
        project_id=project_id,
        target_id=target_id,
        ip=ip,
        details=details,
    )
    db.commit()
    return True


def export_line(e: AuditLog) -> dict[str, Any]:
    """One entry as the export and the forwarder hand it over: the record,
    with the hash of the entry before it and its own.

    Whoever holds the lines can check the chain without this installation:
    an entry's ``hash`` is the SHA-256 (hex) of its ``prev_hash``, a newline,
    and its fields as compact JSON with sorted keys — ``at`` named
    ``created_at`` and ``project_id`` named ``engagement_id``, the rest as
    they are, ``id``, ``prev_hash`` and ``hash`` left out. The first entry's
    ``prev_hash`` is ``genesis``. docs/guide/install.md shows it in code."""
    return {
        "id": e.id,
        "at": e.created_at.astimezone(UTC).isoformat(),
        "actor_id": str(e.actor_id) if e.actor_id else None,
        "actor_email": e.actor_email,
        "action": e.action,
        "entity_type": e.entity_type,
        "entity_id": e.entity_id,
        "project_id": str(e.project_id) if e.project_id else None,
        "target_id": str(e.target_id) if e.target_id else None,
        "ip": e.ip,
        "details": e.details,
        "prev_hash": e.prev_hash,
        "hash": e.hash,
    }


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


def verify_chain(
    db: Session, *, after_id: int = 0, prev_hash: str = GENESIS, until_id: int | None = None
) -> tuple[bool, int | None, int]:
    """Recompute the whole chain. Returns (ok, first_bad_id, entries).

    ``after_id`` and ``prev_hash`` walk only the entries after one whose hash
    is known (a signed checkpoint's, app/audit_checkpoints.py), and
    ``until_id`` stops at an entry; ``entries`` is then how many were walked.

    Walks the log in id-ordered batches of plain rows (keyset, not OFFSET) rather
    than loading every entry as an ORM object: the log only grows, and holding
    it all in the session made this the slowest request in the app.
    """
    cols = select(AuditLog.id, AuditLog.prev_hash, AuditLog.hash, *_HASHED_COLUMNS)
    if until_id is not None:
        cols = cols.where(AuditLog.id <= until_id)
    prev = prev_hash
    entries = 0
    last_id = after_id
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
