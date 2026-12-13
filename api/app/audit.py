"""Append-only, hash-chained audit log.

Every row's hash covers its own content plus the previous row's hash, so the
log is a tamper-evident chain. The database also blocks UPDATE/DELETE/TRUNCATE
(see migration 0002), so bypassing this requires superuser DDL, which
/api/audit/verify would still detect as a broken chain.
"""

import hashlib
import hmac
import json
import uuid
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import ColumnElement, String, Text, and_, cast, func, literal_column, or_, select
from sqlalchemy.orm import Session

from app import api_tokens, keys, redaction, scan_config_history
from app.models import AuditLog, User

GENESIS = "genesis"
# Serialises concurrent audit writes within a transaction so the chain stays linear.
_LOCK_KEY = 0x52696674  # "Rift"
# Rows per round trip when walking the chain; keeps memory flat however long the log is.
_VERIFY_BATCH = 5000


def display_details(entry: AuditLog) -> dict[str, Any]:
    """Mask old closing notes on display. Chain verification uses the original record."""
    if entry.action == "pentest.close" and isinstance(entry.details.get("note"), str):
        return {**entry.details, "note": redaction.redact(entry.details["note"]).text}
    return entry.details


def _canonical(content: dict[str, Any]) -> str:
    return json.dumps(content, sort_keys=True, separators=(",", ":"), default=str)


# The label the pseudonym key is derived from the data key under.
_PSEUDONYM_LABEL = b"riftscope.audit-pseudonym.v1"
_PSEUDONYM_CHARS = 24


def pseudonym(address: str, key: keys.Key | None = None) -> str:
    """A keyed pseudonym of an e-mail address: the identifier of the data key
    it was made under, a colon, and the first 24 hex characters of an
    HMAC-SHA-256 of the address (lower case, trimmed) under a key derived
    from that data key.

    New entries carry this in place of the address (roadmap decision 7).
    Whoever holds the key and an address can tell whether an entry is that
    person's (``python -m app.privacy pseudonym``); the log alone does not
    say whose it is, and a list of likely addresses does not help someone
    who lacks the key. It is still personal data while the key exists: it
    was made from an address and can be matched to one.

    Empty for an empty address, and in a process that holds no data key."""
    address = address.strip().lower()
    if not address:
        return ""
    if key is None:
        try:
            key = keys.data_key()
        except keys.NotHeld:
            return ""
    material = hmac.new(key.material, _PSEUDONYM_LABEL, hashlib.sha256).digest()
    digest = hmac.new(material, address.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{key.id}:{digest[:_PSEUDONYM_CHARS]}"


def pseudonyms(address: str) -> list[str]:
    """The pseudonym of an address under every data key this process holds,
    the one in use first: entries written before a change of key carry the
    earlier key's."""
    return [p for p in (pseudonym(address, key) for key in keys.data_keys()) if p]


def _content(entry_fields: Mapping[Any, Any]) -> dict[str, Any]:
    """The exact, ordered field set the hash is computed over.

    ``actor_pseudonym`` is part of it only where an entry has one: an entry
    from before the column existed is hashed over the fields it was written
    with, so its hash still stands."""
    named = entry_fields.get("actor_pseudonym")
    return {
        **({"actor_pseudonym": named} if named else {}),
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
        # The address is not written: the account's id and a pseudonym of
        # the address name the actor (see ``pseudonym``).
        "actor_email": "",
        "actor_pseudonym": pseudonym(actor.email) if actor else "",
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
    ``prev_hash`` is ``genesis``. docs/guide/install.md shows it in code.

    ``actor_pseudonym`` is a field of the entries that have one and is left
    out of the others, as it is left out of their hash: the rule above holds
    for both without knowing which is which."""
    return {
        **({"actor_pseudonym": e.actor_pseudonym} if e.actor_pseudonym else {}),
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
    AuditLog.actor_pseudonym,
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


# What an entry's actor is called where the account's personal data was
# erased (app/privacy.py): the log does not say who it was.
ERASED = "Erased account"


def actors(db: Session, entries: Iterable[Any]) -> dict[uuid.UUID, User]:
    """The accounts the entries name as actor, by id: one query for a page."""
    ids = {e.actor_id for e in entries if e.actor_id is not None}
    if not ids:
        return {}
    return {u.id: u for u in db.scalars(select(User).where(User.id.in_(ids)))}


def actor_address(entry: Any, people: Mapping[uuid.UUID, User]) -> str:
    """The address to show for an entry's actor: the one it was written with
    (entries from before migration 0088), else the account's as it is now.
    Empty where there is no actor, where the account is gone, and where its
    personal data was erased."""
    if entry.actor_email:
        return str(entry.actor_email)
    user = people.get(entry.actor_id) if entry.actor_id else None
    if user is None or user.erased_at is not None:
        return ""
    return user.email


def actor_name(entry: Any, people: Mapping[uuid.UUID, User]) -> str:
    """The name to show for an entry's actor, as the account is now."""
    user = people.get(entry.actor_id) if entry.actor_id else None
    if user is None:
        return ""
    if user.erased_at is not None:
        return ERASED
    return user.name or user.email


def by_actor(address: str) -> ColumnElement[bool]:
    """Entries whose actor is the person with this address: written with it
    (earlier entries), or by the account that has it now. The empty address
    asks for the entries no account wrote."""
    if not address:
        return and_(AuditLog.actor_email == "", AuditLog.actor_id.is_(None))
    return or_(
        AuditLog.actor_email == address,
        AuditLog.actor_id.in_(select(User.id).where(User.email == address)),
    )
