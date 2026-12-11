"""Signed checkpoints of the audit log.

The audit log is a hash chain (app/audit.py): each entry's hash covers its
content and the hash of the entry before it. A chain alone holds against a
change that leaves the later hashes as they were. It does not hold against
someone who can write to the table and recompute every later hash: the
chain they leave is a valid chain.

A checkpoint closes that. At intervals this installation writes down where
the chain stood (the id and hash of its newest entry, and how many entries
there were), whether the chain verified up to there, and signs that
statement with a key that is not in the database. A chain recomputed after
a change no longer has, at a checkpoint's entry, the hash the checkpoint
signed: the next check says so. The signature cannot be made again without
the key.

What a checkpoint does not show, said once here and in
docs/adr/0012-audit-checkpoints.md:

- The key is derived from ``RS_SECRET_KEY``. Whoever holds both that secret
  and write access to the database can sign what they like.
- Entries written after the newest checkpoint are covered by the chain
  only, until the next one.
- Whoever can delete rows of this table can remove the newest checkpoints
  with the entries they cover. What then remains verifies. Two things show
  it: checkpoints are numbered and timed, so a stretch without any is
  reported; and each checkpoint is also an entry of the audit log
  (``audit.checkpoint``, with the signature), which the forwarder pushes to
  the operator's collector where one is configured. A copy held elsewhere
  is the only thing that settles it.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit
from app.config import get_settings
from app.models import AuditCheckpoint, AuditLog
from app.offline import signing

log = logging.getLogger("riftscope.audit.checkpoint")

ALG = "ed25519/v1"
ACTION = "audit.checkpoint"
GENESIS = "genesis"
# A fixed, non-secret label: the key derived here is for this use only.
_INFO = b"riftscope.audit-checkpoint.v1"

# The sweep asks once an hour (app/sweeps.py). A checkpoint is written when
# the log has grown, and at least this often when it has not, so that the
# newest checkpoint always says how lately the chain was looked at.
AT_LEAST_EVERY = timedelta(hours=24)
# The whole chain is walked this often; between, only what is new since the
# newest checkpoint, from the entry that checkpoint signed.
FULL_EVERY = timedelta(hours=24)
# Two checkpoints further apart than this are reported as a stretch without
# any: the installation was off, or checkpoints were removed.
GAP = AT_LEAST_EVERY + timedelta(hours=2)

FULL = "full"
SINCE_LAST = "since_last"


# ── the key ──────────────────────────────────────────────────────────────────


def signer() -> signing.LocalSigner:
    """This installation's checkpoint key: Ed25519, its seed derived from the
    application secret. It exists in memory only."""
    secret = get_settings().secret_key.encode("utf-8")
    seed = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_INFO).derive(secret)
    return signing.LocalSigner(Ed25519PrivateKey.from_private_bytes(seed))


def fingerprint(public_key_pem: bytes | str) -> str:
    """SHA-256 (hex) of a public key's 32 raw bytes; '' if it is not an
    Ed25519 public key. This is what an operator writes down elsewhere."""
    pem = public_key_pem.encode() if isinstance(public_key_pem, str) else public_key_pem
    try:
        key = serialization.load_pem_public_key(pem)
        raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    except (ValueError, TypeError):
        return ""
    return hashlib.sha256(raw).hexdigest()


def trusted_fingerprints() -> set[str]:
    """The keys a checkpoint may be signed with: this installation's own, and
    those of earlier secrets the operator listed (``RS_AUDIT_CHECKPOINT_KEYS``)."""
    listed = {
        part.strip().lower()
        for part in get_settings().audit_checkpoint_keys.replace(";", ",").split(",")
        if part.strip()
    }
    return {fingerprint(signer().public_key_pem()), *listed}


# ── the statement ────────────────────────────────────────────────────────────


def _canonical(statement: dict[str, Any]) -> str:
    return json.dumps(statement, sort_keys=True, separators=(",", ":"))


def link(statement: str, signature: str) -> str:
    """What the next checkpoint names of this one: SHA-256 of its statement,
    a newline, and its signature."""
    return hashlib.sha256(f"{statement}\n{signature}".encode()).hexdigest()


def _tip(db: Session) -> tuple[int, str] | None:
    row = db.execute(
        select(AuditLog.id, AuditLog.hash).order_by(AuditLog.id.desc()).limit(1)
    ).first()
    return (row.id, row.hash) if row else None


def _newest(db: Session) -> AuditCheckpoint | None:
    return db.scalar(select(AuditCheckpoint).order_by(AuditCheckpoint.seq.desc()).limit(1))


def _newest_full(db: Session) -> AuditCheckpoint | None:
    return db.scalar(
        select(AuditCheckpoint)
        .where(AuditCheckpoint.scope == FULL)
        .order_by(AuditCheckpoint.seq.desc())
        .limit(1)
    )


def read(row: AuditCheckpoint) -> dict[str, Any]:
    """A checkpoint's statement as signed; {} where it is not JSON."""
    try:
        said = json.loads(row.statement)
    except ValueError:
        return {}
    return said if isinstance(said, dict) else {}


def signature_holds(row: AuditCheckpoint) -> bool:
    """The signature is of the statement, under the key stored beside it.
    Whether that key is one to trust is :func:`trusted_fingerprints`."""
    try:
        signature = base64.b64decode(row.signature, validate=True)
    except ValueError:
        return False
    return signing.verify(row.public_key.encode(), row.statement.encode(), signature)


# ── writing one ──────────────────────────────────────────────────────────────


def _grown(db: Session, last: AuditCheckpoint) -> bool:
    """The log has entries the newest checkpoint does not cover, other than
    the announcements of checkpoints themselves."""
    return (
        db.scalar(
            select(AuditLog.id)
            .where(AuditLog.id > last.through_id, AuditLog.action != ACTION)
            .limit(1)
        )
        is not None
    )


def _anchor_holds(db: Session, said: dict[str, Any]) -> bool:
    """The entry a checkpoint signed is still there with the hash it had, and
    as many entries come before it as did."""
    through_id = int(said.get("through_id") or 0)
    if through_id == 0:
        return True
    found = db.scalar(select(AuditLog.hash).where(AuditLog.id == through_id))
    if found != said.get("through_hash"):
        return False
    count = db.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.id <= through_id))
    return count == said.get("entries")


def make(
    db: Session, *, now: datetime | None = None, force: bool = False, full: bool | None = None
) -> AuditCheckpoint | None:
    """Verify the chain and sign where it stands. Returns the checkpoint, or
    None where none was due: the log is empty, or it has not grown and the
    newest checkpoint is recent. The caller commits.

    The chain is walked whole when no whole walk is on record in the last
    ``FULL_EVERY`` (or ``full``); otherwise from the entry the newest
    checkpoint signed, after checking that entry still has the signed hash.
    A chain found broken is signed as found: that is a record too."""
    now = now or datetime.now(UTC)
    # Entries are written one at a time (app.audit.record holds a lock until
    # its transaction ends), so everything up to the newest entry read here
    # is final, and the walk below needs no lock: writers are not held up.
    tip = _tip(db)
    if tip is None:
        return None
    last = _newest(db)
    recent = last is not None and now - last.created_at < AT_LEAST_EVERY
    if last is not None and not force and recent and not _grown(db, last):
        return None

    said_last = read(last) if last is not None else {}
    newest_full = _newest_full(db)
    whole = last is None or (
        full
        if full is not None
        else (
            newest_full is None
            or now - newest_full.created_at >= FULL_EVERY
            # A chain once found broken is walked whole each time after.
            or not said_last.get("chain_ok", False)
        )
    )
    problem = ""
    first_bad: int | None
    if whole or last is None:
        ok, first_bad, _entries = audit.verify_chain(db, until_id=tip[0])
        if ok:
            # Every earlier checkpoint still stands where it signed.
            for earlier in db.scalars(select(AuditCheckpoint).order_by(AuditCheckpoint.seq)):
                if not _anchor_holds(db, read(earlier)):
                    ok, problem = False, f"checkpoint {earlier.seq} no longer matches the log"
                    break
    elif not _anchor_holds(db, said_last):
        ok, first_bad = False, None
        problem = f"checkpoint {last.seq} no longer matches the log"
    else:
        ok, first_bad, _entries = audit.verify_chain(
            db, after_id=last.through_id, prev_hash=said_last["through_hash"], until_id=tip[0]
        )

    # From here one writer at a time: the number, the link and the entry.
    db.execute(select(func.pg_advisory_xact_lock(audit._LOCK_KEY)))
    now_newest = _newest(db)
    if (now_newest.seq if now_newest is not None else 0) != (last.seq if last is not None else 0):
        # Another process signed one while this one walked the chain.
        return None

    key = signer()
    public_pem = key.public_key_pem().decode()
    statement = _canonical(
        {
            "v": 1,
            "seq": (last.seq + 1) if last is not None else 1,
            "at": now.astimezone(UTC).isoformat(),
            "through_id": tip[0],
            "through_hash": tip[1],
            "entries": db.scalar(
                select(func.count()).select_from(AuditLog).where(AuditLog.id <= tip[0])
            )
            or 0,
            "scope": FULL if whole else SINCE_LAST,
            "chain_ok": bool(ok),
            "first_bad_id": first_bad,
            "problem": problem,
            "prev": link(last.statement, last.signature) if last is not None else GENESIS,
            "key": fingerprint(public_pem),
            "alg": ALG,
        }
    )
    signature = base64.b64encode(key.sign(statement.encode())).decode("ascii")
    row = AuditCheckpoint(
        seq=(last.seq + 1) if last is not None else 1,
        created_at=now,
        through_id=tip[0],
        scope=FULL if whole else SINCE_LAST,
        chain_ok=bool(ok),
        statement=statement,
        signature=signature,
        public_key=public_pem,
        key_fingerprint=fingerprint(public_pem),
    )
    db.add(row)
    db.flush()
    # The checkpoint as an entry of the log: it is exported and forwarded with
    # the rest, so a copy of the signature leaves this database where the
    # operator keeps one. Not counted as growth by the next run.
    audit.record(
        db,
        action=ACTION,
        entity_type="audit",
        entity_id=str(row.seq),
        details={
            "seq": row.seq,
            "through_id": row.through_id,
            "through_hash": tip[1],
            "scope": row.scope,
            "chain_ok": row.chain_ok,
            "first_bad_id": first_bad,
            "problem": problem,
            "key": row.key_fingerprint,
            "signature": signature,
        },
    )
    if not ok:
        log.error(
            "audit chain did not verify at checkpoint %s (first bad entry: %s; %s)",
            row.seq,
            first_bad,
            problem or "see /api/audit/verify",
        )
    return row


def sweep(db: Session) -> dict[str, Any]:
    """The hourly job (app/sweeps.py)."""
    row = make(db)
    db.commit()
    if row is None:
        return {"written": False}
    return {"written": True, "seq": row.seq, "chain_ok": row.chain_ok, "scope": row.scope}


# ── checking them ────────────────────────────────────────────────────────────


@dataclass
class Standing:
    """How the checkpoints stand against the log now."""

    count: int = 0
    newest_seq: int | None = None
    newest_at: datetime | None = None
    newest_through_id: int | None = None
    # Entries the newest checkpoint does not cover (the chain alone covers them).
    entries_after: int = 0
    key: str = ""
    # Each a sentence about one checkpoint: what does not hold.
    problems: list[str] = field(default_factory=list)
    # Stretches without a checkpoint, as (from, to).
    gaps: list[tuple[datetime, datetime]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems


def standing(db: Session) -> Standing:
    """Check every checkpoint: its signature, the key it was signed with, its
    link to the one before, and that the log still has, at the entry it
    signed, the hash it signed. Reads each checkpoint and one audit row per
    checkpoint; the chain itself is :func:`app.audit.verify_chain`."""
    trusted = trusted_fingerprints()
    out = Standing(key=fingerprint(signer().public_key_pem()))
    prev: AuditCheckpoint | None = None
    for row in db.scalars(select(AuditCheckpoint).order_by(AuditCheckpoint.seq)):
        out.count += 1
        said = read(row)
        name = f"Checkpoint {row.seq}"
        if not signature_holds(row):
            out.problems.append(f"{name}: its signature is not of its statement.")
        elif fingerprint(row.public_key) not in trusted:
            out.problems.append(
                f"{name}: signed with a key this installation does not hold "
                f"(fingerprint {fingerprint(row.public_key) or 'unreadable'}). If "
                "RS_SECRET_KEY was changed, list the earlier key's fingerprint in "
                "RS_AUDIT_CHECKPOINT_KEYS; otherwise this checkpoint was not written here."
            )
        else:
            if said.get("seq") != row.seq or said.get("through_id") != row.through_id:
                out.problems.append(f"{name}: its row does not say what its statement says.")
            expected = link(prev.statement, prev.signature) if prev is not None else GENESIS
            if said.get("prev") != expected or (prev is not None and row.seq != prev.seq + 1):
                out.problems.append(
                    f"{name}: it does not follow checkpoint "
                    f"{prev.seq if prev is not None else 'none'}: one was removed or replaced."
                )
            if not _anchor_holds(db, said):
                out.problems.append(
                    f"{name}: the log no longer has, at entry {row.through_id}, the hash "
                    "this checkpoint signed, or not as many entries before it: entries at "
                    "or before it were changed or removed after it was signed."
                )
            if said.get("chain_ok") is False:
                bad = said.get("first_bad_id")
                out.problems.append(
                    f"{name}: the chain did not verify when it was written"
                    + (f" (first bad entry {bad})." if bad else f" ({said.get('problem')}).")
                )
        if prev is not None and row.created_at - prev.created_at > GAP:
            out.gaps.append((prev.created_at, row.created_at))
        prev = row
    if prev is not None:
        out.newest_seq, out.newest_at, out.newest_through_id = (
            prev.seq,
            prev.created_at,
            prev.through_id,
        )
    out.entries_after = (
        db.scalar(
            select(func.count())
            .select_from(AuditLog)
            .where(AuditLog.id > (prev.through_id if prev is not None else 0))
            .where(AuditLog.action != ACTION)
        )
        or 0
    )
    return out
