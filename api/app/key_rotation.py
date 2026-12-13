"""What is stored under which data key, and writing it again under the one
in use (``python -m app.keys status`` and ``rotate``; app/keys.py).

``STORED`` lists every column that holds a ciphertext. A test fails where a
model gains an encrypted column that is not listed, so nothing is left behind
by a change of key.

Writing again is safe to repeat and safe to interrupt: each value is replaced
only if it is still the value that was read, so a secret someone saved in the
meantime is not overwritten; a value that cannot be read is left as it is and
counted.
"""

from __future__ import annotations

import sys
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app import audit, crypto, keys
from app import evidence_rotation as evidence
from app.models import (
    AiSettingsRow,
    NotificationChannel,
    ScanCodeOffer,
    SystemState,
    Target,
    TargetIdentity,
    TrackerConnection,
    User,
)

# (model, column): every ciphertext the application stores.
STORED: tuple[tuple[Any, str], ...] = (
    (User, "totp_secret_enc"),
    (User, "totp_pending_enc"),
    (Target, "auth_secret_enc"),
    (TargetIdentity, "auth_secret_enc"),
    (ScanCodeOffer, "code_enc"),
    (AiSettingsRow, "api_key_enc"),
    (SystemState, "update_token_enc"),
    (NotificationChannel, "secret_enc"),
    (TrackerConnection, "secret_enc"),
)

# How a stored value stands to the keys this process holds.
CURRENT, EARLIER, UNREADABLE = "current", "earlier", "unreadable"


@dataclass
class Standing:
    """Counts of stored secrets by how they stand, overall and per column."""

    total: Counter[str] = field(default_factory=Counter)
    by_column: dict[str, Counter[str]] = field(default_factory=dict)
    # Identifier of each earlier key something is still stored under
    # ("" for values written before keys had identifiers) → how many.
    earlier_keys: Counter[str] = field(default_factory=Counter)

    @property
    def stored(self) -> int:
        return sum(self.total.values())


def _name(model: Any, column: str) -> str:
    return f"{model.__table__.name}.{column}"


def _rows(db: Session, model: Any, column: str) -> list[tuple[tuple[Any, ...], bytes]]:
    table = model.__table__
    keys_ = list(table.primary_key.columns)
    col = table.c[column]
    found = db.execute(select(*keys_, col).where(col.is_not(None))).all()
    return [(tuple(row[: len(keys_)]), bytes(row[len(keys_)])) for row in found]


def _state(token: bytes) -> str:
    if crypto.is_current(token):
        # Named for the key in use; whether it reads is the reader's business.
        return CURRENT
    try:
        crypto.decrypt_bytes(token)
    except crypto.SecretDecryptError:
        return UNREADABLE
    return EARLIER


def standing(db: Session) -> Standing:
    out = Standing()
    for model, column in STORED:
        counts: Counter[str] = Counter()
        for _key, token in _rows(db, model, column):
            state = _state(token)
            counts[state] += 1
            if state == EARLIER:
                out.earlier_keys[crypto.key_of(token)] += 1
        out.by_column[_name(model, column)] = counts
        out.total.update(counts)
    return out


def rotate(db: Session) -> Standing:
    """Write every stored secret that an earlier key encrypted again under
    the key in use. Commits after each column. Returns how things stood
    afterwards: ``earlier`` is then what changed under it while it ran (run it
    again), ``unreadable`` what no held key reads."""
    moved = 0
    for model, column in STORED:
        table = model.__table__
        col = table.c[column]
        # A column that stamps the row on every UPDATE keeps what it had:
        # the secret did not change.
        kept = {c: c for c in table.columns if c.onupdate is not None}
        for key, token in _rows(db, model, column):
            if crypto.is_current(token):
                continue
            try:
                plain = crypto.decrypt_bytes(token)
            except crypto.SecretDecryptError:
                continue
            where = [k == v for k, v in zip(table.primary_key.columns, key, strict=True)]
            done = db.execute(
                update(table)
                .where(*where, col == token)
                .values({col: crypto.encrypt_bytes(plain), **kept})
            )
            moved += int(getattr(done, "rowcount", 0) or 0)
        db.commit()
    after = standing(db)
    if moved:
        audit.record(
            db,
            action="keys.rotate",
            entity_type="installation",
            # How many, and under which key: never a key or a secret.
            details={
                "rewritten": moved,
                "key": keys.data_key().id,
                "unreadable": after.total[UNREADABLE],
            },
        )
        db.commit()
    return after


def _lines_for_keys() -> list[str]:
    out = []
    session = keys.session_keys()
    if session:
        out.append(
            f"Sessions            key {session[0].id}"
            + (f", and {len(session) - 1} earlier still honoured" if len(session) > 1 else "")
        )
    else:
        out.append("Sessions            no key in this process (RS_SECRET_KEY is not set)")
    data = keys.data_keys()
    if data:
        source = "RS_DATA_KEY" if data[0].own else "derived from RS_SECRET_KEY"
        out.append(
            f"Stored secrets      key {data[0].id} ({source})"
            + (f", and {len(data) - 1} earlier still read" if len(data) > 1 else "")
        )
    else:
        out.append("Stored secrets      no key in this process (RS_DATA_KEY is not set)")
    try:
        callback = keys.callback_key()
        source = "RS_OAST_KEY" if callback.own else "derived from RS_SECRET_KEY"
        out.append(f"Callback tokens     key {callback.id} ({source})")
    except keys.NotHeld:
        out.append("Callback tokens     no key in this process (RS_OAST_KEY is not set)")
    return out


def _report(found: Standing) -> list[str]:
    out = [
        f"{found.stored} stored secret(s): {found.total[CURRENT]} under the key in use, "
        f"{found.total[EARLIER]} under an earlier key, "
        f"{found.total[UNREADABLE]} that no key held here reads."
    ]
    for name, counts in found.by_column.items():
        if counts[EARLIER] or counts[UNREADABLE]:
            out.append(
                f"  {name}: {counts[EARLIER]} under an earlier key, {counts[UNREADABLE]} unreadable"
            )
    for key_id, n in sorted(found.earlier_keys.items()):
        out.append(f"  earlier key {key_id or '(written before keys had identifiers)'}: {n}")
    return out


def _evidence_report(found: evidence.Standing) -> list[str]:
    out = [
        f"{found.stored} stored evidence value(s): {found.total[evidence.CURRENT]} encrypted "
        f"under the key in use, {found.total[evidence.EARLIER]} under an earlier key, "
        f"{found.total[evidence.PLAIN]} not encrypted, "
        f"{found.total[evidence.UNREADABLE]} under a key not held here."
    ]
    for name, counts in found.by_column.items():
        if counts[evidence.EARLIER] or counts[evidence.PLAIN] or counts[evidence.UNREADABLE]:
            out.append(
                f"  {name}: {counts[evidence.EARLIER]} under an earlier key, "
                f"{counts[evidence.PLAIN]} not encrypted, "
                f"{counts[evidence.UNREADABLE]} under a key not held here"
            )
    return out


def rotate_evidence(db: Session, say: Any = None) -> evidence.Standing:
    """Encrypt the stored evidence that is not, and write what an earlier
    key encrypted again under the key in use (app/evidence_rotation.py).
    Returns how things stood afterwards."""
    written = evidence.rotate(db, say)
    after = evidence.standing(db)
    if written:
        audit.record(
            db,
            action="keys.rotate_evidence",
            entity_type="installation",
            details={
                "rewritten": sum(written.values()),
                "by_column": dict(written),
                "key": keys.data_key().id,
                "unreadable": after.total[evidence.UNREADABLE],
            },
        )
        db.commit()
    return after


def decrypt_evidence(db: Session, say: Any = None) -> evidence.Standing:
    """The way back: write the stored evidence plain again."""
    written = evidence.decrypt_all(db, say)
    after = evidence.standing(db)
    if written:
        audit.record(
            db,
            action="keys.decrypt_evidence",
            entity_type="installation",
            details={"rewritten": sum(written.values()), "by_column": dict(written)},
        )
        db.commit()
    return after


USAGE = (
    "usage: python -m app.keys status | rotate | decrypt-evidence --yes\n"
    "  status            which keys this process holds, and what is stored under which\n"
    "  rotate            write the stored secrets again under the data key in use, and\n"
    "                    encrypt the stored evidence that is not yet encrypted under it\n"
    "  decrypt-evidence  write the stored evidence unencrypted again: only before going\n"
    "                    back to a version from before evidence was encrypted, with the\n"
    "                    API and the scanner stopped"
)


def _progress(column: str, written: int) -> None:
    print(f"  {column}: {written} written", flush=True)


def main(args: list[str]) -> int:
    from app.db import get_sessionmaker

    if args not in (["status"], ["rotate"], ["decrypt-evidence", "--yes"]):
        print(USAGE, file=sys.stderr)
        return 2
    if found := keys.problem():
        print(found, file=sys.stderr)
        return 2
    for line in _lines_for_keys():
        print(line)
    if not keys.data_keys():
        return 2
    with get_sessionmaker()() as db:
        if args[0] == "decrypt-evidence":
            for line in _evidence_report(decrypt_evidence(db, _progress)):
                print(line)
            return 0
        found_now = rotate(db) if args == ["rotate"] else standing(db)
        evidence_now = (
            rotate_evidence(db, _progress) if args == ["rotate"] else evidence.standing(db)
        )
    for line in _report(found_now):
        print(line)
    for line in _evidence_report(evidence_now):
        print(line)
    if evidence_now.total[evidence.UNREADABLE]:
        print(
            "Evidence under a key not held here cannot be read. List that key in "
            "RS_DATA_KEY_PREVIOUS and run rotate again.",
            file=sys.stderr,
        )
        return 1
    if args == ["rotate"] and (
        evidence_now.total[evidence.PLAIN] or evidence_now.total[evidence.EARLIER]
    ):
        print("Evidence was stored or changed while this ran: run it again.", file=sys.stderr)
        return 1
    if found_now.total[UNREADABLE]:
        print(
            "What cannot be read was encrypted under a key this process was not given. "
            "List that key in RS_DATA_KEY_PREVIOUS and run rotate again, or enter those "
            "secrets again in the application.",
            file=sys.stderr,
        )
        return 1
    if args == ["rotate"] and found_now.total[EARLIER]:
        print("Something changed while this ran: run it again.", file=sys.stderr)
        return 1
    return 0
