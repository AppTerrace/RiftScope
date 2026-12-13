"""The evidence columns: how much of each is encrypted, under which key, and
writing the rest (``python -m app.keys status`` and ``rotate``; app/atrest.py).

``EVIDENCE`` lists every column declared with an encrypted type. A test fails
where a model gains one that is not listed.

Counting reads no value: the database is asked for the first characters of
each, which name the key. Writing again goes through a column a few rows at a
time, each batch in a transaction of its own with its rows locked, so it can
be stopped and started again, runs beside a working installation, and holds a
few values in memory at once. A value that is not encrypted is encrypted; one
under an earlier key is opened and encrypted under the key in use; one that
no key held here opens is left as it is and counted.

``decrypt_all`` is the way back, for an installation that returns to a
version from before evidence was encrypted: it writes every value plain
again. That version must not be running a newer one beside it, which would
encrypt what it stores.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from app import atrest, keys
from app.models import (
    DesignDocument,
    Document,
    FindingAttachment,
    FindingExchange,
    FindingScreenshot,
    Report,
    SpecDocument,
)

BYTES, TEXT, JSON = "bytes", "text", "json"

# (model, column, kind): every column that is stored encrypted.
EVIDENCE: tuple[tuple[Any, str, str], ...] = (
    (Document, "data", BYTES),
    (FindingExchange, "request_headers", JSON),
    (FindingExchange, "request_body", TEXT),
    (FindingExchange, "response_headers", JSON),
    (FindingExchange, "response_body", TEXT),
    (FindingScreenshot, "data", BYTES),
    (FindingAttachment, "data", BYTES),
    (Report, "data", BYTES),
    (Report, "draft_data", BYTES),
    (SpecDocument, "data", BYTES),
    (DesignDocument, "data", BYTES),
)

PLAIN, CURRENT, EARLIER, UNREADABLE = (
    atrest.PLAIN,
    atrest.CURRENT,
    atrest.EARLIER,
    atrest.UNREADABLE,
)

# Rows a batch: a stored file may be 15 MiB and a report more.
BATCH = {BYTES: 4, TEXT: 200, JSON: 200}

_STATE: dict[str, Callable[[Any], str]] = {
    BYTES: atrest.state_of_bytes,
    TEXT: atrest.state_of_text,
    JSON: atrest.state_of_json,
}


def name(model: Any, column: str) -> str:
    return f"{model.__table__.name}.{column}"


@dataclass
class Standing:
    """Counts of stored evidence values by how they stand, overall and per
    column."""

    total: Counter[str] = field(default_factory=Counter)
    by_column: dict[str, Counter[str]] = field(default_factory=dict)

    @property
    def stored(self) -> int:
        return sum(self.total.values())


def _expression(kind: str, column: str) -> str:
    """SQL for the identifier of the key a stored value names, "" for one
    that names none. An identifier is 12 characters after a prefix. A value
    whose prefix has another number than this version's (``RSE2``,
    ``rse2.``: a form a later version writes) gives that prefix in place of
    an identifier: no key held has that name, so it is counted as
    unreadable, which is what it is here."""
    quoted = f'"{column}"'
    as_text = f"{quoted} #>> '{{}}'"
    return {
        BYTES: (
            f"CASE WHEN substring({quoted} from 1 for 4) = 'RSE1'::bytea "
            f"THEN encode(substring({quoted} from 5 for 12), 'escape') "
            f"WHEN encode(substring({quoted} from 1 for 4), 'escape') ~ '^RSE[02-9]$' "
            f"THEN encode(substring({quoted} from 1 for 4), 'escape') ELSE '' END"
        ),
        TEXT: (
            f"CASE WHEN left({quoted}, 5) = 'rse1.' "
            f"THEN substring({quoted} from 6 for 12) "
            f"WHEN left({quoted}, 5) ~ '^rse[02-9][.]$' THEN left({quoted}, 4) ELSE '' END"
        ),
        JSON: (
            f"CASE WHEN jsonb_typeof({quoted}) <> 'string' THEN '' "
            f"WHEN left({as_text}, 5) = 'rse1.' THEN substring({as_text} from 6 for 12) "
            f"WHEN left({as_text}, 5) ~ '^rse[02-9][.]$' THEN left({as_text}, 4) ELSE '' END"
        ),
    }[kind]


def standing(db: Session) -> Standing:
    """How the stored values stand, by the key each names. A value that names
    a key held here is taken to open under it; ``rotate`` finds out."""
    held = keys.data_keys()
    current = held[0].id if held else ""
    earlier = {k.id for k in held[1:]}
    out = Standing()
    for model, column, kind in EVIDENCE:
        table = model.__table__.name
        counts: Counter[str] = Counter()
        found = db.execute(
            text(
                f'SELECT {_expression(kind, column)} AS key, count(*) FROM "{table}" '  # noqa: S608
                f'WHERE "{column}" IS NOT NULL GROUP BY 1'
            )
        ).all()
        for key, n in found:
            if not key:
                counts[PLAIN] += n
            elif key == current:
                counts[CURRENT] += n
            elif key in earlier:
                counts[EARLIER] += n
            else:
                counts[UNREADABLE] += n
        out.by_column[name(model, column)] = counts
        out.total.update(counts)
    return out


def _encrypt(kind: str, plain: Any) -> Any:
    if kind == BYTES:
        return atrest.encrypt_bytes(plain)
    if kind == TEXT:
        return atrest.encrypt_text(plain)
    return atrest.encrypt_text(json.dumps(plain, ensure_ascii=False, separators=(",", ":")))


def _decrypt(kind: str, stored: Any) -> Any:
    if kind == BYTES:
        return atrest.decrypt_bytes(stored)
    if kind == TEXT:
        return atrest.decrypt_text(stored)
    return json.loads(atrest.decrypt_text(stored))


def _to_current(kind: str, stored: Any, state: str) -> Any | None:
    """What to store in place of ``stored``; None to leave it."""
    if state == PLAIN:
        return _encrypt(kind, stored)
    if state == EARLIER:
        return _encrypt(kind, _decrypt(kind, stored))
    return None


def _to_plain(kind: str, stored: Any, state: str) -> Any | None:
    return _decrypt(kind, stored) if state in (CURRENT, EARLIER) else None


def _walk(
    db: Session,
    change: Callable[[str, Any, str], Any | None],
    wanted: Callable[[str], str],
    params: dict[str, Any],
    progress: Callable[[str, int], None] | None,
) -> Counter[str]:
    """Go through every evidence column, batch by batch, and store what
    ``change`` gives for each value. ``wanted`` makes, from the SQL for the
    key a value names, the condition that picks the rows worth reading.
    Returns how many values were written, per column."""
    written: Counter[str] = Counter()
    for model, column, kind in EVIDENCE:
        table = model.__table__
        (pk,) = table.primary_key.columns  # every evidence table has one id
        key_of = _expression(kind, column)
        cast = "CAST(:value AS jsonb)" if kind == JSON else ":value"
        last: Any = None
        while True:
            after = f'AND "{pk.name}" > :last' if last is not None else ""
            rows = db.execute(
                text(
                    f'SELECT "{pk.name}", "{column}" FROM "{table.name}" '  # noqa: S608
                    f'WHERE "{column}" IS NOT NULL AND ({wanted(key_of)}) {after} '
                    f'ORDER BY "{pk.name}" LIMIT :batch FOR UPDATE'
                ),
                {
                    **params,
                    "batch": BATCH[kind],
                    **({"last": last} if last is not None else {}),
                },
            ).all()
            if not rows:
                db.commit()
                break
            for row_id, stored in rows:
                if kind == BYTES:
                    stored = bytes(stored)
                new = change(kind, stored, _STATE[kind](stored))
                if new is None:
                    continue
                db.execute(
                    text(
                        f'UPDATE "{table.name}" SET "{column}" = {cast} '  # noqa: S608
                        f'WHERE "{pk.name}" = :id'
                    ),
                    {"value": json.dumps(new) if kind == JSON else new, "id": row_id},
                )
                written[name(model, column)] += 1
            last = rows[-1][0]
            db.commit()
            if progress is not None:
                progress(name(model, column), written[name(model, column)])
    return written


def rotate(db: Session, progress: Callable[[str, int], None] | None = None) -> Counter[str]:
    """Encrypt what is not encrypted, and write what an earlier key
    encrypted again under the key in use. Commits as it goes. Returns how
    many values it wrote, per column."""
    return _walk(
        db,
        _to_current,
        lambda key: f"({key}) <> :current",
        {"current": keys.data_key().id},
        progress,
    )


def decrypt_all(db: Session, progress: Callable[[str, int], None] | None = None) -> Counter[str]:
    """Write every encrypted value plain again (the way back to a version
    from before evidence was encrypted)."""
    return _walk(db, _to_plain, lambda key: f"({key}) <> ''", {}, progress)
