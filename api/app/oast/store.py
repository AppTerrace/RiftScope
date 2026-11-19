"""The hits and the listener's heartbeat, in the database.

The listener writes; whichever process runs a scan reads. Times are the
database's own, written and compared with its clock, as the executors'
heartbeats are (app/scanning/monitor.py).
"""

from __future__ import annotations

import socket
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import delete, func, select, text
from sqlalchemy.orm import Session

from app.models import OobHit, OobListener
from app.scanning.normalize import storable

# Hits kept for one token: the first few say all there is to say.
MAX_HITS_PER_TOKEN = 5
# A listener that has not reported for this long is taken as gone.
HEARTBEAT_SECONDS = 20
STALE_AFTER_SECONDS = 75
# Hits older than this are removed by the listener.
KEEP_DAYS = 7


@dataclass(frozen=True)
class Hit:
    token: str
    received_at: datetime
    remote_addr: str
    method: str
    path: str
    user_agent: str


def record(db: Session, token: str, remote_addr: str, method: str, path: str, agent: str) -> bool:
    """Write one hit down, unless the token already has as many as are kept.
    What the request said is whatever its sender chose: cut to the column, and
    without the characters the database cannot hold."""
    held = db.scalar(select(func.count()).select_from(OobHit).where(OobHit.token == token)) or 0
    if held >= MAX_HITS_PER_TOKEN:
        return False
    db.add(
        OobHit(
            token=token,
            remote_addr=storable(remote_addr)[:64],
            method=storable(method)[:16],
            path=storable(path)[:300],
            user_agent=storable(agent)[:200],
        )
    )
    db.commit()
    return True


def hits_for(db: Session, tokens: list[str]) -> dict[str, list[Hit]]:
    """The hits of each of ``tokens`` that has any, oldest first."""
    out: dict[str, list[Hit]] = {}
    for start in range(0, len(tokens), 500):
        rows = db.scalars(
            select(OobHit).where(OobHit.token.in_(tokens[start : start + 500])).order_by(OobHit.id)
        )
        for row in rows:
            out.setdefault(row.token, []).append(
                Hit(
                    row.token,
                    row.received_at,
                    row.remote_addr,
                    row.method,
                    row.path,
                    row.user_agent,
                )
            )
    return out


def beat(db: Session, port: int, started_at: datetime | None = None) -> None:
    """The listener's "I am here", with the database's clock."""
    now: datetime = db.execute(select(func.now())).scalar_one()
    row = db.get(OobListener, 1)
    if row is None:
        row = OobListener(id=1, started_at=started_at or now, last_seen_at=now)
        db.add(row)
    elif started_at is not None:
        row.started_at = started_at
    row.hostname = socket.gethostname()[:255]
    row.port = port
    row.last_seen_at = now
    db.commit()


def listening(db: Session) -> bool:
    """Whether a listener has reported lately."""
    age = db.scalar(
        text("SELECT EXTRACT(EPOCH FROM (now() - last_seen_at)) FROM oob_listener WHERE id = 1")
    )
    return age is not None and float(age) <= STALE_AFTER_SECONDS


def purge(db: Session) -> int:
    done = db.execute(
        delete(OobHit).where(
            OobHit.received_at < func.now() - text(f"interval '{int(KEEP_DAYS)} days'")
        )
    )
    db.commit()
    return int(getattr(done, "rowcount", 0) or 0)
