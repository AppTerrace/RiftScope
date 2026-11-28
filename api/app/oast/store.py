"""The hits, what each token was for, and the listener's heartbeat, in the
database.

The listener writes the hits; whichever process runs a scan writes what its
tokens are for and reads the hits; the pass that files late callbacks
(app/oast/late.py) reads both. Times are the database's own, written and
compared with its clock, as the executors' heartbeats are
(app/scanning/monitor.py).
"""

from __future__ import annotations

import socket
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import delete, func, select, text, update
from sqlalchemy.orm import Session

from app.models import OobHit, OobListener, OobProbe
from app.scanning.normalize import redact, storable

# Hits kept for one token: the first few say all there is to say.
MAX_HITS_PER_TOKEN = 5
# A listener that has not reported for this long is taken as gone.
HEARTBEAT_SECONDS = 20
STALE_AFTER_SECONDS = 75
# Hits older than this are removed by the listener — and with them what the
# tokens of that age were for: a callback is matched to its probe for as long
# as callbacks are kept, and no longer.
KEEP_DAYS = 7
# How a callback came: a request for the address, or a lookup of its name.
HTTP, DNS = "http", "dns"
# Which says more. A finding filed for a lookup is raised by a request.
RANK = {"": 0, DNS: 1, HTTP: 2}


@dataclass(frozen=True)
class Hit:
    token: str
    received_at: datetime
    remote_addr: str
    method: str
    path: str
    user_agent: str
    kind: str = HTTP


def record(
    db: Session,
    token: str,
    remote_addr: str,
    method: str,
    path: str,
    agent: str,
    kind: str = HTTP,
) -> bool:
    """Write one hit down, unless the token already has as many of its kind
    as are kept. What the request said is whatever its sender chose: cut to
    the column, and without the characters the database cannot hold.

    Each kind has its own allowance: a resolver that asks five times for a
    name must not use up the room the request that follows would be written
    in."""
    kind = DNS if kind == DNS else HTTP
    held = (
        db.scalar(
            select(func.count())
            .select_from(OobHit)
            .where(OobHit.token == token, OobHit.kind == kind)
        )
        or 0
    )
    if held >= MAX_HITS_PER_TOKEN:
        return False
    db.add(
        OobHit(
            token=token,
            remote_addr=storable(remote_addr)[:64],
            method=storable(method)[:16],
            path=storable(path)[:300],
            user_agent=storable(agent)[:200],
            kind=kind,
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
            out.setdefault(row.token, []).append(_hit(row))
    return out


def _hit(row: OobHit) -> Hit:
    return Hit(
        row.token,
        row.received_at,
        row.remote_addr,
        row.method,
        row.path,
        row.user_agent,
        row.kind or HTTP,
    )


def remember(
    db: Session,
    token: str,
    *,
    target_id: uuid.UUID | None,
    scan_id: uuid.UUID | None,
    owner: str,
    endpoint: str,
    param: str,
    sent: str,
    sent_at: datetime | None = None,
    mask: Callable[[str], str] | None = None,
) -> None:
    """Write down what ``token`` is for. Nothing a probe carried is kept but
    the place it went to and the callback address itself; even so, what is
    written passes through the run's own mask (``mask``), as a line of its
    request log does, and the words about how it was sent through the
    patterns stored evidence passes through (app/redaction.py)."""
    if target_id is None:
        return

    def safe(value: str) -> str:
        value = storable(value)
        return mask(value) if mask is not None else value

    db.add(
        OobProbe(
            token=token,
            target_id=target_id,
            scan_id=scan_id,
            owner=storable(owner)[:40],
            # The place, as a finding of the run would name it: the two must
            # be the same text for a late finding to be the same finding.
            endpoint=safe(endpoint)[:2048],
            param=safe(param)[:200],
            sent=redact(safe(sent))[:2000],
            **({"sent_at": sent_at} if sent_at is not None else {}),
        )
    )
    db.commit()


def mark_filed(db: Session, tokens: list[str], kind: str, target_ips: list[str]) -> None:
    """A run reported these tokens' callbacks of ``kind``: the late pass has
    nothing to file for them unless a stronger one comes. The addresses the
    target answered the run from are kept with them, for telling whether a
    later callback came from the target itself."""
    if not tokens:
        return
    weaker = [k for k, rank in RANK.items() if rank < RANK.get(kind, 0)]
    db.execute(
        update(OobProbe)
        .where(OobProbe.token.in_(tokens), OobProbe.filed.in_(weaker))
        .values(filed=kind)
    )
    if target_ips:
        db.execute(
            update(OobProbe)
            .where(OobProbe.token.in_(tokens))
            .values(target_ips=[storable(ip)[:64] for ip in target_ips[:50]])
        )
    db.commit()


def beat(db: Session, port: int, started_at: datetime | None = None, dns_port: int = 0) -> None:
    """The listener's "I am here", with the database's clock. ``dns_port``:
    where its DNS responder answers (0: it answers no DNS)."""
    now: datetime = db.execute(select(func.now())).scalar_one()
    row = db.get(OobListener, 1)
    if row is None:
        row = OobListener(id=1, started_at=started_at or now, last_seen_at=now)
        db.add(row)
    elif started_at is not None:
        row.started_at = started_at
    row.hostname = socket.gethostname()[:255]
    row.port = port
    row.dns_port = dns_port
    row.last_seen_at = now
    db.commit()


def listening(db: Session) -> bool:
    """Whether a listener has reported lately."""
    age = db.scalar(
        text("SELECT EXTRACT(EPOCH FROM (now() - last_seen_at)) FROM oob_listener WHERE id = 1")
    )
    return age is not None and float(age) <= STALE_AFTER_SECONDS


def answering_dns(db: Session) -> bool:
    """Whether a listener that has reported lately answers DNS too: only
    then is a probe handed a name under the zone — a name nobody answers for
    would not be fetched either."""
    row = db.execute(
        text(
            "SELECT dns_port, EXTRACT(EPOCH FROM (now() - last_seen_at)) "
            "FROM oob_listener WHERE id = 1"
        )
    ).first()
    return row is not None and int(row[0] or 0) > 0 and float(row[1]) <= STALE_AFTER_SECONDS


def purge(db: Session) -> int:
    """Remove the hits older than are kept, and what the tokens of that age
    were for. Returns how many hits went."""
    old = func.now() - text(f"interval '{int(KEEP_DAYS)} days'")
    done = db.execute(delete(OobHit).where(OobHit.received_at < old))
    db.execute(delete(OobProbe).where(OobProbe.sent_at < old))
    db.commit()
    return int(getattr(done, "rowcount", 0) or 0)
