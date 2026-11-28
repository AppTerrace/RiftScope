"""The audit log, pushed to a collector the operator names (a SIEM).

Once a minute (app/sweeps.py) the entries the collector has not taken are
POSTed to ``RS_AUDIT_FORWARD_URL`` as lines of JSON
(``application/x-ndjson``), oldest first, in lots of
``RS_AUDIT_FORWARD_BATCH``. Each line is what the export hands over
(app/audit.py, ``export_line``): the entry with the hash of the one before it
and its own, so that the collector can check the chain without this
installation. The place reached moves only after the collector answered 2xx:
an entry is sent at least once, and never out of order. A push that fails is
tried again after a wait that doubles, up to an hour; the system check says
so (app/system_check.py).

One process pushes at a time, however many API processes run the sweep (an
advisory lock). The address and its key come from the environment — the
operator's: an installation is one testing firm's — never from a request,
and the key is in no log, answer or record; what is kept of the address is a
hash, to tell when it changed. A redirect is not followed: the key is not
handed to another address.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import ssl
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

import httpx
from sqlalchemy import Connection, func, select
from sqlalchemy.orm import Session

from app import audit
from app.config import Settings, get_settings
from app.models import AuditForwardState, AuditLog

log = logging.getLogger("riftscope.audit_forward")

LOCK_KEY = 0x52694677  # "RiFw"
# Lots one run of the sweep sends at most: the rest wait for the next minute.
MAX_LOTS = 20
TIMEOUT_SECONDS = 15.0
FIRST_WAIT = timedelta(minutes=1)
MAX_WAIT = timedelta(hours=1)
_HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}")


def configured(settings: Settings | None = None) -> bool:
    return bool((settings or get_settings()).audit_forward_url.strip())


def problem(settings: Settings | None = None) -> str:
    """What is wrong with the forwarding settings, in a sentence ("" when
    nothing is, or when forwarding is off). Never quotes the address or the
    key."""
    s = settings or get_settings()
    url = s.audit_forward_url.strip()
    if not url:
        return ""
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        return "RS_AUDIT_FORWARD_URL is not an http or https address"
    if parts.scheme == "http" and not s.audit_forward_allow_http:
        return (
            "RS_AUDIT_FORWARD_URL is plain HTTP, which carries the log and its key in the "
            "clear; set RS_AUDIT_FORWARD_ALLOW_HTTP=true for a collector inside the network"
        )
    if parts.username or parts.password:
        return (
            "RS_AUDIT_FORWARD_URL holds a user name or password; give the key in "
            "RS_AUDIT_FORWARD_AUTHORIZATION instead"
        )
    if not _HEADER_NAME.fullmatch(s.audit_forward_header):
        return "RS_AUDIT_FORWARD_HEADER is not a header name"
    if any(c in s.audit_forward_authorization for c in "\r\n\0"):
        return "RS_AUDIT_FORWARD_AUTHORIZATION holds a line break"
    if s.audit_forward_start not in ("beginning", "now"):
        return 'RS_AUDIT_FORWARD_START is neither "beginning" nor "now"'
    if s.audit_forward_ca_file and not os.path.isfile(s.audit_forward_ca_file):
        return "RS_AUDIT_FORWARD_CA_FILE names no file"
    return ""


def where(settings: Settings | None = None) -> str:
    """What may be shown of the collector's address: its scheme, host and
    port. A path or a query can hold a key."""
    parts = urlsplit((settings or get_settings()).audit_forward_url.strip())
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme}://{parts.hostname}{port}" if parts.hostname else ""


def _destination(settings: Settings) -> str:
    return hashlib.sha256(settings.audit_forward_url.strip().encode()).hexdigest()


def behind(db: Session, state: AuditForwardState | None) -> int:
    """Entries the collector has not taken."""
    after = state.last_id if state is not None else 0
    return db.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.id > after)) or 0


def forward(
    db: Session,
    *,
    http: httpx.Client | None = None,
    now: datetime | None = None,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Push what the collector has not taken, as far as one run goes. Returns
    what it did: ``sent``, and ``behind`` or ``failed``; or ``skipped`` /
    ``waiting`` where it sent nothing."""
    s = settings or get_settings()
    if not configured(s):
        return {"skipped": "not configured"}
    if bad := problem(s):
        return {"skipped": bad}
    # A connection of its own holds the lock for the run: the session's goes
    # back to the pool at each commit, and a lock taken on it would go too.
    bind = db.get_bind()
    engine = bind.engine if isinstance(bind, Connection) else bind
    with engine.connect() as lock:
        got = lock.execute(select(func.pg_try_advisory_lock(LOCK_KEY))).scalar()
        lock.commit()
        if not got:
            return {"skipped": "another process is pushing"}
        try:
            return _forward(db, s, http, now or datetime.now(UTC))
        finally:
            db.rollback()
            lock.execute(select(func.pg_advisory_unlock(LOCK_KEY)))
            lock.commit()


def _state(db: Session, s: Settings) -> AuditForwardState:
    state = db.get(AuditForwardState, 1)
    if state is None:
        state = AuditForwardState(id=1, destination="", last_id=0, sent=0, failures=0)
        db.add(state)
    destination = _destination(s)
    if state.destination != destination:
        # A collector named for the first time, or another one: it starts where
        # the settings say, and owes nothing of the last one's troubles.
        start = 0
        if s.audit_forward_start == "now":
            start = db.scalar(select(func.max(AuditLog.id))) or 0
        state.destination, state.last_id, state.sent = destination, start, 0
        state.failures, state.next_try_at, state.failing_since = 0, None, None
        state.last_error, state.last_ok_at = "", None
    db.commit()
    return state


def _forward(db: Session, s: Settings, http: httpx.Client | None, now: datetime) -> dict[str, Any]:
    state = _state(db, s)
    if state.next_try_at is not None and now < state.next_try_at:
        return {"waiting": state.next_try_at.isoformat()}
    client = http or _client(s)
    sent = 0
    try:
        for _ in range(MAX_LOTS):
            rows = list(
                db.scalars(
                    select(AuditLog)
                    .where(AuditLog.id > state.last_id)
                    .order_by(AuditLog.id)
                    .limit(s.audit_forward_batch)
                )
            )
            if not rows:
                break
            body = b"".join(
                json.dumps(audit.export_line(e), sort_keys=True, separators=(",", ":")).encode()
                + b"\n"
                for e in rows
            )
            state.last_try_at = now
            error = _push(client, s, body)
            if error:
                state.failures += 1
                state.failing_since = state.failing_since or now
                wait = min(FIRST_WAIT * 2 ** min(state.failures - 1, 10), MAX_WAIT)
                state.next_try_at = now + wait
                state.last_error = error
                db.commit()
                log.warning("audit log not pushed to %s: %s", where(s), error)
                return {"sent": sent, "failed": error}
            state.last_id = rows[-1].id
            state.sent += len(rows)
            sent += len(rows)
            state.last_ok_at = now
            state.failures, state.failing_since, state.next_try_at = 0, None, None
            state.last_error = ""
            db.commit()
            if len(rows) < s.audit_forward_batch:
                break
    finally:
        if http is None:
            client.close()
    return {"sent": sent, "behind": behind(db, state)}


def _client(s: Settings) -> httpx.Client:
    verify: ssl.SSLContext | bool = True
    if s.audit_forward_ca_file:
        verify = ssl.create_default_context(cafile=s.audit_forward_ca_file)
    return httpx.Client(timeout=TIMEOUT_SECONDS, follow_redirects=False, verify=verify)


def _push(client: httpx.Client, s: Settings, body: bytes) -> str:
    """POST one lot. Returns what went wrong, in words that hold neither the
    address nor the key ("" when the collector took it)."""
    headers = {"Content-Type": "application/x-ndjson", "User-Agent": "RiftScope audit forwarder"}
    if s.audit_forward_authorization:
        headers[s.audit_forward_header] = s.audit_forward_authorization
    try:
        r = client.post(s.audit_forward_url.strip(), content=body, headers=headers)
    except httpx.TimeoutException:
        return f"the collector did not answer within {TIMEOUT_SECONDS:.0f} seconds"
    except httpx.HTTPError as exc:
        return f"the collector could not be reached ({type(exc).__name__})"
    if 200 <= r.status_code < 300:
        return ""
    if 300 <= r.status_code < 400:
        return f"the collector answered HTTP {r.status_code}, a redirect, which is not followed"
    return f"the collector answered HTTP {r.status_code}"
