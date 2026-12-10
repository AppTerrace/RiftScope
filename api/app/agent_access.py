"""Agent access: whether an outside agent may read and propose here.

RiftScope answers the Model Context Protocol at ``POST /api/mcp``
(app/routers/agent_access.py), so that an agent a tester already works with
can read a project and prepare work in it. What a tool returns goes to the
model of whoever connects, and RiftScope cannot know which model that is. So
it is a switch a person sets, off until an administrator turns it on:

- one row (``AgentAccessSettingsRow``, id=1) holds what the administrator
  chose on System → Agent access; no row is off;
- ``RS_MCP_ENABLED=false`` holds it off whatever is saved, and so does
  ``RS_AIR_GAPPED=true`` unless the operator set ``RS_MCP_ENABLED=true``
  (their agents run a model inside the network);
- every change is in the audit log.

The switch says whether the endpoint answers at all. Who may call it, and
what each tool may do, is the token's owner's own rights (app/agent_tools).

This module also keeps the count of requests each token made in the last
minute. One API process serves the endpoint (deploy/Dockerfile.api), so the
count is kept in memory.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy.orm import Session

from app import audit
from app.config import Settings, get_settings
from app.models import AgentAccessSettingsRow, User

# The route the endpoint is served at, under the API's prefix.
ENDPOINT_PATH = "/api/mcp"


def held_off(settings: Settings | None = None) -> str:
    """Why this server holds agent access off whatever an administrator
    saved ("" when it does not)."""
    s = settings or get_settings()
    if s.mcp_enabled is False:
        return "RS_MCP_ENABLED=false holds agent access off on this server"
    if s.air_gapped and s.mcp_enabled is None:
        return (
            "This installation is air-gapped (RS_AIR_GAPPED=true): what a tool returns "
            "goes to the model of whoever connects. Set RS_MCP_ENABLED=true if those "
            "models run inside the network"
        )
    return ""


@dataclass(frozen=True)
class State:
    # What an administrator saved.
    enabled: bool
    # Why the server holds it off all the same ("" when it does not).
    held_off: str
    updated_at: datetime | None = None
    updated_by_name: str = ""

    @property
    def on(self) -> bool:
        """Whether the endpoint answers."""
        return self.enabled and not self.held_off


def state(db: Session, settings: Settings | None = None) -> State:
    row = db.get(AgentAccessSettingsRow, 1)
    who = db.get(User, row.updated_by) if row is not None and row.updated_by else None
    return State(
        enabled=bool(row.enabled) if row is not None else False,
        held_off=held_off(settings),
        updated_at=row.updated_at if row is not None else None,
        updated_by_name=(who.name or who.email) if who is not None else "",
    )


def set_enabled(db: Session, actor: User, enabled: bool, *, ip: str = "") -> State:
    """Save the switch and write the change to the audit log. The caller
    commits. Saving what is already saved writes nothing."""
    row = db.get(AgentAccessSettingsRow, 1)
    before = bool(row.enabled) if row is not None else False
    if row is None:
        row = AgentAccessSettingsRow(id=1, enabled=enabled, updated_by=actor.id)
        db.add(row)
    elif before != enabled:
        row.enabled = enabled
        row.updated_by = actor.id
    if before != enabled:
        db.flush()
        audit.record(
            db,
            actor=actor,
            action="agent_access.update",
            entity_type="agent_access",
            entity_id="1",
            ip=ip,
            details={"enabled": enabled, "was": before},
        )
    return state(db)


@dataclass(frozen=True)
class Caller:
    """Who a request to the endpoint is from, as its sign-in found it."""

    user_id: uuid.UUID
    token_prefix: str
    read_only: bool
    ip: str


class RateLimiter:
    """At most ``per_minute`` requests a minute for each key (a token's id)."""

    WINDOW_S = 60.0

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seen: dict[uuid.UUID, deque[float]] = {}

    def wait_seconds(self, key: uuid.UUID, per_minute: int, now: float | None = None) -> int:
        """0 when this request may go ahead (and is counted); otherwise how
        many seconds until the oldest counted request leaves the window."""
        now = time.monotonic() if now is None else now
        with self._lock:
            seen = self._seen.setdefault(key, deque())
            while seen and now - seen[0] >= self.WINDOW_S:
                seen.popleft()
            if len(seen) >= per_minute:
                return max(1, int(self.WINDOW_S - (now - seen[0]) + 0.999))
            seen.append(now)
            if len(self._seen) > 4096:
                # Tokens that stopped calling: nothing to remember of them.
                for other in [k for k, v in self._seen.items() if not v]:
                    del self._seen[other]
            return 0

    def reset(self) -> None:
        with self._lock:
            self._seen.clear()


limiter = RateLimiter()
