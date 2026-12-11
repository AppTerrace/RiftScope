"""The record of what went through an agent.

Every tool call leaves one line in the audit log (``agent.tool``): who, through
which token (its display prefix, added by app/audit.py), which tool, what it
was about, how it ended, and how much was masked. Never the arguments: an
argument can hold what a tester typed.

The AI oversight record (app/ai/service.py ``oversight``) is made from those
lines too, so that an auditor sees what left through an agent beside what
left to a hosted model. RiftScope cannot know which model read a tool's
answer, so every such row counts as having left the installation. (The
built-in chat is the exception: it knows its model, and writes its own rows.)
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.agent_tools.base import Run
from app.models import AuditLog, Project, User

ACTION = "agent.tool"
# How the oversight record names the front a row came through.
MODE = "agent_access"
# Fronts that write the oversight record themselves. The built-in chat
# (app/ai/ask) knows which model read its tools' answers and whether that
# model is outside the installation, and says so in one row a question; its
# calls stay in the audit log like every other.
OWN_RECORD = frozenset({"ask"})

_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


def tool_call(
    db: Session,
    user: User,
    run: Run,
    *,
    tool: str,
    kind: str,
    outcome: str,
    code: str = "",
    items: int | None = None,
    size: int = 0,
) -> None:
    """Write the line of one call. The caller commits."""
    audit.record(
        db,
        actor=user,
        action=ACTION,
        entity_type=run.entity_type or "agent_tool",
        entity_id=run.entity_id,
        project_id=run.project_id,
        target_id=run.target_id,
        ip=run.ip,
        details={
            # A name an agent made up is not written down as it came.
            "tool": tool if _NAME.match(tool) else "(unknown)",
            "kind": kind,
            "front": run.front,
            "outcome": outcome,
            **({"code": code} if code else {}),
            **({"items": items} if items is not None else {}),
            "bytes": size,
            # How many values were masked before the answer left, by kind.
            "masked": dict(sorted(run.masked.items())),
            "untrusted_texts": run.fenced,
        },
    )


def oversight_rows(
    db: Session, *, since: datetime, limit: int, only: Sequence[Any] = ()
) -> list[dict[str, Any]]:
    """One row per answered tool call since ``since``, newest first, in the
    shape of the oversight record's rows. ``only``: further conditions on
    the audit entries, for a reader who may not see every project."""
    rows = db.execute(
        select(AuditLog, Project.name)
        .outerjoin(Project, Project.id == AuditLog.project_id)
        .where(AuditLog.action == ACTION, AuditLog.created_at >= since, *only)
        .order_by(AuditLog.id.desc())
        .limit(limit)
    ).all()
    asked = {line.actor_id for line, _ in rows if line.actor_id is not None}
    people = (
        {u.id: u.name or u.email for u in db.scalars(select(User).where(User.id.in_(asked)))}
        if asked
        else {}
    )
    out: list[dict[str, Any]] = []
    for line, project_name in rows:
        details = line.details if isinstance(line.details, dict) else {}
        if details.get("outcome") != "ok":
            continue  # refused or failed: nothing left
        if details.get("front") in OWN_RECORD:
            continue  # in that front's own rows
        masked = details.get("masked")
        counts = (
            {str(k): int(v) for k, v in masked.items() if isinstance(v, int)}
            if isinstance(masked, dict)
            else {}
        )
        proposes = details.get("kind") == "propose"
        out.append(
            {
                "id": f"agent-{line.id}",
                "source": MODE,
                "created_at": line.created_at,
                "agent": str(details.get("tool") or ""),
                "subject_type": "" if line.entity_type == "agent_tool" else line.entity_type,
                "subject_id": line.entity_id or "",
                "project": project_name or "",
                # Nothing of what was read is repeated here.
                "title": "",
                "mode": MODE,
                # The model of whoever connected: not known to RiftScope.
                "model": "",
                "left_installation": True,
                "masked": sum(counts.values()),
                "masked_kinds": ", ".join(f"{k}: {v}" for k, v in sorted(counts.items()) if v),
                "requested_by": (people.get(line.actor_id) if line.actor_id else None)
                or line.actor_email,
                "via_token": str(details.get("via_token") or ""),
                # A read has nothing to decide. What a propose tool left is
                # decided where it waits (a plan, a proposal, a draft).
                "status": "proposed" if proposes else "read",
                "decided_by": "",
                "decided_at": None,
                "minutes_to_decision": None,
                "decision_note": "",
                "applied_as": "",
            }
        )
    return out
