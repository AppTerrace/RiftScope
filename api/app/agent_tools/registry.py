"""The list of tools, and the one way to call one.

:func:`call` is what every front goes through. It decides, in this order and
before the tool runs: that the tool exists; that the caller is staff (a
client viewer has the client portal, not an agent); that a read-only token
asks for a read tool; that the caller's role holds the tool's permission
(app/rbac.py); that the licence has what the tool needs. Then it checks the
arguments, runs the tool as that person, and writes the call's line in the
audit log whether it was answered or refused.

The tools call the functions of the API's routes directly, which skips the
checks FastAPI would run in front of them. Those are the checks listed above,
made here instead; tests/test_agent_tools_guard.py holds every tool to the
routes it names.
"""

from __future__ import annotations

import json
from typing import Any

from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app import api_tokens, entitlements
from app.agent_tools import record
from app.agent_tools.base import UNTRUSTED_NOTE, Kind, Run, Tool, ToolError, running
from app.agent_tools.proposes import PROPOSE_TOOLS
from app.agent_tools.reads import READ_TOOLS
from app.models import User
from app.offline.service import LicenseBlock
from app.rbac import Role, has_permission

TOOLS: tuple[Tool, ...] = READ_TOOLS + PROPOSE_TOOLS
BY_NAME: dict[str, Tool] = {t.name: t for t in TOOLS}

# What an HTTP status a route's function raised means for a tool's caller.
_CODES = {404: "not_found", 422: "invalid_arguments", 429: "too_many"}


def is_staff(user: User) -> bool:
    return Role(user.role) is not Role.CLIENT_VIEWER


def _why_not(
    tool: Tool, user: User, read_only: bool, ent: entitlements.Entitlements
) -> ToolError | None:
    """Why ``user`` may not call ``tool`` (None when they may)."""
    if not is_staff(user):
        return ToolError("not_allowed", "Agent access is for staff accounts")
    if tool.kind is Kind.PROPOSE and read_only:
        return ToolError("read_only", f"{tool.name} writes: it needs a token that is not read-only")
    if not has_permission(Role(user.role), tool.permission):
        return ToolError("not_allowed", f"{tool.name} needs the permission {tool.permission.value}")
    if tool.feature is not None and not ent.has(tool.feature):
        return ToolError("not_licensed", str(entitlements.feature_block(ent, tool.feature)))
    return None


def visible_to(db: Session, user: User, *, read_only: bool = False) -> list[Tool]:
    """The tools ``user`` may call, in the order they are declared."""
    ent = entitlements.current(db)
    return [t for t in TOOLS if _why_not(t, user, read_only, ent) is None]


def _words(detail: Any) -> str:
    """What a route's refusal says, as one line."""
    if isinstance(detail, dict):
        message = str(detail.get("message") or "Refused")
        reasons = detail.get("reasons")
        if isinstance(reasons, list) and reasons:
            message += ": " + "; ".join(str(r) for r in reasons[:10])
        return message[:1000]
    return str(detail)[:1000]


def _invalid(e: ValidationError) -> str:
    parts = []
    for err in e.errors()[:8]:
        where = ".".join(str(p) for p in err.get("loc", ()))
        parts.append(f"{where}: {err.get('msg', 'invalid')}" if where else str(err.get("msg")))
    return "; ".join(parts)[:1000]


def _items(result: dict[str, Any]) -> int | None:
    items = result.get("items")
    return len(items) if isinstance(items, list) else None


def call(
    db: Session,
    user: User,
    name: str,
    arguments: dict[str, Any] | None,
    *,
    front: str,
    read_only: bool = False,
    ip: str = "",
) -> dict[str, Any]:
    """Run the tool ``name`` as ``user`` and return its result, or raise
    :class:`ToolError`. Commits: the call's line in the audit log, and what a
    propose tool wrote."""
    return call_as(db, user, name, arguments, front=front, read_only=read_only, ip=ip)[0]


def call_as(
    db: Session,
    user: User,
    name: str,
    arguments: dict[str, Any] | None,
    *,
    front: str,
    read_only: bool = False,
    ip: str = "",
) -> tuple[dict[str, Any], Run]:
    """:func:`call`, with what the call turned out to be beside its result
    (:class:`Run`): what it was about and how much was masked in it. For a
    front that keeps a record of its own (the built-in chat counts what was
    masked before its model read anything)."""
    run = Run(front=front, ip=ip, via_token=api_tokens.via_token(user) or "")
    tool = BY_NAME.get(name)
    try:
        if tool is None:
            raise ToolError("unknown_tool", "No such tool. List the tools to see their names.")
        refusal = _why_not(tool, user, read_only, entitlements.current(db))
        if refusal is not None:
            raise refusal
        try:
            args = tool.args.model_validate(arguments or {})
        except ValidationError as e:
            raise ToolError("invalid_arguments", _invalid(e)) from e
        with running(run):
            try:
                result = tool.run(db, user, args)
            except ValidationError as e:
                raise ToolError("invalid_arguments", _invalid(e)) from e
            except HTTPException as e:
                code = _CODES.get(e.status_code, "refused" if e.status_code < 500 else "failed")
                raise ToolError(code, _words(e.detail)) from e
            except LicenseBlock as e:
                raise ToolError("not_licensed", e.message) from e
    except ToolError as e:
        db.rollback()
        record.tool_call(
            db,
            user,
            run,
            tool=name,
            kind=tool.kind.value if tool is not None else "",
            outcome="refused",
            code=e.code,
        )
        db.commit()
        raise
    except Exception:
        db.rollback()
        record.tool_call(
            db,
            user,
            run,
            tool=name,
            kind=tool.kind.value if tool is not None else "",
            outcome="failed",
            code="failed",
        )
        db.commit()
        raise

    if run.fenced:
        result = {
            **result,
            "untrusted_fence": run.fence,
            "untrusted_note": UNTRUSTED_NOTE.format(fence=run.fence),
        }
    size = len(json.dumps(result, default=str, separators=(",", ":")))
    record.tool_call(
        db,
        user,
        run,
        tool=tool.name,
        kind=tool.kind.value,
        outcome="ok",
        items=_items(result),
        size=size,
    )
    db.commit()
    return result, run
