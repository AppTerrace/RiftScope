"""Agent access: the switch (Admin → Agent access) and the endpoint.

``GET``/``PUT /system/agent-access`` are the switch: an administrator's, set
by a signed-in person, written to the audit log (app/agent_access.py).

``POST /mcp`` is the endpoint an agent's client connects to. Its sign-in is
its own: a personal API token in the Authorization header and nothing else,
never a session cookie. A read-only token may post here (the protocol posts
to read) and gets the read tools only. In order, a request is refused when it
carries no valid token; when the token's owner is a client viewer; when agent
access is off, or held off by the server; when the licence does not include
it; when the token has made too many requests in the last minute. Only then
is the protocol's SDK loaded (app/agent_mcp.py) and the request handed to it.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from starlette.responses import Response
from starlette.types import Receive, Scope, Send

from app import agent_access, agent_tools, api_tokens, entitlements, sessions
from app.config import get_settings
from app.db import get_sessionmaker
from app.deps import DbSession, HumanOnly, client_ip, require
from app.entitlements import Feature
from app.models import User
from app.rbac import Permission

router = APIRouter(tags=["agent access"])

Manager = Annotated[User, Depends(require(Permission.SYSTEM_MANAGE))]


class AgentToolOut(BaseModel):
    name: str
    title: str
    # "read" or "propose".
    kind: str
    permission: str


class AgentAccessOut(BaseModel):
    # What an administrator saved.
    enabled: bool
    # Whether the endpoint answers now.
    on: bool
    # Why the server holds it off whatever is saved ("" when it does not).
    held_off: str
    # Whether the licence includes agent access.
    licensed: bool
    # The endpoint's path on this installation's address.
    endpoint: str
    calls_per_minute: int
    updated_at: datetime | None
    updated_by_name: str
    tools: list[AgentToolOut]


class AgentAccessIn(BaseModel):
    enabled: bool


def _out(db: DbSession) -> AgentAccessOut:
    held = agent_access.state(db)
    licensed = entitlements.current(db).has(Feature.AGENT_ACCESS)
    return AgentAccessOut(
        enabled=held.enabled,
        on=held.on and licensed,
        held_off=held.held_off,
        licensed=licensed,
        endpoint=agent_access.ENDPOINT_PATH,
        calls_per_minute=get_settings().mcp_calls_per_minute,
        updated_at=held.updated_at,
        updated_by_name=held.updated_by_name,
        tools=[
            AgentToolOut(
                name=t.name, title=t.title, kind=t.kind.value, permission=t.permission.value
            )
            for t in agent_tools.TOOLS
        ],
    )


@router.get("/system/agent-access", response_model=AgentAccessOut)
def get_agent_access(_: Manager, db: DbSession) -> AgentAccessOut:
    return _out(db)


@router.put("/system/agent-access", response_model=AgentAccessOut, dependencies=[HumanOnly])
def put_agent_access(
    body: AgentAccessIn, actor: Manager, db: DbSession, request: Request
) -> AgentAccessOut:
    """Turn agent access on or off. On is refused where the licence does not
    include it or the server holds it off; off is always accepted."""
    if body.enabled:
        entitlements.assert_feature(entitlements.current(db), Feature.AGENT_ACCESS)
        reason = agent_access.held_off()
        if reason:
            raise HTTPException(status.HTTP_409_CONFLICT, reason)
    agent_access.set_enabled(db, actor, body.enabled, ip=client_ip(request))
    db.commit()
    return _out(db)


# ── The endpoint ────────────────────────────────────────────────────────────


@entitlements.declares(Feature.AGENT_ACCESS)
def agent_caller(request: Request) -> agent_access.Caller:
    """Sign a request to the endpoint in, or refuse it (see the module's
    words for the order). Uses a database session of its own and gives it
    back before the protocol is spoken."""
    raw = api_tokens.bearer_token(request)
    settings = get_settings()
    if raw is None or sessions.has_session_cookie(request):
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Agent access takes a personal API token and nothing else: Authorization: Bearer rs_…",
            headers={"WWW-Authenticate": "Bearer"},
        )
    with get_sessionmaker()() as db:
        token = api_tokens.resolve(db, raw)
        user = token.user
        if not agent_tools.is_staff(user):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Agent access is for staff accounts")
        held = agent_access.state(db, settings)
        if not held.on:
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                held.held_off
                or "Agent access is off. An administrator turns it on under Admin → Agent access.",
            )
        entitlements.assert_feature(entitlements.current(db), Feature.AGENT_ACCESS)
        wait = agent_access.limiter.wait_seconds(token.id, settings.mcp_calls_per_minute)
        if wait:
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS,
                f"This token made {settings.mcp_calls_per_minute} requests in the last "
                "minute. Try again shortly.",
                headers={"Retry-After": str(wait)},
            )
        api_tokens.touch(token)
        caller = agent_access.Caller(
            user_id=user.id,
            token_prefix=token.prefix,
            read_only=bool(token.read_only),
            ip=client_ip(request),
        )
    # Loaded here, off the event loop, the first time a request gets this far.
    import app.agent_mcp  # noqa: F401

    return caller


class _Protocol(Response):
    """An answer the protocol's SDK writes itself: it reads the request and
    sends the response through the connection it is given."""

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        from app import agent_mcp

        await agent_mcp.handle(scope, receive, send)


@router.post("/mcp", response_class=Response, summary="Model Context Protocol endpoint")
async def mcp_endpoint(
    request: Request, caller: Annotated[agent_access.Caller, Depends(agent_caller)]
) -> Response:
    """Answers the Model Context Protocol (Streamable HTTP, without state)
    for the agent tools, as the token's owner."""
    request.state.agent_caller = caller
    return _Protocol()
