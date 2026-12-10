"""End to end: the protocol SDK's own client speaks to the running app.

The application is served by uvicorn on a local port, as it runs, and the
client is the SDK's: it initializes, lists the tools, reads a seeded
project's findings, plans a scan and sees it wait for a person's approval.
Both shapes of the protocol are spoken: the one that begins with
``initialize`` (revision 2025-11-25) and the one that sends each request by
itself (2026-07-28).
"""

from __future__ import annotations

import asyncio
import socket
import threading
import time
import uuid
from collections.abc import Iterator
from typing import Any

import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from sqlalchemy import select

from app import agent_access
from app.enums import ScanStatus
from app.main import create_app
from app.models import AuditLog, Scan
from app.rbac import Role
from tests import agent_seed
from tests.agent_seed import mint, turn_on


@pytest.fixture
def served() -> Iterator[str]:
    """The application on a local port; its address."""
    agent_access.limiter.reset()
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    # No start-up work (the scan queue, the sweeps): the tests' other clients
    # run without it too.
    server = uvicorn.Server(
        uvicorn.Config(
            create_app(), host="127.0.0.1", port=port, log_level="warning", lifespan="off"
        )
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not server.started:
        assert time.monotonic() < deadline, "the application did not start"
        time.sleep(0.02)
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(10)


async def _session(base: str, token: str, mode: str) -> dict[str, Any]:
    """What an agent does in one sitting, and what it saw."""
    seen: dict[str, Any] = {}
    async with (
        httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}, trust_env=False) as http,
        Client(streamable_http_client(f"{base}/api/mcp", http_client=http), mode=mode) as client,
    ):
        seen["protocol"] = client.session.protocol_version
        listed = await client.list_tools()
        seen["tools"] = [t.name for t in listed.tools]
        seen["plan_scan"] = next(t for t in listed.tools if t.name == "plan_scan")

        projects = await client.call_tool("list_projects", {})
        seen["projects"] = projects.structured_content
        project_id = projects.structured_content["items"][0]["id"]
        findings = await client.call_tool("list_findings", {"project_id": project_id})
        seen["findings"] = findings.structured_content
        first = findings.structured_content["items"][0]
        one = await client.call_tool("get_finding", {"finding_id": first["id"]})
        seen["finding"] = one.structured_content

        planned = await client.call_tool(
            "plan_scan",
            {"target_id": first["target_id"], "profile": "quick", "note": "asked through an agent"},
        )
        seen["planned"] = planned.structured_content
        seen["planned_failed"] = planned.is_error
        waiting = await client.call_tool(
            "get_scan", {"scan_id": planned.structured_content["scan_id"]}
        )
        seen["waiting"] = waiting.structured_content

        # What an agent cannot do: there is no such tool.
        nope = await client.call_tool("approve_scan", {"scan_id": seen["planned"]["scan_id"]})
        seen["approve"] = (nope.is_error, nope.structured_content)
    return seen


@pytest.mark.parametrize(
    ("mode", "revision"),
    [("legacy", "2025-11-25"), ("auto", "2026-07-28"), ("2026-07-28", "2026-07-28")],
)
def test_an_agent_reads_a_project_and_plans_a_scan(
    mode, revision, served, db, make_user, make_target
) -> None:
    w = agent_seed.world(db, make_user, make_target)
    turn_on(db, make_user(Role.ADMIN))
    token = mint(db, w.lead)

    seen = asyncio.run(_session(served, token, mode))

    assert seen["protocol"] == revision
    assert seen["tools"][0] == "list_projects" and len(seen["tools"]) == 16
    assert "target_id" in seen["plan_scan"].input_schema["required"]
    assert seen["projects"]["items"][0]["name"] == "Q4 External Assessment"
    # The seeded project's findings, the most severe first.
    assert [f["id"] for f in seen["findings"]["items"]] == [
        str(w.xss.id),
        str(w.lead_only.id),
        str(w.header.id),
    ]
    fence = seen["finding"]["untrusted_fence"]
    assert seen["finding"]["untrusted_evidence"].startswith(f"<<<DATA:{fence} label=evidence>>>")
    assert "eyJhbGciOiJIUzI1NiJ9" not in str(seen["finding"])

    # The plan waits for a person: nothing started, nobody approved.
    assert seen["planned_failed"] is False
    assert seen["planned"]["status"] == "awaiting_approval"
    assert seen["waiting"]["status"] == "awaiting_approval"
    assert seen["waiting"]["waiting_for"] == "a person's approval"
    scan = db.get(Scan, uuid.UUID(seen["planned"]["scan_id"]))
    assert scan.status == ScanStatus.AWAITING_APPROVAL and scan.requested_by == w.lead.id
    assert scan.approved_by is None and scan.started_at is None and scan.requests_made == 0
    assert scan.plan["request_note"] == "asked through an agent"
    assert seen["approve"] == (
        True,
        {"error": {"code": "unknown_tool", "message": seen["approve"][1]["error"]["message"]}},
    )

    # The token that planned it cannot approve it on the API either.
    r = httpx2.post(
        f"{served}/api/scans/{scan.id}/approve",
        headers={"Authorization": f"Bearer {token}"},
        json={},
        trust_env=False,
    )
    assert r.status_code == 403 and "signed-in person" in r.json()["detail"]
    db.refresh(scan)
    assert scan.status == ScanStatus.AWAITING_APPROVAL

    # All of it is in the audit log, under the person and the token.
    lines = db.scalars(
        select(AuditLog).where(AuditLog.action == "agent.tool").order_by(AuditLog.id)
    ).all()
    assert [(line.details["tool"], line.details["outcome"]) for line in lines] == [
        ("list_projects", "ok"),
        ("list_findings", "ok"),
        ("get_finding", "ok"),
        ("plan_scan", "ok"),
        ("get_scan", "ok"),
        ("approve_scan", "refused"),
    ]
    assert {line.details["via_token"] for line in lines} == {token[:11]}
    assert {line.actor_id for line in lines} == {w.lead.id}
    assert {line.ip for line in lines} == {"127.0.0.1"}


def test_without_a_token_the_client_is_turned_away(served, db, make_user) -> None:
    turn_on(db, make_user(Role.ADMIN))

    async def connect() -> None:
        async with (
            httpx2.AsyncClient(trust_env=False) as http,
            Client(streamable_http_client(f"{served}/api/mcp", http_client=http), mode="legacy"),
        ):
            pass

    # The SDK's client cannot begin: the server's answer is an error to it.
    with pytest.raises(BaseException):  # noqa: B017, PT011 — the SDK's own error types
        asyncio.run(connect())
    # What the server answered: 401, with how to sign in.
    r = httpx2.post(
        f"{served}/api/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        trust_env=False,
    )
    assert r.status_code == 401 and r.headers["WWW-Authenticate"] == "Bearer"
    assert db.scalar(select(AuditLog.id).where(AuditLog.action == "agent.tool")) is None
