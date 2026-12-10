"""Agent access: the switch and the endpoint (app/routers/agent_access.py).

Off until an administrator turns it on, signed in; held off by the server's
own settings; signed in to with a personal API token and nothing else; staff
only; licensed; limited per token. The protocol is spoken here as raw
requests; tests/test_agent_access_e2e.py speaks it with the SDK's client.
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import uuid
from datetime import UTC, datetime

import pytest
import yaml
from sqlalchemy import func, select

from app import agent_access, agent_tools
from app.config import Settings, get_settings
from app.models import AgentAccessSettingsRow, ApiToken, AuditLog, Scan
from app.rbac import Role
from tests import agent_seed
from tests.agent_seed import agent, mint, rpc, tool, turn_on


@pytest.fixture(autouse=True)
def _fresh_limiter():
    agent_access.limiter.reset()
    yield
    agent_access.limiter.reset()


def _names(c) -> list[str]:
    r = rpc(c, "tools/list")
    assert r.status_code == 200, r.text
    return [t["name"] for t in r.json()["result"]["tools"]]


# ── The switch ──────────────────────────────────────────────────────────────


def test_off_until_an_administrator_turns_it_on(db, client, make_user, login) -> None:
    admin = make_user(Role.ADMIN)
    token = mint(db, admin)
    r = rpc(agent(token), "tools/list")
    assert r.status_code == 403 and "Agent access is off" in r.json()["detail"]

    login(admin)
    state = client.get("/api/system/agent-access").json()
    assert state["enabled"] is False and state["on"] is False and state["held_off"] == ""
    assert state["licensed"] is True and state["endpoint"] == "/api/mcp"
    assert state["calls_per_minute"] == 60 and state["updated_at"] is None
    assert [t["name"] for t in state["tools"]] == [t.name for t in agent_tools.TOOLS]
    assert {t["kind"] for t in state["tools"]} == {"read", "propose"}

    r = client.put("/api/system/agent-access", json={"enabled": True})
    assert r.status_code == 200, r.text
    assert r.json()["on"] is True and r.json()["updated_by_name"] == "Admin"
    line = db.scalars(select(AuditLog).where(AuditLog.action == "agent_access.update")).one()
    assert line.actor_id == admin.id and line.details == {"enabled": True, "was": False}
    assert "list_projects" in _names(agent(token))

    # Saving what is saved writes nothing; turning it off is audited and immediate.
    client.put("/api/system/agent-access", json={"enabled": True})
    assert client.put("/api/system/agent-access", json={"enabled": False}).json()["on"] is False
    lines = db.scalars(select(AuditLog).where(AuditLog.action == "agent_access.update")).all()
    assert [line.details["enabled"] for line in lines] == [True, False]
    assert rpc(agent(token), "tools/list").status_code == 403


def test_the_switch_is_an_administrators_and_a_persons(db, client, make_user, login) -> None:
    admin = make_user(Role.ADMIN)
    for role in (Role.LEAD, Role.TESTER, Role.DEVELOPER):
        login(make_user(role))
        assert client.get("/api/system/agent-access").status_code == 403
        assert client.put("/api/system/agent-access", json={"enabled": True}).status_code == 403
    # An administrator's token cannot turn it on: a person does, signed in.
    r = agent(mint(db, admin)).put("/api/system/agent-access", json={"enabled": True})
    assert r.status_code == 403 and "API tokens cannot approve or grant" in r.json()["detail"]
    assert db.get(AgentAccessSettingsRow, 1) is None
    changes = select(func.count()).select_from(AuditLog).where(AuditLog.action.like("agent%"))
    assert db.scalar(changes) == 0


def test_the_server_can_hold_it_off(db, client, make_user, login, monkeypatch) -> None:
    admin = make_user(Role.ADMIN)
    turn_on(db, admin)
    token = mint(db, admin)
    assert rpc(agent(token), "tools/list").status_code == 200
    login(admin)
    settings = get_settings()

    monkeypatch.setattr(settings, "mcp_enabled", False)
    r = rpc(agent(token), "tools/list")
    assert r.status_code == 403 and "RS_MCP_ENABLED=false" in r.json()["detail"]
    state = client.get("/api/system/agent-access").json()
    assert state["enabled"] is True and state["on"] is False
    assert "RS_MCP_ENABLED=false" in state["held_off"]
    # Off can be saved; on cannot.
    assert client.put("/api/system/agent-access", json={"enabled": False}).status_code == 200
    r = client.put("/api/system/agent-access", json={"enabled": True})
    assert r.status_code == 409 and "RS_MCP_ENABLED=false" in r.json()["detail"]

    # Air-gapped: held off unless the operator says their agents stay inside.
    monkeypatch.setattr(settings, "mcp_enabled", None)
    turn_on(db, admin)
    monkeypatch.setattr(settings, "air_gapped", True)
    r = rpc(agent(token), "tools/list")
    assert r.status_code == 403 and "air-gapped" in r.json()["detail"]
    assert client.put("/api/system/agent-access", json={"enabled": True}).status_code == 409
    monkeypatch.setattr(settings, "mcp_enabled", True)
    assert rpc(agent(token), "tools/list").status_code == 200


def test_a_blank_setting_leaves_the_switch_to_the_page() -> None:
    # A compose file passes an unset RS_MCP_ENABLED through as an empty string.
    assert Settings(mcp_enabled="").mcp_enabled is None
    assert Settings(mcp_enabled="false").mcp_enabled is False
    assert agent_access.held_off(Settings(mcp_enabled="")) == ""
    assert "RS_MCP_ENABLED=false" in agent_access.held_off(Settings(mcp_enabled="false"))
    assert "air-gapped" in agent_access.held_off(Settings(mcp_enabled="", air_gapped=True))
    assert agent_access.held_off(Settings(mcp_enabled="true", air_gapped=True)) == ""


def test_the_compose_files_pass_the_settings_to_the_api() -> None:
    # A setting the compose file does not pass never reaches the API.
    root = pathlib.Path(__file__).resolve().parents[2]
    for path in ("compose.yaml", "deploy/docker-compose.coolify.yml"):
        env = yaml.safe_load((root / path).read_text())["services"]["api"]["environment"]
        for name in ("RS_MCP_ENABLED", "RS_MCP_CALLS_PER_MINUTE"):
            assert f"${{{name}:-" in str(env.get(name)), f"{path}: {name}"
    for path in (".env.example", "deploy/offline.env.example"):
        assert "RS_MCP_ENABLED" in (root / path).read_text(), path


_PROBE = """
import json, sys
from fastapi.testclient import TestClient
from app import entitlements
from app.main import create_app
# As tests/conftest.py does: an install without a licence runs as Enterprise.
entitlements._UNLICENSED = entitlements.Edition.ENTERPRISE
c = TestClient(create_app())
r = c.post(
    "/api/mcp",
    headers={
        "Authorization": "Bearer " + sys.argv[1],
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-11-25",
    },
    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
)
sdk = ("mcp", "mcp_types", "app.agent_mcp")
loaded = [m for m in sys.modules if m in sdk or m.startswith("mcp.")]
print(json.dumps({"status": r.status_code, "sdk_modules": len(loaded), "body": r.text[:300]}))
"""


def _probe(token: str, **env: str) -> dict:
    out = subprocess.run(  # noqa: S603 — this interpreter, a script of this file
        [sys.executable, "-c", _PROBE, token],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=os.path.join(os.path.dirname(__file__), ".."),
        env={**os.environ, **env},
        check=False,
    )
    assert out.returncode == 0, out.stderr[-2000:]
    return json.loads(out.stdout.strip().splitlines()[-1])


def test_the_sdk_is_not_loaded_while_the_server_holds_it_off(db, make_user) -> None:
    """With RS_MCP_ENABLED=false a request is refused and the protocol's SDK
    is never imported; without it, the same request loads it and is answered."""
    admin = make_user(Role.ADMIN)
    turn_on(db, admin)
    token = mint(db, admin)
    held = _probe(token, RS_MCP_ENABLED="false")
    assert (held["status"], held["sdk_modules"]) == (403, 0)
    assert "RS_MCP_ENABLED=false" in held["body"]
    answered = _probe(token)
    assert answered["status"] == 200 and answered["sdk_modules"] > 5
    assert '"tools"' in answered["body"]


def test_a_refused_request_does_not_load_the_sdk(make_user) -> None:
    """Nothing but an answered request loads it: not the application, and not
    a request without a token."""
    unknown = _probe("rs_" + "x" * 43)
    assert (unknown["status"], unknown["sdk_modules"]) == (401, 0)


# ── Who is let in ───────────────────────────────────────────────────────────


def test_a_token_and_nothing_else_signs_in(db, client, make_user, login) -> None:
    admin = make_user(Role.ADMIN)
    turn_on(db, admin)
    token = mint(db, admin)

    r = rpc(agent(None), "tools/list")
    assert r.status_code == 401 and r.headers["WWW-Authenticate"] == "Bearer"
    assert rpc(agent("rs_" + "x" * 43), "tools/list").status_code == 401
    # A signed-in browser session is not a way in, with or without a token.
    login(admin)
    r = client.post("/api/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r.status_code == 401
    r = client.post(
        "/api/mcp",
        headers={"Authorization": f"Bearer {token}"},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
    )
    assert r.status_code == 401

    c = agent(token)
    assert rpc(c, "tools/list").status_code == 200
    assert c.get("/api/mcp").status_code == 405
    # Revoking the token, or deactivating its owner, ends it at once.
    row = db.scalars(select(ApiToken)).one()
    row.revoked_at = datetime.now(UTC)
    db.commit()
    assert rpc(c, "tools/list").status_code == 401
    row.revoked_at = None
    admin.is_active = False
    db.commit()
    assert rpc(c, "tools/list").status_code == 401


def test_a_client_viewers_token_is_refused(db, make_user, make_target, org) -> None:
    w = agent_seed.world(db, make_user, make_target)
    turn_on(db, make_user(Role.ADMIN))
    viewer = make_user(Role.CLIENT_VIEWER, organization_id=org.id)
    c = agent(mint(db, viewer))
    r = rpc(c, "tools/list")
    assert r.status_code == 403 and "staff" in r.json()["detail"]
    r = rpc(c, "tools/call", {"name": "list_findings", "arguments": {}})
    assert r.status_code == 403
    # The same person reads their findings where they always could.
    assert c.get(f"/api/projects/{w.project_id}/findings").status_code == 200


def test_a_read_only_token_gets_the_read_tools_only(db, make_user, make_target) -> None:
    w = agent_seed.world(db, make_user, make_target)
    turn_on(db, make_user(Role.ADMIN))
    c = agent(mint(db, w.lead, read_only=True))
    reads = [t.name for t in agent_tools.TOOLS if t.kind is agent_tools.Kind.READ]
    assert _names(c) == reads
    failed, out = tool(c, "list_findings", {"project_id": str(w.project_id)})
    assert not failed and out["total"] == 3
    failed, out = tool(c, "plan_scan", {"target_id": str(w.target.id)})
    assert failed and out["error"]["code"] == "read_only"
    assert db.scalar(select(func.count()).select_from(Scan)) == 2
    # The rest of the API still holds it to reading.
    assert c.post(f"/api/targets/{w.target.id}/scans", json={}).status_code == 403


def test_each_role_is_shown_its_own_tools(db, make_user) -> None:
    turn_on(db, make_user(Role.ADMIN))
    everything = [t.name for t in agent_tools.TOOLS]
    assert _names(agent(mint(db, make_user(Role.TESTER)))) == everything
    developer = _names(agent(mint(db, make_user(Role.DEVELOPER))))
    assert developer == [n for n in everything if n not in ("plan_scan", "draft_finding")]


def test_the_licence_must_include_agent_access(community, db, client, make_user, login) -> None:
    """Community has no agent access: it cannot be turned on, and where it
    was on (a licence that ended) the endpoint refuses."""
    admin = make_user(Role.ADMIN)
    login(admin)
    state = client.get("/api/system/agent-access").json()
    assert state["licensed"] is False and state["on"] is False
    r = client.put("/api/system/agent-access", json={"enabled": True})
    assert r.status_code == 403 and r.json()["detail"]["code"] == "feature"
    assert r.json()["detail"]["feature"] == "agent_access"
    assert r.json()["detail"]["edition"] == "standard"
    assert client.put("/api/system/agent-access", json={"enabled": False}).status_code == 200

    turn_on(db, admin)
    assert client.get("/api/system/agent-access").json()["on"] is False
    r = rpc(agent(mint(db, admin)), "tools/list")
    assert r.status_code == 403 and r.json()["detail"]["feature"] == "agent_access"


def test_requests_are_limited_per_token(db, make_user, monkeypatch) -> None:
    admin = make_user(Role.ADMIN)
    turn_on(db, admin)
    monkeypatch.setattr(get_settings(), "mcp_calls_per_minute", 3)
    first, second = agent(mint(db, admin)), agent(mint(db, admin))
    for _ in range(3):
        assert rpc(first, "tools/list").status_code == 200
    r = rpc(first, "tools/list")
    assert r.status_code == 429 and 1 <= int(r.headers["Retry-After"]) <= 60
    assert "3 requests in the last minute" in r.json()["detail"]
    # Another token of the same person has its own count.
    assert rpc(second, "tools/list").status_code == 200


def test_the_limiter_forgets_after_a_minute() -> None:
    limiter = agent_access.RateLimiter()
    key = uuid.uuid4()
    assert [limiter.wait_seconds(key, 2, now=t) for t in (0.0, 1.0)] == [0, 0]
    assert limiter.wait_seconds(key, 2, now=10.0) == 50
    assert limiter.wait_seconds(key, 2, now=59.5) == 1
    assert limiter.wait_seconds(key, 2, now=60.0) == 0  # the first one left the window
    assert limiter.wait_seconds(key, 2, now=60.5) == 1


# ── The protocol ────────────────────────────────────────────────────────────


def test_initialize_then_list_and_call(db, make_user, make_target) -> None:
    w = agent_seed.world(db, make_user, make_target)
    turn_on(db, make_user(Role.ADMIN))
    token = mint(db, w.lead)
    c = agent(token)
    r = c.post(
        "/api/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1"},
            },
        },
    )
    assert r.status_code == 200, r.text
    hello = r.json()["result"]
    assert hello["serverInfo"]["name"] == "riftscope"
    assert "tools" in hello["capabilities"] and "untrusted_" in hello["instructions"]
    # No state between requests: there is no session to carry.
    assert "mcp-session-id" not in {k.lower() for k in r.headers}
    r = c.post(
        "/api/mcp",
        headers={"MCP-Protocol-Version": "2025-11-25"},
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
    )
    assert r.status_code == 202

    listed = rpc(c, "tools/list").json()["result"]["tools"]
    by_name = {t["name"]: t for t in listed}
    assert list(by_name) == [t.name for t in agent_tools.TOOLS]
    plan = by_name["plan_scan"]
    assert plan["inputSchema"]["properties"]["target_id"]["format"] == "uuid"
    assert plan["inputSchema"]["additionalProperties"] is False
    assert plan["annotations"]["readOnlyHint"] is False
    assert plan["annotations"]["destructiveHint"] is False
    assert by_name["get_finding"]["annotations"]["readOnlyHint"] is True
    assert "person" in plan["description"]

    r = rpc(c, "tools/call", {"name": "get_finding", "arguments": {"finding_id": str(w.xss.id)}})
    result = r.json()["result"]
    assert result.get("isError") in (False, None)
    out = result["structuredContent"]
    # The text content is the same answer, for clients that read only that.
    assert json.loads(result["content"][0]["text"]) == out
    assert out["id"] == str(w.xss.id) and out["untrusted_evidence"].startswith("<<<DATA:")
    # In the audit log under the person, with the token's prefix and the address.
    line = db.scalars(select(AuditLog).where(AuditLog.action == "agent.tool")).one()
    assert line.actor_id == w.lead.id and line.details["via_token"] == token[:11]
    assert line.details["front"] == "mcp" and line.details["tool"] == "get_finding"
    assert line.ip == "testclient"
    assert db.scalars(select(ApiToken)).one().last_used_at is not None


def test_what_goes_wrong_is_told_as_an_error_the_agent_can_read(db, make_user, make_target):
    w = agent_seed.world(db, make_user, make_target)
    turn_on(db, make_user(Role.ADMIN))
    c = agent(mint(db, w.lead))
    for name, arguments, code in [
        ("approve_scan", {"scan_id": str(w.first.id)}, "unknown_tool"),
        ("get_finding", {"finding_id": str(uuid.uuid4())}, "not_found"),
        ("get_finding", {"finding": "x"}, "invalid_arguments"),
        ("plan_scan", {"target_id": str(w.target.id), "destructive": True}, "invalid_arguments"),
    ]:
        failed, out = tool(c, name, arguments)
        assert failed and out["error"]["code"] == code, (name, out)
    # A tool that breaks says so and no more; the cause is the operator's.
    from app.routers import projects as project_routes

    original = project_routes.list_projects
    project_routes.list_projects = lambda *_a, **_k: 1 / 0  # type: ignore[assignment]
    try:
        failed, out = tool(c, "list_projects")
    finally:
        project_routes.list_projects = original  # type: ignore[assignment]
    assert failed and out == {
        "error": {"code": "failed", "message": "The tool failed. Its cause is logged."}
    }
    # An unknown method of the protocol is the protocol's own error.
    r = rpc(c, "resources/list")
    assert "error" in r.json() or r.status_code >= 400
