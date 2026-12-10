"""What no agent tool may reach.

The tools call the functions of the API's routes directly, so nothing FastAPI
checks in front of a route runs for them. This file walks the tool list and
fails if a tool:

- names a route that does not exist, or one held to a signed-in person
  (``HumanOnly``);
- lets a role do through it what the role may not do on the route (the
  route's permission, the route's licence feature);
- reaches, while it runs, the function of any route held to a person, or one
  of the functions that approve, start, halt or grant;
- is one of the things the plan says no tool exists for.

A new tool has to pass here before an agent can call it.
"""

from __future__ import annotations

import importlib
import pkgutil
import re
import sys
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from types import CodeType
from typing import Any

from fastapi.routing import APIRoute

import app.routers
from app import agent_tools, entitlements
from app.agent_tools import Kind, ToolError
from app.deps import require_human
from app.rbac import ROLE_PERMISSIONS, Permission, Role
from tests import agent_seed

STAFF = [r for r in Role if r is not Role.CLIENT_VIEWER]


def _routes() -> dict[tuple[str, str], APIRoute]:
    """Every route of every router module, by (method, path under /api)."""
    found: dict[tuple[str, str], APIRoute] = {}
    for info in pkgutil.iter_modules(app.routers.__path__):
        module = importlib.import_module(f"app.routers.{info.name}")
        for route in module.router.routes:
            if isinstance(route, APIRoute):
                for method in route.methods:
                    found[(method, route.path)] = route
    return found


def _dependencies(dependant: Any) -> Iterator[Callable[..., Any]]:
    for dep in dependant.dependencies:
        if dep.call is not None:
            yield dep.call
        yield from _dependencies(dep)


def _human_only(route: APIRoute) -> bool:
    return any(call is require_human for call in _dependencies(route.dependant))


def _may_call(role: Role, route: APIRoute) -> bool:
    """Whether ``role`` holds what the route's permission checks ask for."""
    held = ROLE_PERMISSIONS[role]
    for call in _dependencies(route.dependant):
        if any(p not in held for p in getattr(call, "__rs_permissions__", ())):
            return False
        any_of = getattr(call, "__rs_any_permissions__", ())
        if any_of and not any(p in held for p in any_of):
            return False
    return True


def test_the_walk_sees_the_api() -> None:
    routes = _routes()
    assert len(routes) > 300
    assert sum(1 for r in routes.values() if _human_only(r)) > 30
    # The marks the walk reads are on the checks the routes use.
    scans = routes[("POST", "/targets/{target_id}/scans")]
    assert not _may_call(Role.DEVELOPER, scans) and _may_call(Role.TESTER, scans)
    assert _human_only(routes[("POST", "/scans/{scan_id}/approve")])


def test_the_tools_are_these_and_no_others() -> None:
    """Adding a tool means coming here, and reading the list below it."""
    assert [t.name for t in agent_tools.TOOLS] == [
        "list_projects",
        "get_project",
        "list_targets",
        "get_target",
        "list_findings",
        "get_finding",
        "list_scans",
        "get_scan",
        "get_coverage",
        "get_facts",
        "get_catalog",
        "compare_scans",
        "list_requests",
        "list_proposals",
        "plan_scan",
        "request_proposal",
        "draft_finding",
    ]
    assert len(agent_tools.BY_NAME) == len(agent_tools.TOOLS)
    # No tool exists for: approving or rejecting anything, verifying
    # ownership, a target's credentials, the destructive and port scan
    # authorizations, the kill switch, users, tokens, licences, scan
    # configuration, releasing a report.
    never = re.compile(
        r"approv|reject|decid|confirm|verif|credential|secret|password|sign_in|authoriz|grant"
        r"|kill|halt|resume|user|token|licen|config|setting|releas|delete|remove|start|run_"
    )
    for tool in agent_tools.TOOLS:
        assert not never.search(tool.name), tool.name
        assert tool.name == tool.name.lower() and len(tool.description) > 80


def test_no_tool_stands_for_a_route_held_to_a_person() -> None:
    routes = _routes()
    for tool in agent_tools.TOOLS:
        assert tool.routes, tool.name
        for key in tool.routes:
            assert key in routes, (tool.name, key)
            route = routes[key]
            assert not _human_only(route), (tool.name, key)
            if tool.kind is Kind.READ:
                # A read tool reads: it stands for GET routes only.
                assert key[0] == "GET", (tool.name, key)


def test_a_tool_asks_what_its_routes_ask() -> None:
    """A role that may call a tool may call each route the tool stands for,
    and the tool asks for each licence feature its routes ask for."""
    routes = _routes()
    for tool in agent_tools.TOOLS:
        allowed = [r for r in STAFF if tool.permission in ROLE_PERMISSIONS[r]]
        assert allowed, tool.name
        for key in tool.routes:
            route = routes[key]
            for role in allowed:
                assert _may_call(role, route), (tool.name, key, role)
            asked = entitlements.route_features(route.dependant)
            mine = {tool.feature} if tool.feature is not None else set()
            assert asked <= mine, (tool.name, key, asked)
            if key[0] != "GET" and not asked:
                # What the route decides in its handler, the tool gets by
                # calling that handler; a route that needs nothing needs nothing.
                assert key in entitlements.HANDLER_GATED | entitlements.ALWAYS_ON, (tool.name, key)
    # The check can fail: a tool that lists what a developer may not do.
    developer = ROLE_PERMISSIONS[Role.DEVELOPER]
    assert Permission.FINDINGS_READ in developer
    assert not _may_call(Role.DEVELOPER, routes[("POST", "/targets/{target_id}/findings")])


# ── What a tool reaches while it runs ───────────────────────────────────────

# Functions that approve, start, halt or grant, by where they live. The
# functions of the routes held to a person are added to them.
_HELD_TO_A_PERSON = (
    "app.ai.service:approve",
    "app.ai.service:reject",
    "app.ai.service:promote_to_library",
    "app.scanning.approval:approve",
    "app.scanning.dispatch:submit",
    "app.scanning.dispatch:kick",
    "app.scanning.dispatch:dispatch",
    "app.scanning.killswitch:halt",
    "app.scanning.killswitch:resume",
    "app.routers.scans:approve_scan",
    "app.routers.scans:reject_scan",
    "app.api_tokens:generate",
    "app.agent_access:set_enabled",
)


def _forbidden() -> dict[CodeType, str]:
    out: dict[CodeType, str] = {}
    for path in _HELD_TO_A_PERSON:
        module, name = path.split(":")
        out[getattr(importlib.import_module(module), name).__code__] = path
    for (method, path), route in _routes().items():
        if _human_only(route):
            out[route.endpoint.__code__] = f"{method} {path}"
    return out


@contextmanager
def _watching(forbidden: dict[CodeType, str], reached: set[str], seen: set[CodeType]):
    def profile(frame: Any, event: str, _arg: Any) -> None:
        if event == "call":
            seen.add(frame.f_code)
            if frame.f_code in forbidden:
                reached.add(forbidden[frame.f_code])

    sys.setprofile(profile)
    try:
        yield
    finally:
        sys.setprofile(None)


def _every_call(w: Any) -> list[tuple[str, dict[str, Any]]]:
    t, p, f = str(w.target.id), str(w.project_id), str(w.xss.id)
    s1, s2 = str(w.first.id), str(w.second.id)
    return [
        ("list_projects", {}),
        ("get_project", {"project_id": p}),
        ("list_targets", {}),
        ("list_targets", {"project_id": p}),
        ("get_target", {"target_id": t}),
        ("list_findings", {}),
        ("list_findings", {"project_id": p}),
        ("list_findings", {"target_id": t}),
        ("list_findings", {"scan_id": s2}),
        ("get_finding", {"finding_id": f}),
        ("list_scans", {}),
        ("list_scans", {"target_id": t}),
        ("list_scans", {"project_id": p}),
        ("get_scan", {"scan_id": s2}),
        ("get_coverage", {"scan_id": s2}),
        ("get_coverage", {"target_id": t}),
        ("get_coverage", {"pentest_id": str(w.pentest.id)}),
        ("get_facts", {"target_id": t}),
        ("get_catalog", {"target_id": t}),
        ("compare_scans", {"scan_id": s2}),
        ("compare_scans", {"scan_id": s2, "against_scan_id": s1}),
        ("list_requests", {"target_id": t}),
        ("list_requests", {"target_id": t, "scan_id": s2, "sent": False, "status": "2xx"}),
        ("list_proposals", {}),
        ("plan_scan", {"target_id": t, "profile": "quick"}),
        ("plan_scan", {"target_id": t, "profile": "full", "intensity": "thorough"}),
        ("request_proposal", {"agent": "triage", "subject_id": f}),
        ("request_proposal", {"agent": "remediation", "subject_id": f}),
        ("request_proposal", {"agent": "compliance", "subject_id": f}),
        ("request_proposal", {"agent": "round_designer", "subject_id": str(w.pentest.id)}),
        ("draft_finding", {"target_id": t, "title": "Seen by hand", "severity": "high"}),
        # And the ways a call is refused.
        ("get_finding", {"finding_id": str(uuid.uuid4())}),
        ("plan_scan", {"target_id": str(uuid.uuid4())}),
        ("approve_scan", {"scan_id": s2}),
    ]


def test_no_tool_reaches_what_is_held_to_a_person(db, make_user, make_target) -> None:
    """Every tool is run, as an administrator, on a seeded project, while
    every function call is watched: none is the function of a route held to
    a person, and none approves, starts, halts or grants."""
    from app.models import Scan
    from app.routers import scans as scan_routes

    w = agent_seed.world(db, make_user, make_target)
    admin = make_user(Role.ADMIN)
    db.expire_all()  # read the rows as the application reads them
    forbidden = _forbidden()
    assert len(forbidden) > 40
    reached: set[str] = set()
    seen: set[CodeType] = set()
    ran: set[str] = set()
    with _watching(forbidden, reached, seen):
        for name, args in _every_call(w):
            try:
                agent_tools.call(db, admin, name, args, front="test")
                ran.add(name)
            except ToolError:
                pass
    assert reached == set()
    # The watch saw the work: every tool was answered, and a plan was made by
    # the route's own function.
    assert ran == set(agent_tools.BY_NAME)
    assert scan_routes.plan_scan.__code__ in seen

    # The watch can tell: approving a plan the tool made is seen.
    waiting = db.query(Scan).filter(Scan.status == "awaiting_approval").first()
    assert waiting is not None and waiting.approved_by is None and waiting.started_at is None
    # Without a body it fails before it approves: only that it was reached
    # matters here.
    with _watching(forbidden, reached, seen), suppress(Exception):
        scan_routes.approve_scan(waiting.id, None, admin, db, None)  # type: ignore[arg-type]
    assert reached == {"app.routers.scans:approve_scan"} or reached == {
        "POST /scans/{scan_id}/approve"
    }
