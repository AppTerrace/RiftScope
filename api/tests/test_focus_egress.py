"""A Focus scan is held to its approved functions where its requests leave.

The planner leaves the checks that choose their own addresses out of a Focus
scan (tests/test_focus_scope.py). That is a promise about the plan. This file
is about the hold itself: the scan's client refuses a request to any path
that is not one of the functions, whatever asked for it, and the plan runs
neither such a check nor an engine that could not be held the same way.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from app.enums import ScanIntensity, ScanProfile, TargetType, TestClass
from app.rbac import Role
from app.scanning import access_matrix, planner
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.runner import focus_paths
from app.scanning.transport import (
    OUTSIDE_FUNCTIONS,
    EgressDenied,
    ScopedHttpClient,
    path_outside_functions,
)
from tests.test_focus_scope import _functions, _Shop, shop  # noqa: F401
from tests.test_specs import _ready_scannable_target

NOW = datetime(2026, 12, 12, 12, 0, tzinfo=UTC)
BASE = "https://app.example.test"
FUNCTIONS = ("/api/orders", "/api/users/{id}", "/files/{name}.json", "/api/v2/items/")


def _client(sent: list[str], **kw) -> ScopedHttpClient:
    def sender(method, url, timeout, headers, body):
        sent.append(url)
        return 200, {}, "ok"

    ctx = EgressContext(
        allowed_hosts=frozenset({"app.example.test"}),
        window_start=NOW - timedelta(hours=1),
        window_end=NOW + timedelta(hours=1),
    )
    return ScopedHttpClient(
        ctx,
        rate_limiter=RateLimiter(0),
        sender=sender,
        resolver=lambda host: ["93.184.216.34"],
        now=lambda: NOW,
        **kw,
    )


@pytest.mark.parametrize(
    "path",
    [
        "/api/orders",
        "/api/orders/",
        "/API/Orders",
        "/api/orders?id=1%27",
        "/api/users/42",
        "/api/users/a%20b",
        # A payload in the function's own parameter is the function's input.
        "/api/users/..%2fadmin",
        "/api/users/%2e%2e%2f%2e%2e%2fetc%2fpasswd",
        "/api/users/1%26set%20%2Fa%2017397%2A32740%26",
        "/api/users/1;ls",
        "/files/report.json",
        "/api/v2/items",
    ],
)
def test_a_function_and_what_fills_its_placeholder_is_inside(path: str) -> None:
    assert not path_outside_functions(BASE + path, FUNCTIONS)


@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/api",
        "/api/orders/1",
        "/api/users",
        "/api/users/",
        "/api/users/42/keys",
        "/files/report.xml",
        "/robots.txt",
        # Leaves the function by what is literally in the address.
        "/api/orders/../admin",
        "/api/users/../admin",
        "/api/users/42/../../admin",
        "/api/orders;x/../../admin",
        "//api/orders/../../admin",
        "/api/users/1\\..\\..\\admin",
        # A literal part of a function's path is not a placeholder.
        "/api/%2e%2e/admin",
        "/%61pi/orders/..%2fadmin",
    ],
)
def test_any_other_path_is_outside(path: str) -> None:
    assert path_outside_functions(BASE + path, FUNCTIONS)


def test_with_no_functions_named_nothing_is_outside() -> None:
    assert not path_outside_functions(BASE + "/anything", ())


def test_the_client_refuses_and_logs_a_request_outside_the_functions() -> None:
    sent: list[str] = []
    client = _client(sent, only_paths=FUNCTIONS)
    assert client.get(BASE + "/api/users/7").status == 200
    for path in ("/", "/.git/config", "/api/users/../admin", "/api/orders/1"):
        with pytest.raises(EgressDenied) as refused:
            client.get(BASE + path)
        assert OUTSIDE_FUNCTIONS in str(refused.value.reasons)
    assert sent == [BASE + "/api/users/7"]
    blocked = [r for r in client.records if not r.allowed]
    assert len(blocked) == 4
    assert all(r.reasons == [OUTSIDE_FUNCTIONS] and r.status is None for r in blocked)


def test_a_sign_in_request_is_not_one_of_the_functions_and_is_sent() -> None:
    sent: list[str] = []
    client = _client(sent, only_paths=FUNCTIONS)
    with client._signing_in():
        assert client.get(BASE + "/login").status == 200
    with pytest.raises(EgressDenied):
        client.get(BASE + "/login")
    assert sent == [BASE + "/login"]


def test_the_question_whether_a_silent_target_answers_again_is_sent() -> None:
    """``ScopedHttpClient.answering`` asks the base address once: the run's
    own way to tell a target that is down from one that is slow."""
    sent: list[str] = []
    client = _client(sent, only_paths=FUNCTIONS)
    client._probing = True
    try:
        client._egress_send("GET", BASE + "/", None, None)
    finally:
        client._probing = False
    assert sent == [BASE + "/"]
    with pytest.raises(EgressDenied):
        client.get(BASE + "/")


def test_the_signed_in_page_of_an_account_is_one_of_the_paths() -> None:
    plan = {"focus_only": True, "scoped_endpoints": [{"path": "/api/orders"}]}
    own = SimpleNamespace(spec=SimpleNamespace(logged_in_url=BASE + "/me?x=1"))
    other = SimpleNamespace(spec=SimpleNamespace(logged_in_url=""))
    assert focus_paths(plan, [own, other]) == ("/api/orders", "/me")
    # Not for a scan that does not stay: it is held to nothing.
    assert focus_paths({"scoped_endpoints": [{"path": "/api/orders"}]}, [own]) == ()


def test_the_account_check_follows_no_links_when_given_no_pages() -> None:
    sent: list[str] = []
    client = _client(sent)
    shown = access_matrix._shown(client, BASE + "/", access_matrix.NOBODY, 0, 3, None)
    assert shown == {} and sent == []


def test_a_client_given_no_functions_is_as_it_was() -> None:
    sent: list[str] = []
    client = _client(sent)
    assert client.get(BASE + "/robots.txt").status == 200
    assert sent == [BASE + "/robots.txt"]


def test_the_paths_come_from_a_plan_that_stays_and_from_no_other() -> None:
    scoped = [
        {"path": "/api/orders", "method": "GET"},
        {"path": "/api/users/{id}"},
        "/files/a.json",
        {"path": "/api/orders", "method": "POST"},
        {"path": ""},
    ]
    stays = {"focus_only": True, "scoped_endpoints": scoped}
    assert focus_paths(stays) == ("/api/orders", "/api/users/{id}", "/files/a.json")
    assert focus_paths({"scoped_endpoints": scoped}) == ()
    assert focus_paths({"focus_only": True, "scoped_endpoints": []}) == ()
    assert focus_paths({}) == ()


def _plan(**kw) -> planner.ScanPlan:
    target = SimpleNamespace(
        id="t",
        type=TargetType.WEB_APP,
        base_url=BASE + "/",
        hostname="app.example.test",
        auth_kind=None,
    )
    base: dict = dict(
        scoped_endpoints=[{"path": "/api/orders", "method": "GET"}],
        use_nuclei=True,
        nuclei_available=True,
        use_zap=True,
        zap_available=True,
    )
    base.update(kw)
    return planner.build_plan(ScanProfile.FOCUS, ScanIntensity.ACTIVE, target, **base)  # type: ignore[arg-type]


def test_a_check_asked_for_by_name_does_not_take_a_focus_scan_off_its_functions() -> None:
    named = [TestClass.SECURITY_HEADERS, TestClass.SENSITIVE_FILES, TestClass.WELL_KNOWN_FILES]
    plan = _plan(only_checks=named)
    assert plan.test_classes == [TestClass.SECURITY_HEADERS]
    note = next(n for n in plan.notes if n.startswith("Focus:"))
    assert "sensitive files" in note and "well known files" in note
    assert "refused by the scan's own client" in note
    assert "switched off" in note


def test_neither_engine_runs_in_a_focus_scan_that_stays() -> None:
    plan = _plan()
    assert TestClass.NUCLEI not in plan.test_classes
    assert TestClass.ZAP not in plan.test_classes
    note = next(n for n in plan.notes if n.startswith("Focus:"))
    assert "Nuclei" in note and "ZAP" in note


def test_told_not_to_stay_both_run_and_the_named_checks_too() -> None:
    plan = _plan(focus_only=False, only_checks=[TestClass.SENSITIVE_FILES])
    assert plan.test_classes == [TestClass.SENSITIVE_FILES, TestClass.NUCLEI, TestClass.ZAP]
    assert "focus_only" not in plan.as_dict()


def test_a_scan_named_a_roaming_check_still_asks_only_its_function(
    client,
    make_user,
    login,
    make_project,
    db,
    shop,  # noqa: F811
) -> None:
    target = _ready_scannable_target(db, make_project, shop)
    login(make_user(Role.LEAD))
    ids = _functions(client, target)
    body = {
        "profile": "focus",
        "intensity": "active",
        "rate_per_second": 50,
        "function_ids": [ids["/api/orders"]],
        "checks": ["security_headers", "well_known_files", "sensitive_files"],
    }
    r = client.post(f"/api/targets/{target.id}/scans", json=body)
    assert r.status_code == 201, r.text
    assert client.post(f"/api/scans/{r.json()['id']}/approve", json={}).status_code == 200
    deadline = time.time() + 20
    while time.time() < deadline:
        scan = client.get(f"/api/scans/{r.json()['id']}").json()
        if scan["status"] in ("completed", "failed", "killed", "blocked"):
            break
        time.sleep(0.2)
    assert scan["status"] == "completed", scan
    assert scan["plan"]["test_classes"] == ["security_headers"]
    assert set(_Shop.asked) == {"/api/orders"}, dict(_Shop.asked)
