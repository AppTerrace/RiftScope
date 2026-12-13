"""A Focus scan is of the functions a person approved, and of nothing else.

Four things were wrong (docs/scanner-review-2026-11-26.md, MOD-4 to MOD-6).
A Focus plan that named no usable function was planned all the same, as a
scan of the base address. Every check asked the base address first, and the
checks that ask addresses of their own choosing ran too. A function the
description names and the target does not serve was tested like any other,
and what its error page lacks was filed under it. Each is tested here against
a target that counts what it is asked.
"""

from __future__ import annotations

import http.server
import threading
import uuid
from collections import Counter
from urllib.parse import urlsplit

import pytest

from app.rbac import Role
from tests.stored_diagnostics import stored_diagnostics
from tests.test_specs import _ingest_text, _ready_scannable_target, _run_scan

SPEC = """# Shop API

| Method | Path | Description | Role |
|---|---|---|---|
| GET | /api/orders | list orders | authenticated |
| GET | /api/gone | a function the target no longer serves | authenticated |
| GET | /api/broken | a function that fails whatever is asked | authenticated |
"""


class _Shop(http.server.BaseHTTPRequestHandler):
    asked: Counter = Counter()

    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        type(self).asked[path] += 1
        status = {"/api/gone": 404, "/api/broken": 500}.get(path, 200)
        body = b"<html><body><a href='/elsewhere'>x</a>shop</body></html>"
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    do_OPTIONS = do_GET  # noqa: N815


@pytest.fixture
def shop():
    _Shop.asked = Counter()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Shop)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()


def _functions(client, target):
    spec = _ingest_text(client, target.id, "shop.md", SPEC)
    client.post(f"/api/specs/{spec['id']}/approve", json={})
    return {f["path"]: f["id"] for f in spec["functions"]}


def test_a_focus_plan_with_no_usable_function_is_refused(
    client, make_user, login, make_project, db, shop
) -> None:
    target = _ready_scannable_target(db, make_project, shop)
    login(make_user(Role.LEAD))
    nothing = client.post(f"/api/targets/{target.id}/scans", json={"profile": "focus"})
    assert nothing.status_code == 422 and "at least one" in nothing.json()["detail"]
    made_up = str(uuid.uuid4())
    unknown = client.post(
        f"/api/targets/{target.id}/scans",
        json={"profile": "focus", "function_ids": [made_up]},
    )
    assert unknown.status_code == 422
    assert unknown.json()["detail"]["not_usable"] == [made_up]
    # Nothing was planned for either.
    assert client.get(f"/api/targets/{target.id}/scans").json() == []


def test_it_asks_its_functions_and_not_the_page_above_them(
    client, make_user, login, make_project, db, shop
) -> None:
    target = _ready_scannable_target(db, make_project, shop)
    login(make_user(Role.LEAD))
    ids = _functions(client, target)
    scan = _run_scan(client, target.id, profile="focus", function_ids=[ids["/api/orders"]])
    assert scan["status"] == "completed", scan
    plan = scan["plan"]
    assert plan["focus_only"] is True
    assert any("only the approved functions are asked" in note for note in plan["notes"])
    # The checks that choose their own addresses are not in the plan…
    for left_out in ("well_known_files", "api_exposure", "host_header", "verbose_errors"):
        assert left_out not in plan["test_classes"]
    # …and nothing but the function was asked for.
    assert set(_Shop.asked) == {"/api/orders"}, dict(_Shop.asked)
    assert scan["findings_total"] > 0
    for row in client.get(f"/api/targets/{target.id}/findings").json():
        assert row["endpoint"] == "/api/orders", row


def test_told_not_to_stay_it_looks_around_as_it_did(
    client, make_user, login, make_project, db, shop
) -> None:
    target = _ready_scannable_target(db, make_project, shop)
    login(make_user(Role.LEAD))
    ids = _functions(client, target)
    r = client.post(
        f"/api/targets/{target.id}/scans",
        json={"profile": "focus", "function_ids": [ids["/api/orders"]], "focus_only": False},
    )
    assert r.status_code == 201, r.text
    plan = r.json()["plan"]
    assert "focus_only" not in plan and "well_known_files" in plan["test_classes"]


def test_a_function_that_is_not_there_is_asked_once_and_left_alone(
    client, make_user, login, make_project, db, shop
) -> None:
    target = _ready_scannable_target(db, make_project, shop)
    login(make_user(Role.LEAD))
    ids = _functions(client, target)
    scan = _run_scan(client, target.id, profile="focus", function_ids=list(ids.values()))
    assert scan["status"] == "completed", scan
    # Each was asked once, to see whether it is there, and no more.
    assert _Shop.asked["/api/gone"] == 1 and _Shop.asked["/api/broken"] == 1
    assert _Shop.asked["/api/orders"] > 1
    # The result says so, and nothing is filed on an error page.
    stored = stored_diagnostics(db, scan)
    assert "2 scoped function(s) are not there and were not tested" in stored.partial_reason
    assert "/api/gone (HTTP 404, not found)" in stored.partial_reason
    endpoints = {row["endpoint"] for row in client.get(f"/api/targets/{target.id}/findings").json()}
    assert endpoints == {"/api/orders"}, endpoints
    coverage = scan["engines"]["security_headers"]
    assert coverage["functions_not_there"] == ["/api/broken", "/api/gone"]
