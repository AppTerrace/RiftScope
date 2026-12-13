"""A refused permission is written down (ASVS 5.0.0 V16.3.2; roadmap package
P1-10): to the audit log, once for the same account at the same route in an
hour, and to the process log every time."""

from __future__ import annotations

import logging
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import OperationalError

from app import audit, deps
from app.main import create_app
from app.models import AuditLog
from app.rbac import Role
from tests.conftest import PASSWORD
from tests.test_step_up import _aged


def _signed_in(user) -> TestClient:
    c = TestClient(create_app())
    c.headers["X-RiftScope-CSRF"] = "1"
    r = c.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return c


def _refusals(db) -> list[AuditLog]:
    db.expire_all()
    return list(
        db.scalars(
            select(AuditLog).where(AuditLog.action == deps.REFUSED_ACTION).order_by(AuditLog.id)
        )
    )


@pytest.fixture
def access_log():
    """What was written to the process log. The logger is switched back on
    for the test: the migrations the tests begin with switch off every
    logger that existed by then."""
    lines: list[str] = []

    class Keep(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            lines.append(record.getMessage())

    handler = Keep(level=logging.WARNING)
    logger = logging.getLogger("riftscope.access")
    was_off, logger.disabled = logger.disabled, False
    logger.addHandler(handler)
    yield lines
    logger.removeHandler(handler)
    logger.disabled = was_off


def test_a_refused_permission_is_in_the_audit_log(db, make_user, access_log) -> None:
    tester = make_user(Role.TESTER)
    c = _signed_in(tester)
    r = c.post(
        "/api/users",
        json={"email": "new@example.test", "name": "New", "role": "Tester"},
        headers={"X-Real-IP": "203.0.113.7"},
    )
    assert r.status_code == 403 and r.json()["detail"] == "Missing permission: users:manage"

    (entry,) = _refusals(db)
    assert entry.actor_id == tester.id and entry.ip == "203.0.113.7"
    assert (entry.entity_type, entry.entity_id) == ("route", "POST /api/users")
    assert entry.details == {
        "route": "POST /api/users",
        "needs": "users:manage",
        "role": "Tester",
        "why": "permission",
    }
    # Nothing the request carried is kept: not the body, not the address typed.
    assert "new@example.test" not in str(entry.details)
    assert any("POST /api/users needs users:manage" in line for line in access_log)
    assert all(tester.email not in line for line in access_log)
    # The log's chain holds with the entry in it.
    assert audit.verify_chain(db)[0]


def test_an_admin_reads_the_refusals_in_the_audit_log(db, make_user) -> None:
    tester = make_user(Role.TESTER)
    admin = make_user(Role.ADMIN, email="admin@example.test")
    assert _signed_in(tester).delete(f"/api/users/{admin.id}").status_code == 403
    a = _signed_in(admin)
    page = a.get("/api/audit", params={"action": deps.REFUSED_ACTION})
    assert page.status_code == 200, page.text
    (item,) = page.json()["items"]
    assert item["entity_type"] == "route" and item["entity_id"] == "DELETE /api/users/{user_id}"
    assert item["details"]["needs"] == "users:manage"
    assert deps.REFUSED_ACTION in a.get("/api/audit/facets").json()["actions"]
    assert a.get("/api/audit/verify").json()["chain_ok"] is True


def test_a_request_with_no_matched_route_is_named_by_what_its_address_carried() -> None:
    from starlette.requests import Request

    scope = {
        "type": "http",
        "method": "PUT",
        "path": "/api/things/41/parts/7",
        "path_params": {"thing_id": 41, "part_id": "7"},
        "headers": [],
        "query_string": b"",
        "server": ("testserver", 80),
        "scheme": "http",
    }
    assert deps._route_of(Request(scope)) == "PUT /api/things/{thing_id}/parts/{part_id}"
    # What comes from the request's own address cannot break a log line.
    scope = {**scope, "path": "/api/things/41\nrefused: all", "path_params": {}}
    assert "\n" not in deps._route_of(Request(scope))


def test_two_long_routes_that_begin_alike_stay_two() -> None:
    base = "POST /api/projects/{project_id}/verify/letter/{document_id}/"
    approve, appeal = deps._route_id(base + "approve"), deps._route_id(base + "appeal")
    assert approve != appeal and len(approve) <= 64 and len(appeal) <= 64
    assert approve == deps._route_id(base + "approve")
    assert deps._route_id("POST /api/users") == "POST /api/users"


def test_the_route_is_named_as_it_is_declared_not_with_the_record_s_id(db, make_user) -> None:
    tester = make_user(Role.TESTER)
    other = make_user(Role.LEAD, email="lead@example.test")
    c = _signed_in(tester)
    assert c.patch(f"/api/users/{other.id}", json={"name": "x"}).status_code == 403
    (entry,) = _refusals(db)
    assert entry.entity_id == "PATCH /api/users/{user_id}"
    assert str(other.id) not in str(entry.details) + entry.entity_id


def test_the_same_refusal_is_written_once_an_hour_and_logged_every_time(
    db, make_user, access_log, monkeypatch
) -> None:
    tester = make_user(Role.TESTER)
    developer = make_user(Role.DEVELOPER, email="dev@example.test")
    c, d = _signed_in(tester), _signed_in(developer)
    body = {"email": "new@example.test", "name": "New", "role": "Tester"}
    for _ in range(5):
        assert c.post("/api/users", json=body).status_code == 403
    assert len(_refusals(db)) == 1
    assert sum("POST /api/users" in line for line in access_log) == 5

    # Another route, and another account at the same route: each its own line.
    assert c.delete(f"/api/users/{uuid.uuid4()}").status_code == 403
    assert d.post("/api/users", json=body).status_code == 403
    written = _refusals(db)
    assert [(e.actor_id, e.entity_id) for e in written] == [
        (tester.id, "POST /api/users"),
        (tester.id, "DELETE /api/users/{user_id}"),
        (developer.id, "POST /api/users"),
    ]
    # After the hour, again.
    monkeypatch.setattr(deps, "REFUSED_EVERY", deps.REFUSED_EVERY * 0)
    assert c.post("/api/users", json=body).status_code == 403
    assert len(_refusals(db)) == 4


def test_any_one_of_several_permissions_and_the_checks_made_in_a_handler(db, make_user) -> None:
    viewer = make_user(Role.CLIENT_VIEWER, email="viewer@example.test")
    c = _signed_in(viewer)
    # A route that takes either of two permissions says both.
    assert c.get(f"/api/projects/{uuid.uuid4()}/tracker").status_code == 403
    # A check a handler makes itself, once it knows what is asked for.
    r = c.post("/api/uploads", json={"kind": "har", "filename": "a.har", "size": 10})
    assert r.status_code == 403 and r.json()["detail"] == "Missing permission: scans:run"
    by_route = {e.entity_id: e.details for e in _refusals(db)}
    assert by_route["GET /api/projects/{project_id}/tracker"]["needs"] == (
        "projects:manage or findings:triage"
    )
    assert by_route["POST /api/uploads"] == {
        "route": "POST /api/uploads",
        "needs": "scans:run",
        "role": "ClientViewer",
        "why": "permission",
    }


def test_a_token_refused_what_only_a_person_does_is_written_with_the_token(db, make_user) -> None:
    admin = make_user(Role.ADMIN, email="admin@example.test")
    c = _signed_in(admin)
    made = c.post("/api/tokens", json={"name": "ci"})
    assert made.status_code == 201, made.text
    ci = TestClient(create_app())
    ci.headers["Authorization"] = f"Bearer {made.json()['token']}"
    r = ci.post("/api/users", json={"email": "n@example.test", "name": "N", "role": "Tester"})
    assert r.status_code == 403 and "signed-in person" in r.json()["detail"]
    (entry,) = _refusals(db)
    assert entry.actor_id == admin.id and entry.entity_id == "POST /api/users"
    assert entry.details["why"] == "token" and entry.details["needs"] == "a signed-in person"
    assert entry.details["via_token"] == made.json()["prefix"]
    assert made.json()["token"] not in str(entry.details)


def test_what_is_not_a_refused_permission_is_not_written_as_one(db, make_user) -> None:
    admin = make_user(Role.ADMIN, email="admin@example.test")
    c = _signed_in(admin)
    # Allowed.
    assert c.get("/api/users").status_code == 200
    # Nobody signed in: there is no account to name.
    assert TestClient(create_app()).get("/api/users").status_code == 401
    # Not found.
    assert c.get(f"/api/users/{uuid.uuid4()}/sessions").status_code == 404
    # Asked to confirm first: a question, not a refusal.
    _aged(c, admin, 400)
    r = c.post("/api/tokens", json={"name": "ci"})
    assert r.status_code == 403 and r.json()["detail"]["code"] == "step_up_required"
    assert _refusals(db) == []


def test_the_refusal_stands_when_the_entry_cannot_be_written(
    db, make_user, access_log, monkeypatch
) -> None:
    tester = make_user(Role.TESTER)
    c = _signed_in(tester)

    def broken(*args, **kwargs):
        raise OperationalError("INSERT", {}, Exception("the database went away"))

    monkeypatch.setattr(audit, "record_read", broken)
    r = c.post("/api/users", json={"email": "n@example.test", "name": "N", "role": "Tester"})
    assert r.status_code == 403 and r.json()["detail"] == "Missing permission: users:manage"
    assert _refusals(db) == []
    assert any("could not be written to the audit log" in line for line in access_log)
