"""Personal API tokens: creation, bearer authentication, read-only tokens,
revocation/expiry, the CSRF exemption, the audit note — and the rule that a
token never approves or grants anything."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from app import api_tokens
from app.config import get_settings
from app.deps import require_human
from app.main import create_app
from app.models import ApiToken, AuditLog, User
from app.rbac import Role


def _create(client, **body) -> dict:
    r = client.post("/api/tokens", json={"name": "ci", **body})
    assert r.status_code == 201, r.text
    return r.json()


def _bearer(token: str) -> TestClient:
    """A client with no cookies and no CSRF header — what a pipeline looks like."""
    c = TestClient(create_app())
    c.headers["Authorization"] = f"Bearer {token}"
    return c


@pytest.fixture
def lead_token(client, make_user, login):
    lead = make_user(Role.LEAD)
    login(lead)
    return lead, _create(client)


def test_token_is_shown_once_and_stored_only_as_a_hash(client, db, make_user, login) -> None:
    login(make_user(Role.TESTER))
    created = _create(client, name="  build   pipeline ")
    token = created["token"]
    assert token.startswith("rs_") and len(token) >= 40
    assert created["name"] == "build pipeline"
    assert created["prefix"] == token[:11]
    assert created["status"] == "active" and created["read_only"] is False
    # Default expiry: 90 days.
    expires = datetime.fromisoformat(created["expires_at"])
    assert timedelta(days=89) < expires - datetime.now(UTC) < timedelta(days=91)

    row = db.scalars(select(ApiToken)).one()
    assert row.token_hash == api_tokens.hash_token(token)
    # The token itself is in no column of the row, and no later response.
    stored = db.execute(text("SELECT row_to_json(t)::text FROM api_tokens t")).scalar_one()
    assert token not in stored and token[11:] not in stored
    listed = client.get("/api/tokens").json()
    assert len(listed) == 1 and "token" not in listed[0]
    assert listed[0]["prefix"] == token[:11]

    # Audited by name and prefix, never the token.
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "api_token.create")).one()
    assert entry.details["prefix"] == token[:11] and entry.details["name"] == "build pipeline"
    assert token not in str(entry.details)


def test_expiry_bounds(client, make_user, login) -> None:
    login(make_user(Role.TESTER))
    assert client.post("/api/tokens", json={"name": "x", "expires_in_days": 366}).status_code == 422
    assert client.post("/api/tokens", json={"name": "x", "expires_in_days": 0}).status_code == 422
    assert client.post("/api/tokens", json={"name": "   "}).status_code == 422
    year = _create(client, expires_in_days=365)
    expires = datetime.fromisoformat(year["expires_at"])
    assert timedelta(days=364) < expires - datetime.now(UTC) < timedelta(days=366)


def test_bearer_token_authenticates_as_the_user_without_csrf_header(
    db, lead_token, make_target
) -> None:
    lead, created = lead_token
    ci = _bearer(created["token"])
    me = ci.get("/api/auth/me")
    assert me.status_code == 200 and me.json()["email"] == lead.email

    # A state-changing request with no CSRF header: allowed, because the
    # credential is the Authorization header and there is no session cookie.
    target = make_target(ready=True)
    r = ci.post(
        f"/api/targets/{target.id}/findings",
        json={"title": "Found by CI", "severity": "low", "confidence": "medium"},
    )
    assert r.status_code == 201, r.text

    # …and the audit entry says a token did it (the prefix, not the token).
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "finding.manual_create")).one()
    assert entry.details["via_token"] == created["prefix"]
    assert entry.actor_id == lead.id
    assert created["token"] not in str(entry.details)


def test_csrf_header_is_still_required_for_cookie_sessions(client, lead_token) -> None:
    _, created = lead_token
    # The same session as `client` (cookie), but without the CSRF header.
    cookie_client = TestClient(create_app())
    cookie_client.cookies.update(client.cookies)
    r = cookie_client.post("/api/tokens", json={"name": "nope"})
    assert r.status_code == 403 and "CSRF" in r.json()["detail"]
    # A bearer token does not lift the check while a session cookie rides along.
    cookie_client.headers["Authorization"] = f"Bearer {created['token']}"
    r = cookie_client.post("/api/auth/logout")
    assert r.status_code == 403 and "CSRF" in r.json()["detail"]
    # No cookie and no token: still refused.
    anonymous = TestClient(create_app())
    assert anonymous.post("/api/auth/logout").status_code == 403
    # A non-RiftScope bearer value is not a token and lifts nothing.
    anonymous.headers["Authorization"] = "Bearer something-else"
    assert anonymous.post("/api/auth/logout").status_code == 403


def test_audit_entries_from_a_session_carry_no_token_note(client, db, lead_token) -> None:
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "api_token.create")).one()
    assert "via_token" not in entry.details


def test_read_only_token_can_only_read(client, make_user, login, make_target) -> None:
    login(make_user(Role.LEAD))
    created = _create(client, read_only=True)
    ci = _bearer(created["token"])
    assert ci.get("/api/projects").status_code == 200
    target = make_target(ready=True)
    for method, path in (
        ("post", f"/api/targets/{target.id}/scans"),
        ("patch", f"/api/targets/{target.id}"),
        ("delete", f"/api/targets/{target.id}"),
        ("put", f"/api/targets/{target.id}/auth"),
    ):
        r = getattr(ci, method)(path, **({} if method == "delete" else {"json": {}}))
        assert r.status_code == 403, (method, path, r.text)
        assert "read-only" in r.json()["detail"]


def test_invalid_revoked_expired_tokens_and_deactivated_users(client, db, lead_token) -> None:
    lead, created = lead_token
    token = created["token"]
    assert _bearer(token).get("/api/auth/me").status_code == 200

    # Unknown token.
    r = _bearer("rs_" + "A" * 43).get("/api/auth/me")
    assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"
    # A bad token is refused even when a valid session cookie is also sent.
    both = TestClient(create_app())
    both.cookies.update(client.cookies)
    both.headers["Authorization"] = "Bearer rs_" + "B" * 43
    assert both.get("/api/auth/me").status_code == 401

    # Expired.
    row = db.scalars(select(ApiToken)).one()
    row.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    db.commit()
    assert _bearer(token).get("/api/auth/me").status_code == 401
    assert client.get("/api/tokens").json()[0]["status"] == "expired"
    row.expires_at = datetime.now(UTC) + timedelta(days=1)
    db.commit()
    assert _bearer(token).get("/api/auth/me").status_code == 200

    # Deactivated user.
    user = db.get(User, lead.id)
    user.is_active = False
    db.commit()
    assert _bearer(token).get("/api/auth/me").status_code == 401
    user.is_active = True
    db.commit()

    # Revoked: stops at once, stays listed as revoked, and is audited.
    r = client.delete(f"/api/tokens/{created['id']}")
    assert r.status_code == 200 and r.json()["status"] == "revoked"
    assert _bearer(token).get("/api/auth/me").status_code == 401
    assert client.get("/api/tokens").json()[0]["status"] == "revoked"
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "api_token.revoke")).one()
    assert entry.details["prefix"] == created["prefix"] and entry.details["own"] is True


def test_token_follows_the_users_current_role(db, lead_token, make_target) -> None:
    lead, created = lead_token
    ci = _bearer(created["token"])
    assert ci.get("/api/audit").status_code == 200  # Lead has audit:read
    user = db.get(User, lead.id)
    user.role = Role.CLIENT_VIEWER
    user.session_version += 1  # what the users API does on a role change
    db.commit()
    assert ci.get("/api/audit").status_code == 403
    assert ci.get("/api/projects").status_code == 200


def test_token_works_when_password_login_is_disabled(lead_token, monkeypatch) -> None:
    """A token is not a password: an SSO-only install still needs CI access."""
    _, created = lead_token
    monkeypatch.setattr(get_settings(), "password_login_enabled", False)
    assert _bearer(created["token"]).get("/api/auth/me").status_code == 200
    anonymous = TestClient(create_app())
    anonymous.headers["X-RiftScope-CSRF"] = "1"
    r = anonymous.post("/api/auth/login", json={"email": "lead@example.test", "password": "x" * 12})
    assert r.status_code == 403


def test_last_used_is_updated_at_most_once_a_minute(db, lead_token) -> None:
    _, created = lead_token
    ci = _bearer(created["token"])
    row = db.scalars(select(ApiToken)).one()
    assert row.last_used_at is None

    ci.get("/api/auth/me")
    db.refresh(row)
    first = row.last_used_at
    assert first is not None
    ci.get("/api/auth/me")
    ci.get("/api/projects")
    db.refresh(row)
    assert row.last_used_at == first  # within the minute: no second write

    row.last_used_at = first - timedelta(minutes=2)
    db.commit()
    ci.get("/api/auth/me")
    db.refresh(row)
    assert row.last_used_at > first - timedelta(seconds=1)


def test_admin_lists_and_revokes_any_token_others_cannot(client, db, make_user, login) -> None:
    tester = make_user(Role.TESTER)
    login(tester)
    theirs = _create(client, name="tester ci")
    client.post("/api/auth/logout")

    dev = make_user(Role.DEVELOPER)
    login(dev)
    assert client.get("/api/tokens").json() == []  # only your own
    assert client.get("/api/tokens/all").status_code == 403
    assert client.delete(f"/api/tokens/{theirs['id']}").status_code == 404
    assert client.delete(f"/api/tokens/{uuid.uuid4()}").status_code == 404
    client.post("/api/auth/logout")

    admin = make_user(Role.ADMIN)
    login(admin)
    everyone = client.get("/api/tokens/all").json()
    assert [t["user_email"] for t in everyone] == [tester.email]
    assert "token" not in everyone[0]
    r = client.delete(f"/api/tokens/{theirs['id']}")
    assert r.status_code == 200 and r.json()["status"] == "revoked"
    assert _bearer(theirs["token"]).get("/api/auth/me").status_code == 401
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "api_token.revoke")).one()
    assert entry.details["own"] is False and entry.details["owner"] == str(tester.id)
    assert entry.actor_id == admin.id


# ── "A human approves" ───────────────────────────────────────────────────────

# Every approval and grant route. A request authenticated by an API token is
# refused on each of them, whatever the token's user may do in the browser.
HUMAN_ONLY = {
    ("POST", "/api/scans/{scan_id}/approve"),
    ("POST", "/api/scans/{scan_id}/reject"),
    # The code a running scan waits for at its sign-in: one that was sent to
    # a person is typed by a person.
    ("POST", "/api/scans/{scan_id}/sign-in-code"),
    ("POST", "/api/targets/{target_id}/verify/letter/approve"),
    ("POST", "/api/projects/{project_id}/verify/letter/{document_id}/approve"),
    ("POST", "/api/ai/proposals/{proposal_id}/approve"),
    ("POST", "/api/ai/proposals/{proposal_id}/reject"),
    # Approves a proposal and the plan it makes, in one step.
    ("POST", "/api/ai/proposals/{proposal_id}/approve-and-start"),
    # Not an approval, but a statement that an assessment is over.
    ("POST", "/api/pentests/{pentest_id}/close"),
    ("PUT", "/api/pentests/{pentest_id}/rounds/{scan_id}/review"),
    ("PUT", "/api/pentests/{pentest_id}/rounds/{scan_id}/review/check"),
    # Approving an engagement approves every round that stays inside it.
    ("POST", "/api/pentests/{pentest_id}/engagement/approve"),
    ("POST", "/api/findings/{finding_id}/risk-accept"),
    # Not an approval, but a statement under a person's name that they
    # retested a finding by hand, and it moves the finding.
    ("POST", "/api/findings/{finding_id}/retests"),
    # Not an approval, but it cannot be undone: removing a finding a person
    # wrote takes a signed-in Lead or Admin and a reason.
    ("DELETE", "/api/findings/{finding_id}"),
    ("POST", "/api/projects/{project_id}/destructive-authorization"),
    # Naming who may open a restricted project grants access to it.
    ("PUT", "/api/projects/{project_id}/access"),
    # Deciding how long records are kept, erasing a person's account and
    # deleting a client with its projects cannot be taken back.
    ("PUT", "/api/system/retention"),
    ("POST", "/api/users/{user_id}/erase"),
    ("POST", "/api/organizations/{org_id}/delete"),
    # What is held about a person is handed to a person.
    ("GET", "/api/auth/personal-data"),
    ("GET", "/api/users/{user_id}/personal-data"),
    ("POST", "/api/system/resume"),
    ("POST", "/api/users"),
    ("PATCH", "/api/users/{user_id}"),
    ("DELETE", "/api/users/{user_id}"),
    # A new password, shown once: only a signed-in admin sets one.
    ("POST", "/api/users/{user_id}/reset-password"),
    # Taking someone's second factor away: a signed-in admin, as above.
    ("POST", "/api/users/{user_id}/second-factor/reset"),
    # Which groups of the identity provider give which role: managing users.
    ("PUT", "/api/sign-in/group-mapping"),
    # A person's own second factor: set up, confirmed, renewed, turned off by
    # the person, with their password, never by a token of theirs.
    ("POST", "/api/auth/second-factor/enrol"),
    ("POST", "/api/auth/second-factor/confirm"),
    ("POST", "/api/auth/second-factor/recovery-codes"),
    ("POST", "/api/auth/second-factor/disable"),
    ("POST", "/api/tokens"),
    # Sessions are a person's: where they are signed in, and ending them. A
    # token is not a session and neither lists nor ends one.
    ("GET", "/api/auth/sessions"),
    ("POST", "/api/auth/sessions/end-others"),
    ("POST", "/api/auth/sessions/{session_id}/end"),
    ("GET", "/api/users/{user_id}/sessions"),
    ("POST", "/api/users/{user_id}/sessions/end"),
    ("POST", "/api/users/sessions/end-all"),
    # Which model answers, where it is, and how much of the work it does:
    # where a project's data may go is a signed-in person's decision.
    ("PUT", "/api/ai/settings"),
    ("PUT", "/api/ai/settings/level"),
    ("PUT", "/api/ai/settings/models"),
    ("POST", "/api/schedules/{schedule_id}/approve"),
    # Starting a run under a standing approval is using that approval.
    ("POST", "/api/schedules/{schedule_id}/run"),
    ("POST", "/api/specs/{spec_id}/approve"),
    # Approves a flow for tests that do what the flow does, several times.
    ("POST", "/api/flows/{flow_id}/approve"),
    ("POST", "/api/ai/proposals/{proposal_id}/promote"),
    # Not an approval, but it answers with a session: a token must not be able
    # to turn itself into a signed-in person by guessing the password.
    ("POST", "/api/auth/password"),
    # The same: confirming who is signed in answers with a session.
    ("POST", "/api/auth/step-up"),
    # Not an approval either, but it cannot be undone: a leaked token must not
    # be able to erase a project and everything recorded under it.
    ("DELETE", "/api/projects/{project_id}"),
    # Not an approval, but a statement a report repeats under a person's name:
    # that a test case was tested by hand, or does not apply to the target.
    ("PUT", "/api/targets/{target_id}/methodology/{item_id}"),
    ("DELETE", "/api/targets/{target_id}/methodology/{item_id}"),
    # Releasing a report makes a draft what the client reads: a person's act.
    ("POST", "/api/reports/{report_id}/release"),
    # Filing a project's findings again under the tables of the release in
    # use changes what every later report says of them: a person asks, and
    # the audit log names that person (app/routers/standards.py).
    ("POST", "/api/projects/{project_id}/mappings/reissue"),
    # A text a report prints as written by a person, with that person's name.
    ("PUT", "/api/projects/{project_id}/report-texts/{section}/{lang}"),
    # Whether agents may connect at all: a switch a person sets (plan section 2).
    ("PUT", "/api/system/agent-access"),
    # A finding an agent drafted becomes one, or is thrown away, by its owner
    # signed in: the agent that wrote it holds a token and cannot.
    ("POST", "/api/finding-drafts/{draft_id}/confirm"),
    ("POST", "/api/finding-drafts/{draft_id}/discard"),
    # The sample project is the one project that can be scanned with no RoE and
    # no ownership proof: a person makes it and a person removes it.
    ("POST", "/api/sample"),
    ("DELETE", "/api/sample"),
    # The authorization record is a person's statement of what a signed
    # document permits: version 1 at activation, the next by amendment.
    ("POST", "/api/projects/{project_id}/activate"),
    ("POST", "/api/projects/{project_id}/authorization"),
    # Halting a project's testing narrows, and a token may; lifting the halt
    # lets traffic flow again.
    ("DELETE", "/api/projects/{project_id}/halt"),
}


def _uses(dependant, call) -> bool:
    return any(d.call is call or _uses(d, call) for d in dependant.dependencies)


def _all_api_routes() -> list[APIRoute]:
    """Every route of every router module (each is mounted under /api)."""
    import importlib
    import pkgutil

    import app.routers

    routes: list[APIRoute] = []
    for info in pkgutil.iter_modules(app.routers.__path__):
        module = importlib.import_module(f"app.routers.{info.name}")
        routes += [r for r in module.router.routes if isinstance(r, APIRoute)]
    return routes


def test_human_only_routes_are_exactly_the_approval_and_grant_routes() -> None:
    routes = _all_api_routes()
    assert len(routes) > 100  # the walk really found the API
    guarded = {
        (method, "/api" + route.path)
        for route in routes
        if _uses(route.dependant, require_human)
        for method in route.methods
    }
    assert guarded == HUMAN_ONLY


def test_a_token_is_refused_on_every_human_only_route(client, db, make_user, login) -> None:
    """An Admin's token — every permission there is — still cannot approve."""
    admin = make_user(Role.ADMIN)
    login(admin)
    created = _create(client)
    ci = _bearer(created["token"])
    before = db.scalars(select(AuditLog)).all()
    for method, path in sorted(HUMAN_ONLY):
        url = path
        for name in (
            "scan_id",
            "pentest_id",
            "target_id",
            "project_id",
            "document_id",
            "proposal_id",
            "schedule_id",
            "spec_id",
            "flow_id",
            "draft_id",
        ):
            url = url.replace("{" + name + "}", str(uuid.uuid4()))
        url = url.replace("{finding_id}", str(uuid.uuid4())).replace("{user_id}", str(admin.id))
        r = ci.request(method, url, json={})
        assert r.status_code == 403, (method, path, r.status_code, r.text)
        assert "API tokens cannot approve or grant" in r.json()["detail"], (method, path)
    # Nothing happened: no user changed, no token minted. What the audit
    # log gained is the refusals, one for each route, and nothing else.
    db.expire_all()
    after = db.scalars(select(AuditLog).order_by(AuditLog.id)).all()[len(before) :]
    assert {e.action for e in after} == {"access.refused"}
    assert {e.details["route"] for e in after} == {f"{m} {path}" for m, path in HUMAN_ONLY}
    assert len({e.entity_id for e in after}) == len(HUMAN_ONLY)
    assert all(e.details["why"] == "token" and e.actor_id == admin.id for e in after)
    assert len(db.scalars(select(ApiToken)).all()) == 1
    # The same person, signed in, is not refused by this rule (404: no such scan).
    assert client.post(f"/api/scans/{uuid.uuid4()}/approve", json={}).status_code == 404


def test_a_token_can_plan_a_scan_but_not_approve_it(client, db, make_user, login, make_target):
    """The CI use case end to end: plan through the token, a person approves."""
    target = make_target(ready=True)
    lead = make_user(Role.LEAD, email="lead-ci@example.test")
    login(lead)
    created = _create(client)
    ci = _bearer(created["token"])

    r = ci.post(f"/api/targets/{target.id}/scans", json={"profile": "quick"})
    assert r.status_code == 201, r.text
    scan = r.json()
    assert scan["status"] == "awaiting_approval"
    plan_entry = db.scalars(select(AuditLog).where(AuditLog.action == "scan.plan")).one()
    assert plan_entry.details["via_token"] == created["prefix"]

    r = ci.post(f"/api/scans/{scan['id']}/approve", json={})
    assert r.status_code == 403 and "signed-in person" in r.json()["detail"]
    assert ci.get(f"/api/scans/{scan['id']}").json()["status"] == "awaiting_approval"
    r = ci.post(f"/api/scans/{scan['id']}/reject", json={})
    assert r.status_code == 403
    # The person rejects it in the browser (rejecting sends no traffic).
    r = client.post(f"/api/scans/{scan['id']}/reject", json={"note": "not today"})
    assert r.status_code == 200 and r.json()["status"] == "rejected"
