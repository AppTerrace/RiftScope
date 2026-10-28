"""Destructive-testing authorization: the two-key gate, the transport method
guard, and the end-to-end plan/run path. The checks themselves are stubs, so the
tests assert on authorization and plumbing, never on exploit behavior."""

from datetime import UTC, datetime, timedelta

import pytest

from app.enums import DestructiveClass, EngagementStatus
from app.rbac import Role
from app.scanning.policy import EgressContext
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import NonDestructiveViolation, ScopedHttpClient

# ── Transport method guard (unit) ────────────────────────────────────────────


def _ctx(allow_destructive: bool) -> EgressContext:
    now = datetime.now(UTC)
    return EgressContext(
        allowed_hosts=frozenset({"example.test"}),
        window_start=now - timedelta(hours=1),
        window_end=now + timedelta(hours=1),
        allow_destructive=allow_destructive,
    )


def _client(ctx: EgressContext) -> ScopedHttpClient:
    # Resolver/sender are stubbed so no real traffic leaves; we only exercise the
    # method guard, which runs before resolution/sending.
    return ScopedHttpClient(
        ctx,
        rate_limiter=RateLimiter(100.0),
        resolver=lambda host: ["93.184.216.34"],
        sender=lambda method, url, timeout: (200, {}, ""),
    )


def test_transport_blocks_state_changing_methods_by_default() -> None:
    client = _client(_ctx(allow_destructive=False))
    for method in ("POST", "PUT", "DELETE", "PATCH"):
        with pytest.raises(NonDestructiveViolation):
            client.request(method, "http://example.test/")
    # Safe methods still work.
    assert client.request("GET", "http://example.test/").status == 200


def test_transport_allows_state_changing_methods_when_authorized() -> None:
    client = _client(_ctx(allow_destructive=True))
    for method in ("POST", "PUT", "DELETE", "PATCH"):
        assert client.request(method, "http://example.test/").status == 200


# ── Engagement-level grant (API) ─────────────────────────────────────────────


def test_grant_requires_signed_roe(client, make_user, login, make_engagement) -> None:
    eng = make_engagement(status=EngagementStatus.DRAFT)  # no RoE
    login(make_user(Role.LEAD))
    r = client.post(f"/api/engagements/{eng.id}/destructive-authorization")
    assert r.status_code == 409
    assert "rules of engagement" in r.json()["detail"].lower()


def test_grant_and_revoke_round_trip(client, make_user, login, make_engagement) -> None:
    eng = make_engagement(status=EngagementStatus.ACTIVE)  # RoE complete
    login(make_user(Role.LEAD))
    r = client.post(f"/api/engagements/{eng.id}/destructive-authorization")
    assert r.status_code == 200
    body = r.json()
    assert body["allow_destructive"] is True
    assert body["destructive_authorized_by"] and body["destructive_authorized_at"]

    r = client.delete(f"/api/engagements/{eng.id}/destructive-authorization")
    assert r.status_code == 200
    assert r.json()["allow_destructive"] is False
    assert r.json()["destructive_authorized_by"] is None


def test_tester_cannot_grant(client, make_user, login, make_engagement) -> None:
    eng = make_engagement(status=EngagementStatus.ACTIVE)
    login(make_user(Role.TESTER))
    r = client.post(f"/api/engagements/{eng.id}/destructive-authorization")
    assert r.status_code == 403


# ── Scan-level opt-in (API) ──────────────────────────────────────────────────


def _destructive_target(db, make_engagement, vuln_server, *, granted: bool):
    """A verified, ready target in an active engagement, optionally with the
    destructive grant in place."""
    from app.enums import TargetStatus, VerificationMethod, VerificationStatus
    from app.models import Target, User

    eng = make_engagement(status=EngagementStatus.ACTIVE)
    eng.allow_private_ips = True
    if granted:
        eng.allow_destructive = True
        eng.destructive_authorized_at = datetime.now(UTC)
    db.commit()
    creator = db.query(User).first()
    t = Target(
        engagement_id=eng.id,
        type="web_app",
        label="Local test app",
        base_url=f"http://localhost:{vuln_server}",
        hostname="localhost",
        verification_token="x",
        created_by=creator.id,
        verification_status=VerificationStatus.VERIFIED,
        verification_method=VerificationMethod.SIGNED_LETTER,
        verified_at=datetime.now(UTC),
        verified_by=creator.id,
        status=TargetStatus.READY,
    )
    db.add(t)
    db.commit()
    return t


def test_destructive_scan_refused_without_engagement_grant(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    target = _destructive_target(db, make_engagement, vuln_server, granted=False)
    login(make_user(Role.TESTER))
    r = client.post(
        f"/api/targets/{target.id}/scans",
        json={"profile": "full", "intensity": "active", "destructive": True},
    )
    assert r.status_code == 409
    assert "not authorized" in r.json()["detail"].lower()


def test_destructive_scan_plans_and_runs_when_authorized(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    import time

    target = _destructive_target(db, make_engagement, vuln_server, granted=True)
    login(make_user(Role.TESTER))
    r = client.post(
        f"/api/targets/{target.id}/scans",
        json={"profile": "full", "intensity": "active", "destructive": True},
    )
    assert r.status_code == 201, r.text
    scan = r.json()
    assert scan["destructive"] is True
    # The plan records the authorized destructive classes.
    planned = set(scan["plan"]["destructive_classes"])
    assert planned == {d.value for d in DestructiveClass}

    # Approve and run: the stubs do nothing, so the scan completes cleanly.
    assert client.post(f"/api/scans/{scan['id']}/approve", json={}).status_code == 200
    deadline = time.time() + 20
    while time.time() < deadline:
        s = client.get(f"/api/scans/{scan['id']}").json()
        if s["status"] in ("completed", "awaiting_triage", "failed", "killed"):
            break
        time.sleep(0.2)
    assert s["status"] in ("completed", "awaiting_triage")
    assert s["error"] == ""


def test_destructive_scan_refused_at_approval_after_revoke(
    client, make_user, login, make_engagement, db, vuln_server
) -> None:
    from app.models import Engagement

    target = _destructive_target(db, make_engagement, vuln_server, granted=True)
    login(make_user(Role.LEAD))
    scan = client.post(
        f"/api/targets/{target.id}/scans",
        json={"profile": "full", "intensity": "active", "destructive": True},
    ).json()

    # Grant is revoked between planning and approval.
    eng = db.get(Engagement, target.engagement_id)
    eng.allow_destructive = False
    db.commit()

    r = client.post(f"/api/scans/{scan['id']}/approve", json={})
    assert r.status_code == 409
    assert "no longer authorized" in r.json()["detail"].lower()
