"""The hard authorization gate: nothing acts on a target that is not verified,
ready, inside an active engagement, and within its authorization window."""

from datetime import UTC, datetime, timedelta

import pytest

from app.enums import EngagementStatus
from app.gate import GateDecision, TargetNotActionable, assert_actionable, evaluate_target
from app.rbac import Role


def test_fully_authorized_target_is_actionable(make_target) -> None:
    target = make_target(ready=True)
    decision = evaluate_target(target)
    assert decision == GateDecision(actionable=True, reasons=[])


def test_unverified_target_is_blocked(make_target) -> None:
    target = make_target(verified=False, ready=False)
    decision = evaluate_target(target)
    assert not decision.actionable
    assert "Target ownership is not verified" in decision.reasons
    assert "Target is not marked ready" in decision.reasons


def test_verified_but_not_ready_is_blocked(make_target) -> None:
    target = make_target(verified=True, ready=False)
    decision = evaluate_target(target)
    assert not decision.actionable
    assert decision.reasons == ["Target is not marked ready"]


def test_window_not_yet_open_is_blocked(make_engagement, make_target) -> None:
    now = datetime.now(UTC)
    eng = make_engagement(
        status=EngagementStatus.ACTIVE,
        window_start=now + timedelta(days=1),
        window_end=now + timedelta(days=2),
    )
    target = make_target(engagement=eng, ready=True)
    decision = evaluate_target(target)
    assert not decision.actionable
    assert "Before the authorization window opens" in decision.reasons


def test_window_closed_is_blocked(make_engagement, make_target) -> None:
    now = datetime.now(UTC)
    eng = make_engagement(
        status=EngagementStatus.ACTIVE,
        window_start=now - timedelta(days=2),
        window_end=now - timedelta(days=1),
    )
    target = make_target(engagement=eng, ready=True)
    assert "After the authorization window has closed" in evaluate_target(target).reasons


def test_closed_engagement_blocks_even_a_ready_target(make_engagement, make_target, db) -> None:
    eng = make_engagement(status=EngagementStatus.ACTIVE)
    target = make_target(engagement=eng, ready=True)
    eng.status = EngagementStatus.CLOSED
    db.commit()
    db.refresh(target)
    assert "Engagement is not active" in evaluate_target(target).reasons


def test_assert_actionable_raises_with_reasons(make_target) -> None:
    target = make_target(verified=False)
    with pytest.raises(TargetNotActionable) as e:
        assert_actionable(target)
    assert e.value.reasons


# ── End-to-end enforcement at the API boundary ──────────────────────────────


def test_preflight_blocks_unverified_target(client, make_user, login, make_target) -> None:
    target = make_target(verified=False)
    login(make_user(Role.TESTER))
    r = client.post(f"/api/targets/{target.id}/preflight")
    assert r.status_code == 409
    assert "not actionable" in r.json()["detail"]["message"].lower()


def test_preflight_allows_fully_authorized_target(client, make_user, login, make_target) -> None:
    target = make_target(ready=True)
    login(make_user(Role.TESTER))
    r = client.post(f"/api/targets/{target.id}/preflight")
    assert r.status_code == 200
    assert r.json() == {"actionable": True, "reasons": []}


def test_preflight_requires_scans_run_permission(client, make_user, login, make_target) -> None:
    target = make_target(ready=True)
    login(make_user(Role.CLIENT_VIEWER))
    assert client.post(f"/api/targets/{target.id}/preflight").status_code == 403


def test_gate_endpoint_reports_reasons(client, make_user, login, make_target) -> None:
    target = make_target(verified=False)
    login(make_user(Role.LEAD))
    body = client.get(f"/api/targets/{target.id}/gate").json()
    assert body["actionable"] is False and len(body["reasons"]) >= 1
