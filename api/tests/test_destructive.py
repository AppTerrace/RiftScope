"""Destructive-testing authorization: the two-key gate, the transport method
guard, and the end-to-end plan/run path. The checks themselves are stubs, so the
tests assert on authorization and plumbing, never on exploit behavior."""

from datetime import UTC, datetime, timedelta

import pytest

from app.enums import DestructiveClass, ProjectStatus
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
        sender=lambda method, url, timeout, headers=None, body=None: (200, {}, ""),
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


# ── Project-level grant (API) ─────────────────────────────────────────────


def test_grant_requires_signed_roe(client, make_user, login, make_project) -> None:
    eng = make_project(status=ProjectStatus.DRAFT)  # no RoE
    login(make_user(Role.LEAD))
    r = client.post(f"/api/projects/{eng.id}/destructive-authorization")
    assert r.status_code == 409
    assert "rules of engagement" in r.json()["detail"].lower()


def test_grant_and_revoke_round_trip(client, make_user, login, make_project) -> None:
    eng = make_project(status=ProjectStatus.ACTIVE)  # RoE complete
    login(make_user(Role.LEAD))
    r = client.post(f"/api/projects/{eng.id}/destructive-authorization")
    assert r.status_code == 200
    body = r.json()
    assert body["allow_destructive"] is True
    assert body["destructive_authorized_by"] and body["destructive_authorized_at"]

    r = client.delete(f"/api/projects/{eng.id}/destructive-authorization")
    assert r.status_code == 200
    assert r.json()["allow_destructive"] is False
    assert r.json()["destructive_authorized_by"] is None


def test_tester_cannot_grant(client, make_user, login, make_project) -> None:
    eng = make_project(status=ProjectStatus.ACTIVE)
    login(make_user(Role.TESTER))
    r = client.post(f"/api/projects/{eng.id}/destructive-authorization")
    assert r.status_code == 403


# ── Scan-level opt-in (API) ──────────────────────────────────────────────────


def _destructive_target(db, make_project, vuln_server, *, granted: bool):
    """A verified, ready target in an active project, optionally with the
    destructive grant in place."""
    from app.enums import TargetStatus, VerificationMethod, VerificationStatus
    from app.models import Target, User

    eng = make_project(status=ProjectStatus.ACTIVE)
    eng.allow_private_ips = True
    if granted:
        eng.allow_destructive = True
        eng.destructive_authorized_at = datetime.now(UTC)
    db.commit()
    creator = db.query(User).first()
    t = Target(
        project_id=eng.id,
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


def test_destructive_scan_refused_without_project_grant(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _destructive_target(db, make_project, vuln_server, granted=False)
    login(make_user(Role.TESTER))
    r = client.post(
        f"/api/targets/{target.id}/scans",
        json={"profile": "full", "intensity": "active", "destructive": True},
    )
    assert r.status_code == 409
    assert "not authorized" in r.json()["detail"].lower()


def test_destructive_scan_plans_and_runs_when_authorized(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _destructive_target(db, make_project, vuln_server, granted=True)
    login(make_user(Role.TESTER))
    r = client.post(
        f"/api/targets/{target.id}/scans",
        json={"profile": "full", "intensity": "active", "destructive": True},
    )
    assert r.status_code == 201, r.text
    scan = r.json()
    assert scan["destructive"] is True
    # The plan records the authorized destructive classes…
    planned = set(scan["plan"]["destructive_classes"])
    assert planned == {d.value for d in DestructiveClass}
    # …and says that this build implements none of them: they are not
    # announced as attacks, and not counted as traffic.
    notes = [n for n in scan["plan"]["notes"] if n.startswith("Destructive:")]
    assert len(notes) == 1 and "not implemented in this build" in notes[0]
    plain = client.post(
        f"/api/targets/{target.id}/scans", json={"profile": "full", "intensity": "active"}
    ).json()
    assert scan["plan"]["estimated_requests"] == plain["plan"]["estimated_requests"]

    # Approve and run: the stubs do nothing, so the scan completes cleanly.
    assert client.post(f"/api/scans/{scan['id']}/approve", json={}).status_code == 200
    s = _wait(client, scan["id"])
    assert s["status"] == "completed"
    assert s["error"] == ""
    # The timeline shows each class as what it is — not run — and not as a
    # stage that ended "done" having found the target clean.
    stages = {st["key"]: st for st in s["timeline"] if st["key"] in planned}
    assert set(stages) == planned
    assert {st["state"] for st in stages.values()} == {"skipped"}
    assert all("not implemented in this build" in st["detail"] for st in stages.values())


def _wait(client, scan_id: str) -> dict:
    import time

    deadline = time.time() + 20
    while time.time() < deadline:
        s = client.get(f"/api/scans/{scan_id}").json()
        if s["status"] in ("completed", "failed", "killed"):
            break
        time.sleep(0.2)
    return s


def test_a_destructive_class_a_deployment_filled_in_is_planned_and_run(
    client, make_user, login, make_project, db, vuln_server, monkeypatch
) -> None:
    from app.enums import Confidence, Severity
    from app.scanning import destructive
    from app.scanning.normalize import RawFinding

    def filled(scoped_client, base_url):
        yield RawFinding(
            "Login accepts a guessed password",
            "",
            Severity.HIGH,
            Confidence.HIGH,
            "CWE-307",
            "A07:2021",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "/login",
        )

    monkeypatch.setitem(destructive.DESTRUCTIVE_CHECKS, DestructiveClass.BRUTE_FORCE, filled)
    target = _destructive_target(db, make_project, vuln_server, granted=True)
    login(make_user(Role.TESTER))
    scan = client.post(
        f"/api/targets/{target.id}/scans",
        json={"profile": "full", "intensity": "active", "destructive": True},
    ).json()
    notes = [n for n in scan["plan"]["notes"] if n.startswith("Destructive:")]
    assert notes[0].startswith("Destructive: 1 authorized attack class(es) — brute force")
    assert "3 authorized attack class(es) are not implemented" in notes[1]

    assert client.post(f"/api/scans/{scan['id']}/approve", json={}).status_code == 200
    s = _wait(client, scan["id"])
    assert s["status"] == "completed", s["error"]
    states = {st["key"]: st["state"] for st in s["timeline"]}
    assert states[DestructiveClass.BRUTE_FORCE.value] == "done"
    assert states[DestructiveClass.COMMAND_INJECTION.value] == "skipped"
    findings = client.get(f"/api/targets/{target.id}/findings").json()
    assert "Login accepts a guessed password" in [f["title"] for f in findings]


def test_run_destructive_check_hands_over_findings_as_they_come(monkeypatch) -> None:
    from app.enums import Confidence, Severity
    from app.scanning import destructive
    from app.scanning.normalize import RawFinding
    from app.scanning.transport import RequestBudgetExhausted

    assert (
        list(
            destructive.run_destructive_check(
                DestructiveClass.BRUTE_FORCE, _client(_ctx(True)), "https://app.example.test/"
            )
        )
        == []
    )

    def cut_short(scoped_client, base_url):
        yield RawFinding("found one", "", Severity.HIGH, Confidence.HIGH, "CWE-89", "", "", "/")
        raise RequestBudgetExhausted(10)

    monkeypatch.setitem(
        destructive.DESTRUCTIVE_CHECKS, DestructiveClass.ACTIVE_SQL_INJECTION, cut_short
    )
    kept = []
    try:
        for rf in destructive.run_destructive_check(
            DestructiveClass.ACTIVE_SQL_INJECTION, _client(_ctx(True)), "https://app.example.test/"
        ):
            kept.append(rf)
    except RequestBudgetExhausted:
        pass
    # What it had found before it was cut short is kept.
    assert [(rf.title, rf.test_class) for rf in kept] == [("found one", "active_sql_injection")]


def test_destructive_scan_refused_at_approval_after_revoke(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    from app.models import Project

    target = _destructive_target(db, make_project, vuln_server, granted=True)
    login(make_user(Role.LEAD))
    scan = client.post(
        f"/api/targets/{target.id}/scans",
        json={"profile": "full", "intensity": "active", "destructive": True},
    ).json()

    # Grant is revoked between planning and approval.
    eng = db.get(Project, target.project_id)
    eng.allow_destructive = False
    db.commit()

    r = client.post(f"/api/scans/{scan['id']}/approve", json={})
    assert r.status_code == 409
    assert "no longer authorized" in r.json()["detail"].lower()


def test_every_destructive_class_of_this_build_is_a_stub() -> None:
    from app.scanning import destructive

    assert not any(destructive.is_implemented(d) for d in DestructiveClass)


def test_the_plan_does_not_present_a_stub_as_an_attack_it_will_run(
    make_target, monkeypatch
) -> None:
    from app.enums import ScanIntensity, ScanProfile
    from app.scanning import destructive
    from app.scanning.planner import build_plan

    t = make_target(ready=True)
    plain = build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, t)
    plan = build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, t, destructive=True)
    # Authorized, and recorded as such — but nothing is counted or announced
    # as traffic for a class that sends none.
    assert plan.destructive_classes == list(DestructiveClass)
    assert plan.estimated_requests == plain.estimated_requests
    notes = [n for n in plan.notes if n.startswith("Destructive:")]
    assert len(notes) == 1
    assert "not implemented in this build" in notes[0] and "brute force" in notes[0]

    # A deployment that fills one in gets it planned and counted.
    def filled(client, base_url):
        yield from ()

    monkeypatch.setitem(destructive.DESTRUCTIVE_CHECKS, DestructiveClass.BRUTE_FORCE, filled)
    assert destructive.is_implemented(DestructiveClass.BRUTE_FORCE)
    plan = build_plan(ScanProfile.FULL, ScanIntensity.ACTIVE, t, destructive=True)
    assert plan.estimated_requests > plain.estimated_requests
    notes = [n for n in plan.notes if n.startswith("Destructive:")]
    assert len(notes) == 2 and notes[0].startswith("Destructive: 1 authorized attack class(es)")
    assert "brute force" in notes[0] and "brute force" not in notes[1]
