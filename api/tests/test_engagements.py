"""An engagement: the limits of a pentest, approved once (app/engagements.py).

Inside them the next round is designed and started by the system; every
round is still an ordinary scan; and a round that needs anything outside
them pauses the engagement and says why.
"""

# ruff: noqa: F811 — the fixtures of the pentest tests are used by name.
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app import engagements
from app.db import get_sessionmaker
from app.enums import Confidence, ScanEngine, ScanStatus, Severity
from app.models import AiProposal, AuditLog, Engagement, Finding, Scan
from app.rbac import Role
from tests.attack_target import serving

from .test_pentest_rounds import _finished, _first_round, _no_browser, _open, _target, quick  # noqa: F401

SM = get_sessionmaker()


def _limits(**over) -> dict:
    return {"max_rounds": 3, "max_requests": 50000, "both_keys": False, **over}


def _engagement(c, pentest_id: str) -> dict | None:
    return c.get(f"/api/pentests/{pentest_id}/engagement").json()["engagement"]


def _run_tick() -> list[str]:
    return engagements.tick(SM)


# ── stating and approving the limits ─────────────────────────────────────────


def test_limits_are_a_draft_until_a_person_who_may_approve_rounds_approves_them(
    client, make_user, login, make_project, db, quick
) -> None:
    from tests.test_api_tokens import _bearer, _create

    with serving() as shop:
        target = _target(db, make_project, shop.port, destructive=False)
        lead = login(make_user(Role.LEAD))
        _first_round(lead, target.id)
        pid = _open(lead, target.id)["id"]
        assert _engagement(lead, pid) is None

        r = lead.put(f"/api/pentests/{pid}/engagement", json=_limits())
        assert r.status_code == 200, r.text
        eng = r.json()["engagement"]
        assert (eng["status"], eng["max_rounds"], eng["both_keys"]) == ("draft", 3, False)
        assert eng["used"] == {"rounds": 0, "requests": 0} and eng["approved_at"] is None
        # A draft starts nothing.
        assert _run_tick() == []

        # Not a token's to approve, nor a tester's.
        token = _bearer(_create(lead)["token"])
        r = token.post(f"/api/pentests/{pid}/engagement/approve")
        assert r.status_code == 403 and "API tokens cannot approve or grant" in r.json()["detail"]
        tester = login(make_user(Role.TESTER, email="tester@example.test"))
        assert tester.post(f"/api/pentests/{pid}/engagement/approve").status_code == 403

        from app.models import User

        lead = login(db.scalars(select(User).where(User.role == Role.LEAD)).first())
        r = lead.post(f"/api/pentests/{pid}/engagement/approve")
        assert r.status_code == 200, r.text
        eng = r.json()["engagement"]
        assert eng["status"] == "approved" and eng["resolved_ips"] == ["127.0.0.1"]
        assert eng["approved_by_name"]
        assert db.scalars(select(AuditLog).where(AuditLog.action == "engagement.approve")).one()

        # Stated anew, it is a draft again: what was approved was other limits.
        r = lead.put(f"/api/pentests/{pid}/engagement", json=_limits(max_rounds=2))
        again = r.json()["engagement"]
        assert (again["status"], again["approved_at"], again["id"]) == ("draft", None, eng["id"])


@pytest.mark.parametrize(
    ("body", "says"),
    [
        (_limits(families=["drop_tables"]), "Not a family of tests"),
        (_limits(ai_level="most"), "no AI level"),
        (_limits(expires_at="2020-01-01T00:00:00Z"), "ends in the future"),
    ],
)
def test_limits_that_say_nothing_runnable_are_refused(
    client, make_user, login, make_project, db, quick, body, says
) -> None:
    with serving() as shop:
        target = _target(db, make_project, shop.port, destructive=False)
        lead = login(make_user(Role.LEAD))
        _first_round(lead, target.id)
        pid = _open(lead, target.id)["id"]
        r = lead.put(f"/api/pentests/{pid}/engagement", json=body)
        assert r.status_code == 422 and says in r.json()["detail"], r.text
        assert db.query(Engagement).count() == 0


def test_both_keys_in_an_engagement_need_the_projects_own_grant(
    client, make_user, login, make_project, db, quick
) -> None:
    with serving() as shop:
        target = _target(db, make_project, shop.port, destructive=False)
        lead = login(make_user(Role.LEAD))
        _first_round(lead, target.id)
        pid = _open(lead, target.id)["id"]
        assert (
            lead.put(f"/api/pentests/{pid}/engagement", json=_limits(both_keys=True)).status_code
            == 200
        )
        r = lead.post(f"/api/pentests/{pid}/engagement/approve")
        assert r.status_code == 409 and "no destructive authorization" in r.json()["detail"]


# ── going on by itself ───────────────────────────────────────────────────────


def test_inside_its_limits_the_next_round_is_designed_and_started_and_is_an_ordinary_scan(
    client, make_user, login, make_project, db, quick
) -> None:
    with serving() as shop:
        target = _target(db, make_project, shop.port, destructive=False)
        lead = login(make_user(Role.LEAD))
        _first_round(lead, target.id)
        pid = _open(lead, target.id)["id"]
        lead.put(f"/api/pentests/{pid}/engagement", json=_limits(max_rounds=1))
        assert lead.post(f"/api/pentests/{pid}/engagement/approve").status_code == 200

        [said] = _run_tick()
        assert said.endswith("round 2 started")
        doc = _open(lead, target.id)
        second = doc["rounds"][1]
        # Designed by the built-in proposer (no model is set), approved as the
        # person who approved the engagement — and a scan like any other.
        assert [f["key"] for f in second["families"]] == ["enumeration", "input_tests"]
        assert second["destructive"] is False
        scan = _finished(lead, second["scan_id"])
        assert scan["status"] == "completed", scan
        db.expire_all()
        row = db.get(Scan, uuid.UUID(second["scan_id"]))
        assert row.engagement_id is not None and row.approved_by is not None
        proposal = db.scalars(select(AiProposal).order_by(AiProposal.created_at.desc())).first()
        assert proposal.status == "applied" and proposal.mode == "heuristic"
        actions = {a.action for a in db.scalars(select(AuditLog))}
        assert {"engagement.round", "scan.approve", "ai.approve"} <= actions
        # Nothing but GET was sent: the engagement holds no second key.
        assert {method for method, _ in shop.requests} == {"GET"}

        # Its one round is used: the next step ends it, and starts nothing.
        [ended] = _run_tick()
        assert "1 round(s) are used" in ended
        eng = _engagement(lead, pid)
        assert eng["status"] == "done" and eng["used"]["rounds"] == 1
        assert eng["used"]["requests"] == row.requests_made > 0
        assert _run_tick() == []


def test_while_a_round_is_out_nothing_is_decided(
    client, make_user, login, make_project, db, quick
) -> None:
    with serving() as shop:
        target = _target(db, make_project, shop.port, destructive=False)
        lead = login(make_user(Role.LEAD))
        # Round 1 waits for its own approval: the engagement does not approve it.
        started = lead.post(f"/api/targets/{target.id}/pentests").json()
        pid = started["id"]
        lead.put(f"/api/pentests/{pid}/engagement", json=_limits())
        assert lead.post(f"/api/pentests/{pid}/engagement/approve").status_code == 200
        assert _run_tick() == []
        assert _engagement(lead, pid)["status"] == "approved"
        assert started["rounds"][0]["status"] == "awaiting_approval"


def test_a_round_that_needs_what_the_engagement_was_not_given_pauses_it(
    client, make_user, login, make_project, db, quick
) -> None:
    with serving() as shop:
        # The project has the destructive grant; the engagement was not given
        # both keys. The designer proposes the attack classes: outside.
        target = _target(db, make_project, shop.port, destructive=True)
        lead = login(make_user(Role.LEAD))
        _first_round(lead, target.id)
        pid = _open(lead, target.id)["id"]
        lead.put(f"/api/pentests/{pid}/engagement", json=_limits(both_keys=False))
        assert lead.post(f"/api/pentests/{pid}/engagement/approve").status_code == 200
        before = len(shop.requests)

        [said] = _run_tick()
        assert "needs both keys, which this engagement does not allow" in said
        eng = _engagement(lead, pid)
        assert eng["status"] == "paused" and "both keys" in eng["paused_reason"]
        # Nothing was planned, nothing was sent, and the proposal says why it was turned down.
        assert len(_open(lead, target.id)["rounds"]) == 1 and len(shop.requests) == before
        proposal = db.scalars(select(AiProposal).order_by(AiProposal.created_at.desc())).first()
        assert proposal.status == "rejected" and "outside the engagement" in proposal.decision_note
        assert _run_tick() == []

        # A family the engagement does not hold pauses it the same way.
        lead.put(
            f"/api/pentests/{pid}/engagement",
            json=_limits(both_keys=True, families=["enumeration"]),
        )
        assert lead.post(f"/api/pentests/{pid}/engagement/approve").status_code == 200
        [said] = _run_tick()
        assert "which this engagement does not" in said and "input_tests" in said


def test_the_host_that_was_approved_is_the_host_that_is_tested(
    client, make_user, login, make_project, db, quick, monkeypatch
) -> None:
    with serving() as shop:
        target = _target(db, make_project, shop.port, destructive=False)
        lead = login(make_user(Role.LEAD))
        _first_round(lead, target.id)
        pid = _open(lead, target.id)["id"]
        lead.put(f"/api/pentests/{pid}/engagement", json=_limits())
        assert lead.post(f"/api/pentests/{pid}/engagement/approve").status_code == 200
        before = len(shop.requests)
        monkeypatch.setattr(engagements, "_addresses", lambda host: ["203.0.113.9"])
        [said] = _run_tick()
        assert "resolves to other addresses" in said and "203.0.113.9" in said
        assert _engagement(lead, pid)["status"] == "paused" and len(shop.requests) == before


def test_a_critical_finding_proven_stops_it_for_a_person_to_look(
    client, make_user, login, make_project, db, quick
) -> None:
    with serving() as shop:
        target = _target(db, make_project, shop.port, destructive=False)
        lead = login(make_user(Role.LEAD))
        _first_round(lead, target.id)
        pid = _open(lead, target.id)["id"]
        lead.put(f"/api/pentests/{pid}/engagement", json=_limits(stop_on_critical=True))
        assert lead.post(f"/api/pentests/{pid}/engagement/approve").status_code == 200
        db.add(
            Finding(
                project_id=target.project_id,
                target_id=target.id,
                fingerprint="fp-critical",
                title="SQL injection in parameter 'id'",
                description="x",
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                cwe="CWE-89",
                owasp_category="A03:2021",
                endpoint="/item",
                param="id",
                evidence="x",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                cvss_score=9.8,
                engine=ScanEngine.BASELINE,
                created_at=datetime.now(UTC) + timedelta(seconds=1),
            )
        )
        db.commit()
        [said] = _run_tick()
        assert said.endswith("a Critical finding was proven: SQL injection in parameter 'id'")
        assert _engagement(lead, pid)["status"] == "paused"


def test_cancelled_or_halted_it_starts_nothing(
    client, make_user, login, make_project, db, quick, monkeypatch
) -> None:
    with serving() as shop:
        target = _target(db, make_project, shop.port, destructive=False)
        lead = login(make_user(Role.LEAD))
        _first_round(lead, target.id)
        pid = _open(lead, target.id)["id"]
        lead.put(f"/api/pentests/{pid}/engagement", json=_limits())
        assert lead.post(f"/api/pentests/{pid}/engagement/approve").status_code == 200
        # The kill switch: nothing starts, and nothing is decided either.
        monkeypatch.setattr(engagements.killswitch, "is_halted", lambda: True)
        assert _run_tick() == [] and _engagement(lead, pid)["status"] == "approved"
        monkeypatch.undo()
        assert (
            lead.post(f"/api/pentests/{pid}/engagement/cancel").json()["engagement"]["status"]
            == "cancelled"
        )
        assert _run_tick() == []
        assert len(_open(lead, target.id)["rounds"]) == 1
        assert ScanStatus.COMPLETED.value == "completed"


# ── what the rounds have come to, in counts ─────────────────────────────────


def test_what_a_pentest_knows_is_counts_of_what_its_rounds_kept(
    client, make_user, login, make_project, db, quick
) -> None:
    """The panel's line: places as the latest round that kept any knew them,
    what is known of the target by kind, the steps a round listed, and how
    often a round asked for an order of its tests — and who answered."""
    from app.models import AiDecision, TargetFact

    with serving() as shop:
        target = _target(db, make_project, shop.port, destructive=False)
        lead = login(make_user(Role.LEAD))
        scan = _first_round(lead, target.id)
        pid = _open(lead, target.id)["id"]

        row = db.get(Scan, uuid.UUID(scan["id"]))
        db.refresh(row)
        knows = lead.get(f"/api/pentests/{pid}/knows").json()
        stored = row.places if isinstance(row.places, dict) else {}
        assert knows["places"]["found"] == len(stored.get("places") or [])
        assert knows["places"]["found"] > 0 and knows["places"]["scan_id"] == scan["id"]
        assert sum(knows["places"]["by_kind"].values()) == knows["places"]["found"]
        # Of those places: how many a round got a test through at, and why
        # not at the others (app/scanning/ledger.py).
        covered = knows["coverage"]
        assert covered["places"] == knows["places"]["found"]
        assert covered["tested"] + covered["not_tested"] == covered["places"]
        assert covered["tested"] > 0
        assert sum(covered["why_not"].values()) == covered["not_tested"]
        facts = db.scalars(select(TargetFact).where(TargetFact.target_id == target.id)).all()
        assert knows["facts"]["total"] == len(facts)
        assert knows["next_steps"]["total"] == len(row.next_steps or [])
        # No model: nothing was asked, and nothing is said of one.
        assert knows["decisions"] == {"total": 0, "by_model": 0, "last": None}

        db.add_all(
            [
                AiDecision(
                    scan_id=row.id,
                    project_id=target.project_id,
                    position=0,
                    family="reflection",
                    tier="read_only",
                    by="built-in",
                    fell_back="the model did not answer (ProviderTimeout)",
                ),
                AiDecision(
                    scan_id=row.id,
                    project_id=target.project_id,
                    position=1,
                    family="active_sql_injection",
                    tier="both_keys",
                    by="model",
                    why="the id reaches a query",
                    chosen=[2, 0],
                ),
            ]
        )
        db.commit()
        said = lead.get(f"/api/pentests/{pid}/knows").json()["decisions"]
        assert (said["total"], said["by_model"]) == (2, 1)
        assert said["last"]["family"] == "active_sql_injection" and said["last"]["by"] == "model"
        # Counts and one line: what the model was shown is the Admin's route.
        assert "prompt" not in said["last"]


def test_a_decision_of_another_organizations_scan_is_not_found(
    client, make_user, login, make_project, db, quick
) -> None:
    from app.models import AiDecision, Organization

    with serving() as shop:
        target = _target(db, make_project, shop.port, destructive=False)
        admin = login(make_user(Role.ADMIN, email="boss@example.test"))
        scan = _first_round(admin, target.id)
        sid = uuid.UUID(scan["id"])
        db.add(
            AiDecision(
                scan_id=sid,
                project_id=target.project_id,
                family="reflection",
                tier="read_only",
                by="model",
            )
        )
        other = Organization(name="Another firm")
        db.add(other)
        db.commit()
        assert len(admin.get(f"/api/ai/decisions?scan_id={sid}").json()) == 1

        outsider = login(
            make_user(Role.ADMIN, email="admin@another.test", organization_id=other.id)
        )
        assert outsider.get(f"/api/ai/decisions?scan_id={sid}").status_code == 404
        assert outsider.get(f"/api/ai/decisions?scan_id={uuid.uuid4()}").status_code == 404
