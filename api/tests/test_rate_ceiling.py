"""The rate ceiling of the authorization on record (matrix row A3).

The record can name the most requests a second the client agreed to. No plan,
engine, retest or test login of the project's targets goes above it, whoever
asks and whatever the target's own settings say.
"""

from __future__ import annotations

from app.rbac import Role
from app.scanning import target_settings
from tests.test_authorization import _amend
from tests.test_scan_queue import plan
from tests.test_scans import _ready_scannable_target


def _ceiling(client, target, n: int | None) -> None:
    terms = {"clear_rate_ceiling": True} if n is None else {"rate_ceiling": n}
    done = _amend(client, str(target.project_id), **terms)
    assert done.status_code == 201, done.text


def test_the_records_ceiling_is_the_ceiling_of_everything_sent_to_the_target(
    client, db, make_user, login, make_project, vuln_server
) -> None:
    login(make_user(Role.ADMIN))
    target = _ready_scannable_target(db, make_project, vuln_server)
    assert target_settings.record_rate_ceiling(target) is None
    assert target_settings.load(target).max_rate_per_second is None

    _ceiling(client, target, 3)
    db.expire_all()
    assert target_settings.record_rate_ceiling(target) == 3
    held = target_settings.load(target)
    assert held.max_rate_per_second == 3
    assert held.cap_rate(8) == 3 and held.cap_rate(2) == 2
    assert held.cap_engine_rate(20) == 3
    # What the target's own page shows and saves is its own.
    assert target_settings.own(target).max_rate_per_second is None


def test_a_targets_own_ceiling_can_be_lower_than_the_records_and_never_higher(
    client, db, make_user, login, make_project, vuln_server
) -> None:
    login(make_user(Role.ADMIN))
    target = _ready_scannable_target(db, make_project, vuln_server)
    _ceiling(client, target, 5)

    saved = client.put(f"/api/targets/{target.id}/scan-settings", json={"max_rate_per_second": 2})
    assert saved.status_code == 200, saved.text
    db.expire_all()
    assert target_settings.load(target).max_rate_per_second == 2
    assert target_settings.rate_cap_source(target) == "this target's scan settings"

    saved = client.put(f"/api/targets/{target.id}/scan-settings", json={"max_rate_per_second": 40})
    assert saved.status_code == 200, saved.text
    db.expire_all()
    assert target_settings.own(target).max_rate_per_second == 40
    assert target_settings.load(target).max_rate_per_second == 5
    assert "authorization on record (version" in target_settings.rate_cap_source(target)


def test_a_plan_is_held_to_the_records_ceiling_and_says_so(
    client, db, make_user, login, make_project, vuln_server
) -> None:
    login(make_user(Role.ADMIN))
    target = _ready_scannable_target(db, make_project, vuln_server)
    _ceiling(client, target, 3)
    version = client.get(f"/api/projects/{target.project_id}").json()["authorization"]["version"]

    # The intensity's own rate (8 a second) and a rate asked for by name.
    for body in ({"intensity": "thorough"}, {"intensity": "passive", "rate_per_second": 20}):
        made = plan(client, target, **body)
        assert made["plan"]["rate_per_second"] == 3, made["plan"]
        notes = " | ".join(made["plan"]["notes"])
        assert (
            "Rate capped at 3 requests/second by the project's authorization on record "
            f"(version {version})" in notes
        ), notes
    # A rate under the ceiling is the plan's own, and nothing is said.
    slow = plan(client, target, rate_per_second=1)
    assert slow["plan"]["rate_per_second"] == 1
    assert "capped" not in " | ".join(slow["plan"]["notes"])


def test_lifting_the_ceiling_by_amendment_gives_the_plan_its_own_rate_again(
    client, db, make_user, login, make_project, vuln_server
) -> None:
    login(make_user(Role.ADMIN))
    target = _ready_scannable_target(db, make_project, vuln_server)
    _ceiling(client, target, 3)
    assert plan(client, target, intensity="thorough")["plan"]["rate_per_second"] == 3
    _ceiling(client, target, None)
    assert plan(client, target, intensity="thorough")["plan"]["rate_per_second"] == 8
