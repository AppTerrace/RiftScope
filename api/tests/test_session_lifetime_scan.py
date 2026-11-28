"""The session tests of app/scanning/session_lifetime.py in a whole scan, end
to end against the roles shop: the idle session noted when the run begins and
asked when it ends, what the plan says of it, and the target's setting that
switches it on."""

import pytest

from app.models import Finding
from app.rbac import Role
from app.scanning import session_checks, session_lifetime, target_settings
from tests.roles_app import Shop, serving
from tests.test_target_identities import _account, _finished, _login, _scan, _target

IDLE = "Session is still signed in after a stated time without a request"


def _set_up(c, db, make_project, shop: Shop, minutes: int):
    target = _target(db, make_project, shop.port)
    assert c.put(f"/api/targets/{target.id}/auth", json=_login(shop, "admin")).status_code == 200
    _account(c, target, shop, "alice")
    r = c.put(f"/api/targets/{target.id}/scan-settings", json={"idle_session_minutes": minutes})
    assert r.status_code == 200, r.text
    return target


def test_a_session_left_idle_for_the_stated_wait_is_found_by_a_scan(
    client, make_user, login, make_project, db, monkeypatch
) -> None:
    with serving() as shop:
        c = login(make_user(Role.ADMIN))
        target = _set_up(c, db, make_project, shop, 15)
        # The run does not wait: its clock is moved instead. Noted at 0, and
        # every look after that is twenty minutes on.
        looks: list[float] = []

        def clock() -> float:
            looks.append(0.0 if not looks else 1200.0)
            return looks[-1]

        monkeypatch.setattr(session_lifetime, "_now", clock)
        planned = _scan(c, target)
        notes = " ".join(planned["plan"]["notes"])
        assert "name 15 minute(s) as the time after which an unused session" in notes
        assert "THE RUN DOES NOT WAIT" in notes
        # …and what else the two account checks now send or read.
        assert 'where the login form has a "remember me" box' in notes
        assert "the identifiers of the run's own sessions are read" in notes
        assert "under two names a cache would keep" in notes
        # Asking an authorization endpoint again needs both keys: not planned here.
        assert "its return address at another host" not in notes
        assert c.post(f"/api/scans/{planned['id']}/approve", json={}).status_code == 200
        scan = _finished(c, planned["id"])
        assert scan["status"] == "completed", scan
        db.expire_all()
        found = db.query(Finding).filter(Finding.target_id == target.id).all()
        [idle] = [f for f in found if f.title == IDLE]
        assert idle.test_class == "session_management" and idle.endpoint == "/dashboard"
        assert "for 20 minutes (the stated wait: 15)" in idle.evidence
        for sid in shop.sessions:
            assert sid not in idle.evidence
        # The session check ran whole, and its requests include the late one.
        coverage = scan["engines"]["session_management"]
        assert coverage["complete"] is True and coverage["findings"] >= 1
        # alice signed in for the scan, once to be left idle, once to be signed out.
        assert shop.logins.count("alice") == 3 and shop.logins.count("admin") == 1
        # What the plan counted covers what was sent.
        assert scan["requests_made"] <= planned["plan"]["estimated_requests"]


def test_a_scan_that_ends_before_the_wait_says_so_and_is_not_held_up(
    client, make_user, login, make_project, db
) -> None:
    with serving() as shop:
        c = login(make_user(Role.ADMIN))
        target = _set_up(c, db, make_project, shop, 30)
        planned = _scan(c, target)
        assert c.post(f"/api/scans/{planned['id']}/approve", json={}).status_code == 200
        scan = _finished(c, planned["id"], timeout=120.0)
        assert scan["status"] == "completed", scan
        db.expire_all()
        assert IDLE not in {f.title for f in db.query(Finding).filter_by(target_id=target.id)}
        # Said with the session check, which is then not complete: an earlier
        # finding of an idle session is not read as fixed by this run.
        coverage = scan["engines"]["session_management"]
        assert coverage["complete"] is False
        assert "before the wait of 30 minute(s)" in coverage["detail"]


def test_without_the_setting_no_session_is_left_and_no_note_is_made(
    client, make_user, login, make_project, db
) -> None:
    with serving() as shop:
        c = login(make_user(Role.ADMIN))
        target = _set_up(c, db, make_project, shop, 0)
        planned = _scan(c, target)
        assert "THE RUN DOES NOT WAIT" not in " ".join(planned["plan"]["notes"])
        assert c.post(f"/api/scans/{planned['id']}/approve", json={}).status_code == 200
        scan = _finished(c, planned["id"])
        assert scan["engines"]["session_management"]["complete"] is True
        assert shop.logins.count("alice") == 2  # the account, and its spare


def test_the_wait_is_a_whole_number_of_minutes_up_to_an_hour() -> None:
    assert target_settings.TargetScanSettings(idle_session_minutes=60).idle_session_minutes == 60
    assert target_settings.changed_values(target_settings.DEFAULTS) == {}
    assert target_settings.changed_values(
        target_settings.TargetScanSettings(idle_session_minutes=5)
    ) == {"idle_session_minutes": 5}
    for bad in (-1, 61, 600):
        with pytest.raises(ValueError):
            target_settings.TargetScanSettings(idle_session_minutes=bad)
    # A stored value that no longer validates is dropped, not the target's scans.
    assert target_settings.parse({"idle_session_minutes": 999}).idle_session_minutes == 0
    assert session_lifetime.MAX_IDLE_MINUTES == target_settings.MAX_IDLE_MINUTES == 60
    assert session_checks.request_bound(3, idle=True) > session_checks.request_bound(3)
