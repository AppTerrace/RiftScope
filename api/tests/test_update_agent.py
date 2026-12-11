"""The update agent (app/offline/agent.py): the mode an administrator chooses,
the automatic check nobody presses a button for, one check at a time, the
back-off after a failure, and what is remembered of each check.

The vendor's server is the stand-in of tests/test_online_updates.py."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta

import httpx
import pytest
from sqlalchemy import text

from app import audit
from app.config import get_settings
from app.db import get_engine, get_sessionmaker
from app.models import AuditLog, DefinitionPackage, DefinitionUpdateState, LicenseRecord
from app.offline import agent, online
from app.offline import license as lic_mod
from app.rbac import Role
from app.scanning import dispatch, header_rules
from tests import defpack
from tests import test_online_updates as base

Vendor = base.Vendor
# The same fixtures: a signed-in administrator with a license, a data
# directory of the test's own, and the vendor's server behind online._client.
admin = base.admin
online_on = base.online_on
_data_dir = base._data_dir

HOUR = timedelta(hours=1)
MINUTE = timedelta(minutes=1)


@pytest.fixture(autouse=True)
def _no_jitter(monkeypatch):
    """Times are exact here; one test looks at the spread itself."""
    monkeypatch.setattr(agent, "_spread", lambda share: 1.0)


def _automatic(client, hours: int = 6) -> dict:
    r = client.put(
        "/api/system/definitions/updates", json={"mode": "automatic", "interval_hours": hours}
    )
    assert r.status_code == 200, r.text
    return r.json()


def _status(client) -> dict:
    r = client.get("/api/system/definitions/updates")
    assert r.status_code == 200, r.text
    return r.json()


def _row(db) -> DefinitionUpdateState:
    db.expire_all()
    return db.get(DefinitionUpdateState, 1)


def _down(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("no route", request=request)


# ── The setting ──────────────────────────────────────────────────────────────


def test_a_new_install_checks_only_when_asked(admin, db, online_on) -> None:
    vendor = Vendor(base._web_rules("x", 1))
    online_on(vendor)
    status = _status(admin)
    assert (status["mode"], status["configured_mode"], status["interval_hours"]) == (
        "manual",
        "manual",
        6,
    )
    assert status["next_check_at"] is None and status["last_check_at"] is None
    assert admin.get("/api/system/offline").json()["update_mode"] == "manual"
    # Nothing is due, however long the executor ticks.
    assert agent.tick(get_sessionmaker(), datetime.now(UTC) + 365 * 24 * HOUR) is None
    assert vendor.requests == []


def test_an_administrator_switches_automatic_on_and_it_is_audited(
    admin, client, make_user, login, db, online_on
) -> None:
    online_on(Vendor())
    out = _automatic(admin, hours=12)
    assert (out["mode"], out["interval_hours"]) == ("automatic", 12)
    assert out["changed_by"] == "admin@example.test" and out["next_check_at"]
    entry = db.query(AuditLog).filter(AuditLog.action == "updates.settings").one()
    # Named by account and a pseudonym of the address, not by the address.
    assert entry.actor_id is not None and entry.actor_email == ""
    assert entry.actor_pseudonym == audit.pseudonym("admin@example.test")
    assert entry.details == {
        "before": {"mode": "manual", "interval_hours": 6},
        "after": {"mode": "automatic", "interval_hours": 12},
    }
    assert admin.get("/api/system/offline").json()["update_mode"] == "automatic"

    for body in ({"mode": "hourly"}, {"mode": "automatic", "interval_hours": 0}):
        assert admin.put("/api/system/definitions/updates", json=body).status_code == 422

    # Not a tester's to read or to change.
    login(make_user(Role.TESTER))
    assert client.get("/api/system/definitions/updates").status_code == 403
    r = client.put("/api/system/definitions/updates", json={"mode": "off"})
    assert r.status_code == 403
    assert _row(db).mode == "automatic"


def test_automatic_needs_a_license_that_includes_updates(
    client, make_user, login, online_on, community
) -> None:
    online_on(Vendor())
    login(make_user(Role.ADMIN))  # no license: Community
    r = client.put("/api/system/definitions/updates", json={"mode": "automatic"})
    assert r.status_code == 403
    # Switching it off is never refused.
    assert client.put("/api/system/definitions/updates", json={"mode": "off"}).status_code == 200


def test_air_gapped_or_no_server_is_off_whatever_was_chosen(
    admin, db, monkeypatch, online_on
) -> None:
    vendor = Vendor(base._web_rules("x", 1))
    online_on(vendor)
    _automatic(admin)
    settings = get_settings()
    far = datetime.now(UTC) + 30 * 24 * HOUR
    for name, value, why, said in (
        ("air_gapped", True, "air_gapped", "air-gapped"),
        ("update_server_url", "", "no_server", "RS_UPDATE_SERVER_URL"),
    ):
        with monkeypatch.context() as m:
            m.setattr(settings, name, value)
            status = _status(admin)
            assert (status["mode"], status["configured_mode"], status["forced_off"]) == (
                "off",
                "automatic",
                why,
            )
            assert status["next_check_at"] is None
            assert admin.get("/api/system/offline").json()["update_mode"] == "off"
            # The due check is not made, by the tick or by hand.
            assert agent.tick(get_sessionmaker(), far) is None
            assert admin.post("/api/system/definitions/check").status_code == 409
            # And automatic cannot be switched on here.
            r = admin.put("/api/system/definitions/updates", json={"mode": "automatic"})
            assert r.status_code == 409 and said in r.json()["detail"]
    assert vendor.requests == []


def test_switched_off_nothing_is_asked_of_the_vendor(admin, db, online_on) -> None:
    vendor = Vendor(base._web_rules("x", 1))
    online_on(vendor)
    _automatic(admin)
    r = admin.put("/api/system/definitions/updates", json={"mode": "off"})
    assert r.status_code == 200 and r.json()["mode"] == "off"
    assert r.json()["next_check_at"] is None
    assert agent.tick(get_sessionmaker(), datetime.now(UTC) + 30 * 24 * HOUR) is None
    r = admin.post("/api/system/definitions/check")
    assert r.status_code == 409 and "switched off" in r.json()["detail"]
    assert vendor.requests == []
    db.expire_all()
    assert header_rules.load(db) == header_rules.DEFAULT_HEADER_RULES


# ── The automatic check ──────────────────────────────────────────────────────


def test_a_new_release_installs_without_anyone_pressing_a_button(admin, db, online_on) -> None:
    vendor = Vendor(base._web_rules("first", 1))
    online_on(vendor)
    _automatic(admin)
    sm = get_sessionmaker()
    start = datetime.now(UTC)

    done = agent.tick(sm, start)  # switched on: the first check is due at once
    assert done is not None and done.outcome == "ok"
    db.expire_all()
    assert header_rules.load(db)[0].description == "first"

    # The vendor promotes a release. Nothing happens until the interval is over…
    vendor.publish(base._web_rules("second", 2))
    asked = len(vendor.requests)
    assert agent.tick(sm, start + 5 * HOUR) is None
    assert len(vendor.requests) == asked
    # …and then it installs by itself.
    done = agent.tick(sm, start + 6 * HOUR + MINUTE)
    assert done is not None and done.outcome == "ok"
    db.expire_all()
    assert header_rules.load(db)[0].description == "second"

    # Nobody did it: the releases name no user, and the audit entries have no
    # actor but say who switched automatic on.
    rows = db.query(DefinitionPackage).all()
    assert len(rows) == 2 and all(r.installed_by is None for r in rows)
    installs = db.query(AuditLog).filter(AuditLog.action == "definitions.install").all()
    assert len(installs) == 2
    for entry in installs:
        assert entry.actor_id is None and entry.actor_email == ""
        assert entry.details["trigger"] == "automatic"
        assert entry.details["enabled_by"] == "admin@example.test"
    checks = db.query(AuditLog).filter(AuditLog.action == "definitions.check").all()
    assert [c.details["installed"] for c in checks] == [1, 1]
    # The vendor is told the check was automatic, and nothing more than before.
    assert vendor.reports[-1]["mode"] == "automatic"
    assert set(vendor.reports[-1]) == {"installed", "definition_set_id", "errors", "mode"}

    # What the page reads afterwards.
    status = _status(admin)
    assert (status["last_trigger"], status["last_outcome"], status["last_error"]) == (
        "automatic",
        "ok",
        "",
    )
    assert status["last_summary"]["installed"] == 1 and status["failures"] == 0
    checked_at = datetime.fromisoformat(status["last_check_at"])
    assert checked_at == start + 6 * HOUR + MINUTE
    assert datetime.fromisoformat(status["next_check_at"]) == checked_at + 6 * HOUR
    (package,) = status["packages"]
    assert (package["package"], package["title"]) == ("web-rules", "Web rules")
    assert package["last_success_at"] == status["last_check_at"]
    assert (package["last_error"], package["update_available"]) == ("", False)


def test_a_due_check_is_claimed_once(admin, db, online_on) -> None:
    online_on(Vendor(base._web_rules("x", 1)))
    _automatic(admin)
    sm = get_sessionmaker()
    now = datetime.now(UTC)
    # Two processes tick at the same moment: one of them has it.
    assert agent.claim(sm, now) is True
    assert agent.claim(sm, now) is False
    # Claimed, its next time is already an interval away: a check that takes
    # its process down with it is not started again at the next tick.
    assert _row(db).next_check_at == now + 6 * HOUR


def test_a_due_check_nobody_takes_is_said_to_be_overdue(admin, db, online_on) -> None:
    online_on(Vendor())
    assert _automatic(admin)["overdue"] is False  # due now, and about to be taken
    # No executor is ticking (none runs under the test client): after a while
    # the page is told, rather than shown a next check in the past.
    row = _row(db)
    row.next_check_at = datetime.now(UTC) - HOUR
    db.commit()
    assert _status(admin)["overdue"] is True
    assert (
        admin.put("/api/system/definitions/updates", json={"mode": "manual"}).json()["overdue"]
        is False
    )


def test_one_check_at_a_time_across_processes(admin, db, online_on) -> None:
    vendor = Vendor(base._web_rules("x", 1))
    online_on(vendor)
    _automatic(admin)
    now = datetime.now(UTC)
    # Another process is in the middle of a check: it holds the lock.
    with get_engine().connect() as other:
        other.execute(text("SELECT pg_advisory_lock(:k)"), {"k": agent._LOCK_KEY})
        r = admin.post("/api/system/definitions/check")
        assert r.status_code == 409 and "already running" in r.json()["detail"]
        done = agent.tick(get_sessionmaker(), now)
        assert done is not None and done.outcome == "busy"
        assert vendor.requests == []
        # Not a failure, and looked at again soon rather than in six hours.
        row = _row(db)
        assert (row.failures, row.last_check_at) == (0, None)
        assert row.next_check_at == now + 5 * MINUTE
        other.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": agent._LOCK_KEY})
    done = agent.tick(get_sessionmaker(), now + 5 * MINUTE)
    assert done is not None and done.outcome == "ok"
    # The lock was let go of: a check by hand runs.
    assert admin.post("/api/system/definitions/check").status_code == 200


def test_the_executor_loop_makes_the_check_in_a_thread_of_its_own(admin, db, online_on) -> None:
    online_on(Vendor(base._web_rules("from the loop", 1)))
    _automatic(admin)
    loop = dispatch.ExecutorLoop(get_sessionmaker(), dispatch.EMBEDDED_OWNER)
    thread = loop.tick_updates()
    assert thread is not None and thread.name == "definition-updates"
    assert agent.wait_idle(30)
    db.expire_all()
    assert header_rules.load(db)[0].description == "from the loop"
    # Nothing is due now, so the next tick starts nothing.
    assert loop.tick_updates() is None


def test_a_renewed_license_arrives_with_an_automatic_check(admin, db, online_on) -> None:
    vendor = Vendor(base._web_rules("x", 1))
    renewed = lic_mod.License(
        license_id="RS-TEST",
        org="Acme Corp",
        target_cap=0,
        modules=[],
        issued_at=date.today().isoformat(),
        expires_at=(date.today() + timedelta(days=730)).isoformat(),
    )
    vendor.license_raw = lic_mod.issue(renewed, defpack.dev_signer())
    online_on(vendor)
    _automatic(admin)
    done = agent.tick(get_sessionmaker())
    assert done is not None and done.checked is not None and done.checked.license_refreshed
    newest = db.query(LicenseRecord).order_by(LicenseRecord.created_at.desc()).first()
    assert newest.expires_at.isoformat() == renewed.expires_at and newest.installed_by is None
    entry = db.query(AuditLog).filter(AuditLog.details["via"].astext == "update_check").one()
    assert entry.actor_id is None and entry.details["trigger"] == "automatic"


# ── Failure ──────────────────────────────────────────────────────────────────


def test_a_failed_check_is_remembered_and_backs_off(admin, db, online_on) -> None:
    online_on(_down)
    _automatic(admin)
    sm = get_sessionmaker()
    now = datetime.now(UTC)

    done = agent.tick(sm, now)
    assert done is not None and done.outcome == "failed"
    status = _status(admin)
    assert (status["last_outcome"], status["last_trigger"], status["failures"]) == (
        "failed",
        "automatic",
        1,
    )
    assert "could not be reached" in status["last_error"]
    assert status["last_success_at"] is None
    assert datetime.fromisoformat(status["next_check_at"]) == now + 5 * MINUTE
    entry = db.query(AuditLog).filter(AuditLog.action == "definitions.check").one()
    assert entry.actor_id is None
    assert (entry.details["outcome"], entry.details["retry_in_seconds"]) == ("failed", 300)

    # No tight loop: asked again at once, nothing is due.
    assert agent.tick(sm, now + MINUTE) is None

    # Each failure in a row doubles the wait, up to a day.
    waits = [5 * MINUTE]
    for _ in range(10):
        now = _row(db).next_check_at
        assert agent.tick(sm, now).outcome == "failed"
        waits.append(_row(db).next_check_at - now)
    assert waits[:4] == [5 * MINUTE, 10 * MINUTE, 20 * MINUTE, 40 * MINUTE]
    assert waits[-1] == 24 * HOUR and max(waits) == 24 * HOUR
    assert _row(db).failures == 11

    # The vendor is back: the next check works, and the back-off is over.
    vendor = Vendor(base._web_rules("back", 1))
    online_on(vendor)
    now = _row(db).next_check_at
    assert agent.tick(sm, now).outcome == "ok"
    row = _row(db)
    assert (row.failures, row.last_error, row.last_outcome) == (0, "", "ok")
    assert row.next_check_at == now + 6 * HOUR


def test_the_servers_retry_after_is_honored(admin, db, online_on) -> None:
    vendor = Vendor(base._web_rules("x", 1))

    def busy(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/catalog":
            return httpx.Response(
                503, json={"detail": "Busy, try again"}, headers={"Retry-After": "3600"}
            )
        return vendor(request)

    online_on(busy)
    _automatic(admin)
    now = datetime.now(UTC)
    assert agent.tick(get_sessionmaker(), now).outcome == "failed"
    row = _row(db)
    assert "503" in row.last_error
    # Five minutes by the back-off alone; the server asked for an hour.
    assert row.next_check_at == now + HOUR


def test_the_wait_is_spread_and_never_short(monkeypatch) -> None:
    monkeypatch.undo()  # the real spread
    waits = [agent.backoff_seconds(1) for _ in range(200)]
    assert min(waits) >= 240 and max(waits) <= 360 and len(set(waits)) > 1
    assert agent.backoff_seconds(50) <= 24 * 3600 * 1.2
    # A server is not believed about a wait of weeks.
    assert agent.backoff_seconds(1, retry_after=10**9) == 24 * 3600
    assert agent.backoff_seconds(1, retry_after=1) >= 240


def test_retry_after_reads_seconds_and_dates() -> None:
    now = datetime(2026, 11, 13, 12, 0, tzinfo=UTC)

    def answer(value: str | None) -> httpx.Response:
        return httpx.Response(503, headers={"Retry-After": value} if value else {})

    assert online.retry_after(answer("120"), now) == 120
    assert online.retry_after(answer("Fri, 13 Nov 2026 12:30:00 GMT"), now) == 1800
    assert online.retry_after(answer("Fri, 13 Nov 2026 11:00:00 GMT"), now) == 0
    assert online.retry_after(answer("soon"), now) is None
    assert online.retry_after(answer(None), now) is None


# ── What a check by hand leaves behind ───────────────────────────────────────


def test_a_manual_check_leaves_its_result_for_the_page(admin, db, online_on) -> None:
    vendor = Vendor(base._web_rules("ok", 1), base._cve_db("CVE-2099-0001"))
    vendor.tamper = {"cve-db"}
    online_on(vendor)
    assert admin.post("/api/system/definitions/check").status_code == 200
    status = _status(admin)
    assert (status["last_trigger"], status["last_outcome"]) == ("manual", "partial")
    assert status["last_summary"] == {
        "offered": 2,
        "installed": 1,
        "refused": 1,
        "withdrawn": 0,
        "channel": "stable",
        "updates_state": "active",
        "license_refreshed": False,
    }
    # Manual mode: nothing is scheduled.
    assert status["next_check_at"] is None
    got = {p["package"]: p for p in status["packages"]}
    assert got["web-rules"]["last_success_at"] and not got["web-rules"]["last_error"]
    assert got["cve-db"]["last_success_at"] is None
    assert (got["cve-db"]["last_error_code"], got["cve-db"]["update_available"]) == ("hash", True)
    assert got["cve-db"]["offered_version"]
    # An administrator pressed the button: the release names them.
    assert db.query(DefinitionPackage).one().installed_by is not None

    # The download is right the next time: the refusal stays on record as the
    # last one, and the package is no longer behind.
    vendor.tamper = set()
    assert admin.post("/api/system/definitions/check").status_code == 200
    again = {p["package"]: p for p in _status(admin)["packages"]}["cve-db"]
    assert again["last_success_at"] and again["update_available"] is False
    assert again["last_error_at"] < again["last_success_at"]
    assert _status(admin)["last_outcome"] == "ok"


def test_a_manual_check_that_fails_is_remembered_too(admin, db, online_on) -> None:
    online_on(_down)
    r = admin.post("/api/system/definitions/check")
    assert r.status_code == 502
    status = _status(admin)
    assert (status["last_trigger"], status["last_outcome"]) == ("manual", "failed")
    assert status["last_error"] == r.json()["detail"]
    # Only automatic checks back off: the button is an administrator's to press.
    assert status["failures"] == 0
    entry = db.query(AuditLog).filter(AuditLog.action == "definitions.check").one()
    assert entry.actor_id is not None and entry.details["outcome"] == "failed"


def test_a_manual_check_that_works_moves_the_next_automatic_one(admin, db, online_on) -> None:
    online_on(_down)
    _automatic(admin)
    now = datetime.now(UTC)
    assert agent.tick(get_sessionmaker(), now).outcome == "failed"
    assert _row(db).failures == 1
    online_on(Vendor(base._web_rules("x", 1)))
    before = datetime.now(UTC)
    assert admin.post("/api/system/definitions/check").status_code == 200
    row = _row(db)
    assert row.failures == 0
    assert before + 6 * HOUR <= row.next_check_at <= datetime.now(UTC) + 6 * HOUR


def test_a_shorter_interval_brings_the_next_check_forward(admin, db, online_on) -> None:
    online_on(Vendor(base._web_rules("x", 1)))
    _automatic(admin, hours=24)
    now = datetime.now(UTC)
    assert agent.tick(get_sessionmaker(), now).outcome == "ok"
    assert _row(db).next_check_at == now + 24 * HOUR
    _automatic(admin, hours=1)
    assert _row(db).next_check_at <= datetime.now(UTC) + HOUR
