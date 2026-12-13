"""A session has a record (migration 0095): it ends for want of use, it is
listed, and it is ended by itself, by its owner or by an administrator
(ASVS 5.0.0 V7.2.4, V7.3.1, V7.3.2, V7.4.1, V7.4.3, V7.4.5, V7.5.2; roadmap
package P1-10)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from app import keys, sessions
from app.config import get_settings
from app.main import create_app
from app.models import AuditLog, User, UserSession
from app.rbac import Role
from tests.conftest import PASSWORD
from tests.test_second_factor import _enrol, clock  # noqa: F401  (a fixture)
from tests.test_step_up import _aged

COOKIE = "rs_session"


def _browser() -> TestClient:
    c = TestClient(create_app())
    c.headers["X-RiftScope-CSRF"] = "1"
    return c


def _signed_in(user: User, agent: str = "a browser") -> TestClient:
    c = _browser()
    c.headers["User-Agent"] = agent
    r = c.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return c


def _records(db, user: User) -> list[UserSession]:
    db.expire_all()
    return list(
        db.scalars(
            select(UserSession)
            .where(UserSession.user_id == user.id)
            .order_by(UserSession.created_at)
        )
    )


def _moved(db, record: UserSession, **values) -> None:
    db.execute(update(UserSession).where(UserSession.id == record.id).values(**values))
    db.commit()


def _replayed(token: str) -> int:
    """What a copy of a session token is answered, from somewhere else."""
    other = _browser()
    other.cookies.set(COOKIE, token)
    return other.get("/api/auth/me").status_code


# ── The record ───────────────────────────────────────────────────────────────


def test_a_sign_in_begins_a_record_that_the_token_names(db, make_user) -> None:
    user = make_user()
    c = _signed_in(user, "Firefox on a laptop")
    (record,) = _records(db, user)
    claims = keys.read_note(keys.SESSION_NOTE, c.cookies.get(COOKIE))
    assert claims["sid"] == str(record.id) and claims["sub"] == str(user.id)
    assert (record.method, record.user_agent, record.ended_at) == (
        "password",
        "Firefox on a laptop",
        None,
    )
    assert record.session_version == user.session_version
    lifetime = timedelta(minutes=get_settings().session_ttl_minutes)
    assert record.expires_at - record.created_at == lifetime

    (shown,) = c.get("/api/auth/sessions").json()
    assert shown["id"] == str(record.id) and shown["current"] is True
    assert shown["user_agent"] == "Firefox on a laptop" and shown["method"] == "password"
    # What is listed says where a session is; it holds nothing that opens one.
    assert set(shown) == {
        "id",
        "method",
        "ip",
        "user_agent",
        "created_at",
        "last_seen_at",
        "expires_at",
        "current",
    }


def test_a_token_is_good_only_with_its_record(db, make_user) -> None:
    user = make_user()
    c = _signed_in(user)
    good = keys.read_note(keys.SESSION_NOTE, c.cookies.get(COOKIE))
    assert _replayed(c.cookies.get(COOKIE)) == 200

    # Our signature, a session nobody began.
    assert _replayed(keys.sign_note(keys.SESSION_NOTE, {**good, "sid": str(uuid.uuid4())})) == 401
    # A token from before sessions had records names none.
    without = {k: v for k, v in good.items() if k != "sid"}
    assert _replayed(keys.sign_note(keys.SESSION_NOTE, without)) == 401
    assert _replayed(keys.sign_note(keys.SESSION_NOTE, {**good, "sid": "not-an-id"})) == 401
    # Another account's record does not serve.
    other = make_user(email="other@example.test")
    _signed_in(other)
    (theirs,) = _records(db, other)
    assert _replayed(keys.sign_note(keys.SESSION_NOTE, {**good, "sid": str(theirs.id)})) == 401
    # The record gone, the token is worth nothing though it has hours to run.
    (record,) = _records(db, user)
    db.delete(record)
    db.commit()
    assert _replayed(c.cookies.get(COOKIE)) == 401


# ── Ending for want of use, and at the end ───────────────────────────────────


def test_a_session_unused_for_too_long_has_ended(db, make_user, monkeypatch) -> None:
    user = make_user()
    c = _signed_in(user)
    (record,) = _records(db, user)
    idle = get_settings().session_idle_minutes
    assert idle == 60

    _moved(db, record, last_seen_at=datetime.now(UTC) - timedelta(minutes=idle - 2))
    assert c.get("/api/auth/me").status_code == 200  # which counts as use

    _moved(db, record, last_seen_at=datetime.now(UTC) - timedelta(minutes=idle + 1))
    r = c.get("/api/auth/me")
    assert r.status_code == 401 and r.json()["detail"] == "Session is no longer valid"
    (record,) = _records(db, user)
    assert record.ended_at is not None and record.ended_reason == sessions.IDLE
    # Ended is ended: a longer limit set afterwards does not bring it back.
    monkeypatch.setattr(get_settings(), "session_idle_minutes", 600)
    assert c.get("/api/auth/me").status_code == 401
    assert c.get("/api/projects").status_code == 401


def test_use_is_written_down_and_a_request_the_page_made_by_itself_is_not_use(
    db, make_user
) -> None:
    user = make_user()
    c = _signed_in(user)
    (record,) = _records(db, user)
    earlier = datetime.now(UTC) - timedelta(minutes=30)
    _moved(db, record, last_seen_at=earlier)

    # A list that refreshes itself is answered and leaves the clock alone.
    r = c.get("/api/auth/me", headers={"X-RiftScope-Background": "1"})
    assert r.status_code == 200
    assert _records(db, user)[0].last_seen_at == earlier

    assert c.get("/api/auth/me").status_code == 200
    assert datetime.now(UTC) - _records(db, user)[0].last_seen_at < timedelta(seconds=30)

    # So a page left open does not keep its session: the refreshes are
    # answered until the limit, and then no longer.
    idle = get_settings().session_idle_minutes
    _moved(db, record, last_seen_at=datetime.now(UTC) - timedelta(minutes=idle + 1))
    assert c.get("/api/auth/me", headers={"X-RiftScope-Background": "1"}).status_code == 401


def test_a_session_ends_at_its_end_however_much_it_is_used(db, make_user) -> None:
    user = make_user()
    c = _signed_in(user)
    (record,) = _records(db, user)
    assert c.get("/api/auth/me").status_code == 200
    # The token says it has hours left; the record is what is asked.
    _moved(db, record, expires_at=datetime.now(UTC) - timedelta(seconds=1))
    assert c.get("/api/auth/me").status_code == 401
    assert c.get("/api/auth/sessions").status_code == 401


def test_the_limit_is_a_setting_with_bounds() -> None:
    from pydantic import ValidationError

    from app.config import Settings

    assert Settings(session_idle_minutes=15).session_idle_minutes == 15
    for refused in (0, 7 * 24 * 60 + 1):
        with pytest.raises(ValidationError):
            Settings(session_idle_minutes=refused)


# ── A new session for a new proof ────────────────────────────────────────────


def test_signing_out_ends_the_record_and_is_audited(db, make_user) -> None:
    user = make_user()
    c = _signed_in(user)
    token = c.cookies.get(COOKIE)
    assert c.post("/api/auth/logout").status_code == 204
    (record,) = _records(db, user)
    assert record.ended_reason == sessions.SIGNED_OUT and record.ended_at is not None
    assert _replayed(token) == 401
    # The account's sessions are not all ended for it: no version to raise.
    db.refresh(user)
    assert user.session_version == 0
    assert db.scalars(select(AuditLog).where(AuditLog.action == "auth.logout")).one()
    # Sent again, it ends nothing and says nothing.
    again = _browser()
    again.cookies.set(COOKIE, token)
    assert again.post("/api/auth/logout").status_code == 204
    assert len(db.scalars(select(AuditLog).where(AuditLog.action == "auth.logout")).all()) == 1


def test_proving_who_you_are_again_begins_a_new_session_and_ends_the_earlier(db, make_user) -> None:
    user = make_user()
    c = _signed_in(user)
    first = c.cookies.get(COOKIE)

    # A confirmation (POST /auth/step-up).
    assert c.post("/api/auth/step-up", json={"password": PASSWORD}).status_code == 204
    second = c.cookies.get(COOKIE)
    assert second != first and _replayed(first) == 401 and _replayed(second) == 200
    earlier, current = _records(db, user)
    assert earlier.ended_reason == sessions.REPLACED and current.ended_at is None
    assert current.method == "confirmed"

    # A sign-in in a browser that is signed in already.
    r = c.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
    assert r.status_code == 200
    assert _replayed(second) == 401 and c.get("/api/auth/me").status_code == 200
    assert [x.ended_reason for x in _records(db, user)] == [
        sessions.REPLACED,
        sessions.REPLACED,
        None,
    ]
    # One open session for the one browser.
    assert len(c.get("/api/auth/sessions").json()) == 1


def test_a_change_of_password_leaves_one_session_the_new_one(db, make_user) -> None:
    user = make_user()
    here, there = _signed_in(user, "here"), _signed_in(user, "there")
    before = here.cookies.get(COOKIE)
    new = "a new phrase for the harbour ledger"
    r = here.post("/api/auth/password", json={"current_password": PASSWORD, "new_password": new})
    assert r.status_code == 204, r.text
    assert here.get("/api/auth/me").status_code == 200
    assert there.get("/api/auth/me").status_code == 401 and _replayed(before) == 401
    (shown,) = here.get("/api/auth/sessions").json()
    assert shown["current"] is True and shown["method"] == "confirmed"


def test_a_change_to_the_second_factor_ends_the_other_sessions(
    db,
    make_user,
    clock,  # noqa: F811
) -> None:
    from app import totp

    user = make_user()
    here = _signed_in(user, "here")
    secret, codes = _enrol(here, clock)
    clock["step"] += 1

    def elsewhere() -> TestClient:
        c = _browser()
        assert (
            c.post("/api/auth/login", json={"email": user.email, "password": PASSWORD}).status_code
            == 202
        )
        clock["step"] += 1
        done = c.post(
            "/api/auth/login/second-factor", json={"code": totp.code_for(secret, clock["step"])}
        )
        assert done.status_code == 200, done.text
        clock["step"] += 1
        return c

    # New recovery codes: whoever else is signed in may be who saw the old.
    there = elsewhere()
    assert len(here.get("/api/auth/sessions").json()) == 2
    r = here.post(
        "/api/auth/second-factor/recovery-codes", json={"password": PASSWORD, "code": codes[0]}
    )
    assert r.status_code == 200, r.text
    assert there.get("/api/auth/me").status_code == 401
    assert here.get("/api/auth/me").status_code == 200

    # The factor turned off: the same.
    there = elsewhere()
    r = here.post(
        "/api/auth/second-factor/disable",
        json={"password": PASSWORD, "code": totp.code_for(secret, clock["step"])},
    )
    assert r.status_code in (200, 204), r.text
    assert there.get("/api/auth/me").status_code == 401
    assert here.get("/api/auth/me").status_code == 200
    reasons = {x.ended_reason for x in _records(db, user) if x.ended_at is not None}
    assert sessions.FACTOR_CHANGED in reasons


# ── The list, and ending from it ─────────────────────────────────────────────


def test_a_person_sees_their_sessions_and_ends_one_or_all_the_others(db, make_user) -> None:
    user, stranger = make_user(), make_user(email="stranger@example.test")
    here = _signed_in(user, "here")
    phone, tablet = _signed_in(user, "phone"), _signed_in(user, "tablet")
    theirs = _signed_in(stranger, "theirs")

    listed = here.get("/api/auth/sessions").json()
    assert {s["user_agent"] for s in listed} == {"here", "phone", "tablet"}
    assert [s["user_agent"] for s in listed if s["current"]] == ["here"]
    by_agent = {s["user_agent"]: s["id"] for s in listed}

    # One of them.
    r = here.post(f"/api/auth/sessions/{by_agent['phone']}/end")
    assert r.status_code == 200 and r.json() == {"ended": 1}
    assert phone.get("/api/auth/me").status_code == 401
    assert tablet.get("/api/auth/me").status_code == 200
    # Ended already, never there, or another person's: one answer.
    (strangers,) = theirs.get("/api/auth/sessions").json()
    for gone in (by_agent["phone"], str(uuid.uuid4()), strangers["id"]):
        assert here.post(f"/api/auth/sessions/{gone}/end").status_code == 404
    assert theirs.get("/api/auth/me").status_code == 200
    # The one in use ends by signing out.
    assert here.post(f"/api/auth/sessions/{by_agent['here']}/end").status_code == 409

    # All the others.
    _signed_in(user, "a fourth")
    r = here.post("/api/auth/sessions/end-others")
    assert r.status_code == 200 and r.json() == {"ended": 2}
    assert tablet.get("/api/auth/me").status_code == 401
    assert [s["user_agent"] for s in here.get("/api/auth/sessions").json()] == ["here"]
    assert here.post("/api/auth/sessions/end-others").json() == {"ended": 0}
    assert theirs.get("/api/auth/me").status_code == 200

    entries = db.scalars(
        select(AuditLog).where(AuditLog.action == "auth.sessions_end").order_by(AuditLog.id)
    ).all()
    assert [e.details for e in entries] == [
        {"ended": 1, "which": "one"},
        {"ended": 2, "which": "others"},
    ]
    assert all(e.actor_id == user.id and e.entity_id == str(user.id) for e in entries)
    ended = {x.user_agent: x.ended_reason for x in _records(db, user)}
    assert ended["phone"] == ended["tablet"] == sessions.ENDED_BY_OWNER and ended["here"] is None


def test_ending_a_session_asks_for_a_recent_sign_in(db, make_user) -> None:
    user = make_user()
    here, there = _signed_in(user, "here"), _signed_in(user, "there")
    (other,) = [s for s in here.get("/api/auth/sessions").json() if not s["current"]]
    # Whoever sits down at a session left open does not get to end the rest.
    _aged(here, user, 400)
    for path in (f"/api/auth/sessions/{other['id']}/end", "/api/auth/sessions/end-others"):
        r = here.post(path)
        assert r.status_code == 403 and r.json()["detail"]["code"] == "step_up_required", path
    assert there.get("/api/auth/me").status_code == 200
    # Reading the list is not asked about.
    assert len(here.get("/api/auth/sessions").json()) == 2

    assert here.post("/api/auth/step-up", json={"password": PASSWORD}).status_code == 204
    assert here.post("/api/auth/sessions/end-others").json() == {"ended": 1}
    assert there.get("/api/auth/me").status_code == 401


def test_a_token_neither_lists_nor_ends_sessions(make_user) -> None:
    user = make_user(Role.ADMIN)
    here = _signed_in(user)
    made = here.post("/api/tokens", json={"name": "ci"})
    assert made.status_code == 201, made.text
    ci = TestClient(create_app())
    ci.headers["Authorization"] = f"Bearer {made.json()['token']}"
    assert ci.get("/api/auth/me").status_code == 200
    for method, path in (
        ("GET", "/api/auth/sessions"),
        ("POST", "/api/auth/sessions/end-others"),
        ("GET", f"/api/users/{user.id}/sessions"),
        ("POST", "/api/users/sessions/end-all"),
    ):
        assert ci.request(method, path).status_code == 403, path
    assert here.get("/api/auth/me").status_code == 200


# ── An administrator ─────────────────────────────────────────────────────────


def test_an_administrator_sees_and_ends_the_sessions_of_an_account(db, make_user) -> None:
    admin = make_user(Role.ADMIN, email="admin@example.test")
    lead = make_user(Role.LEAD, email="lead@example.test")
    person = make_user(Role.TESTER, email="person@example.test")
    as_admin, as_lead = _signed_in(admin), _signed_in(lead)
    one, two = _signed_in(person, "one"), _signed_in(person, "two")

    listed = as_admin.get(f"/api/users/{person.id}/sessions")
    assert listed.status_code == 200
    assert {s["user_agent"] for s in listed.json()} == {"one", "two"}
    assert not any(s["current"] for s in listed.json())
    # Managing accounts is the administrator's.
    assert as_lead.get(f"/api/users/{person.id}/sessions").status_code == 403
    assert as_lead.post(f"/api/users/{person.id}/sessions/end").status_code == 403
    assert one.get(f"/api/users/{person.id}/sessions").status_code == 403
    assert as_admin.get(f"/api/users/{uuid.uuid4()}/sessions").status_code == 404

    r = as_admin.post(f"/api/users/{person.id}/sessions/end")
    assert r.status_code == 200 and r.json() == {"ended": 2}
    assert one.get("/api/auth/me").status_code == 401
    assert two.get("/api/auth/me").status_code == 401
    assert as_admin.get(f"/api/users/{person.id}/sessions").json() == []
    assert as_lead.get("/api/auth/me").status_code == 200
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "user.sessions_end")).one()
    assert entry.actor_id == admin.id and entry.entity_id == str(person.id)
    assert entry.details == {"ended": 2}
    assert {x.ended_reason for x in _records(db, person)} == {sessions.ENDED_BY_ADMIN}
    # The person signs in again as usual.
    assert _signed_in(person).get("/api/auth/me").status_code == 200

    # Their own they end from their own list, which keeps the one in use.
    assert as_admin.post(f"/api/users/{admin.id}/sessions/end").status_code == 409
    assert as_admin.post(f"/api/users/{uuid.uuid4()}/sessions/end").status_code == 404


def test_an_administrator_ends_every_session_but_the_one_asking(db, make_user) -> None:
    admin = make_user(Role.ADMIN, email="admin@example.test")
    lead = make_user(Role.LEAD, email="lead@example.test")
    person = make_user(Role.TESTER, email="person@example.test")
    as_admin, elsewhere = _signed_in(admin, "here"), _signed_in(admin, "elsewhere")
    as_lead, as_person = _signed_in(lead), _signed_in(person)

    assert as_lead.post("/api/users/sessions/end-all").status_code == 403
    assert as_person.get("/api/auth/me").status_code == 200

    r = as_admin.post("/api/users/sessions/end-all")
    assert r.status_code == 200 and r.json() == {"ended": 3}
    for gone in (elsewhere, as_lead, as_person):
        assert gone.get("/api/auth/me").status_code == 401
    assert as_admin.get("/api/auth/me").status_code == 200
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "user.sessions_end_all")).one()
    assert entry.actor_id == admin.id and entry.details == {"ended": 3}

    # With a sign-in that is not recent, it asks first.
    _aged(as_admin, admin, 400)
    r = as_admin.post("/api/users/sessions/end-all")
    assert r.status_code == 403 and r.json()["detail"]["code"] == "step_up_required"


def test_ending_sessions_closes_those_that_lapsed_too(db, make_user, monkeypatch) -> None:
    """A session that went unused past the limit, and whose token nobody has
    presented since, has a record without an end. Ending an account's
    sessions, or everyone's, closes it as lapsed: a longer limit set
    afterwards does not make it good again. It was not open, so it is not
    counted among those ended."""
    admin = make_user(Role.ADMIN, email="admin@example.test")
    person = make_user(Role.TESTER, email="person@example.test")
    here, left_home = _signed_in(person, "here"), _signed_in(person, "left at home")
    as_admin, theirs_left = _signed_in(admin, "admin"), _signed_in(person, "left at work")
    idle = get_settings().session_idle_minutes
    lapsed_at = datetime.now(UTC) - timedelta(minutes=idle + 5)
    by_agent = {x.user_agent: x for x in _records(db, person)}
    _moved(db, by_agent["left at home"], last_seen_at=lapsed_at)

    # The person ends their other sessions.
    r = here.post("/api/auth/sessions/end-others")
    assert r.status_code == 200 and r.json() == {"ended": 1}
    reasons = {x.user_agent: x.ended_reason for x in _records(db, person)}
    assert reasons == {
        "here": None,
        "left at home": sessions.IDLE,
        "left at work": sessions.ENDED_BY_OWNER,
    }

    # An administrator ends everyone's, with another session lapsed meanwhile.
    again = _signed_in(person, "left again")
    by_agent = {x.user_agent: x for x in _records(db, person)}
    _moved(db, by_agent["left again"], last_seen_at=lapsed_at)
    r = as_admin.post("/api/users/sessions/end-all")
    assert r.status_code == 200 and r.json() == {"ended": 1}
    reasons = {x.user_agent: x.ended_reason for x in _records(db, person)}
    assert reasons["left again"] == sessions.IDLE and reasons["here"] == sessions.ENDED_BY_ADMIN

    # A longer limit brings back none of them.
    monkeypatch.setattr(get_settings(), "session_idle_minutes", 24 * 60)
    for ended in (here, left_home, theirs_left, again):
        assert ended.get("/api/auth/me").status_code == 401
    assert as_admin.get("/api/auth/me").status_code == 200


def test_an_account_turned_off_has_no_session(db, make_user) -> None:
    admin = make_user(Role.ADMIN, email="admin@example.test")
    person = make_user(Role.TESTER, email="person@example.test")
    as_admin, as_person = _signed_in(admin), _signed_in(person)
    r = as_admin.patch(f"/api/users/{person.id}", json={"is_active": False})
    assert r.status_code == 200, r.text
    assert as_person.get("/api/auth/me").status_code == 401
    assert as_admin.get(f"/api/users/{person.id}/sessions").json() == []


# ── What is kept ─────────────────────────────────────────────────────────────


def test_records_of_sessions_long_ended_go_at_the_next_sign_in(db, make_user) -> None:
    user = make_user()
    _signed_in(user, "long ago").post("/api/auth/logout")
    _signed_in(user, "last week").post("/api/auth/logout")
    long_ago, last_week = _records(db, user)
    now = datetime.now(UTC)
    _moved(db, long_ago, ended_at=now - sessions.KEPT_AFTER_END - timedelta(days=1))
    _moved(db, last_week, ended_at=now - timedelta(days=7))
    _signed_in(user, "today")
    assert [x.user_agent for x in _records(db, user)] == ["last week", "today"]


def test_what_is_held_about_a_person_names_their_sessions_and_erasing_removes_them(
    db, make_user
) -> None:
    admin = make_user(Role.ADMIN, email="admin@example.test")
    person = make_user(Role.TESTER, email="person@example.test")
    as_admin = _signed_in(admin)
    as_person = _signed_in(person, "Firefox on a laptop")

    held = as_person.get("/api/auth/personal-data").json()
    (session,) = held["sessions"]
    assert session["browser"] == "Firefox on a laptop" and session["method"] == "password"
    assert session["ended_at"] is None and "id" not in session

    r = as_admin.post(f"/api/users/{person.id}/erase", json={"confirm": person.email})
    assert r.status_code == 200, r.text
    assert r.json()["removed"]["sessions"] == 1
    assert _records(db, person) == []
    assert as_person.get("/api/auth/me").status_code == 401


def test_removing_an_account_removes_its_records(db, make_user) -> None:
    person = make_user(Role.TESTER, email="person@example.test")
    _signed_in(person)
    assert len(_records(db, person)) == 1
    db.delete(db.get(User, person.id))
    db.commit()
    assert db.scalars(select(UserSession)).all() == []


def test_the_scanners_database_account_has_nothing_on_the_records() -> None:
    from app import dbroles

    assert "user_sessions" in dbroles.SCANNER_NOTHING
    revoked = [s for s in dbroles.scanner_statements("rs_scan_x") if s.startswith("REVOKE ALL")]
    assert any("user_sessions" in s for s in revoked)


def test_hourly_cleanup_includes_dormant_accounts_and_is_bounded(db, make_user) -> None:
    from app import sweeps

    dormant = make_user()
    active = make_user(Role.LEAD)
    now = datetime.now(UTC)
    old = now - sessions.KEPT_AFTER_END - timedelta(days=1)
    for user, label, expiry, end in [
        (dormant, "expired", old, None),
        (dormant, "ended", now, old),
        (dormant, "recent", now, now),
        (active, "live", now + timedelta(hours=1), None),
    ]:
        db.add(
            UserSession(
                user_id=user.id,
                session_version=user.session_version,
                method="password",
                user_agent=label,
                last_seen_at=old,
                expires_at=expiry,
                ended_at=end,
            )
        )
    db.commit()
    assert sessions.prune_expired(db, limit=1) == 1
    db.commit()
    assert sweeps.JOBS["session_retention"](db) == {"removed": 1}
    assert sweeps.JOBS["session_retention"](db) == {"removed": 0}
    assert [s.user_agent for s in _records(db, dormant)] == ["recent"]
    assert [s.user_agent for s in _records(db, active)] == ["live"]
