"""A password that was made for an account is changed by its owner before
anything else (ASVS 5.0.0 V6.4.1; roadmap P0-10, the part that needed a
column: migration 0086)."""

from __future__ import annotations

from sqlalchemy import select

from app import seed
from app.deps import PASSWORD_CHANGE_REQUIRED
from app.models import AuditLog, User
from app.rbac import Role
from tests.conftest import PASSWORD

NEW = "a-password-of-my-own-42"


def _sign_in(client, email: str, password: str):
    return client.post("/api/auth/login", json={"email": email, "password": password})


def _held(response) -> bool:
    return (
        response.status_code == 403
        and response.json()["detail"]["code"] == PASSWORD_CHANGE_REQUIRED
    )


def test_an_account_an_administrator_made_changes_its_password_first(
    client, make_user, login
) -> None:
    c = login(make_user(Role.ADMIN))
    r = c.post(
        "/api/users",
        json={"email": "new@example.test", "name": "New", "role": "Tester", "password": PASSWORD},
    )
    assert r.status_code == 201, r.text
    c.post("/api/auth/logout")

    r = _sign_in(client, "new@example.test", PASSWORD)
    assert r.status_code == 200 and r.json()["must_change_password"] is True
    # Who it is, and nothing else.
    assert client.get("/api/auth/me").json()["must_change_password"] is True
    assert _held(client.get("/api/projects"))
    assert _held(client.get("/api/users"))
    assert _held(client.post("/api/tokens", json={"name": "ci"}))
    # The same password again is not a change.
    r = client.post(
        "/api/auth/password", json={"current_password": PASSWORD, "new_password": PASSWORD}
    )
    assert r.status_code == 400 and "must differ" in r.json()["detail"]
    assert _held(client.get("/api/projects"))
    # A password of its own lifts it, in this session.
    r = client.post("/api/auth/password", json={"current_password": PASSWORD, "new_password": NEW})
    assert r.status_code == 204, r.text
    assert client.get("/api/auth/me").json()["must_change_password"] is False
    assert client.get("/api/projects").status_code == 200
    # And the password it was given no longer signs in.
    client.post("/api/auth/logout")
    assert _sign_in(client, "new@example.test", PASSWORD).status_code == 401
    assert _sign_in(client, "new@example.test", NEW).json()["must_change_password"] is False


def test_an_account_without_a_password_is_not_asked(client, make_user, login, db) -> None:
    c = login(make_user(Role.ADMIN))
    r = c.post("/api/users", json={"email": "sso@example.test", "name": "S", "role": "Tester"})
    assert r.status_code == 201, r.text
    made = db.scalar(select(User).where(User.email == "sso@example.test"))
    assert made.password_hash is None and made.must_change_password is False


def test_a_password_an_administrator_reset_is_changed_first(client, make_user, login, db) -> None:
    person = make_user(Role.TESTER)
    assert person.must_change_password is False
    c = login(make_user(Role.ADMIN))
    r = c.post(f"/api/users/{person.id}/reset-password", json={})
    assert r.status_code == 200, r.text
    given = r.json()["password"]
    c.post("/api/auth/logout")

    assert _sign_in(client, person.email, given).json()["must_change_password"] is True
    assert _held(client.get("/api/projects"))
    r = client.post("/api/auth/password", json={"current_password": given, "new_password": NEW})
    assert r.status_code == 204
    assert client.get("/api/projects").status_code == 200
    db.expire_all()
    assert db.get(User, person.id).must_change_password is False
    # The log has the fact of each, and neither password.
    actions = [a for a in db.scalars(select(AuditLog.action).order_by(AuditLog.id))]
    assert "user.password_reset" in actions and "user.password_change" in actions
    for entry in db.scalars(select(AuditLog)):
        assert given not in str(entry.details) and NEW not in str(entry.details)


def test_the_first_administrator_changes_the_password_however_it_was_given(
    client, db, monkeypatch
) -> None:
    made = seed.first_admin(db)
    assert made is not None
    user, password = made
    assert user.must_change_password is True
    assert _sign_in(client, user.email, password).json()["must_change_password"] is True
    assert _held(client.get("/api/system/checks"))
    r = client.post("/api/auth/password", json={"current_password": password, "new_password": NEW})
    assert r.status_code == 204
    assert client.get("/api/auth/me").json()["must_change_password"] is False

    # One from RS_ADMIN_PASSWORD stands in a file, or in the screen of the
    # platform that generated it: the same.
    db.delete(db.get(User, user.id))
    db.commit()
    from app.config import get_settings

    monkeypatch.setenv("RS_ADMIN_PASSWORD", "chosen-by-the-operator-77")
    get_settings.cache_clear()
    try:
        chosen = seed.seed_admin(db)
    finally:
        monkeypatch.delenv("RS_ADMIN_PASSWORD")
        get_settings.cache_clear()
    assert chosen is not None and chosen.must_change_password is True


def test_an_api_token_made_before_keeps_working_and_a_new_one_waits(
    client, make_user, login, db
) -> None:
    from tests.test_api_tokens import _bearer, _create

    person = make_user(Role.LEAD)
    c = login(person)
    token = _create(c, name="pipeline")["token"]
    person.must_change_password = True
    db.commit()
    assert _held(c.get("/api/projects"))
    assert _held(c.post("/api/tokens", json={"name": "another"}))
    assert _bearer(token).get("/api/projects").status_code == 200


def test_only_the_change_and_the_enrolment_are_open_to_such_an_account() -> None:
    """A new route that took the signed-in user without the rule would be a
    way to work on a password someone else knows."""
    from app.deps import get_current_user, get_signed_in_user
    from tests.test_api_tokens import _all_api_routes

    def uses(dependant, call) -> bool:
        return any(d.call is call or uses(d, call) for d in dependant.dependencies)

    still_open = {
        (method, route.path)
        for route in _all_api_routes()
        if uses(route.dependant, get_signed_in_user) and not uses(route.dependant, get_current_user)
        for method in route.methods
    }
    assert still_open == {
        ("GET", "/auth/me"),
        ("POST", "/auth/password"),
        ("POST", "/auth/second-factor/enrol"),
        ("POST", "/auth/second-factor/confirm"),
    }


def test_where_both_rules_hold_the_second_factor_comes_first(
    client, make_user, login, db, monkeypatch
) -> None:
    from app.config import get_settings
    from app.deps import SECOND_FACTOR_REQUIRED

    person = make_user(Role.TESTER, must_change_password=True)
    monkeypatch.setenv("RS_REQUIRE_SECOND_FACTOR", "true")
    get_settings.cache_clear()
    try:
        c = login(person)
        r = c.post("/api/auth/password", json={"current_password": PASSWORD, "new_password": NEW})
        assert r.status_code == 403 and r.json()["detail"]["code"] == SECOND_FACTOR_REQUIRED
    finally:
        monkeypatch.delenv("RS_REQUIRE_SECOND_FACTOR")
        get_settings.cache_clear()
