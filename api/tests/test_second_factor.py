"""A second factor on a person's own sign-in (app/second_factor.py,
app/routers/auth.py): enrolment, the sign-in in two steps, recovery codes,
turning it off, an administrator's reset, and the installation's rule that
accounts with a password must have one."""

from datetime import UTC, datetime, timedelta

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import crypto, second_factor, totp
from app.config import get_settings
from app.main import create_app
from app.models import AuditLog, RecoveryCode, User
from app.rbac import Role
from tests.conftest import PASSWORD

STEP = 58_000_000  # a 30-second step in 2025; the tests' clock stands on it


@pytest.fixture
def clock(monkeypatch) -> dict[str, int]:
    """The step every code is checked against, moved by the test."""
    now = {"step": STEP}
    monkeypatch.setattr(totp, "step_at", lambda at=None: now["step"])
    return now


def _client() -> TestClient:
    c = TestClient(create_app())
    c.headers["X-RiftScope-CSRF"] = "1"
    return c


def _password(client: TestClient, user: User, password: str = PASSWORD):
    return client.post("/api/auth/login", json={"email": user.email, "password": password})


def _code(client: TestClient, code: str):
    return client.post("/api/auth/login/second-factor", json={"code": code})


def _wrong(secret: str, step: int) -> str:
    """A six-digit code that matches no step of the window around ``step``."""
    taken = {totp.code_for(secret, s) for s in range(step - 2, step + 3)}
    return next(f"{n:06d}" for n in range(1_000_000) if f"{n:06d}" not in taken)


def _enrol(client: TestClient, clock: dict[str, int]) -> tuple[str, list[str]]:
    r = client.post("/api/auth/second-factor/enrol", json={"password": PASSWORD})
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    r = client.post(
        "/api/auth/second-factor/confirm", json={"code": totp.code_for(secret, clock["step"])}
    )
    assert r.status_code == 200, r.text
    return secret, r.json()["recovery_codes"]


@pytest.fixture
def enrolled(client, make_user, login, clock):
    """A Tester who set up a second factor and signed out."""
    user = make_user(Role.TESTER)
    login(user)
    secret, codes = _enrol(client, clock)
    client.post("/api/auth/logout")
    clock["step"] += 1
    return user, secret, codes


def _actions(db: Session) -> list[str]:
    db.expire_all()
    return [a.action for a in db.scalars(select(AuditLog).order_by(AuditLog.id))]


def _last(db: Session, action: str) -> AuditLog:
    db.expire_all()
    entry = db.scalars(
        select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id.desc()).limit(1)
    ).first()
    assert entry is not None, action
    return entry


# ── Enrolment ───────────────────────────────────────────────────────────────


def test_enrolment_needs_the_password_and_a_code_from_the_app(
    client, make_user, login, db, clock
) -> None:
    user = make_user(Role.TESTER)
    login(user)
    other = _client()  # the same person signed in elsewhere
    assert _password(other, user).status_code == 200

    r = client.post("/api/auth/second-factor/enrol", json={"password": "not-the-password"})
    assert r.status_code == 400
    r = client.post("/api/auth/second-factor/enrol", json={"password": PASSWORD})
    assert r.status_code == 200
    started = r.json()
    secret = started["secret"]
    assert started["secret_grouped"].replace(" ", "") == secret
    assert started["uri"].startswith("otpauth://totp/RiftScope%3Atester%40example.test?secret=")
    # Not counted yet: a sign-in asks for no code.
    assert client.get("/api/auth/me").json()["second_factor"] is False

    wrong = client.post("/api/auth/second-factor/confirm", json={"code": _wrong(secret, STEP)})
    assert wrong.status_code == 400
    r = client.post("/api/auth/second-factor/confirm", json={"code": totp.code_for(secret, STEP)})
    assert r.status_code == 200
    codes = r.json()["recovery_codes"]
    assert len(codes) == len(set(codes)) == 10
    assert all(len(c) == 19 and c.count("-") == 3 for c in codes)

    me = client.get("/api/auth/me").json()
    assert me["second_factor"] is True and me["recovery_codes_left"] == 10
    # Every other session ended; this one was issued again.
    assert other.get("/api/auth/me").status_code == 401

    db.expire_all()
    stored = db.get(User, user.id)
    # The secret is encrypted at rest, and the recovery codes are hashes.
    assert secret.encode() not in stored.totp_secret_enc
    assert crypto.decrypt_bytes(stored.totp_secret_enc).decode() == secret
    assert stored.totp_pending_enc is None and stored.totp_last_step == STEP
    hashes = db.scalars(select(RecoveryCode.code_hash).where(RecoveryCode.user_id == user.id))
    assert all(c not in h for h in hashes for c in codes)

    actions = _actions(db)
    assert actions.count("user.second_factor_enrol") == 1
    for entry in db.scalars(select(AuditLog)):
        text = str(entry.details)
        assert secret not in text and not any(c in text for c in codes)


def test_the_code_that_confirmed_the_enrolment_does_not_also_sign_in(
    client, make_user, login, clock
) -> None:
    user = make_user()
    login(user)
    secret, _ = _enrol(client, clock)
    client.post("/api/auth/logout")
    assert _password(client, user).status_code == 202
    assert _code(client, totp.code_for(secret, STEP)).status_code == 401


def test_an_account_without_a_password_has_no_factor_of_ours(db, client, clock) -> None:
    from fastapi import Response

    from app.sessions import issue_session

    user = User(email="sso@example.test", name="SSO", role=Role.TESTER, password_hash=None)
    db.add(user)
    db.commit()
    response = Response()
    issue_session(response, user, db, method="sso")
    db.commit()
    cookie = response.headers["set-cookie"].split("rs_session=", 1)[1].split(";", 1)[0]
    client.cookies.set("rs_session", cookie)
    r = client.post("/api/auth/second-factor/enrol", json={"password": "x"})
    assert r.status_code == 409 and "identity provider" in r.json()["detail"]


def test_a_second_enrolment_waits_until_the_first_is_turned_off(
    client, make_user, login, clock
) -> None:
    login(make_user())
    _enrol(client, clock)
    r = client.post("/api/auth/second-factor/enrol", json={"password": PASSWORD})
    assert r.status_code == 409


# ── The sign-in in two steps ────────────────────────────────────────────────


def test_the_password_step_gives_no_session(client, enrolled, db) -> None:
    user, secret, _ = enrolled
    logins = _actions(db).count("auth.login")
    r = _password(client, user)
    assert r.status_code == 202 and r.json() == {"second_step": "code"}
    assert client.cookies.get("rs_session") is None
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/projects").status_code == 401
    # The note between the steps is not a session either, wherever it is put.
    note = client.cookies.get(second_factor.PENDING_COOKIE)
    assert note
    thief = _client()
    thief.cookies.set("rs_session", note)
    assert thief.get("/api/auth/me").status_code == 401
    assert _actions(db).count("auth.login") == logins


def test_the_second_step_signs_in_and_is_audited(client, enrolled, db, clock) -> None:
    user, secret, _ = enrolled
    assert _password(client, user).status_code == 202
    r = _code(client, totp.code_for(secret, clock["step"]))
    assert r.status_code == 200 and r.json()["email"] == user.email
    assert client.get("/api/auth/me").status_code == 200
    assert client.cookies.get(second_factor.PENDING_COOKIE) is None
    login_entry = _last(db, "auth.login")
    # Who signed in is the entry's actor, by id: the address is not written.
    assert login_entry.actor_id == user.id
    assert login_entry.details == {"method": "password", "second_factor": "totp"}


def test_a_code_is_taken_once_and_the_window_is_one_step_either_side(
    client, enrolled, clock
) -> None:
    user, secret, _ = enrolled
    clock["step"] += 5
    now = clock["step"]
    assert _password(client, user).status_code == 202
    # A code of the step before is still taken (a code typed as the step turned).
    assert _code(client, totp.code_for(secret, now - 1)).status_code == 200
    client.post("/api/auth/logout")

    assert _password(client, user).status_code == 202
    # The same code again: refused, and so is the one of the step after it.
    assert _code(client, totp.code_for(secret, now - 1)).status_code == 401
    # Two steps away: refused.
    assert _code(client, totp.code_for(secret, now + 2)).status_code == 401
    assert _code(client, totp.code_for(secret, now)).status_code == 200
    client.post("/api/auth/logout")
    assert _password(client, user).status_code == 202
    assert _code(client, totp.code_for(secret, now)).status_code == 401
    assert _code(client, totp.code_for(secret, now + 1)).status_code == 200


def test_two_requests_with_one_code_do_not_both_get_in(enrolled, clock) -> None:
    from concurrent.futures import ThreadPoolExecutor

    user, secret, _ = enrolled
    browsers = [_client() for _ in range(4)]
    for b in browsers:
        assert _password(b, user).status_code == 202
    code = totp.code_for(secret, clock["step"])
    with ThreadPoolExecutor(max_workers=4) as pool:
        answers = list(pool.map(lambda b: _code(b, code).status_code, browsers))
    assert sorted(answers) == [200, 401, 401, 401]


def test_wrong_codes_lock_the_account_as_wrong_passwords_do(client, enrolled, db, clock) -> None:
    user, secret, _ = enrolled
    limit = get_settings().max_failed_logins
    wrong = _wrong(secret, clock["step"])
    assert _password(client, user).status_code == 202
    for _ in range(limit):
        assert _code(client, wrong).status_code == 401
    # Locked: the right code is refused too, for now.
    assert _code(client, totp.code_for(secret, clock["step"])).status_code == 429
    db.expire_all()
    assert db.get(User, user.id).locked_until is not None
    actions = _actions(db)
    assert actions.count("auth.second_factor_failed") == limit - 1
    assert actions[-1] == "auth.lockout"
    lockout = db.scalars(select(AuditLog).where(AuditLog.action == "auth.lockout")).one()
    assert lockout.details["during"] == "second_factor"
    for entry in db.scalars(select(AuditLog)):
        assert wrong not in str(entry.details)
    # And the password step is closed as well, with the same answer as ever.
    assert _password(client, user).status_code == 401


def test_the_password_step_does_not_clear_the_count_of_wrong_codes(
    client, enrolled, db, clock
) -> None:
    user, secret, _ = enrolled
    limit = get_settings().max_failed_logins
    wrong = _wrong(secret, clock["step"])
    half = limit // 2
    assert _password(client, user).status_code == 202
    for _ in range(half):
        _code(client, wrong)
    # Entering the password again must not give a fresh count.
    assert _password(client, user).status_code == 202
    for _ in range(limit - half):
        _code(client, wrong)
    db.expire_all()
    assert db.get(User, user.id).locked_until is not None


def test_both_steps_passed_clear_the_count(client, enrolled, db, clock) -> None:
    user, secret, _ = enrolled
    assert _password(client, user).status_code == 202
    for _ in range(3):
        _code(client, _wrong(secret, clock["step"]))
    db.expire_all()
    assert db.get(User, user.id).failed_logins == 3
    assert _code(client, totp.code_for(secret, clock["step"])).status_code == 200
    db.expire_all()
    assert db.get(User, user.id).failed_logins == 0


def test_a_recovery_code_signs_in_once(client, enrolled, db) -> None:
    user, _, codes = enrolled
    assert _password(client, user).status_code == 202
    assert _code(client, codes[0]).status_code == 200
    entry = _last(db, "auth.login")
    assert entry.details["second_factor"] == "recovery_code"
    assert entry.details["recovery_codes_left"] == 9
    assert codes[0] not in str(entry.details)
    client.post("/api/auth/logout")

    assert _password(client, user).status_code == 202
    assert _code(client, codes[0]).status_code == 401
    # Typed in capitals, with spaces: the same code.
    assert _code(client, codes[1].upper().replace("-", " ")).status_code == 200
    assert client.get("/api/auth/me").json()["recovery_codes_left"] == 8


def test_the_note_between_the_steps_ends(client, enrolled, make_user, login, db, clock) -> None:
    user, secret, _ = enrolled
    # No note at all.
    assert _code(_client(), totp.code_for(secret, clock["step"])).status_code == 401
    # A note that has run out.
    stale = jwt.encode(
        {
            "sub": str(user.id),
            "ver": 0,
            "method": "password",
            "aud": "riftscope:second-step",
            "exp": datetime.now(UTC) - timedelta(seconds=1),
        },
        get_settings().secret_key,
        algorithm="HS256",
    )
    late = _client()
    late.cookies.set(second_factor.PENDING_COOKIE, stale)
    assert _code(late, totp.code_for(secret, clock["step"])).status_code == 401
    # A note from before the password was reset by an administrator.
    assert _password(client, user).status_code == 202
    admin = make_user(Role.ADMIN, email="admin@example.test")
    admin_client = _client()
    assert _password(admin_client, admin).status_code == 200
    assert admin_client.post(f"/api/users/{user.id}/reset-password").status_code == 200
    r = _code(client, totp.code_for(secret, clock["step"]))
    assert r.status_code == 401 and r.json()["detail"]["code"] == "second_step_expired"


def test_a_session_token_is_not_a_note_for_the_second_step(
    client, make_user, login, enrolled, clock
) -> None:
    user, secret, _ = enrolled
    plain = make_user(Role.LEAD)
    login(plain)
    session = client.cookies.get("rs_session")
    forged = _client()
    forged.cookies.set(second_factor.PENDING_COOKIE, session)
    assert _code(forged, totp.code_for(secret, clock["step"])).status_code == 401


def test_a_password_step_stops_counting_once_password_sign_in_is_off(
    client, enrolled, clock, monkeypatch
) -> None:
    user, secret, _ = enrolled
    assert _password(client, user).status_code == 202
    monkeypatch.setattr(get_settings(), "password_login_enabled", False)
    r = _code(client, totp.code_for(secret, clock["step"]))
    assert r.status_code == 401 and r.json()["detail"]["code"] == "second_step_expired"
    assert client.get("/api/auth/me").status_code == 401


# ── Turning it off, new recovery codes, an administrator's reset ────────────


def test_turning_it_off_needs_the_password_and_a_code(client, enrolled, db, clock) -> None:
    user, secret, codes = enrolled
    assert _password(client, user).status_code == 202
    clock["step"] += 1
    assert _code(client, totp.code_for(secret, clock["step"])).status_code == 200

    off = "/api/auth/second-factor/disable"
    good = totp.code_for(secret, clock["step"] + 1)
    assert client.post(off, json={"password": "wrong", "code": good}).status_code == 400
    r = client.post(off, json={"password": PASSWORD, "code": _wrong(secret, clock["step"])})
    assert r.status_code == 400
    assert client.post(off, json={"password": PASSWORD, "code": good}).status_code == 204
    actions = _actions(db)
    assert "user.second_factor_disable" in actions and "auth.second_factor_failed" in actions
    assert db.scalar(select(RecoveryCode).where(RecoveryCode.user_id == user.id)) is None

    client.post("/api/auth/logout")
    # A password alone signs in again.
    assert _password(client, user).status_code == 200


def test_a_recovery_code_can_turn_it_off(client, enrolled) -> None:
    user, _, codes = enrolled
    assert _password(client, user).status_code == 202
    assert _code(client, codes[0]).status_code == 200
    r = client.post(
        "/api/auth/second-factor/disable", json={"password": PASSWORD, "code": codes[1]}
    )
    assert r.status_code == 204
    assert client.get("/api/auth/me").json()["second_factor"] is False


def test_new_recovery_codes_replace_the_old_ones(client, enrolled, db, clock) -> None:
    user, secret, old = enrolled
    assert _password(client, user).status_code == 202
    assert _code(client, totp.code_for(secret, clock["step"])).status_code == 200
    clock["step"] += 1
    r = client.post(
        "/api/auth/second-factor/recovery-codes",
        json={"password": PASSWORD, "code": totp.code_for(secret, clock["step"])},
    )
    assert r.status_code == 200
    new = r.json()["recovery_codes"]
    assert len(new) == 10 and not set(new) & set(old)
    assert "user.recovery_codes_renew" in _actions(db)
    client.post("/api/auth/logout")
    assert _password(client, user).status_code == 202
    assert _code(client, old[2]).status_code == 401
    assert _code(client, new[2]).status_code == 200


def test_an_administrator_resets_someone_elses_factor(
    client, enrolled, make_user, db, clock
) -> None:
    user, secret, _ = enrolled
    victim_session = _client()
    assert _password(victim_session, user).status_code == 202
    assert _code(victim_session, totp.code_for(secret, clock["step"])).status_code == 200

    admin = make_user(Role.ADMIN, email="admin@example.test")
    assert _password(client, admin).status_code == 200
    row = next(u for u in client.get("/api/users").json() if u["id"] == str(user.id))
    assert row["second_factor"] is True

    r = client.post(f"/api/users/{user.id}/second-factor/reset")
    assert r.status_code == 204
    # Their sessions ended; their password alone signs in now.
    assert victim_session.get("/api/auth/me").status_code == 401
    assert _password(_client(), user).status_code == 200
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "user.second_factor_reset")).one()
    assert entry.actor_id == admin.id and entry.entity_id == str(user.id)
    assert entry.details == {"had_factor": True, "unlocked": False}
    # Nothing left to reset; and an administrator's own factor is not reset here.
    assert client.post(f"/api/users/{user.id}/second-factor/reset").status_code == 409
    assert client.post(f"/api/users/{admin.id}/second-factor/reset").status_code == 409


def test_only_an_administrator_resets_a_factor(client, enrolled, make_user) -> None:
    user, _, _ = enrolled
    lead = make_user(Role.LEAD, email="lead@example.test")
    assert _password(client, lead).status_code == 200
    assert client.post(f"/api/users/{user.id}/second-factor/reset").status_code == 403


def test_a_new_password_from_an_administrator_leaves_the_factor_in_place(
    client, enrolled, make_user
) -> None:
    """There is no self-service reset; an administrator's new password is the
    way back from a forgotten one, and it does not take the factor away."""
    user, _, _ = enrolled
    admin = make_user(Role.ADMIN, email="admin@example.test")
    assert _password(client, admin).status_code == 200
    new = client.post(f"/api/users/{user.id}/reset-password").json()["password"]
    r = _password(_client(), user, new)
    assert r.status_code == 202 and r.json() == {"second_step": "code"}


def test_the_last_administrator_is_reset_from_the_servers_shell(
    client, make_user, login, db, clock, capsys
) -> None:
    admin = make_user(Role.ADMIN, email="only-admin@example.test")
    login(admin)
    _enrol(client, clock)
    client.post("/api/auth/logout")
    assert second_factor.main(["reset", "nobody@example.test"]) == 1
    assert second_factor.main(["reset", "Only-Admin@example.test"]) == 0
    assert "is reset" in capsys.readouterr().out
    assert _password(client, admin).status_code == 200
    entry = _last(db, "user.second_factor_reset")
    assert entry.actor_id is None
    assert entry.details == {"via": "command_line"} and entry.entity_id == str(admin.id)
    # Nothing left to take away.
    assert second_factor.main(["reset", admin.email]) == 1


# ── The installation requires a second factor ───────────────────────────────


@pytest.fixture
def required(monkeypatch):
    monkeypatch.setattr(get_settings(), "require_second_factor", True)


def test_an_account_with_a_password_can_do_nothing_but_enrol(
    client, make_user, login, required, clock, db
) -> None:
    user = make_user(Role.LEAD)
    login(user)
    me = client.get("/api/auth/me").json()
    assert me["must_enrol_second_factor"] is True
    for method, path, body in (
        ("GET", "/api/projects", None),
        ("GET", "/api/users", None),
        ("POST", "/api/tokens", {"name": "ci"}),
        ("POST", "/api/auth/password", {"current_password": PASSWORD, "new_password": "x" * 14}),
    ):
        r = client.request(method, path, json=body)
        assert r.status_code == 403, (path, r.text)
        assert r.json()["detail"]["code"] == "second_factor_required", path
    _enrol(client, clock)
    assert client.get("/api/auth/me").json()["must_enrol_second_factor"] is False
    assert client.get("/api/projects").status_code == 200
    assert client.post("/api/tokens", json={"name": "ci"}).status_code == 201


def test_turning_the_factor_off_where_one_is_required_asks_for_a_new_one(
    client, make_user, login, required, clock
) -> None:
    user = make_user(Role.TESTER)
    login(user)
    secret, _ = _enrol(client, clock)
    clock["step"] += 1
    r = client.post(
        "/api/auth/second-factor/disable",
        json={"password": PASSWORD, "code": totp.code_for(secret, clock["step"])},
    )
    assert r.status_code == 204
    assert client.get("/api/projects").status_code == 403
    assert client.get("/api/auth/me").json()["must_enrol_second_factor"] is True


def test_the_rule_leaves_tokens_and_identity_provider_accounts_alone(
    client, make_user, login, monkeypatch, db
) -> None:
    from fastapi import Response

    from app.sessions import issue_session

    user = make_user(Role.LEAD)
    login(user)
    token = client.post("/api/tokens", json={"name": "ci"}).json()["token"]
    monkeypatch.setattr(get_settings(), "require_second_factor", True)
    pipeline = TestClient(create_app())
    pipeline.headers["Authorization"] = f"Bearer {token}"
    assert pipeline.get("/api/projects").status_code == 200

    sso = User(email="sso@example.test", name="SSO", role=Role.TESTER, password_hash=None)
    db.add(sso)
    db.commit()
    response = Response()
    issue_session(response, sso, db, method="sso")
    db.commit()
    cookie = response.headers["set-cookie"].split("rs_session=", 1)[1].split(";", 1)[0]
    browser = _client()
    browser.cookies.set("rs_session", cookie)
    assert browser.get("/api/projects").status_code == 200
    assert browser.get("/api/auth/me").json()["must_enrol_second_factor"] is False


def test_every_route_a_session_reaches_is_held_to_the_rule_but_enrolment() -> None:
    """A new route that took the signed-in user without the rule would be a
    way to work without the second factor the installation requires."""
    from app.deps import get_enrolled_user, get_signed_in_user
    from tests.test_api_tokens import _all_api_routes

    def uses(dependant, call) -> bool:
        return any(d.call is call or uses(d, call) for d in dependant.dependencies)

    open_to_enrolling = {
        (method, route.path)
        for route in _all_api_routes()
        if uses(route.dependant, get_signed_in_user)
        and not uses(route.dependant, get_enrolled_user)
        for method in route.methods
    }
    assert open_to_enrolling == {
        ("GET", "/auth/me"),
        ("POST", "/auth/second-factor/enrol"),
        ("POST", "/auth/second-factor/confirm"),
    }


# ── Through an identity provider ────────────────────────────────────────────


def test_an_identity_provider_does_not_go_around_the_factor(client, enrolled, db, clock) -> None:
    """The account has a password and a factor, and is linked to OpenID
    Connect: a sign-in there is asked for the code as well."""
    from app.federation import FederatedIdentity
    from app.routers.oidc import finish_federated_sign_in

    user, secret, _ = enrolled
    db.expire_all()
    linked = db.get(User, user.id)
    linked.oidc_issuer, linked.oidc_subject = "https://idp.example.test", "s-1"
    db.commit()
    identity = FederatedIdentity(provider="oidc", issuer="https://idp.example.test", subject="s-1")
    logins = _actions(db).count("auth.login")
    response = finish_federated_sign_in(db, identity, "203.0.113.5")
    assert response.status_code == 303
    assert response.headers["location"].endswith("/login?step=code")
    cookies = "; ".join(response.headers.getlist("set-cookie"))
    assert "rs_session=" not in cookies
    note = cookies.split(f"{second_factor.PENDING_COOKIE}=", 1)[1].split(";", 1)[0]
    assert _actions(db).count("auth.login") == logins

    client.cookies.set(second_factor.PENDING_COOKIE, note)
    assert client.get("/api/auth/me").status_code == 401
    assert _code(client, totp.code_for(secret, clock["step"])).status_code == 200
    entry = _last(db, "auth.login")
    assert entry.details["method"] == "sso" and entry.details["second_factor"] == "totp"


def _note_of(response) -> str:
    cookies = "; ".join(response.headers.getlist("set-cookie"))
    assert "rs_session=" not in cookies
    return cookies.split(f"{second_factor.PENDING_COOKIE}=", 1)[1].split(";", 1)[0]


def test_an_identity_is_linked_to_an_account_with_a_factor_only_after_its_code(
    client, enrolled, make_user, db, clock
) -> None:
    """A provider vouches for the address of an account it is not linked to,
    and that account has a second factor: nothing is linked, and no role
    changes, until the account's code is right. Otherwise a provider identity
    linked on its word alone could sign in without any code once the factor
    was reset."""
    from app import sign_in_settings
    from app.federation import FederatedIdentity
    from app.routers.oidc import finish_federated_sign_in

    user, secret, _ = enrolled
    admin = make_user(Role.ADMIN, email="admin@example.test")
    mapping = sign_in_settings.validate(
        db,
        sign_in_settings.GroupMapping(
            enabled=True, entries=(sign_in_settings.GroupRole("rs-leads", Role.LEAD),)
        ),
    )
    sign_in_settings.save(db, mapping, admin)
    db.commit()
    identity = FederatedIdentity(
        provider="oidc",
        issuer="https://idp.example.test",
        subject="s-9",
        email=user.email,
        email_verified=True,
        claims={"groups": ["rs-leads"]},
    )
    note = _note_of(finish_federated_sign_in(db, identity, ""))
    db.expire_all()
    stored = db.get(User, user.id)
    assert stored.oidc_subject is None and stored.role == Role.TESTER
    assert "user.sso_link" not in _actions(db) and "user.role_change" not in _actions(db)

    # A wrong code links nothing either.
    client.cookies.set(second_factor.PENDING_COOKIE, note)
    assert _code(client, _wrong(secret, clock["step"])).status_code == 401
    db.expire_all()
    assert db.get(User, user.id).oidc_subject is None

    assert _code(client, totp.code_for(secret, clock["step"])).status_code == 200
    db.expire_all()
    stored = db.get(User, user.id)
    assert (stored.oidc_issuer, stored.oidc_subject) == ("https://idp.example.test", "s-9")
    assert stored.role == Role.LEAD
    actions = _actions(db)
    assert "user.sso_link" in actions and "user.role_change" in actions
    assert _last(db, "auth.login").details["method"] == "sso"


def test_out_of_every_mapped_group_is_refused_before_a_code_is_asked(
    enrolled, make_user, db
) -> None:
    from app import sign_in_settings
    from app.federation import FederatedIdentity
    from app.routers.oidc import finish_federated_sign_in

    user, _, _ = enrolled
    admin = make_user(Role.ADMIN, email="admin@example.test")
    mapping = sign_in_settings.validate(
        db,
        sign_in_settings.GroupMapping(
            enabled=True, entries=(sign_in_settings.GroupRole("rs-leads", Role.LEAD),)
        ),
    )
    sign_in_settings.save(db, mapping, admin)
    db.commit()
    identity = FederatedIdentity(
        provider="oidc",
        issuer="https://idp.example.test",
        subject="s-10",
        email=user.email,
        email_verified=True,
        claims={"groups": ["somewhere-else"]},
    )
    refused = finish_federated_sign_in(db, identity, "")
    assert "error=sso_no_group" in refused.headers["location"]
    assert second_factor.PENDING_COOKIE not in refused.headers.get("set-cookie", "")
    assert _last(db, "auth.login_refused").details["reason"] == "sso_no_group"


def test_the_note_cannot_be_changed_to_link_another_identity(client, enrolled, db, clock) -> None:
    import base64
    import json

    from app.federation import FederatedIdentity
    from app.routers.oidc import finish_federated_sign_in

    user, secret, _ = enrolled
    identity = FederatedIdentity(
        provider="oidc",
        issuer="https://idp.example.test",
        subject="s-11",
        email=user.email,
        email_verified=True,
    )
    note = _note_of(finish_federated_sign_in(db, identity, ""))
    header, payload, signature = note.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    claims["link"]["subject"] = "someone-else"
    forged = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    client.cookies.set(second_factor.PENDING_COOKIE, f"{header}.{forged}.{signature}")
    assert _code(client, totp.code_for(secret, clock["step"])).status_code == 401
    db.expire_all()
    assert db.get(User, user.id).oidc_subject is None
