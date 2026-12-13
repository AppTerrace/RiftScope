from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import User
from app.rbac import Role
from app.seed import seed_admin
from tests.conftest import PASSWORD


def test_health(client: TestClient) -> None:
    assert client.get("/api/health").json() == {"status": "ok"}


def test_login_and_me(client: TestClient, make_user) -> None:
    user = make_user(Role.LEAD)
    r = client.post("/api/auth/login", json={"email": user.email.upper(), "password": PASSWORD})
    assert r.status_code == 200
    assert "httponly" in r.headers["set-cookie"].lower()
    me = client.get("/api/auth/me").json()
    assert me["role"] == "Lead"
    assert "targets:verify" in me["permissions"]
    assert "users:manage" not in me["permissions"]


def test_wrong_password_and_unknown_user_look_identical(client: TestClient, make_user) -> None:
    user = make_user()
    a = client.post("/api/auth/login", json={"email": user.email, "password": "nope"})
    b = client.post("/api/auth/login", json={"email": "ghost@example.test", "password": "nope"})
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()


def test_lockout_after_repeated_failures(client: TestClient, make_user, db: Session) -> None:
    user = make_user()
    for _ in range(10):
        client.post("/api/auth/login", json={"email": user.email, "password": "nope"})
    db.refresh(user)
    assert user.locked_until is not None and user.failed_logins == 0

    # Locked: even the right password is refused, and the refusal is the same
    # 401 as a wrong password or an unknown address, so a lock cannot be told
    # apart from (or used to confirm) an account.
    locked = client.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
    ghost = client.post("/api/auth/login", json={"email": "ghost@example.test", "password": "x"})
    assert locked.status_code == ghost.status_code == 401
    assert locked.json() == ghost.json()
    assert "rs_session" not in client.cookies

    # Attempts made while locked do not extend the lock or count again.
    until = user.locked_until
    client.post("/api/auth/login", json={"email": user.email, "password": "nope"})
    db.refresh(user)
    assert user.locked_until == until and user.failed_logins == 0


def test_lock_expires_and_success_resets_the_counter(
    client: TestClient, make_user, db: Session
) -> None:
    from datetime import UTC, datetime, timedelta

    user = make_user()
    for _ in range(3):
        client.post("/api/auth/login", json={"email": user.email, "password": "nope"})
    db.refresh(user)
    assert user.failed_logins == 3 and user.locked_until is None

    user.locked_until = datetime.now(UTC) - timedelta(seconds=1)  # a lock that has run out
    db.commit()
    r = client.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
    assert r.status_code == 200
    db.refresh(user)
    assert user.failed_logins == 0 and user.locked_until is None


def test_failed_login_count_is_atomic(make_user, db: Session) -> None:
    """Two failures that both read the counter before either wrote it used to
    store the same value, so parallel guesses never reached the lock."""
    from datetime import UTC, datetime

    from app.db import get_sessionmaker
    from app.routers.auth import _record_failed_login

    user = make_user()
    now = datetime.now(UTC)
    with get_sessionmaker()() as a, get_sessionmaker()() as b:
        stale_a = a.get(User, user.id)
        stale_b = b.get(User, user.id)
        assert stale_a.failed_logins == stale_b.failed_logins == 0  # both read first
        _record_failed_login(a, stale_a, now)
        _record_failed_login(b, stale_b, now)
    db.refresh(user)
    assert user.failed_logins == 2


def test_parallel_failures_lock_the_account(make_user, db: Session) -> None:
    from concurrent.futures import ThreadPoolExecutor

    from app.main import create_app

    user = make_user()
    app = create_app()

    def attempt(_: int) -> int:
        c = TestClient(app)
        c.headers["X-RiftScope-CSRF"] = "1"
        return c.post("/api/auth/login", json={"email": user.email, "password": "nope"}).status_code

    with ThreadPoolExecutor(max_workers=10) as pool:
        assert set(pool.map(attempt, range(10))) == {401}
    db.refresh(user)
    # Exactly the threshold: every one of the ten counted, so the lock is set.
    assert user.locked_until is not None and user.failed_logins == 0


def test_inactive_user_cannot_log_in(client: TestClient, make_user) -> None:
    user = make_user(is_active=False)
    r = client.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
    assert r.status_code == 401


def test_unauthenticated_requests_rejected(client: TestClient) -> None:
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/users").status_code == 401


def test_mutations_require_csrf_header(make_user) -> None:
    from app.main import create_app

    user = make_user()
    bare = TestClient(create_app())
    r = bare.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
    assert r.status_code == 403


def test_tampered_session_rejected(client: TestClient, make_user, login) -> None:
    login(make_user())
    # Replace the cookie, not add one beside it: a second cookie of the same
    # name would be sent after the server's own, and the valid one read.
    token = client.cookies.get("rs_session")
    client.cookies.clear()
    client.cookies.set("rs_session", token + "x")
    assert client.get("/api/auth/me").status_code == 401


def test_password_change_revokes_other_sessions(client: TestClient, make_user) -> None:
    from app.main import create_app

    user = make_user()
    other = TestClient(create_app())
    other.headers["X-RiftScope-CSRF"] = "1"
    for c in (client, other):
        c.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})

    r = client.post(
        "/api/auth/password",
        json={"current_password": PASSWORD, "new_password": "a-much-longer-password"},
    )
    assert r.status_code == 204
    assert client.get("/api/auth/me").status_code == 200
    assert other.get("/api/auth/me").status_code == 401


def test_wrong_current_passwords_lock_the_account(
    client: TestClient, make_user, login, db: Session
) -> None:
    """A borrowed session must not be a way to guess the password without limit."""
    from app.config import get_settings
    from app.models import AuditLog

    user = make_user()
    login(user)
    limit = get_settings().max_failed_logins
    body = {"current_password": "not-the-password", "new_password": "a-much-longer-password"}
    for _ in range(limit):
        assert client.post("/api/auth/password", json=body).status_code == 400
    # Locked: the right current password is refused as well, for now.
    body["current_password"] = PASSWORD
    r = client.post("/api/auth/password", json=body)
    assert r.status_code == 429
    db.expire_all()
    assert db.get(type(user), user.id).locked_until is not None
    actions = [a.action for a in db.scalars(select(AuditLog).order_by(AuditLog.id))]
    assert actions.count("auth.login_failed") == limit - 1
    assert actions[-1] == "auth.lockout"
    assert "user.password_change" not in actions
    # Nothing that was tried is in the log.
    for a in db.scalars(select(AuditLog)):
        assert "not-the-password" not in str(a.details)


def test_signing_in_and_out_is_audited(client: TestClient, make_user, db: Session) -> None:
    from app.models import AuditLog

    user = make_user()
    client.post("/api/auth/login", json={"email": user.email, "password": "nope"})
    # An address nobody has is not written down: anyone could fill the log.
    client.post("/api/auth/login", json={"email": "ghost@example.test", "password": "nope"})
    client.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
    client.post("/api/auth/logout")
    client.post("/api/auth/logout")  # already signed out: nothing more to record
    rows = list(db.scalars(select(AuditLog).order_by(AuditLog.id)))
    assert [r.action for r in rows] == ["auth.login_failed", "auth.login", "auth.logout"]
    assert rows[1].actor_id == user.id and rows[1].details["method"] == "password"
    assert all(r.entity_id == str(user.id) for r in rows)


def test_logout(client: TestClient, make_user, login) -> None:
    login(make_user())
    client.post("/api/auth/logout")
    assert client.get("/api/auth/me").status_code == 401


def test_logout_revokes_the_session_on_the_server(client: TestClient, make_user, login) -> None:
    """Dropping the cookie is not enough: a copy of it must stop working too."""
    from app.main import create_app

    user = make_user()
    login(user)
    stolen = client.cookies.get("rs_session")
    other = TestClient(create_app())  # the same user signed in on a second device
    other.headers["X-RiftScope-CSRF"] = "1"
    other.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})

    assert client.post("/api/auth/logout").status_code == 204

    replay = TestClient(create_app())
    replay.cookies.set("rs_session", stolen)
    assert replay.get("/api/auth/me").status_code == 401
    # The other device has its own session, and signing out here leaves it be.
    assert other.get("/api/auth/me").status_code == 200
    # Signing in again works as normal.
    assert (
        other.post("/api/auth/login", json={"email": user.email, "password": PASSWORD}).status_code
        == 200
    )


def test_logout_without_a_valid_session_is_harmless(
    client: TestClient, make_user, login, db: Session
) -> None:
    from app.main import create_app

    user = make_user()
    login(user)
    stale = client.cookies.get("rs_session")
    # Signed out once; the old token is now stale.
    client.post("/api/auth/logout")
    login(user)

    anon = TestClient(create_app())
    anon.headers["X-RiftScope-CSRF"] = "1"
    assert anon.post("/api/auth/logout").status_code == 204  # no cookie at all
    anon.cookies.set("rs_session", "not-a-token")
    assert anon.post("/api/auth/logout").status_code == 204
    # A stale token cannot be replayed to sign the user out again.
    anon.cookies.set("rs_session", stale)
    assert anon.post("/api/auth/logout").status_code == 204
    assert client.get("/api/auth/me").status_code == 200


def _admin_password(monkeypatch, password: str | None) -> None:
    from app import seed
    from app.config import Settings

    monkeypatch.setattr(
        seed, "get_settings", lambda: Settings(admin_password=password, _env_file=None)
    )


def test_seed_admin_is_idempotent(db: Session, monkeypatch) -> None:
    _admin_password(monkeypatch, PASSWORD)
    first = seed_admin(db)
    assert first is not None and first.role == Role.ADMIN
    assert seed_admin(db) is None
    assert db.query(User).count() == 1


def _seed_log(monkeypatch, caplog):
    """What app.seed writes to the log. (Alembic's logging setup, run once
    for the test database, switches off every logger that existed before it.)"""
    import logging

    monkeypatch.setattr(logging.getLogger("riftscope.seed"), "disabled", False)
    caplog.set_level(logging.DEBUG)
    caplog.set_level(logging.DEBUG, logger="riftscope")
    return caplog


def test_seed_admin_does_not_use_a_placeholder_or_short_password(
    client: TestClient, db: Session, monkeypatch, caplog
) -> None:
    _seed_log(monkeypatch, caplog)
    placeholder = "change-me-strong-admin-password"  # deploy/offline.env.example
    for configured in (placeholder, "short", "", None):
        _admin_password(monkeypatch, configured)
        caplog.clear()
        # Not used, and nothing made up in its place: there is no administrator
        # until someone creates one by hand, and the log says how.
        assert seed_admin(db) is None
        assert db.query(User).count() == 0
        assert "python -m app.seed first-admin" in caplog.text
    # A real one is used as given.
    _admin_password(monkeypatch, PASSWORD)
    caplog.clear()
    admin = seed_admin(db)
    r = client.post("/api/auth/login", json={"email": admin.email, "password": PASSWORD})
    assert r.status_code == 200
    assert PASSWORD not in caplog.text and "Remove that setting" in caplog.text


def test_the_first_administrators_generated_password_is_shown_once_and_never_logged(
    client: TestClient, db: Session, monkeypatch, caplog, capsys
) -> None:
    from app import seed

    _admin_password(monkeypatch, None)
    _seed_log(monkeypatch, caplog)
    assert seed.main(["first-admin"]) == 0
    shown = capsys.readouterr()
    password = next(
        line.split(":", 1)[1].strip() for line in shown.out.splitlines() if "Password:" in line
    )
    assert len(password) >= 20 and "shown once" in shown.out
    # To the terminal of whoever ran it; not to the log, not to stderr.
    assert password not in caplog.text and password not in shown.err
    admin = db.query(User).one()
    assert admin.role == Role.ADMIN and password not in (admin.password_hash or "")
    r = client.post("/api/auth/login", json={"email": admin.email, "password": password})
    assert r.status_code == 200

    # A second time there is nothing to create, and nothing is printed.
    assert seed.main(["first-admin"]) == 1
    again = capsys.readouterr()
    assert "Password" not in again.out and "already" in again.err
    assert seed.main([]) == 0 and seed.main(["something-else"]) == 2
    assert db.query(User).count() == 1


def test_auth_config_reports_sso_disabled_by_default(client: TestClient) -> None:
    cfg = client.get("/api/auth/config").json()
    assert cfg == {
        "password_login_enabled": True,
        "oidc_enabled": False,
        "oidc_provider_name": "SSO",
        "saml_enabled": False,
        "saml_provider_name": "SAML",
    }
    assert client.get("/api/auth/oidc/login").status_code == 404
    assert client.get("/api/auth/saml/login").status_code == 404
