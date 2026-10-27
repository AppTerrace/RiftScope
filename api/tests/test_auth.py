from fastapi.testclient import TestClient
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


def test_lockout_after_repeated_failures(client: TestClient, make_user) -> None:
    user = make_user()
    for _ in range(10):
        client.post("/api/auth/login", json={"email": user.email, "password": "nope"})
    r = client.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
    assert r.status_code == 423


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
    client.cookies.set("rs_session", client.cookies.get("rs_session") + "x")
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


def test_logout(client: TestClient, make_user, login) -> None:
    login(make_user())
    client.post("/api/auth/logout")
    assert client.get("/api/auth/me").status_code == 401


def test_seed_admin_is_idempotent(db: Session) -> None:
    first = seed_admin(db)
    assert first is not None and first.role == Role.ADMIN
    assert seed_admin(db) is None
    assert db.query(User).count() == 1


def test_auth_config_reports_sso_disabled_by_default(client: TestClient) -> None:
    cfg = client.get("/api/auth/config").json()
    assert cfg == {
        "password_login_enabled": True,
        "oidc_enabled": False,
        "oidc_provider_name": "SSO",
    }
    assert client.get("/api/auth/oidc/login").status_code == 404
