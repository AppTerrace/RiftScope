import pytest
from fastapi.testclient import TestClient

from app import audit
from app.rbac import ROLE_PERMISSIONS, Permission, Role


def test_every_role_has_a_permission_set() -> None:
    assert set(ROLE_PERMISSIONS) == set(Role)
    assert ROLE_PERMISSIONS[Role.ADMIN] == frozenset(Permission)


def test_client_viewer_is_read_only() -> None:
    perms = ROLE_PERMISSIONS[Role.CLIENT_VIEWER]
    assert all(p.value.endswith(":read") for p in perms)


def test_only_lead_and_admin_can_verify_targets() -> None:
    allowed = {r for r, p in ROLE_PERMISSIONS.items() if Permission.TARGETS_VERIFY in p}
    assert allowed == {Role.ADMIN, Role.LEAD}


@pytest.mark.parametrize(
    ("role", "list_status", "create_status"),
    [
        (Role.ADMIN, 200, 201),
        (Role.LEAD, 200, 403),
        (Role.TESTER, 403, 403),
        (Role.DEVELOPER, 403, 403),
        (Role.CLIENT_VIEWER, 403, 403),
    ],
)
def test_user_endpoints_enforce_roles(
    client: TestClient, make_user, login, role: Role, list_status: int, create_status: int
) -> None:
    login(make_user(role))
    assert client.get("/api/users").status_code == list_status
    r = client.post(
        "/api/users", json={"email": "new@example.test", "role": "Tester", "name": "New"}
    )
    assert r.status_code == create_status


def test_admin_creates_and_updates_user(client: TestClient, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    r = client.post(
        "/api/users",
        json={"email": "New@Example.test", "role": "Tester", "password": "long-enough-password"},
    )
    assert r.status_code == 201
    created = r.json()
    assert created["email"] == "new@example.test" and created["has_password"]

    dup = client.post("/api/users", json={"email": "new@example.test", "role": "Tester"})
    assert dup.status_code == 409

    r = client.patch(f"/api/users/{created['id']}", json={"role": "Lead"})
    assert r.json()["role"] == "Lead"


def test_role_change_revokes_target_sessions(make_user, login, client: TestClient) -> None:
    from app.main import create_app
    from tests.conftest import PASSWORD

    tester = make_user(Role.TESTER)
    tc = TestClient(create_app())
    tc.headers["X-RiftScope-CSRF"] = "1"
    tc.post("/api/auth/login", json={"email": tester.email, "password": PASSWORD})

    login(make_user(Role.ADMIN))
    client.patch(f"/api/users/{tester.id}", json={"role": "Developer"})
    assert tc.get("/api/auth/me").status_code == 401


def test_admin_cannot_demote_or_disable_self(client: TestClient, make_user, login) -> None:
    admin = make_user(Role.ADMIN)
    login(admin)
    assert client.patch(f"/api/users/{admin.id}", json={"role": "Tester"}).status_code == 409
    assert client.patch(f"/api/users/{admin.id}", json={"is_active": False}).status_code == 409


def test_last_admin_is_protected(client: TestClient, make_user, login) -> None:
    a1 = make_user(Role.ADMIN, email="a1@example.test")
    a2 = make_user(Role.ADMIN, email="a2@example.test")
    login(a1)
    assert client.patch(f"/api/users/{a2.id}", json={"is_active": False}).status_code == 200
    # a1 is now the only active admin; nobody may remove them.
    assert client.patch(f"/api/users/{a1.id}", json={"role": "Lead"}).status_code == 409


def test_admin_deletes_a_user_with_no_history(client: TestClient, make_user, login) -> None:
    admin = make_user(Role.ADMIN)
    login(admin)
    created = client.post(
        "/api/users", json={"email": "invited@example.test", "role": "Tester"}
    ).json()
    assert client.delete(f"/api/users/{created['id']}").status_code == 204
    emails = [u["email"] for u in client.get("/api/users").json()]
    assert "invited@example.test" not in emails
    # The deletion is on the record.
    items = client.get("/api/audit", params={"action": "user.delete"}).json()["items"]
    assert any(e["entity_id"] == created["id"] for e in items)
    # The email is free again.
    again = client.post("/api/users", json={"email": "invited@example.test", "role": "Tester"})
    assert again.status_code == 201


def test_user_with_history_cannot_be_deleted(
    client: TestClient, make_user, make_project, login
) -> None:
    lead = make_user(Role.LEAD)
    make_project()  # created by the first user: the lead
    admin = make_user(Role.ADMIN)
    login(admin)
    r = client.delete(f"/api/users/{lead.id}")
    assert r.status_code == 409
    assert "Disable it instead" in r.json()["detail"]
    assert any(u["id"] == str(lead.id) for u in client.get("/api/users").json())


def test_signing_in_alone_does_not_block_deletion(client: TestClient, make_user, login) -> None:
    # The audit log names its actors by email and has no key to users, so
    # sign-ins stay readable after the account is gone.
    admin = make_user(Role.ADMIN)
    tester = make_user(Role.TESTER)
    login(tester)
    login(admin)
    tester_id, tester_email = tester.id, tester.email
    assert client.delete(f"/api/users/{tester_id}").status_code == 204
    logins = client.get("/api/audit", params={"action": "auth.login"}).json()["items"]
    # The entry names the account by id and a pseudonym of its address, not
    # by the address: with the account gone, the log does not say whose it was.
    theirs = [e for e in logins if e["actor_id"] == str(tester_id)]
    assert theirs and all(e["actor_email"] == "" for e in theirs)
    assert all(e["actor_pseudonym"] == audit.pseudonym(tester_email) for e in theirs)


def test_delete_user_guards(client: TestClient, make_user, login) -> None:
    admin = make_user(Role.ADMIN)
    tester = make_user(Role.TESTER)
    login(tester)
    assert client.delete(f"/api/users/{admin.id}").status_code == 403
    login(admin)
    assert client.delete(f"/api/users/{admin.id}").status_code == 409
    assert client.delete("/api/users/00000000-0000-0000-0000-000000000000").status_code == 404
