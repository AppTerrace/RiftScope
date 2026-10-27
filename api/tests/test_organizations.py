from app.rbac import Role


def test_admin_creates_and_lists_orgs(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    r = client.post("/api/organizations", json={"name": "Globex", "notes": "Prospect"})
    assert r.status_code == 201 and r.json()["name"] == "Globex"
    assert any(o["name"] == "Globex" for o in client.get("/api/organizations").json())


def test_duplicate_org_name_conflicts(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    client.post("/api/organizations", json={"name": "Globex"})
    assert client.post("/api/organizations", json={"name": "Globex"}).status_code == 409


def test_tester_cannot_manage_orgs(client, make_user, login) -> None:
    login(make_user(Role.TESTER))
    assert client.post("/api/organizations", json={"name": "X"}).status_code == 403


def test_lead_can_read_orgs_but_not_create(client, make_user, login, org) -> None:
    login(make_user(Role.LEAD))
    assert client.get("/api/organizations").status_code == 200
    assert client.post("/api/organizations", json={"name": "X"}).status_code == 403


def test_client_viewer_sees_only_their_org(client, make_user, login, db, org) -> None:
    from app.models import Organization

    other = Organization(name="Other Inc", notes="")
    db.add(other)
    db.commit()
    viewer = make_user(Role.CLIENT_VIEWER, email="v@client.test", organization_id=org.id)
    login(viewer)
    names = [o["name"] for o in client.get("/api/organizations").json()]
    assert names == ["Acme Corp"]
