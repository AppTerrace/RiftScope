import io

from app.enums import ProjectStatus
from app.rbac import Role


def _pdf():
    return ("roe.pdf", io.BytesIO(b"%PDF-1.4 signed RoE"), "application/pdf")


def test_lead_creates_project(client, make_user, login, org) -> None:
    login(make_user(Role.LEAD))
    # A window that has not opened yet, whatever day the suite runs on.
    from datetime import UTC, datetime, timedelta

    now = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    end = (datetime.now(UTC) + timedelta(days=30)).isoformat()
    r = client.post(
        "/api/projects",
        json={
            "organization_id": str(org.id),
            "name": "Pentest",
            "criticality": "high",
            "window_start": now,
            "window_end": end,
        },
    )
    assert r.status_code == 201
    body = r.json()
    assert body["status"] == "draft" and body["organization_name"] == "Acme Corp"
    assert body["window_open"] is False


def test_window_must_end_after_start(client, make_user, login, org) -> None:
    login(make_user(Role.LEAD))
    r = client.post(
        "/api/projects",
        json={
            "organization_id": str(org.id),
            "name": "X",
            "window_start": "2026-11-30T00:00:00Z",
            "window_end": "2026-11-01T00:00:00Z",
        },
    )
    assert r.status_code == 400


def test_activation_requires_roe_and_signer(client, make_user, login, make_project) -> None:
    eng = make_project(status=ProjectStatus.DRAFT)
    login(make_user(Role.LEAD))
    # No RoE yet.
    assert client.post(f"/api/projects/{eng.id}/activate").status_code == 409
    # Upload RoE.
    r = client.put(f"/api/projects/{eng.id}/roe", files={"file": _pdf()})
    assert r.status_code == 200 and r.json()["sha256"]
    # Still missing signer/date.
    assert client.post(f"/api/projects/{eng.id}/activate").status_code == 409
    client.patch(
        f"/api/projects/{eng.id}",
        json={"roe_signed_by": "Jane Client", "roe_signed_on": "2026-10-20"},
    )
    r = client.post(f"/api/projects/{eng.id}/activate")
    assert r.status_code == 200 and r.json()["status"] == "active"


def test_tester_cannot_create_project(client, make_user, login, org) -> None:
    login(make_user(Role.TESTER))
    r = client.post(
        "/api/projects",
        json={
            "organization_id": str(org.id),
            "name": "X",
            "window_start": "2026-11-01T00:00:00Z",
            "window_end": "2026-11-02T00:00:00Z",
        },
    )
    assert r.status_code == 403


def test_closed_project_is_immutable(client, make_user, login, make_project) -> None:
    eng = make_project(status=ProjectStatus.ACTIVE)
    login(make_user(Role.LEAD))
    assert client.post(f"/api/projects/{eng.id}/close").json()["status"] == "closed"
    assert client.patch(f"/api/projects/{eng.id}", json={"name": "New"}).status_code == 409


def test_document_download_round_trips(client, make_user, login, make_project) -> None:
    eng = make_project(status=ProjectStatus.DRAFT)
    login(make_user(Role.LEAD))
    doc = client.put(f"/api/projects/{eng.id}/roe", files={"file": _pdf()}).json()
    r = client.get(f"/api/documents/{doc['id']}")
    assert r.status_code == 200 and r.content == b"%PDF-1.4 signed RoE"
    assert r.headers["content-type"].startswith("application/pdf")


def test_client_viewer_scoped_to_their_org(client, make_user, login, make_project, db) -> None:
    from app.models import Organization

    eng = make_project(status=ProjectStatus.ACTIVE)  # Acme
    other = Organization(name="Other Inc", notes="")
    db.add(other)
    db.commit()
    viewer = make_user(Role.CLIENT_VIEWER, email="v@client.test", organization_id=other.id)
    login(viewer)
    assert client.get("/api/projects").json() == []
    assert client.get(f"/api/projects/{eng.id}").status_code == 404


def test_rejects_unsupported_upload_type(client, make_user, login, make_project) -> None:
    eng = make_project(status=ProjectStatus.DRAFT)
    login(make_user(Role.LEAD))
    bad = ("roe.exe", io.BytesIO(b"MZ"), "application/octet-stream")
    assert client.put(f"/api/projects/{eng.id}/roe", files={"file": bad}).status_code == 415
