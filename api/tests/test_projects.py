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


def test_project_has_a_description_and_a_person_in_charge(client, make_user, login, org) -> None:
    login(make_user(Role.LEAD))
    r = client.post(
        "/api/projects",
        json={
            "organization_id": str(org.id),
            "name": "Pentest",
            "description": "External web and API assessment",
            "pic": "Jane Client, IT Security",
            "window_start": "2026-11-01T00:00:00Z",
            "window_end": "2026-11-30T00:00:00Z",
        },
    )
    assert r.status_code == 201
    body = r.json()
    assert body["description"] == "External web and API assessment"
    assert body["pic"] == "Jane Client, IT Security"
    listed = next(p for p in client.get("/api/projects").json() if p["id"] == body["id"])
    assert listed["pic"] == "Jane Client, IT Security"

    # Whoever is in charge can change while the project is open.
    r = client.patch(f"/api/projects/{body['id']}", json={"pic": "John Lead"})
    assert r.status_code == 200 and r.json()["pic"] == "John Lead"


def test_person_in_charge_is_optional_and_bounded(client, make_user, login, org) -> None:
    login(make_user(Role.LEAD))
    project = {
        "organization_id": str(org.id),
        "name": "X",
        "window_start": "2026-11-01T00:00:00Z",
        "window_end": "2026-11-30T00:00:00Z",
    }
    r = client.post("/api/projects", json=project)
    assert r.status_code == 201 and r.json()["pic"] == ""
    assert client.post("/api/projects", json={**project, "pic": "x" * 201}).status_code == 422
    # Leaving it out keeps it; an explicit null is a client error, as for the other fields.
    assert client.patch(f"/api/projects/{r.json()['id']}", json={"pic": None}).status_code == 422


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


# ── Malformed bodies are a 422, not a 500 ────────────────────────────────────


def test_patch_rejects_explicit_null_for_required_fields(
    client, make_user, login, make_project
) -> None:
    """An explicit null used to be written to a NOT NULL column (or compared
    with a datetime) and answer HTTP 500."""
    eng = make_project(status=ProjectStatus.DRAFT)
    login(make_user(Role.LEAD))
    before = client.get(f"/api/projects/{eng.id}").json()
    for field in (
        "name",
        "description",
        "criticality",
        "window_start",
        "window_end",
        "roe_signed_by",
        "allow_private_ips",
        "allow_metadata_ip",
    ):
        r = client.patch(f"/api/projects/{eng.id}", json={field: None})
        assert r.status_code == 422, f"{field}: {r.status_code} {r.text}"
        assert field in r.json()["detail"][0]["msg"]
    assert client.get(f"/api/projects/{eng.id}").json() == before


def test_patch_null_clears_the_one_nullable_field(client, make_user, login, make_project) -> None:
    eng = make_project(status=ProjectStatus.DRAFT, with_roe=True)
    login(make_user(Role.LEAD))
    assert client.get(f"/api/projects/{eng.id}").json()["roe_signed_on"] is not None
    r = client.patch(f"/api/projects/{eng.id}", json={"roe_signed_on": None, "name": "Renamed"})
    assert r.status_code == 200
    assert r.json()["roe_signed_on"] is None and r.json()["name"] == "Renamed"
    # Leaving fields out still means "keep".
    r = client.patch(f"/api/projects/{eng.id}", json={})
    assert r.status_code == 200 and r.json()["name"] == "Renamed"


def test_naive_datetimes_are_rejected(client, make_user, login, make_project, org) -> None:
    """A timestamp with no UTC offset cannot be compared with the stored window
    (TypeError, HTTP 500) and would be a guess at the client's time zone."""
    login(make_user(Role.LEAD))
    body = {
        "organization_id": str(org.id),
        "name": "Pentest",
        "window_start": "2030-01-01T00:00:00",
        "window_end": "2030-02-01T00:00:00Z",
    }
    assert client.post("/api/projects", json=body).status_code == 422
    body["window_start"], body["window_end"] = "2030-01-01T00:00:00Z", "2030-02-01T00:00:00"
    assert client.post("/api/projects", json=body).status_code == 422
    body["window_end"] = "2030-02-01T00:00:00+07:00"
    assert client.post("/api/projects", json=body).status_code == 201

    eng = make_project(status=ProjectStatus.DRAFT)
    for field in ("window_start", "window_end"):
        r = client.patch(f"/api/projects/{eng.id}", json={field: "2030-01-01T00:00:00"})
        assert r.status_code == 422, r.text
    r = client.patch(f"/api/projects/{eng.id}", json={"window_end": "2031-01-01T00:00:00+00:00"})
    assert r.status_code == 200
