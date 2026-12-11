import io

import pytest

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


def test_a_project_keeps_the_time_zone_its_window_was_agreed_in(
    client, make_user, login, org
) -> None:
    """The window is two instants; the zone only says which clock they are read on."""
    login(make_user(Role.LEAD))
    made = client.post(
        "/api/projects",
        json={
            "organization_id": str(org.id),
            "name": "Jakarta window",
            # 09:00 and 17:00 in Jakarta (UTC+7), sent as instants.
            "window_start": "2027-03-01T02:00:00Z",
            "window_end": "2027-03-01T10:00:00Z",
            "timezone": "Asia/Jakarta",
        },
    )
    assert made.status_code == 201, made.text
    body = made.json()
    assert body["timezone"] == "Asia/Jakarta"
    assert body["window_start"].startswith("2027-03-01T02:00:00")

    changed = client.patch(f"/api/projects/{body['id']}", json={"timezone": "Asia/Makassar"})
    assert changed.status_code == 200, changed.text
    assert changed.json()["timezone"] == "Asia/Makassar"
    # A change of zone moves neither moment: only how they are shown.
    assert changed.json()["window_start"] == body["window_start"]
    assert changed.json()["window_end"] == body["window_end"]


def test_a_project_made_without_a_time_zone_has_utc(client, make_user, login, org) -> None:
    login(make_user(Role.LEAD))
    made = client.post(
        "/api/projects",
        json={
            "organization_id": str(org.id),
            "name": "No zone",
            "window_start": "2027-03-01T02:00:00Z",
            "window_end": "2027-03-01T10:00:00Z",
        },
    )
    assert made.status_code == 201, made.text
    assert made.json()["timezone"] == "UTC"


@pytest.mark.parametrize("zone", ["Mars/Olympus", "", "../../etc/passwd", "x" * 80])
def test_a_time_zone_the_server_does_not_know_is_refused(
    client, make_user, login, org, make_project, zone
) -> None:
    login(make_user(Role.LEAD))
    made = client.post(
        "/api/projects",
        json={
            "organization_id": str(org.id),
            "name": "Bad zone",
            "window_start": "2027-03-01T02:00:00Z",
            "window_end": "2027-03-01T10:00:00Z",
            "timezone": zone,
        },
    )
    assert made.status_code == 422, made.text
    project = make_project()
    changed = client.patch(f"/api/projects/{project.id}", json={"timezone": zone})
    assert changed.status_code == 422, changed.text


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


def test_a_window_outside_the_calendar_is_refused(client, make_user, login, make_project, org):
    """A timestamp at the edge of the calendar with an offset has no UTC form.
    Stored, it made the project unreadable — and with it the whole list."""
    login(make_user(Role.LEAD))
    eng = make_project()
    for field, value in (
        ("window_end", "9999-12-31T23:59:59-01:00"),
        ("window_start", "0001-01-01T00:00:00+14:00"),
        ("window_end", "2999-01-01T00:00:00Z"),
        ("window_start", "1970-01-01T00:00:00Z"),
    ):
        r = client.patch(f"/api/projects/{eng.id}", json={field: value})
        assert r.status_code == 422, (field, value, r.text)
    r = client.post(
        "/api/projects",
        json={
            "organization_id": str(org.id),
            "name": "Forever",
            "window_start": "2026-01-01T00:00:00Z",
            "window_end": "9999-12-31T23:59:59-01:00",
        },
    )
    assert r.status_code == 422, r.text
    assert client.get("/api/projects").status_code == 200
    # A window given with an offset is kept as the same instant, in UTC.
    r = client.patch(f"/api/projects/{eng.id}", json={"window_end": "2030-06-01T07:00:00+07:00"})
    assert r.status_code == 200, r.text
    assert r.json()["window_end"] in ("2030-06-01T00:00:00Z", "2030-06-01T00:00:00+00:00")


def test_replacing_the_roe_withdraws_the_destructive_grant(
    client, make_user, login, make_project, db
) -> None:
    """The grant was given against the document on file; another document has
    not been read for it."""
    login(make_user(Role.LEAD))
    eng = make_project(with_roe=True)
    assert client.post(f"/api/projects/{eng.id}/destructive-authorization").status_code == 200
    old = eng.roe_document_id
    r = client.put(f"/api/projects/{eng.id}/roe", files={"file": _pdf()})
    assert r.status_code == 200, r.text
    after = client.get(f"/api/projects/{eng.id}").json()
    assert after["allow_destructive"] is False and after["destructive_authorized_by"] is None
    from app.models import AuditLog

    entry = db.query(AuditLog).filter(AuditLog.action == "project.roe_upload").one()
    assert entry.details["replaces"] == str(old)
    assert entry.details["destructive_authorization"] == "revoked"


def test_the_document_of_an_active_project_changes_by_amendment_only(
    client, make_user, login, make_project
) -> None:
    """An active project's document is the one its authorization record was
    made with (tests/test_authorization.py has the amendment)."""
    login(make_user(Role.LEAD))
    eng = make_project(status=ProjectStatus.ACTIVE)
    r = client.put(f"/api/projects/{eng.id}/roe", files={"file": _pdf()})
    assert r.status_code == 409 and "amendment" in r.json()["detail"]
    assert client.get(f"/api/projects/{eng.id}").json()["roe_document"]["id"] == str(
        eng.roe_document_id
    )


def test_an_active_project_keeps_the_record_of_who_signed(
    client, make_user, login, make_project
) -> None:
    login(make_user(Role.LEAD))
    eng = make_project(status=ProjectStatus.ACTIVE)
    for body in (
        {"roe_signed_by": ""},
        {"roe_signed_by": "   "},
        {"roe_signed_on": None},
        # Who signed is part of the authorization record: a correction is an
        # amendment, with the document that says so.
        {"roe_signed_by": "J. Client, CISO"},
    ):
        r = client.patch(f"/api/projects/{eng.id}", json=body)
        assert r.status_code == 409 and "amendment" in r.json()["detail"], body
    # Saying again what it says is no change.
    same = client.patch(f"/api/projects/{eng.id}", json={"roe_signed_by": eng.roe_signed_by})
    assert same.status_code == 200


# ── Deleting a project ───────────────────────────────────────────────────────


def test_admin_deletes_a_project_with_everything_under_it(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    from app.ai.types import AgentKind
    from app.models import (
        AiProposal,
        AuditLog,
        Document,
        Finding,
        Project,
        Report,
        Scan,
        ScanRequest,
        Target,
        TrackerConnection,
        VerificationAttempt,
    )
    from tests.test_reports import _gen, _ready_scannable_target, _scan

    admin = make_user(Role.ADMIN)
    target = _ready_scannable_target(db, make_project, vuln_server)
    project_id, target_id = target.project_id, target.id
    roe_id = db.get(Project, project_id).roe_document_id
    other = make_project(status=ProjectStatus.ACTIVE)
    login(admin)
    _scan(client, target_id)
    assert _gen(client, project_id, "technical", "sarif").status_code == 201
    # A second target with an ownership letter under review: a document of its own.
    second = Target(
        project_id=project_id,
        type="web_app",
        label="Second",
        base_url="https://second.example.test",
        hostname="second.example.test",
        verification_token="y",
        created_by=admin.id,
    )
    db.add(second)
    db.add(TrackerConnection(project_id=project_id, provider="github", created_by=admin.id))
    db.add(
        AiProposal(
            agent=AgentKind.REPORTER,
            subject_type="project",
            subject_id=project_id,
            project_id=project_id,
            created_by=admin.id,
        )
    )
    db.commit()
    second_id = second.id
    r = client.put(f"/api/targets/{second_id}/verify/letter", files={"file": _pdf()})
    assert r.status_code == 200, r.text
    db.expire_all()
    letter_id = db.get(Target, second_id).letter_document_id
    findings = db.query(Finding).filter(Finding.project_id == project_id).count()
    assert findings > 0 and letter_id is not None

    r = client.delete(f"/api/projects/{project_id}")
    assert r.status_code == 204, r.text
    assert client.get(f"/api/projects/{project_id}").status_code == 404
    assert client.get(f"/api/targets/{target_id}").status_code == 404
    db.expire_all()
    for model in (Target, Scan, Finding, Report, AiProposal, TrackerConnection):
        assert db.query(model).filter(model.project_id == project_id).count() == 0, model
    gone = [target_id, second_id]
    assert (
        db.query(VerificationAttempt).filter(VerificationAttempt.target_id.in_(gone)).count() == 0
    )
    assert db.query(ScanRequest).count() == 0  # the scan's request log went with it
    # The ownership letter goes. The Rules of Engagement stay, with the
    # authorization record they were recorded in (tests/test_authorization.py).
    assert db.get(Document, letter_id) is None and db.get(Document, roe_id) is not None
    # Another project is untouched.
    db.refresh(other)
    assert other.roe_document_id is not None and db.get(Document, other.roe_document_id)

    # The audit trail outlives the project: its history stays, and the deletion
    # says what went with it.
    entry = db.query(AuditLog).filter(AuditLog.action == "project.delete").one()
    assert entry.project_id == project_id and entry.actor_id == admin.id
    assert entry.details["name"] == "Q4 External Assessment"
    assert entry.details["removed"] == {
        "targets": 2,
        "scans": 1,
        "findings": findings,
        "reports": 1,
        "specs": 0,
        "apk_analyses": 0,
        "schedules": 0,
        "ai_proposals": 1,
        "documents": 1,
    }
    assert entry.details["kept"]["documents"] == 1
    assert entry.details["kept"]["authorization_versions"] >= 1
    earlier = db.query(AuditLog).filter(
        AuditLog.project_id == project_id, AuditLog.action != "project.delete"
    )
    assert earlier.count() > 0
    assert client.get("/api/audit/verify").json()["ok"] is True


def test_a_draft_or_closed_project_can_be_deleted(client, make_user, login, make_project) -> None:
    login(make_user(Role.ADMIN))
    for status in (ProjectStatus.DRAFT, ProjectStatus.CLOSED):
        project = make_project(status=status, with_roe=status == ProjectStatus.CLOSED)
        assert client.delete(f"/api/projects/{project.id}").status_code == 204
        assert client.get(f"/api/projects/{project.id}").status_code == 404
    assert client.delete(f"/api/projects/{project.id}").status_code == 404


@pytest.mark.parametrize("role", [Role.LEAD, Role.TESTER, Role.DEVELOPER, Role.CLIENT_VIEWER])
def test_only_an_admin_can_delete_a_project(client, make_user, login, make_project, role) -> None:
    project = make_project()
    login(make_user(role))
    r = client.delete(f"/api/projects/{project.id}")
    assert r.status_code == 403
    assert "projects:delete" in r.json()["detail"]


def test_an_api_token_cannot_delete_a_project(client, make_user, login, make_project) -> None:
    from fastapi.testclient import TestClient

    from app.main import create_app

    project = make_project()
    login(make_user(Role.ADMIN))
    token = client.post("/api/tokens", json={"name": "ci"}).json()["token"]
    pipeline = TestClient(create_app())
    pipeline.headers["Authorization"] = f"Bearer {token}"
    r = pipeline.delete(f"/api/projects/{project.id}")
    assert r.status_code == 403
    assert "signed-in person" in r.json()["detail"]
    assert client.get(f"/api/projects/{project.id}").status_code == 200


def test_deletion_waits_for_scans_and_app_analyses_under_way(
    client, make_user, login, make_target, db
) -> None:
    from app.enums import ScanStatus
    from app.models import ApkAnalysis, Scan

    target = make_target(ready=True)
    project_id = target.project_id
    admin = make_user(Role.ADMIN)
    login(admin)
    plan = client.post(f"/api/targets/{target.id}/scans", json={}).json()
    scan = db.get(Scan, plan["id"])

    for status in (ScanStatus.APPROVED, ScanStatus.QUEUED, ScanStatus.RUNNING):
        scan.status = status
        db.commit()
        r = client.delete(f"/api/projects/{project_id}")
        assert r.status_code == 409 and "scan is running or queued" in r.json()["detail"]
    scan.status = ScanStatus.CANCELLED
    analysis = ApkAnalysis(
        project_id=project_id,
        target_id=target.id,
        filename="app.apk",
        sha256="0" * 64,
        package="com.example.app",
        uploaded_by=admin.id,
        job_status="running",
    )
    db.add(analysis)
    db.commit()
    r = client.delete(f"/api/projects/{project_id}")
    assert r.status_code == 409 and "app analysis" in r.json()["detail"]
    assert client.get(f"/api/projects/{project_id}").status_code == 200

    analysis.job_status = "done"
    db.commit()
    assert client.delete(f"/api/projects/{project_id}").status_code == 204
