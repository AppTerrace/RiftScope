"""Who may see and do what: tenant isolation for client viewers, document
scoping, the staff roster, licence status, report generation, the audit trail
of account changes, and the address the audit log records."""

import io
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from app.enums import Confidence, ProjectStatus, ScanEngine, Severity
from app.main import create_app
from app.models import AuditLog, Document, Finding, Organization, Project, Target, User
from app.rbac import ROLE_PERMISSIONS, Permission, Role
from tests.conftest import PASSWORD

NEW_PASSWORD = "a-brand-new-password-1"


def _client_for(user: User) -> TestClient:
    """A separate browser session for ``user``."""
    c = TestClient(create_app())
    c.headers["X-RiftScope-CSRF"] = "1"
    r = c.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return c


def _other_org(db, name: str = "Other Inc") -> Organization:
    o = Organization(name=name, notes="Renewal due in March; contact is the CISO")
    db.add(o)
    db.commit()
    return o


def _project_in(db, organization: Organization, creator: User, *, roe: bool = True) -> Project:
    now = datetime.now(UTC)
    eng = Project(
        organization_id=organization.id,
        name=f"{organization.name} assessment",
        window_start=now - timedelta(hours=1),
        window_end=now + timedelta(days=7),
        created_by=creator.id,
        status=ProjectStatus.ACTIVE,
    )
    if roe:
        doc = Document(
            kind="roe",
            filename="roe.pdf",
            content_type="application/pdf",
            size=3,
            sha256="y" * 64,
            data=b"roe",
            uploaded_by=creator.id,
        )
        db.add(doc)
        db.flush()
        eng.roe_document_id = doc.id
        eng.roe_signed_by = "Someone"
        eng.roe_signed_on = now.date()
    db.add(eng)
    db.commit()
    return eng


def _finding(db, target: Target) -> Finding:
    f = Finding(
        project_id=target.project_id,
        target_id=target.id,
        fingerprint="fp-" + uuid.uuid4().hex[:10],
        title="SQL injection in the login form",
        description="User input reaches the SQL query.",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        engine=ScanEngine.BASELINE,
        cwe="CWE-89",
        owasp_category="A03:2021",
        endpoint="/login",
        param="username",
        evidence="",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cvss_score=8.1,
        test_class="input_reflection",
    )
    db.add(f)
    db.commit()
    return f


def _audit(db, action: str) -> list[AuditLog]:
    db.expire_all()
    return list(db.query(AuditLog).filter(AuditLog.action == action).order_by(AuditLog.id))


# ── Tenant isolation ─────────────────────────────────────────────────────────


def test_unpinned_client_viewer_sees_nothing(
    client, make_user, login, make_target, db, org
) -> None:
    """Fail closed: a client viewer nobody assigned to an organization used to
    see every client's projects, findings, reports and documents."""
    target = make_target(ready=True)
    finding = _finding(db, target)
    project = db.get(Project, target.project_id)
    login(make_user(Role.CLIENT_VIEWER, email="unpinned@client.test"))

    assert client.get("/api/projects").json() == []
    assert client.get(f"/api/projects/{project.id}").status_code == 404
    assert client.get("/api/findings").json() == []
    assert client.get(f"/api/findings/{finding.id}").status_code == 404
    assert client.get(f"/api/projects/{project.id}/findings").status_code == 404
    assert client.get(f"/api/projects/{project.id}/reports").status_code == 404
    assert client.get(f"/api/documents/{project.roe_document_id}").status_code == 404
    assert client.get("/api/organizations").json() == []


def test_pinned_client_viewer_sees_only_their_organization(
    client, make_user, login, make_target, db, org
) -> None:
    mine = make_target(ready=True)
    my_finding = _finding(db, mine)
    creator = db.query(User).filter(User.email == "creator@example.test").one()
    other_project = _project_in(db, _other_org(db), creator)
    login(make_user(Role.CLIENT_VIEWER, email="v@client.test", organization_id=org.id))

    assert [p["id"] for p in client.get("/api/projects").json()] == [str(mine.project_id)]
    assert [f["id"] for f in client.get("/api/findings").json()] == [str(my_finding.id)]
    assert client.get(f"/api/projects/{other_project.id}").status_code == 404
    assert client.get(f"/api/projects/{other_project.id}/reports").status_code == 404


def test_staff_without_an_organization_still_see_everything(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    creator = db.query(User).filter(User.email == "creator@example.test").one()
    other_project = _project_in(db, _other_org(db), creator)
    login(make_user(Role.DEVELOPER))
    ids = {p["id"] for p in client.get("/api/projects").json()}
    assert ids == {str(target.project_id), str(other_project.id)}


# ── Assigning the organization through the API ───────────────────────────────


def test_client_viewer_must_be_created_with_an_organization(client, make_user, login, org) -> None:
    login(make_user(Role.ADMIN))
    base = {"email": "viewer@client.test", "role": "ClientViewer"}

    r = client.post("/api/users", json=base)
    assert r.status_code == 422 and "organization" in r.json()["detail"]

    r = client.post("/api/users", json={**base, "organization_id": str(uuid.uuid4())})
    assert r.status_code == 404

    r = client.post("/api/users", json={**base, "organization_id": str(org.id)})
    assert r.status_code == 201, r.text
    assert r.json()["organization_id"] == str(org.id)
    assert r.json()["organization_name"] == "Acme Corp"

    listed = {u["email"]: u for u in client.get("/api/users").json()}
    assert listed["viewer@client.test"]["organization_name"] == "Acme Corp"
    assert listed["admin@example.test"]["organization_id"] is None


def test_staff_roles_are_not_pinned(client, make_user, login, org) -> None:
    login(make_user(Role.ADMIN))
    r = client.post(
        "/api/users",
        json={"email": "t@example.test", "role": "Tester", "organization_id": str(org.id)},
    )
    assert r.status_code == 422


def test_created_viewer_is_scoped_end_to_end(
    client, make_user, login, make_target, db, org
) -> None:
    """The gap the review found: a viewer made through the API was never pinned."""
    make_target(ready=True)  # Acme
    creator = db.query(User).filter(User.email == "creator@example.test").one()
    other = _other_org(db)
    other_project = _project_in(db, other, creator)
    login(make_user(Role.ADMIN))
    r = client.post(
        "/api/users",
        json={
            "email": "viewer@other.test",
            "role": "ClientViewer",
            "password": PASSWORD,
            "organization_id": str(other.id),
        },
    )
    assert r.status_code == 201

    viewer = db.query(User).filter(User.email == "viewer@other.test").one()
    vc = _client_for(viewer)
    # The password was typed by the administrator: the viewer chooses their own first.
    assert vc.get("/api/projects").status_code == 403
    r = vc.post(
        "/api/auth/password",
        json={"current_password": PASSWORD, "new_password": "the-viewers-own-password-1"},
    )
    assert r.status_code == 204, r.text
    assert [p["id"] for p in vc.get("/api/projects").json()] == [str(other_project.id)]
    assert vc.get("/api/auth/me").json()["organization_name"] == "Other Inc"


def test_role_change_to_client_viewer_needs_an_organization(client, make_user, login, org) -> None:
    dev = make_user(Role.DEVELOPER)
    login(make_user(Role.ADMIN))

    r = client.patch(f"/api/users/{dev.id}", json={"role": "ClientViewer"})
    assert r.status_code == 422
    r = client.patch(
        f"/api/users/{dev.id}", json={"role": "ClientViewer", "organization_id": str(org.id)}
    )
    assert r.status_code == 200 and r.json()["organization_id"] == str(org.id)

    # A viewer cannot be left with no organization…
    assert client.patch(f"/api/users/{dev.id}", json={"organization_id": None}).status_code == 422
    # …a developer keeps the pin (one who works for that client)…
    r = client.patch(f"/api/users/{dev.id}", json={"role": "Developer"})
    assert r.status_code == 200 and r.json()["organization_id"] == str(org.id)
    # …and may be unpinned, to see every organization.
    r = client.patch(f"/api/users/{dev.id}", json={"organization_id": None})
    assert r.status_code == 200 and r.json()["organization_id"] is None
    # Admins, leads and testers work for every client and are never pinned.
    r = client.patch(
        f"/api/users/{dev.id}", json={"role": "Tester", "organization_id": str(org.id)}
    )
    assert r.status_code == 422
    r = client.patch(f"/api/users/{dev.id}", json={"organization_id": str(org.id)})
    assert r.status_code == 200 and r.json()["organization_id"] == str(org.id)
    r = client.patch(f"/api/users/{dev.id}", json={"role": "Tester"})
    assert r.status_code == 200 and r.json()["organization_id"] is None


def test_moving_a_viewer_to_another_organization_ends_their_sessions(
    client, make_user, login, db, org
) -> None:
    other = _other_org(db)
    viewer = make_user(Role.CLIENT_VIEWER, email="v@client.test", organization_id=org.id)
    vc = _client_for(viewer)
    assert vc.get("/api/auth/me").status_code == 200

    login(make_user(Role.ADMIN))
    r = client.patch(f"/api/users/{viewer.id}", json={"organization_id": str(other.id)})
    assert r.status_code == 200 and r.json()["organization_name"] == "Other Inc"
    assert vc.get("/api/auth/me").status_code == 401

    # Renaming changes nothing they can see, so it does not sign them out.
    vc = _client_for(viewer)
    assert client.patch(f"/api/users/{viewer.id}", json={"name": "Vee"}).status_code == 200
    assert vc.get("/api/auth/me").status_code == 200


def test_legacy_unpinned_viewer_can_still_be_disabled_or_pinned(
    client, make_user, login, org
) -> None:
    legacy = make_user(Role.CLIENT_VIEWER, email="legacy@client.test")  # no organization
    login(make_user(Role.ADMIN))
    assert client.patch(f"/api/users/{legacy.id}", json={"is_active": False}).status_code == 200
    r = client.patch(f"/api/users/{legacy.id}", json={"organization_id": str(org.id)})
    assert r.status_code == 200 and r.json()["organization_id"] == str(org.id)


# ── Documents ────────────────────────────────────────────────────────────────


def test_documents_are_scoped_to_the_owning_project(
    client, make_user, login, make_target, db, org
) -> None:
    creator = make_user(Role.LEAD, email="creator@example.test")
    acme_target = make_target(ready=True)
    acme_project = db.get(Project, acme_target.project_id)
    letter = Document(
        kind="authorization_letter",
        filename="letter.pdf",
        content_type="application/pdf",
        size=6,
        sha256="z" * 64,
        data=b"letter",
        uploaded_by=creator.id,
    )
    db.add(letter)
    db.flush()
    acme_target.letter_document_id = letter.id
    db.commit()
    other = _other_org(db)
    other_project = _project_in(db, other, creator)

    acme_viewer = make_user(Role.CLIENT_VIEWER, email="a@acme.test", organization_id=org.id)
    other_viewer = make_user(Role.CLIENT_VIEWER, email="o@other.test", organization_id=other.id)

    ac = _client_for(acme_viewer)
    assert ac.get(f"/api/documents/{acme_project.roe_document_id}").content == b"roe"
    assert ac.get(f"/api/documents/{letter.id}").content == b"letter"
    assert ac.get(f"/api/documents/{other_project.roe_document_id}").status_code == 404

    oc = _client_for(other_viewer)
    assert oc.get(f"/api/documents/{acme_project.roe_document_id}").status_code == 404
    assert oc.get(f"/api/documents/{letter.id}").status_code == 404
    assert oc.get(f"/api/documents/{other_project.roe_document_id}").status_code == 200

    # Staff are not pinned and read both; a missing document reads the same as a
    # hidden one.
    login(creator)
    assert client.get(f"/api/documents/{other_project.roe_document_id}").status_code == 200
    assert client.get(f"/api/documents/{uuid.uuid4()}").status_code == 404
    assert oc.get(f"/api/documents/{uuid.uuid4()}").json() == {"detail": "Document not found"}


@pytest.mark.parametrize(
    ("filename", "fallback", "encoded"),
    [
        ("授权书 2026.pdf", "___ 2026.pdf", "%E6%8E%88%E6%9D%83%E4%B9%A6%202026.pdf"),
        ("Разрешение.pdf", "__________.pdf", None),
        ('evil".pdf\r\nX-Injected: 1', "evil_.pdf__X-Injected: 1", None),
        ("plain.pdf", "plain.pdf", "plain.pdf"),
    ],
)
def test_download_survives_any_filename(
    client, make_user, login, make_project, db, filename, fallback, encoded
) -> None:
    """A name outside Latin-1 used to raise while building the header (HTTP 500)."""
    eng = make_project(status=ProjectStatus.DRAFT)
    login(make_user(Role.LEAD))
    upload = (filename, io.BytesIO(b"%PDF-1.4 signed RoE"), "application/pdf")
    doc = client.put(f"/api/projects/{eng.id}/roe", files={"file": upload})
    assert doc.status_code == 200, doc.text
    # The test client escapes quotes and line breaks in a multipart filename; a
    # hand-built request need not, so store the exact name under test.
    db.get(Document, uuid.UUID(doc.json()["id"])).filename = filename
    db.commit()

    r = client.get(f"/api/documents/{doc.json()['id']}")
    assert r.status_code == 200 and r.content == b"%PDF-1.4 signed RoE"
    disposition = r.headers["content-disposition"]
    assert disposition.startswith(f"attachment; filename=\"{fallback}\"; filename*=UTF-8''")
    if encoded:
        assert disposition.endswith(f"filename*=UTF-8''{encoded}")
    assert "x-injected" not in r.headers


# ── Staff roster, organization notes, licence status ─────────────────────────


@pytest.mark.parametrize(
    ("role", "expected"),
    [
        (Role.ADMIN, 200),
        (Role.LEAD, 200),
        (Role.DEVELOPER, 403),  # fixes what is assigned; does not assign
        (Role.TESTER, 200),  # triages, so assigns
        (Role.CLIENT_VIEWER, 403),
    ],
)
def test_assignees_need_the_triage_permission(
    client, make_user, login, org, role, expected
) -> None:
    kw = {"organization_id": org.id} if role == Role.CLIENT_VIEWER else {}
    login(make_user(role, **kw))
    assert client.get("/api/assignees").status_code == expected


def test_assignees_are_active_staff_only(client, make_user, login, org) -> None:
    make_user(Role.TESTER)
    make_user(Role.CLIENT_VIEWER, organization_id=org.id)
    make_user(Role.DEVELOPER, email="gone@example.test", is_active=False)
    login(make_user(Role.LEAD))
    emails = {u["email"] for u in client.get("/api/assignees").json()}
    assert emails == {"tester@example.test", "lead@example.test"}


def test_organization_notes_are_hidden_from_client_viewers(
    client, make_user, login, db, org
) -> None:
    org.notes = "Pays late; escalate to legal"
    db.commit()
    _other_org(db)
    viewer = make_user(Role.CLIENT_VIEWER, email="v@client.test", organization_id=org.id)
    vc = _client_for(viewer)
    seen = [(o["id"], o["name"], o["notes"]) for o in vc.get("/api/organizations").json()]
    assert seen == [(str(org.id), "Acme Corp", "")]

    login(make_user(Role.LEAD))
    notes = {o["name"]: o["notes"] for o in client.get("/api/organizations").json()}
    assert notes["Acme Corp"] == "Pays late; escalate to legal"
    assert notes["Other Inc"]


@pytest.mark.parametrize("role", [Role.LEAD, Role.TESTER, Role.DEVELOPER, Role.CLIENT_VIEWER])
def test_licence_and_bundle_status_are_admin_only(client, make_user, login, org, role) -> None:
    kw = {"organization_id": org.id} if role == Role.CLIENT_VIEWER else {}
    login(make_user(role, **kw))
    assert client.get("/api/system/offline").status_code == 403
    assert client.get("/api/system/bundles").status_code == 403


def test_admin_reads_licence_and_bundle_status(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    assert client.get("/api/system/offline").status_code == 200
    assert client.get("/api/system/bundles").json() == []


# ── Report generation ────────────────────────────────────────────────────────


def test_only_writing_roles_hold_reports_generate() -> None:
    holders = {r for r, p in ROLE_PERMISSIONS.items() if Permission.REPORTS_GENERATE in p}
    assert holders == {Role.ADMIN, Role.LEAD, Role.TESTER}


@pytest.mark.parametrize(
    ("role", "expected"),
    [
        (Role.ADMIN, 201),
        (Role.LEAD, 201),
        (Role.TESTER, 201),
        (Role.DEVELOPER, 403),
        (Role.CLIENT_VIEWER, 403),
    ],
)
def test_generating_a_report_needs_reports_generate(
    client, make_user, login, make_project, org, role, expected
) -> None:
    eng = make_project(status=ProjectStatus.ACTIVE)
    kw = {"organization_id": org.id} if role == Role.CLIENT_VIEWER else {}
    login(make_user(role, **kw))
    r = client.post(
        f"/api/projects/{eng.id}/reports",
        json={"kind": "executive", "format": "json", "lang": "en"},
    )
    assert r.status_code == expected, r.text
    # Reading stays open to every role that could read reports before.
    assert client.get(f"/api/projects/{eng.id}/reports").status_code == 200


# ── Audit trail of account changes ───────────────────────────────────────────


def test_user_lifecycle_is_audited_without_secrets(client, make_user, login, db, org) -> None:
    admin = make_user(Role.ADMIN)
    login(admin)
    created = client.post(
        "/api/users",
        json={"email": "new@example.test", "role": "Tester", "password": NEW_PASSWORD},
    ).json()
    uid = created["id"]
    client.patch(f"/api/users/{uid}", json={"role": "ClientViewer", "organization_id": str(org.id)})
    client.patch(f"/api/users/{uid}", json={"is_active": False})
    client.patch(f"/api/users/{uid}", json={"is_active": True})
    client.patch(f"/api/users/{uid}", json={"name": "No audit-worthy change"})

    (create,) = _audit(db, "user.create")
    assert create.entity_type == "user" and create.entity_id == uid
    assert create.actor_id == admin.id
    # The entry is about the account by its id; the address is not written
    # into the log (docs/adr/0019-privacy-controls.md).
    assert create.details == {"role": "Tester", "organization_id": None, "has_password": True}
    (role_change,) = _audit(db, "user.role_change")
    assert role_change.details == {"from": "Tester", "to": "ClientViewer"}
    (org_change,) = _audit(db, "user.organization_change")
    assert org_change.details == {"from": None, "to": str(org.id)}
    assert len(_audit(db, "user.deactivate")) == 1
    assert len(_audit(db, "user.activate")) == 1

    everything = " ".join(str(e.details) for e in db.query(AuditLog))
    assert NEW_PASSWORD not in everything
    assert "new@example.test" not in everything
    assert client.get("/api/audit/verify").json()["ok"] is True


def test_rejected_user_changes_write_no_audit_entry(client, make_user, login, db) -> None:
    admin = make_user(Role.ADMIN)
    login(admin)
    assert client.patch(f"/api/users/{admin.id}", json={"role": "Tester"}).status_code == 409
    assert (
        client.post("/api/users", json={"email": admin.email, "role": "Tester"}).status_code == 409
    )
    # Only the admin's sign-in is in the log.
    assert [e.action for e in db.query(AuditLog)] == ["auth.login"]


def test_password_change_is_audited_without_the_password(client, make_user, login, db) -> None:
    user = make_user()
    login(user)
    r = client.post(
        "/api/auth/password", json={"current_password": PASSWORD, "new_password": NEW_PASSWORD}
    )
    assert r.status_code == 204
    (entry,) = _audit(db, "user.password_change")
    assert entry.actor_id == user.id and entry.entity_id == str(user.id)
    assert entry.details == {} and entry.entity_id == str(user.id)
    assert PASSWORD not in str(entry.details) and NEW_PASSWORD not in str(entry.details)

    # A wrong current password changes nothing and records nothing.
    r = client.post(
        "/api/auth/password", json={"current_password": "wrong", "new_password": "x" * 20}
    )
    assert r.status_code == 400
    assert len(_audit(db, "user.password_change")) == 1


# ── The address the audit log records ────────────────────────────────────────


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        # The proxy overwrites X-Real-IP with the peer it accepted.
        ({"X-Real-IP": "203.0.113.9", "X-Forwarded-For": "6.6.6.6, 203.0.113.9"}, "203.0.113.9"),
        ({"X-Real-IP": "2001:db8::1"}, "2001:db8::1"),
        # The first X-Forwarded-For hop is whatever the client typed: ignored.
        ({"X-Forwarded-For": "6.6.6.6"}, "testclient"),
        # Not an address: fall back to the socket peer rather than log free text.
        ({"X-Real-IP": "<script>alert(1)</script>"}, "testclient"),
        ({}, "testclient"),
    ],
)
def test_audit_ip_comes_from_the_proxy_not_the_client(
    client, make_user, login, db, headers, expected
) -> None:
    login(make_user(Role.ADMIN))
    r = client.post("/api/organizations", json={"name": "Globex"}, headers=headers)
    assert r.status_code == 201
    (entry,) = _audit(db, "organization.create")
    assert entry.ip == expected


def test_a_client_viewer_is_told_who_is_assigned_by_name_only(
    client, make_user, login, make_target, db, org
) -> None:
    """The staff roster is withheld from client viewers (GET /assignees); a
    finding must not hand it over one assignee at a time."""
    from app.enums import Confidence, ScanEngine, Severity
    from app.models import Finding, Report

    target = make_target(ready=True)
    tester = make_user(Role.TESTER, email="tester-staff@example.test")
    nameless = make_user(Role.LEAD, email="nameless-lead@example.test")
    nameless.name = ""
    finding = Finding(
        project_id=target.project_id,
        target_id=target.id,
        fingerprint="f" * 64,
        title="Something",
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        engine=ScanEngine.BASELINE,
        assignee_id=tester.id,
    )
    report = Report(
        project_id=target.project_id,
        kind="technical",
        format="json",
        lang="en",
        title="Technical report",
        filename="r.json",
        content_type="application/json",
        size=2,
        data=b"{}",
        finding_count=1,
        generated_by=nameless.id,
        # Released: a client viewer is shown no draft. Who released it is
        # named to them as who generated it is — never by email.
        released_at=datetime.now(UTC),
        released_by=nameless.id,
    )
    db.add_all([finding, report])
    db.commit()

    login(make_user(Role.LEAD, email="lead-reads@example.test"))
    staff_view = client.get(f"/api/findings/{finding.id}").json()["assignee"]
    assert staff_view["email"] == tester.email and staff_view["role"] == "Tester"
    listed = client.get(f"/api/projects/{target.project_id}/reports").json()
    assert listed[0]["generated_by_name"] == nameless.email

    viewer = make_user(Role.CLIENT_VIEWER, email="viewer-c@example.test", organization_id=org.id)
    login(viewer)
    r = client.get(f"/api/findings/{finding.id}")
    assert r.status_code == 200, r.text
    assert r.json()["assignee"] == {
        "id": str(tester.id),
        "name": tester.name,
        "email": None,
        "role": None,
    }
    assert tester.email not in r.text
    listed = client.get(f"/api/projects/{target.project_id}/reports")
    assert listed.status_code == 200 and nameless.email not in listed.text
    one = client.get(f"/api/reports/{report.id}")
    assert one.status_code == 200 and nameless.email not in one.text
