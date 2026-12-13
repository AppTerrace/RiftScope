"""The sample project (app/practice.py): a first scan of the install's own
practice target, and what keeps it from being a way round the gate."""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app import practice
from app.config import get_settings
from app.entitlements import Limit, usage
from app.enums import ProjectStatus, TargetStatus, VerificationMethod, VerificationStatus
from app.gate import evaluate_target
from app.models import AuditLog, Organization, Project, Target
from app.rbac import Role

PRACTICE = "http://practice:8000"


@pytest.fixture
def configured(monkeypatch):
    monkeypatch.setattr(get_settings(), "practice_target_url", PRACTICE)


def _make(client):
    r = client.post("/api/sample")
    assert r.status_code == 201, r.text
    return r.json()


def test_nothing_is_offered_where_the_install_has_no_practice_target(
    client, make_user, login
) -> None:
    login(make_user(Role.LEAD))
    got = client.get("/api/sample").json()
    assert got == {"available": False, "problem": None, "project_id": None, "target_id": None}
    refused = client.post("/api/sample")
    assert refused.status_code == 409
    assert refused.json()["detail"] == practice.NOT_CONFIGURED


@pytest.mark.parametrize(
    "url",
    [
        "https://shop.example.com",  # somebody's site
        "http://8.8.8.8:8000",  # a public address
        "http://169.254.169.254",  # the cloud metadata address
        "ftp://practice",
        "not a url",
    ],
)
def test_a_practice_target_outside_the_install_is_not_taken(
    client, make_user, login, monkeypatch, url
) -> None:
    """The setting cannot point the sample project at anything but the install's own."""
    monkeypatch.setattr(get_settings(), "practice_target_url", url)
    assert practice.address() is None
    login(make_user(Role.ADMIN))
    got = client.get("/api/sample").json()
    assert got["available"] is False
    assert "not an address inside this install" in got["problem"]
    assert client.post("/api/sample").status_code == 409


@pytest.mark.parametrize(
    "url", ["http://practice:8000", "http://127.0.0.1:8001", "http://10.2.3.4"]
)
def test_an_address_inside_the_install_is_taken(monkeypatch, url) -> None:
    monkeypatch.setattr(get_settings(), "practice_target_url", url)
    assert practice.address() is not None


def test_a_lead_makes_the_sample_project_ready_to_scan(
    client, make_user, login, db, configured
) -> None:
    lead = make_user(Role.LEAD)
    login(lead)
    assert client.get("/api/sample").json()["available"] is True
    made = _make(client)

    project = db.get(Project, made["project_id"])
    target = db.get(Target, made["target_id"])
    assert project.is_sample and project.status == ProjectStatus.ACTIVE
    assert project.roe_document_id is None and not project.allow_destructive
    assert project.organization.is_sample
    assert target.base_url == PRACTICE
    assert target.status == TargetStatus.READY
    assert target.verification_status == VerificationStatus.VERIFIED
    assert target.verification_method == VerificationMethod.PRACTICE
    # The gate is open, with no RoE and no proof: for this one address.
    assert evaluate_target(target).actionable

    out = client.get(f"/api/projects/{project.id}").json()
    assert out["is_sample"] is True and out["name"] == "Sample project"
    assert client.get(f"/api/targets/{target.id}").json()["is_sample"] is True
    assert client.get(f"/api/targets/{target.id}/gate").json()["actionable"] is True
    # It says in the audit log what it went without.
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "sample.create")).one()
    assert entry.actor_id == lead.id
    assert entry.details["practice_target"] == PRACTICE

    # There is one, and asking again does not make another.
    again = client.post("/api/sample")
    assert again.status_code == 409
    assert client.get("/api/sample").json()["project_id"] == made["project_id"]


def test_who_may_make_it(client, make_user, login, configured) -> None:
    login(make_user(Role.TESTER))
    assert client.post("/api/sample").status_code == 403


def test_the_gate_holds_the_sample_project_to_the_configured_address(
    client, make_user, login, db, configured, monkeypatch
) -> None:
    login(make_user(Role.LEAD))
    target = db.get(Target, _make(client)["target_id"])

    # The install is pointed at another practice target: the old one is not it.
    monkeypatch.setattr(get_settings(), "practice_target_url", "http://other:8000")
    assert evaluate_target(target).reasons == [practice.NOT_THE_PRACTICE_TARGET]
    # The setting is cleared: nothing of the sample runs.
    monkeypatch.setattr(get_settings(), "practice_target_url", "")
    assert evaluate_target(target).reasons == [practice.NOT_CONFIGURED]
    # Back as it was, but the target's address was changed under it.
    monkeypatch.setattr(get_settings(), "practice_target_url", PRACTICE)
    assert evaluate_target(target).actionable
    target.base_url, target.hostname = "https://shop.example.com", "shop.example.com"
    assert evaluate_target(target).reasons == [practice.NOT_THE_PRACTICE_TARGET]


def test_the_sample_project_still_keeps_its_window_and_its_states(
    client, make_user, login, db, configured
) -> None:
    login(make_user(Role.LEAD))
    target = db.get(Target, _make(client)["target_id"])
    project = target.project
    later = datetime.now(UTC) + timedelta(days=practice.WINDOW_DAYS + 1)
    assert evaluate_target(target, later).reasons == ["After the authorization window has closed"]
    project.status = ProjectStatus.CLOSED
    assert "Project is not active" in evaluate_target(target).reasons


def test_a_practice_verification_opens_no_other_project(
    make_target, make_project, db, configured
) -> None:
    """Were a target of a real project ever marked verified as "practice" —
    by a mistake or by hand in the database — the gate refuses it, even with
    the project's RoE on file and even at the practice target's own address."""
    project = make_project(status=ProjectStatus.ACTIVE)
    project.allow_private_ips = True
    target = make_target(project=project, verified=True, ready=True)
    target.base_url, target.hostname = PRACTICE, "practice"
    db.commit()  # the address the project's authorization names
    assert evaluate_target(target).actionable  # verified properly: an ordinary target
    target.verification_method = VerificationMethod.PRACTICE
    db.commit()
    assert evaluate_target(target).reasons == [practice.SAMPLE_ONLY]


def test_a_request_cannot_make_a_project_the_sample(client, make_user, login, org, db) -> None:
    login(make_user(Role.ADMIN))
    made = client.post(
        "/api/projects",
        json={
            "organization_id": str(org.id),
            "name": "Mine",
            "window_start": "2027-03-01T02:00:00Z",
            "window_end": "2027-03-01T10:00:00Z",
            "is_sample": True,
        },
    )
    assert made.status_code == 201
    assert made.json()["is_sample"] is False
    changed = client.patch(f"/api/projects/{made.json()['id']}", json={"is_sample": True})
    assert changed.status_code in (200, 422)
    db.expire_all()
    assert db.get(Project, made.json()["id"]).is_sample is False
    # And an active project that is not the sample still needs its RoE.
    assert client.post(f"/api/projects/{made.json()['id']}/activate").status_code in (400, 409, 422)


def test_the_sample_project_takes_no_target_no_change_no_roe_and_no_report(
    client, make_user, login, configured
) -> None:
    login(make_user(Role.ADMIN))
    made = _make(client)
    pid = made["project_id"]

    added = client.post(
        f"/api/projects/{pid}/targets",
        json={"type": "web_app", "base_url": "https://shop.example.com"},
    )
    assert added.status_code == 409 and added.json()["detail"] == practice.NO_TARGETS
    bulk = client.post(
        f"/api/projects/{pid}/targets/bulk",
        json={"type": "web_app", "lines": ["https://shop.example.com"]},
    )
    assert bulk.status_code == 409

    for change in ({"name": "Client work"}, {"allow_metadata_ip": True}, {"allow_port_scan": True}):
        refused = client.patch(f"/api/projects/{pid}", json=change)
        assert refused.status_code == 409 and refused.json()["detail"] == practice.NO_CHANGES
    roe = client.put(
        f"/api/projects/{pid}/roe", files={"file": ("roe.pdf", b"%PDF-1.4 x", "application/pdf")}
    )
    assert roe.status_code == 409
    # No RoE, so never the second authorization.
    grant = client.post(f"/api/projects/{pid}/destructive-authorization")
    assert grant.status_code in (400, 409, 422)

    report = client.post(
        f"/api/projects/{pid}/reports", json={"kind": "technical", "format": "pdf"}
    )
    assert report.status_code in (402, 403, 409)
    if report.status_code == 409:
        assert report.json()["detail"] == practice.NO_REPORTS


def test_the_sample_is_not_counted_and_its_organization_is_not_a_client(
    client, make_user, login, db, org, configured
) -> None:
    login(make_user(Role.ADMIN))
    before = {limit: usage(db, limit) for limit in (Limit.ACTIVE_TARGETS, Limit.ORGANIZATIONS)}
    made = _make(client)
    db.expire_all()
    after = {limit: usage(db, limit) for limit in (Limit.ACTIVE_TARGETS, Limit.ORGANIZATIONS)}
    assert after == before

    names = [o["name"] for o in client.get("/api/organizations").json()]
    assert names == ["Acme Corp"]
    sample_org = db.get(Project, made["project_id"]).organization_id
    refused = client.post(
        "/api/projects",
        json={
            "organization_id": str(sample_org),
            "name": "Client work",
            "window_start": "2027-03-01T02:00:00Z",
            "window_end": "2027-03-01T10:00:00Z",
        },
    )
    assert refused.status_code == 404
    assert client.patch(f"/api/organizations/{sample_org}", json={"name": "X"}).status_code == 404


def test_it_is_removed_whole_by_whoever_may_make_it(
    client, make_user, login, db, configured
) -> None:
    login(make_user(Role.LEAD))
    made = _make(client)
    assert client.delete("/api/sample").status_code == 204
    db.expire_all()
    assert db.get(Project, made["project_id"]) is None
    assert db.get(Target, made["target_id"]) is None
    assert db.scalars(select(Organization).where(Organization.is_sample.is_(True))).first() is None
    assert client.get("/api/sample").json()["project_id"] is None
    assert client.delete("/api/sample").status_code == 404
    # And it can be made again.
    _make(client)


def test_removing_it_takes_nothing_of_a_real_project(
    client, make_user, login, db, make_target, configured
) -> None:
    login(make_user(Role.LEAD))
    real = make_target()
    _make(client)
    assert client.delete("/api/sample").status_code == 204
    db.expire_all()
    assert db.get(Target, real.id) is not None
    assert db.get(Project, real.project_id) is not None
