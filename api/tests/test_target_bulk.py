"""Projects with many targets: bulk add, the per-target summary, and one
authorization letter covering several targets."""

import io

from fastapi.testclient import TestClient

from app.main import create_app
from app.models import AuditLog, Document, Target
from app.rbac import Role
from tests.conftest import PASSWORD


def _bulk(client, project_id, lines, **kw):
    body = {"type": "web_app", "lines": lines, **kw}
    return client.post(f"/api/projects/{project_id}/targets/bulk", json=body)


def _client_for(user) -> TestClient:
    c = TestClient(create_app())
    c.headers["X-RiftScope-CSRF"] = "1"
    assert c.post("/api/auth/login", json={"email": user.email, "password": PASSWORD}).is_success
    return c


def _pdf() -> tuple[str, io.BytesIO, str]:
    return ("letter.pdf", io.BytesIO(b"%PDF-1.4 signed letter"), "application/pdf")


# ── Bulk add ─────────────────────────────────────────────────────────────────


def test_parse_target_entry() -> None:
    import pytest

    from app.urls import InvalidTargetUrl, parse_target_entry

    assert parse_target_entry("203.0.113.5") == ("https://203.0.113.5", "203.0.113.5")
    assert parse_target_entry("203.0.113.5:8080", "http") == (
        "http://203.0.113.5:8080",
        "203.0.113.5",
    )
    assert parse_target_entry("[2001:db8::1]:8443") == ("https://[2001:db8::1]:8443", "2001:db8::1")
    assert parse_target_entry("API.Example.test/") == (
        "https://api.example.test",
        "api.example.test",
    )
    for bad in ("bad!host", "203.0.113.5:0x", "-lead.example", "localhost:8080", "https://"):
        with pytest.raises(InvalidTargetUrl):
            parse_target_entry(bad)


def test_dry_run_previews_every_line_without_creating(client, make_user, login, make_project, db):
    login(make_user(Role.LEAD))
    p = make_project()
    lines = [
        "203.0.113.10  Edge proxy",
        "",
        "# a comment",
        "203.0.113.11:8443",
        "2001:db8::7",
        "https://api.example.test/v1/",
        "203.0.113.10",
        "http://nope:99999",
        "ftp://203.0.113.12",
    ]
    r = _bulk(client, p.id, lines, dry_run=True)
    assert r.status_code == 200, r.text
    rows = {row["line"]: row for row in r.json()["rows"]}
    # Blank and comment lines aren't entries; line numbers still match the paste.
    assert sorted(rows) == [1, 4, 5, 6, 7, 8, 9]
    assert rows[1]["base_url"] == "https://203.0.113.10" and rows[1]["label"] == "Edge proxy"
    assert rows[4]["base_url"] == "https://203.0.113.11:8443"
    assert rows[5]["base_url"] == "https://[2001:db8::7]"
    assert rows[6]["base_url"] == "https://api.example.test/v1"
    assert [rows[n]["outcome"] for n in (1, 4, 5, 6)] == ["ok"] * 4
    assert rows[7]["outcome"] == "duplicate"
    assert rows[8]["outcome"] == rows[9]["outcome"] == "invalid"
    assert r.json()["created"] == 0
    assert db.query(Target).count() == 0


def test_bulk_creates_valid_lines_and_skips_the_rest(client, make_user, login, make_project, db):
    login(make_user(Role.LEAD))
    p = make_project()
    _bulk(client, p.id, ["203.0.113.10"])
    r = _bulk(client, p.id, ["203.0.113.10", "203.0.113.11 db", "10.0.0.5", "bad!host"])
    assert r.status_code == 200, r.text
    body = r.json()
    outcomes = [row["outcome"] for row in body["rows"]]
    assert outcomes == ["exists", "created", "created", "invalid"]
    assert body["created"] == 2
    assert all(row["target_id"] for row in body["rows"] if row["outcome"] == "created")
    # A private address is accepted but flagged: this project doesn't allow them.
    assert "private" in body["rows"][2]["warning"].lower()
    assert db.query(Target).filter_by(project_id=p.id).count() == 3
    # Every created target gets its own audit entry, so its activity starts complete.
    created = db.query(AuditLog).filter_by(action="target.create", project_id=p.id).count()
    assert created == 3


def test_bulk_honours_the_default_scheme(client, make_user, login, make_project):
    login(make_user(Role.LEAD))
    p = make_project()
    r = _bulk(client, p.id, ["203.0.113.10", "https://203.0.113.11"], default_scheme="http")
    assert [row["base_url"] for row in r.json()["rows"]] == [
        "http://203.0.113.10",
        "https://203.0.113.11",
    ]


def test_bulk_limits(client, make_user, login, make_project):
    login(make_user(Role.LEAD))
    p = make_project()
    lines = [f"203.0.113.{i % 250}" for i in range(257)]
    assert _bulk(client, p.id, lines, dry_run=True).status_code == 422
    assert _bulk(client, p.id, ["", "# only a comment"]).status_code == 422


def test_bulk_needs_target_manage_and_an_open_project(client, make_user, login, make_project):
    p = make_project(status="closed", with_roe=True)
    login(make_user(Role.LEAD))
    assert _bulk(client, p.id, ["203.0.113.10"]).status_code == 409
    login(make_user(Role.TESTER, email="tester@example.test"))
    assert _bulk(client, make_project().id, ["203.0.113.10"]).status_code == 403


# ── Per-target summary on the project ────────────────────────────────────────


def test_project_targets_carry_a_summary(client, make_user, login, make_target):
    login(make_user(Role.LEAD))
    t = make_target()
    rows = client.get(f"/api/projects/{t.project_id}/targets").json()
    assert len(rows) == 1
    row = rows[0]
    assert row["open_findings"] == {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    assert row["last_scan_at"] is None and row["last_scan_status"] is None
    assert row["actionable"] is False and row["gate_reasons"]


def test_get_target_includes_project_and_gate(client, make_user, login, make_target):
    login(make_user(Role.LEAD))
    t = make_target(ready=True)
    body = client.get(f"/api/targets/{t.id}").json()
    assert body["project_name"] == "Q4 External Assessment"
    assert body["actionable"] is True and body["gate_reasons"] == []


# ── One letter, many targets ─────────────────────────────────────────────────


def _three_targets(client, project_id) -> list[str]:
    r = _bulk(client, project_id, ["203.0.113.10", "203.0.113.11", "203.0.113.12"])
    return [row["target_id"] for row in r.json()["rows"]]


def test_one_letter_covers_several_targets(client, make_user, login, make_project, db):
    lead_a = make_user(Role.LEAD, email="lead.a@example.test")
    lead_b = make_user(Role.LEAD, email="lead.b@example.test")
    p = make_project(status="active")
    login(lead_a)
    ids = _three_targets(client, p.id)

    r = client.put(
        f"/api/projects/{p.id}/verify/letter",
        files={"file": _pdf()},
        data={"target_ids": ids[:2]},
    )
    assert r.status_code == 200, r.text
    covered = r.json()
    assert {t["id"] for t in covered} == set(ids[:2])
    assert all(t["verification_status"] == "pending_review" for t in covered)
    doc_id = covered[0]["letter_document_id"]
    assert all(t["letter_document_id"] == doc_id for t in covered)
    assert db.query(Document).count() == 2  # the RoE and this one letter

    # Four-eyes: the uploader can't approve it.
    assert client.post(f"/api/projects/{p.id}/verify/letter/{doc_id}/approve").status_code == 403
    approved = _client_for(lead_b).post(f"/api/projects/{p.id}/verify/letter/{doc_id}/approve")
    assert approved.status_code == 200, approved.text
    assert [t["verification_status"] for t in approved.json()] == ["verified", "verified"]
    third = client.get(f"/api/targets/{ids[2]}").json()
    assert third["verification_status"] == "unverified"
    approvals = db.query(AuditLog).filter_by(action="target.verify.letter_approve").count()
    assert approvals == 2


def test_letter_reviewer_must_not_have_registered_any_covered_target(
    client, make_user, login, make_project
):
    lead_a = make_user(Role.LEAD, email="lead.a@example.test")
    lead_b = make_user(Role.LEAD, email="lead.b@example.test")
    p = make_project(status="active")
    login(lead_a)
    ids = _three_targets(client, p.id)
    b = _client_for(lead_b)
    # lead_b registers one more target and uploads the letter for all four.
    extra = b.post(
        f"/api/projects/{p.id}/targets/bulk", json={"type": "web_app", "lines": ["203.0.113.40"]}
    ).json()["rows"][0]["target_id"]
    r = b.put(
        f"/api/projects/{p.id}/verify/letter",
        files={"file": _pdf()},
        data={"target_ids": [*ids, extra]},
    )
    doc_id = r.json()[0]["letter_document_id"]
    # lead_a registered three of them, so lead_a can't approve either.
    assert client.post(f"/api/projects/{p.id}/verify/letter/{doc_id}/approve").status_code == 403


def test_letter_rejects_targets_from_another_project_or_already_verified(
    client, make_user, login, make_project, make_target
):
    login(make_user(Role.LEAD))
    p = make_project(status="active")
    ids = _three_targets(client, p.id)
    other = make_target()
    verified = make_target(project=p, verified=True)
    for bad in (str(other.id), str(verified.id)):
        r = client.put(
            f"/api/projects/{p.id}/verify/letter",
            files={"file": _pdf()},
            data={"target_ids": [ids[0], bad]},
        )
        assert r.status_code in (404, 409), r.text
    no_targets = client.put(f"/api/projects/{p.id}/verify/letter", files={"file": _pdf()})
    assert no_targets.status_code == 422


def test_deleting_a_target_keeps_a_letter_other_targets_still_use(
    client, make_user, login, make_project, db
):
    login(make_user(Role.LEAD))
    p = make_project(status="active")
    ids = _three_targets(client, p.id)
    r = client.put(
        f"/api/projects/{p.id}/verify/letter", files={"file": _pdf()}, data={"target_ids": ids}
    )
    doc_id = r.json()[0]["letter_document_id"]
    assert client.delete(f"/api/targets/{ids[0]}").status_code == 204
    assert db.get(Document, doc_id) is not None
    for t in ids[1:]:
        assert client.delete(f"/api/targets/{t}").status_code == 204
    db.expire_all()
    assert db.get(Document, doc_id) is None
