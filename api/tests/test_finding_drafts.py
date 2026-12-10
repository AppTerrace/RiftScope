"""A finding drafted through an agent (the ``draft_finding`` tool and
app/routers/finding_drafts.py): it is not a finding and is counted in
nothing until its owner, signed in, confirms it."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from sqlalchemy import func, select

from app import agent_tools, api_tokens
from app.agent_tools import ToolError
from app.agent_tools.proposes import MAX_PENDING_DRAFTS
from app.models import AuditLog, Finding, FindingDraft, Organization
from app.rbac import Role
from tests import agent_seed
from tests.agent_seed import agent, mint

DRAFT = {
    "title": "Invoices of other customers can be read",
    "description": "GET /api/invoices/{id} does not check the owner.",
    "severity": "high",
    "confidence": "high",
    "cwe": "CWE-639",
    "endpoint": "/api/invoices/1042",
    "param": "id",
    "evidence": "GET /api/invoices/1042 as bob → 200 with alice's invoice",
    "steps_to_reproduce": "1. Sign in as bob. 2. Ask for invoice 1042.",
    "impact": "Any customer reads every invoice.",
    "remediation": "Check the invoice's owner on the server.",
}


def draft(db, user, target, **over: Any) -> dict[str, Any]:
    return agent_tools.call(
        db, user, "draft_finding", {"target_id": str(target.id), **DRAFT, **over}, front="test"
    )


def _counts(client, w) -> dict[str, Any]:
    """Everywhere a finding is listed or counted for this project."""
    project = next(p for p in client.get("/api/projects").json() if p["id"] == str(w.project_id))
    target = client.get(f"/api/projects/{w.project_id}/targets").json()[0]
    listed = client.get("/api/findings")
    return {
        "project": project["open_findings"],
        "target": target["open_findings"],
        "queue": int(listed.headers["X-Total-Count"]),
        "of_project": len(client.get(f"/api/projects/{w.project_id}/findings").json()),
        "of_target": len(client.get(f"/api/targets/{w.target.id}/findings").json()),
    }


def test_a_draft_is_not_a_finding_until_its_owner_confirms_it(
    db, client, make_user, make_target, login
) -> None:
    w = agent_seed.world(db, make_user, make_target)
    tester = make_user(Role.TESTER)
    setattr(tester, api_tokens.VIA_TOKEN_ATTR, "rs_abcdefgh")
    login(tester)
    before = _counts(client, w)

    out = draft(db, tester, w.target)
    assert out["status"] == "pending" and out["is_a_finding"] is False
    assert "No tool confirms" in out["waiting_for"]
    # Counted in nothing: no finding was made, and every list and count is as it was.
    assert db.scalar(select(func.count()).select_from(Finding)) == 3
    assert _counts(client, w) == before
    # No tool shows it as a finding either.
    listed = agent_tools.call(
        db, tester, "list_findings", {"target_id": str(w.target.id)}, front="test"
    )
    assert listed["total"] == 3

    # Its owner sees it, marked with the token it came through.
    mine = client.get("/api/finding-drafts").json()
    assert len(mine) == 1 and mine[0]["id"] == out["draft_id"]
    shown = mine[0]
    assert shown["via_token"] == "rs_abcdefgh" and shown["title"] == DRAFT["title"]
    assert shown["target_hostname"] == "api.example.test"
    assert shown["project_name"] == "Q4 External Assessment"
    assert shown["evidence"] == DRAFT["evidence"] and shown["severity"] == "high"
    assert shown["tester_remediation"] == DRAFT["remediation"]

    r = client.post(f"/api/finding-drafts/{out['draft_id']}/confirm")
    assert r.status_code == 201, r.text
    finding = r.json()
    # From here on it is the person's manual finding, like one typed by hand.
    assert finding["is_manual"] is True and finding["lead"] is False
    assert finding["title"] == DRAFT["title"] and finding["severity"] == "high"
    assert finding["steps_to_reproduce"] == DRAFT["steps_to_reproduce"]
    assert finding["cwe"] == "CWE-639" and finding["status"] == "open"
    after = _counts(client, w)
    assert after["queue"] == before["queue"] + 1
    assert after["project"]["high"] == before["project"]["high"] + 1
    assert client.get("/api/finding-drafts").json() == []

    row = db.get(FindingDraft, uuid.UUID(out["draft_id"]))
    db.refresh(row)
    assert row.status == "confirmed" and str(row.finding_id) == finding["id"]
    assert row.payload == {} and row.decided_at is not None
    # The audit log: made by the person, and that it began as an agent's draft.
    made = db.scalars(select(AuditLog).where(AuditLog.action == "finding.manual_create")).one()
    assert made.actor_id == tester.id and "via_token" not in made.details
    began = db.scalars(select(AuditLog).where(AuditLog.action == "finding_draft.confirm")).one()
    assert began.entity_id == finding["id"] and began.details == {
        "draft_id": out["draft_id"],
        "drafted_through": "test",
        "drafted_via_token": "rs_abcdefgh",
    }
    # Decided once.
    r = client.post(f"/api/finding-drafts/{out['draft_id']}/confirm")
    assert r.status_code == 409 and "already confirmed" in r.json()["detail"]
    assert db.scalar(select(func.count()).select_from(Finding)) == 4


def test_only_its_owner_decides_and_only_signed_in(db, client, make_user, make_target, login):
    w = agent_seed.world(db, make_user, make_target)
    tester = make_user(Role.TESTER)
    out = draft(db, tester, w.target)
    url = f"/api/finding-drafts/{out['draft_id']}"

    # The agent that wrote it holds the tester's token: it cannot confirm it.
    bot = agent(mint(db, tester))
    for action in ("confirm", "discard"):
        r = bot.post(f"{url}/{action}")
        assert r.status_code == 403 and "signed-in person" in r.json()["detail"]
    assert bot.get("/api/finding-drafts").status_code == 200  # reading is no decision

    # Nobody else's: not a lead's, not an administrator's.
    for other in (w.lead, make_user(Role.ADMIN)):
        login(other)
        assert client.get("/api/finding-drafts").json() == []
        assert client.post(f"{url}/confirm").status_code == 404
        assert client.post(f"{url}/discard").status_code == 404
    assert db.scalar(select(func.count()).select_from(Finding)) == 3

    login(tester)
    assert client.post(f"/api/finding-drafts/{uuid.uuid4()}/confirm").status_code == 404
    r = client.post(f"{url}/discard")
    assert r.status_code == 204
    row = db.get(FindingDraft, uuid.UUID(out["draft_id"]))
    db.refresh(row)
    # Thrown away: what it said is not kept.
    assert row.status == "discarded" and row.payload == {}
    assert client.get("/api/finding-drafts").json() == []
    assert client.post(f"{url}/confirm").status_code == 409
    line = db.scalars(select(AuditLog).where(AuditLog.action == "finding_draft.discard")).one()
    assert line.actor_id == tester.id and line.entity_id == out["draft_id"]
    assert db.scalar(select(func.count()).select_from(Finding)) == 3


def test_who_may_draft_and_for_which_target(db, make_user, make_target) -> None:
    w = agent_seed.world(db, make_user, make_target)
    other = Organization(name="Other Client", notes="")
    db.add(other)
    db.commit()

    def code(user, **over: Any) -> str:
        with pytest.raises(ToolError) as caught:
            draft(db, user, w.target, **over)
        return caught.value.code

    # Writing findings is a tester's work: a developer has no such tool.
    assert code(make_user(Role.DEVELOPER)) == "not_allowed"
    # A target of a client this person is not pinned to is not found.
    assert code(make_user(Role.TESTER, organization_id=other.id)) == "not_found"
    tester = make_user(Role.TESTER, email="t2@example.test")
    # Refused when it is written, as it would be when it is confirmed.
    assert code(tester, cve="not a cve") == "invalid_arguments"
    assert code(tester, title="") == "invalid_arguments"
    assert code(tester, severity="catastrophic") == "invalid_arguments"
    assert code(tester, cvss4_vector="CVSS:4.0/AV:N") == "invalid_arguments"
    assert db.scalar(select(func.count()).select_from(FindingDraft)) == 0
    assert draft(db, tester, w.target, cve="CVE-2021-41773")["status"] == "pending"


def test_a_person_can_have_only_so_many_drafts_waiting(db, make_user, make_target) -> None:
    w = agent_seed.world(db, make_user, make_target)
    tester = make_user(Role.TESTER)
    for i in range(MAX_PENDING_DRAFTS):
        draft(db, tester, w.target, title=f"Draft {i}")
    with pytest.raises(ToolError) as caught:
        draft(db, tester, w.target)
    assert caught.value.code == "too_many" and "Confirm or discard" in caught.value.message
    # Another person's drafts are their own.
    assert draft(db, w.lead, w.target)["status"] == "pending"


def test_a_draft_whose_target_is_no_longer_the_owners_stays_a_draft(
    db, client, make_user, make_target, login
) -> None:
    """Confirming goes through the checks of a finding typed by hand: a person
    pinned away from the client since cannot confirm into it."""
    w = agent_seed.world(db, make_user, make_target)
    tester = make_user(Role.TESTER)
    out = draft(db, tester, w.target)
    other = Organization(name="Other Client", notes="")
    db.add(other)
    db.commit()
    tester.organization_id = other.id
    db.commit()
    login(tester)
    r = client.post(f"/api/finding-drafts/{out['draft_id']}/confirm")
    assert r.status_code == 404
    row = db.get(FindingDraft, uuid.UUID(out["draft_id"]))
    db.refresh(row)
    assert row.status == "pending" and row.payload["title"] == DRAFT["title"]
    assert db.scalar(select(func.count()).select_from(Finding)) == 3


def test_a_report_and_an_export_do_not_hold_a_draft(
    db, client, make_user, make_target, login
) -> None:
    """A report is made from the project's findings, and so is the SARIF
    export: a draft is in neither, and in no severity count of the report."""
    w = agent_seed.world(db, make_user, make_target)
    draft(db, w.lead, w.target, severity="critical")
    login(w.lead)
    r = client.get(f"/api/targets/{w.target.id}/findings.sarif")
    assert r.status_code == 200, r.text
    assert DRAFT["title"] not in r.text and "Reflected XSS" in r.text
    r = client.post(
        f"/api/projects/{w.project_id}/reports", json={"kind": "technical", "format": "json"}
    )
    assert r.status_code == 201, r.text
    report = client.get(f"/api/reports/{r.json()['id']}/download")
    assert report.status_code == 200
    assert "Reflected XSS" in report.text
    assert DRAFT["title"] not in report.text and "invoices" not in report.text.lower()
