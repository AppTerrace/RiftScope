"""Evidence gate and sign-off (app/signoff.py, docs/adr/0013-evidence-gate.md).

A finding records what stands behind it and the person who vouched for it. A
report's body takes a finding with both: a draft shows the others, marked,
and is not released. An API token signs nothing off; an imported finding and
a model's finding are leads until a person does.
"""

from __future__ import annotations

import importlib.util
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import select

from app import audit, signoff, triage
from app.ai.agents import apk_review
from app.db import get_sessionmaker
from app.enums import Confidence, FindingStatus, ScanEngine, Severity
from app.models import (
    AuditLog,
    Finding,
    FindingAttachment,
    FindingExchange,
    Project,
    Report,
)
from app.rbac import Role
from app.reporting import delta as delta_mod
from app.reporting import freshness
from app.reporting import html as html_r
from app.reporting.dataset import build_dataset
from tests.test_api_tokens import _bearer, _create
from tests.test_finding_import import BURP
from tests.test_finding_import import _ok as _import

API = Path(__file__).resolve().parents[1]


def _finding(db, target, title="SQL injection, shown", **over) -> Finding:
    fields = {
        "project_id": target.project_id,
        "target_id": target.id,
        "fingerprint": "fp-" + uuid.uuid4().hex[:12],
        "title": title,
        "description": "What the check saw.",
        "severity": Severity.HIGH,
        "confidence": Confidence.HIGH,
        "engine": ScanEngine.ZAP,
        "cwe": "CWE-89",
        "owasp_category": "A03:2021",
        "endpoint": "/orders",
        "param": "id",
        "evidence": "id=1' answered with a database error",
        "status": FindingStatus.OPEN,
        "last_seen_at": datetime.now(UTC),
    }
    f = Finding(**{**fields, **over})
    db.add(f)
    db.flush()
    signoff.refresh(db, [f])
    db.commit()
    return f


def _audit(db, finding, action: str) -> AuditLog:
    return db.scalars(
        select(AuditLog)
        .where(AuditLog.action == action, AuditLog.entity_id == str(finding.id))
        .order_by(AuditLog.id.desc())
    ).first()


# ── what a lead is, and what stands behind a finding ─────────────────────────


def test_what_makes_a_lead() -> None:
    lead = triage.is_lead
    # An engine that was not sure, and nobody has vouched.
    assert lead(FindingStatus.OPEN, Confidence.MEDIUM)
    # Not from an engine at all, and nobody has vouched: an import, or a
    # finding typed in with nothing behind it.
    assert lead(FindingStatus.OPEN, Confidence.HIGH, manual=True)
    # The engine was sure: established, though not yet signed off.
    assert not lead(FindingStatus.OPEN, Confidence.HIGH)
    # A person vouched.
    assert not lead(FindingStatus.OPEN, Confidence.LOW, manual=True, signed_off=True)
    assert not lead(FindingStatus.OPEN, Confidence.LOW, signed_off=True)


def test_the_evidence_state_is_read_from_what_is_stored(db, make_target, make_user) -> None:
    target = make_target(ready=True)
    bare = _finding(db, target, "Nothing behind it", evidence="")
    said = _finding(db, target, "The engine's note")
    assert (bare.evidence_state, said.evidence_state) == (signoff.NONE, signoff.DESCRIBED)

    # What a retest kept is evidence of the retest, not of the finding.
    db.add(
        FindingExchange(
            finding_id=bare.id, position=0, role="retest", method="GET", url="http://x/", status=200
        )
    )
    signoff.refresh(db, [bare])
    assert bare.evidence_state == signoff.NONE
    db.add(
        FindingExchange(
            finding_id=bare.id, position=0, role="proof", method="GET", url="http://x/", status=500
        )
    )
    signoff.refresh(db, [bare])
    assert bare.evidence_state == signoff.RECORDED

    # A file attached to the finding counts; one attached to a retest does not.
    user = make_user(Role.TESTER)
    db.add(
        FindingAttachment(
            finding_id=said.id,
            filename="shot.png",
            content_type="image/png",
            size=1,
            sha256="0" * 64,
            data=b"x",
            uploaded_by=user.id,
        )  # fmt: skip
    )
    signoff.refresh(db, [said])
    assert said.evidence_state == signoff.RECORDED


def test_what_holds_a_report_back() -> None:
    hold = signoff.holding
    assert hold(FindingStatus.OPEN, False, signoff.DESCRIBED) == signoff.NO_SIGN_OFF
    assert hold(FindingStatus.CLOSED, False, signoff.RECORDED) == signoff.NO_SIGN_OFF
    assert hold(FindingStatus.CONFIRMED, True, signoff.NONE) == signoff.NO_EVIDENCE
    assert hold(FindingStatus.CONFIRMED, True, signoff.DESCRIBED) == ""
    # Listed as false, it claims nothing.
    assert hold(FindingStatus.FALSE_POSITIVE, False, signoff.NONE) == ""


# ── signing off ──────────────────────────────────────────────────────────────


def test_confirming_is_a_persons_sign_off(client, db, make_user, login, make_target) -> None:
    target = make_target(ready=True)
    finding = _finding(db, target)
    lead = make_user(Role.LEAD)
    login(lead)

    r = client.patch(f"/api/findings/{finding.id}", json={"status": "confirmed"})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["status"] == "confirmed" and out["awaiting"] == ""
    assert out["signed_off_by"] == str(lead.id) and out["signed_off_by_name"] == lead.name
    assert out["signed_off_origin"] == "person" and out["evidence_state"] == "described"
    db.expire_all()
    entry = _audit(db, finding, "finding.update")
    assert entry.details["sign_off"] == "given" and entry.details["evidence_state"] == "described"

    # Taken further, the sign-off stays; taken back, it goes.
    assert client.patch(
        f"/api/findings/{finding.id}", json={"status": "assigned", "assignee_id": str(lead.id)}
    ).status_code == 200  # fmt: skip
    assert client.patch(f"/api/findings/{finding.id}", json={"status": "confirmed"}).json()[
        "signed_off_by"
    ] == str(lead.id)
    back = client.patch(f"/api/findings/{finding.id}", json={"status": "open"}).json()
    assert back["signed_off_at"] is None and back["awaiting"] == "sign_off"
    db.expire_all()
    assert _audit(db, finding, "finding.update").details["sign_off"] == "withdrawn"
    assert audit.verify_chain(db)[0]


def test_an_api_token_cannot_confirm_or_sign_off(client, db, make_user, login, make_target) -> None:
    target = make_target(ready=True)
    finding = _finding(db, target)
    accepted = _finding(
        db, target, "Accepted before anybody signed", status=FindingStatus.RISK_ACCEPTED
    )
    login(make_user(Role.LEAD))
    token = _bearer(_create(client)["token"])

    r = token.patch(f"/api/findings/{finding.id}", json={"status": "confirmed"})
    assert r.status_code == 403 and "API token cannot sign a finding off" in r.json()["detail"]
    r = token.post(f"/api/findings/{accepted.id}/sign-off")
    assert r.status_code == 403
    db.expire_all()
    assert db.get(Finding, finding.id).status == FindingStatus.OPEN
    assert db.get(Finding, finding.id).signed_off_at is None
    assert db.get(Finding, accepted.id).signed_off_at is None
    # What a pipeline does with a finding otherwise is as before.
    assert token.patch(
        f"/api/findings/{finding.id}", json={"triage_note": "seen by the pipeline"}
    ).status_code == 200  # fmt: skip


def test_a_finding_with_nothing_behind_it_is_not_signed_off(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    finding = _finding(db, target, "Said by an engine, shown by nothing", evidence="")
    login(make_user(Role.LEAD))

    r = client.patch(f"/api/findings/{finding.id}", json={"status": "confirmed"})
    assert r.status_code == 409 and "Nothing is on record" in r.json()["detail"]
    assert client.get(f"/api/findings/{finding.id}").json()["awaiting"] == "evidence"

    # The steps a person writes are something behind it.
    r = client.patch(
        f"/api/findings/{finding.id}/text",
        json={"steps_to_reproduce": "1. Open /orders?id=1'\n2. Read the database error."},
    )
    assert r.status_code == 200, r.text
    assert r.json()["evidence_state"] == "described"
    r = client.patch(f"/api/findings/{finding.id}", json={"status": "confirmed"})
    assert r.status_code == 200 and r.json()["signed_off_at"]


def test_signing_off_keeps_the_status_of_a_finding_that_is_not_open(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    accepted = _finding(
        db, target, "Accepted before anybody signed", status=FindingStatus.RISK_ACCEPTED
    )
    fresh = _finding(db, target, "Open")
    false = _finding(db, target, "Called false", status=FindingStatus.FALSE_POSITIVE)
    lead = make_user(Role.LEAD)
    login(lead)

    out = client.post(f"/api/findings/{accepted.id}/sign-off")
    assert out.status_code == 200, out.text
    assert out.json()["status"] == "risk_accepted" and out.json()["signed_off_by"] == str(lead.id)
    assert client.post(f"/api/findings/{accepted.id}/sign-off").status_code == 409
    assert client.post(f"/api/findings/{fresh.id}/sign-off").json()["status"] == "confirmed"
    assert client.post(f"/api/findings/{false.id}/sign-off").status_code == 409
    db.expire_all()
    assert _audit(db, accepted, "finding.sign_off").details == {
        "from": "risk_accepted",
        "to": "risk_accepted",
        "evidence_state": "described",
    }


def test_calling_a_finding_false_takes_the_sign_off_away(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    finding = _finding(db, target)
    login(make_user(Role.LEAD))
    assert client.patch(f"/api/findings/{finding.id}", json={"status": "confirmed"}).json()[
        "signed_off_at"
    ]
    out = client.patch(f"/api/findings/{finding.id}", json={"status": "false_positive"}).json()
    assert out["signed_off_at"] is None and out["awaiting"] == ""


# ── what does not come from an engine ────────────────────────────────────────

_MANUAL = {
    "title": "Password reset link does not expire",
    "description": "A reset link works a week after it was sent.",
    "severity": "high",
    "confidence": "high",
    "cwe": "CWE-640",
    "endpoint": "/reset",
}


def test_a_finding_a_person_writes_with_evidence_is_theirs_to_vouch_for(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    tester = make_user(Role.TESTER)
    login(tester)

    with_steps = client.post(
        f"/api/targets/{target.id}/findings",
        json={**_MANUAL, "steps_to_reproduce": "1. Ask for a link.\n2. Use it a week later."},
    )
    assert with_steps.status_code == 201, with_steps.text
    out = with_steps.json()
    assert out["signed_off_by"] == str(tester.id) and not out["lead"] and out["awaiting"] == ""

    # With nothing behind it: a lead, until there is and a person signs.
    bare = client.post(f"/api/targets/{target.id}/findings", json=_MANUAL).json()
    assert bare["lead"] and bare["signed_off_at"] is None and bare["evidence_state"] == "none"

    # Written through an API token: nobody vouched.
    token = _bearer(_create(client)["token"])
    by_token = token.post(
        f"/api/targets/{target.id}/findings",
        json={**_MANUAL, "title": "From a pipeline", "evidence": "curl output"},
    )
    assert by_token.status_code == 201, by_token.text
    assert by_token.json()["lead"] and by_token.json()["signed_off_at"] is None
    db.expire_all()
    created = db.scalars(select(AuditLog).where(AuditLog.action == "finding.manual_create")).all()
    assert [e.details["signed_off"] for e in created] == [True, False, False]


def test_an_imported_finding_is_a_lead_until_a_person_signs_it_off(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    lead = make_user(Role.LEAD)
    login(lead)
    out = _import(client, target, BURP, "issues.xml")
    assert out["imported"] == 3

    found = {f.title: f for f in db.scalars(select(Finding).where(Finding.target_id == target.id))}
    assert all(triage.lead(f) and f.signed_off_at is None for f in found.values())
    # Burp kept the request of one of them; the others have text only.
    xss = found["Cross-site scripting (reflected)"]
    assert xss.evidence_state == signoff.RECORDED

    db.expire_all()
    project = db.get(Project, target.project_id)
    data = build_dataset(db, project, "en", lead)
    assert data["findings"] == [] and data["stats"]["total"] == 0
    assert {f["title"] for f in data["leads"]} == set(found)

    # Signed off, it is a finding of the body.
    assert client.post(f"/api/findings/{xss.id}/sign-off").status_code == 200
    db.expire_all()
    data = build_dataset(db, db.get(Project, target.project_id), "en", lead)
    assert [f["title"] for f in data["findings"]] == ["Cross-site scripting (reflected)"]
    assert data["findings"][0]["signed_off_by"] == lead.name
    assert data["findings"][0]["awaiting"] == ""


def test_a_models_review_never_files_a_finding_as_sure() -> None:
    filed = apk_review._filed_confidence
    assert filed("high") == Confidence.MEDIUM
    assert filed("medium") == Confidence.MEDIUM
    assert filed("low") == Confidence.LOW
    assert filed(None) == Confidence.MEDIUM
    assert filed("certain") == Confidence.MEDIUM
    # So every one of them is a lead until a person signs it off.
    assert triage.is_lead(FindingStatus.OPEN, filed("high"))


# ── the report ───────────────────────────────────────────────────────────────


def _generate(client, project_id, **over) -> dict:
    body = {"kind": "technical", "format": "json", "lang": "en", **over}
    r = client.post(f"/api/projects/{project_id}/reports", json=body)
    assert r.status_code == 201, r.text
    return r.json()


def test_a_draft_marks_what_nobody_signed_off_and_is_not_released(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    sure = _finding(db, target, "SQL injection, shown")
    bare = _finding(db, target, "Confirmed long ago, nothing kept", evidence="")
    bare.status = FindingStatus.CONFIRMED
    bare.signed_off_at = datetime.now(UTC) - timedelta(days=30)
    db.commit()
    lead = make_user(Role.LEAD)
    login(lead)

    db.expire_all()
    project = db.get(Project, target.project_id)
    data = build_dataset(db, project, "en", lead)
    by_title = {f["title"]: f for f in data["findings"]}
    assert by_title["SQL injection, shown"]["awaiting"] == "sign_off"
    assert by_title["Confirmed long ago, nothing kept"]["awaiting"] == "evidence"
    assert (data["stats"]["awaiting_sign_off"], data["stats"]["no_evidence"]) == (1, 1)
    html = html_r.render_html(data, "technical", "en")
    assert "Not signed off" in html and "No evidence on record" in html
    assert "2 finding(s) in this draft were not signed off" in html

    draft = _generate(client, project.id)
    r = client.post(f"/api/reports/{draft['id']}/release")
    assert r.status_code == 409
    said = r.json()["detail"]
    assert "1 finding in its body was not signed off by a person (RS-" in said
    assert "1 has nothing on record behind it (RS-" in said
    assert "generate the report again" in said

    # Signed off, and given its evidence: the next version is released.
    assert client.patch(f"/api/findings/{sure.id}", json={"status": "confirmed"}).status_code == 200
    assert client.patch(
        f"/api/findings/{bare.id}/text", json={"steps_to_reproduce": "1. Request /orders?id=1'"}
    ).status_code == 200  # fmt: skip
    # The first draft is what it was when it was generated.
    assert client.post(f"/api/reports/{draft['id']}/release").status_code == 409
    again = _generate(client, project.id)
    assert again["version"] == 2
    assert client.post(f"/api/reports/{again['id']}/release").status_code == 200
    db.expire_all()
    gate = delta_mod.gate_of(db.get(Report, uuid.UUID(again["id"])).snapshot)
    assert gate == {
        "v": 1,
        "sign_off": 0,
        "evidence": 0,
        "sign_off_refs": [],
        "evidence_refs": [],
        "printed": [],
        "wording_refusal": None,
    }


def test_a_report_generated_before_sign_offs_were_recorded_is_generated_again(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    login(make_user(Role.LEAD))
    draft = _generate(client, target.project_id)
    report = db.get(Report, uuid.UUID(draft["id"]))
    report.snapshot = {k: v for k, v in report.snapshot.items() if k != delta_mod.GATE}
    db.commit()
    r = client.post(f"/api/reports/{draft['id']}/release")
    assert r.status_code == 409 and "Generate it again" in r.json()["detail"]


def test_leads_do_not_hold_a_report_back(client, db, make_user, login, make_target) -> None:
    target = make_target(ready=True)
    _finding(db, target, "Possible SQL injection", confidence=Confidence.MEDIUM)
    login(make_user(Role.LEAD))
    draft = _generate(client, target.project_id)
    # Listed apart, as a lead, and said to be no finding of the report.
    assert client.post(f"/api/reports/{draft['id']}/release").status_code == 200


def test_the_queue_lists_what_holds_a_report_back(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    _finding(db, target, "Sure, and nobody confirmed it")
    _finding(db, target, "A lead", confidence=Confidence.MEDIUM)
    _finding(db, target, "Called false", status=FindingStatus.FALSE_POSITIVE)
    signed = _finding(db, target, "Confirmed")
    login(make_user(Role.LEAD))
    assert (
        client.patch(f"/api/findings/{signed.id}", json={"status": "confirmed"}).status_code == 200
    )

    held = client.get("/api/findings?awaiting=true")
    assert [f["title"] for f in held.json()] == ["Sure, and nobody confirmed it"]
    assert held.json()[0]["awaiting"] == "sign_off" and held.json()[0]["signed_off"] is False
    assert client.get("/api/findings/summary?awaiting=true").json()["total"] == 1
    rest = {f["title"] for f in client.get("/api/findings?awaiting=false").json()}
    assert rest == {"A lead", "Called false", "Confirmed"}


def test_a_report_reads_what_stands_behind_a_finding_and_changes_none(
    db, make_target, make_user
) -> None:
    target = make_target(ready=True)
    user = make_user(Role.LEAD)
    # A column that went stale: text is stored, and the column says "none".
    stale = _finding(db, target, "Stored with a stale column")
    stale.evidence_state = signoff.NONE
    db.commit()
    db.expire_all()
    data = build_dataset(db, db.get(Project, target.project_id), "en", user)
    assert data["findings"][0]["evidence_state"] == "described"
    assert data["findings"][0]["awaiting"] == "sign_off"
    # Building a report's data wrote nothing: no finding was changed, so no
    # lock on one is held while a report is rendered.
    assert not db.dirty and not db.new
    db.rollback()
    db.expire_all()
    assert db.get(Finding, stale.id).evidence_state == signoff.NONE


def test_a_sign_off_makes_a_stored_report_out_of_date(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    accepted = _finding(
        db, target, "Accepted before anybody signed", status=FindingStatus.RISK_ACCEPTED
    )
    login(make_user(Role.LEAD))
    draft = _generate(client, target.project_id)
    report = db.get(Report, uuid.UUID(draft["id"]))
    assert freshness.up_to_date(report, freshness.current_findings(db, target.project_id))
    assert client.post(f"/api/findings/{accepted.id}/sign-off").status_code == 200
    db.expire_all()
    report = db.get(Report, uuid.UUID(draft["id"]))
    assert not freshness.up_to_date(report, freshness.current_findings(db, target.project_id))


# ── the findings that were there before ──────────────────────────────────────


def test_the_migration_reads_sign_offs_from_the_audit_log(db, make_target, make_user) -> None:
    path = API / "alembic" / "versions" / "0084_finding_sign_off.py"
    spec = importlib.util.spec_from_file_location("m0084", path)
    assert spec and spec.loader
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)

    target = make_target(ready=True)
    lead, tester = make_user(Role.LEAD), make_user(Role.TESTER)
    confirmed = _finding(db, target, "Confirmed, then assigned", status=FindingStatus.ASSIGNED)
    twice = _finding(db, target, "Confirmed by two people in turn", status=FindingStatus.CONFIRMED)
    unconfirmed = _finding(db, target, "Confirmed, then opened again")
    never = _finding(db, target, "Closed by a scan", status=FindingStatus.CLOSED)
    typed = _finding(db, target, "Typed in", is_manual=True)
    typed_bare = _finding(db, target, "Typed in, nothing behind", is_manual=True, evidence="")
    imported = _finding(db, target, "Imported", is_manual=True, source_tool="burp")

    def said(actor, action, finding, **details) -> None:
        audit.record(
            db, actor=actor, action=action, entity_type="finding", entity_id=finding.id,
            project_id=finding.project_id, target_id=finding.target_id, details=details,
        )  # fmt: skip

    said(lead, "finding.update", confirmed, **{"from": "open", "to": "confirmed"})
    said(tester, "finding.update", confirmed, **{"from": "confirmed", "to": "assigned"})
    said(tester, "finding.update", twice, **{"from": "open", "to": "confirmed"})
    said(lead, "finding.update", twice, **{"from": "open", "to": "confirmed"})
    said(lead, "finding.update", unconfirmed, **{"from": "open", "to": "confirmed"})
    said(lead, "finding.update", unconfirmed, **{"from": "confirmed", "to": "open"})
    for f in (typed, typed_bare, imported):
        said(tester, "finding.manual_create", f, title=f.title)
    db.commit()

    with get_sessionmaker()() as s:
        migration.fill_in(s.connection())
        s.commit()
    db.expire_all()

    def signed(f) -> tuple:
        row = db.get(Finding, f.id)
        return (row.signed_off_by, row.signed_off_origin)

    assert signed(confirmed) == (lead.id, "migration")
    # The newest entry that confirmed it.
    assert signed(twice) == (lead.id, "migration")
    # Open again, closed without anybody confirming, imported, or with
    # nothing behind it: nobody is read as having vouched.
    for f in (unconfirmed, never, imported, typed_bare):
        assert signed(f) == (None, ""), f.title
    assert signed(typed) == (tester.id, "migration")
    assert db.get(Finding, typed_bare.id).evidence_state == "none"
    assert db.get(Finding, typed.id).evidence_state == "described"
