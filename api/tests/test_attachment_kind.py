"""A file attached to a finding says what it is (migration 0093): evidence of
the finding, or the client's signed acceptance of its risk. An acceptance is
kept on file and named with the acceptance; it is never evidence."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from sqlalchemy import select, text

from app import risk_acceptance, signoff
from app.models import AuditLog, Finding, FindingAttachment, Project, User
from app.rbac import Role
from app.reporting import docx_report, machine
from app.reporting import html as html_r
from app.reporting.dataset import build_dataset
from tests.test_claim_words import _finding
from tests.test_report_firm import _dataset, _docx_text, _text
from tests.test_risk_acceptance_record import _accept

PDF = b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"
HAR = json.dumps({"log": {"entries": []}}).encode()


def _attach(client, finding: Finding, name: str, body: bytes, **fields):
    return client.post(
        f"/api/findings/{finding.id}/attachments",
        files={"file": (name, body, "application/octet-stream")},
        data=fields,
    )


def _bare(db, target, title: str) -> Finding:
    """A finding with nothing behind it: no proof, no description."""
    finding = _finding(db, target, title)
    finding.evidence = ""
    finding.steps_to_reproduce = ""
    db.commit()
    signoff.refresh(db, [finding])
    db.commit()
    db.refresh(finding)
    return finding


def test_a_signed_acceptance_is_on_file_and_is_not_evidence(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    finding = _bare(db, target, "Missing rate limit")
    assert finding.evidence_state == signoff.NONE
    login(make_user(Role.LEAD))

    put = _attach(
        client, finding, "acceptance.pdf", PDF, kind="acceptance", caption="Signed 12 Dec"
    )
    assert put.status_code == 201, put.text
    assert put.json()["kind"] == "acceptance"
    db.refresh(finding)
    assert finding.evidence_state == signoff.NONE
    (entry,) = db.scalars(select(AuditLog).where(AuditLog.action == "finding.attachment_add"))
    assert entry.details["kind"] == "acceptance"

    # The same file as evidence does count, and says what it is.
    proof = _attach(client, finding, "proof.pdf", PDF)
    assert proof.status_code == 201 and proof.json()["kind"] == "evidence"
    db.refresh(finding)
    assert finding.evidence_state == signoff.RECORDED
    listed = client.get(f"/api/findings/{finding.id}/attachments").json()
    assert [(a["filename"], a["kind"]) for a in listed] == [
        ("acceptance.pdf", "acceptance"),
        ("proof.pdf", "evidence"),
    ]
    # With the evidence removed, the acceptance alone leaves nothing behind it.
    assert (
        client.delete(f"/api/findings/{finding.id}/attachments/{proof.json()['id']}").status_code
        == 204
    )
    db.refresh(finding)
    assert finding.evidence_state == signoff.NONE


def test_what_an_acceptance_may_be(client, db, make_user, login, make_target) -> None:
    finding = _bare(db, make_target(ready=True), "Missing rate limit")
    login(make_user(Role.LEAD))
    other = _attach(client, finding, "letter.pdf", PDF, kind="approval")
    assert other.status_code == 422 and "kind is evidence, or acceptance" in other.json()["detail"]
    har = _attach(client, finding, "traffic.har", HAR, kind="acceptance")
    assert har.status_code == 415 and "as a PDF" in har.json()["detail"]
    assert db.scalar(select(FindingAttachment.id)) is None
    # The database holds the column to the two as well.
    assert _attach(client, finding, "proof.pdf", PDF).status_code == 201
    with db.begin_nested() as inner:
        try:
            db.execute(text("UPDATE finding_attachments SET kind = 'approval'"))
            raised = False
        except Exception:  # noqa: BLE001 - whichever driver error the check raises
            raised = True
        inner.rollback()
    assert raised


def test_reports_name_the_document_with_the_acceptance_and_not_among_the_evidence(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    finding = _finding(db, target, "Missing rate limit")
    login(make_user(Role.LEAD))
    assert _attach(client, finding, "acceptance.pdf", PDF, kind="acceptance").status_code == 201
    assert _attach(client, finding, "proof.pdf", PDF).status_code == 201
    assert _accept(client, finding, on_behalf_of="Dewi Lestari, Head of IT").status_code == 200
    digest = hashlib.sha256(PDF).hexdigest()

    db.expire_all()
    data = build_dataset(
        db,
        db.get(Project, target.project_id),
        "en",
        db.scalars(select(User)).first(),
        with_proof=True,
    )
    (row,) = data["acceptances"]
    (document,) = row["documents"]
    assert (document["filename"], document["sha256"], document["size"]) == (
        "acceptance.pdf",
        digest,
        len(PDF),
    )
    assert document["on_file_since"]
    # Among the finding's evidence: the proof, and not the acceptance.
    (filed,) = [f for f in data["findings"] if f["id"] == str(finding.id)]
    assert [a["filename"] for a in filed["attachments"]] == ["proof.pdf"]

    page = _text(html_r.render_html(data, "technical", "en"))
    assert "Signed acceptances on file" in page and "acceptance.pdf" in page
    assert "was not examined as evidence of the finding" in page
    word = _docx_text(docx_report.render_docx(data, "technical", "en"))
    assert "Signed acceptances on file" in word and "acceptance.pdf" in word and digest in word
    local = _text(html_r.render_html(_dataset(db, target.project_id, "id"), "technical", "id"))
    assert "Dokumen penerimaan bertanda tangan yang tersimpan" in local
    # The JSON export carries the acceptance as the dataset has it, and its
    # published schema leaves an acceptance open to a key it does not list.
    schema = json.loads(
        (Path(machine.__file__).parent / "schemas" / "report-export-1.2.schema.json").read_text()
    )
    assert schema["properties"]["acceptances"]["items"]["additionalProperties"] is True

    # And the installation's signed statement names it by digest.
    signed = client.get(f"/api/findings/{finding.id}/risk-acceptance/record").json()
    said = json.loads(signed["statement"])
    assert [(d["filename"], d["sha256"]) for d in said["documents"]] == [("acceptance.pdf", digest)]
    assert risk_acceptance.documents(db, []) == {}


def test_a_report_with_no_document_on_file_says_nothing_of_one(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    finding = _finding(db, target, "Missing rate limit")
    login(make_user(Role.LEAD))
    assert _accept(client, finding).status_code == 200
    data = _dataset(db, target.project_id)
    assert data["acceptances"][0]["documents"] == []
    assert "Signed acceptances on file" not in _text(html_r.render_html(data, "technical", "en"))
    said = json.loads(
        client.get(f"/api/findings/{finding.id}/risk-acceptance/record").json()["statement"]
    )
    assert said["documents"] == []
