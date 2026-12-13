"""The signed statement of a risk acceptance (app/risk_acceptance.py,
``record``), and the day of an acceptance in a report."""

from __future__ import annotations

import hashlib
import json
from datetime import date, timedelta

from sqlalchemy import select

from app import installation_key, risk_acceptance
from app.models import AuditLog, Finding
from app.rbac import Role
from app.reporting import docx_report
from app.reporting import html as html_r
from tests.test_claim_words import _finding
from tests.test_report_firm import _dataset, _docx_text, _text

UNTIL = (date.today() + timedelta(days=90)).isoformat()


def _accept(client, finding: Finding, **body):
    return client.post(
        f"/api/findings/{finding.id}/risk-accept",
        json={"until": UNTIL, "reason": "A compensating control is in place", **body},
    )


def _entries(db, action: str, finding: Finding) -> list[AuditLog]:
    return list(
        db.scalars(
            select(AuditLog)
            .where(AuditLog.action == action, AuditLog.entity_id == str(finding.id))
            .order_by(AuditLog.id)
        )
    )


def test_an_acceptance_that_stands_has_a_signed_statement(
    client, db, make_user, login, make_target
) -> None:
    lead = make_user(Role.LEAD, email="lia@example.test")
    lead.name = "Lia Lead"
    db.commit()
    target = make_target(ready=True)
    finding = _finding(db, target, "Missing rate limit")
    login(lead)

    none = client.get(f"/api/findings/{finding.id}/risk-acceptance/record")
    assert none.status_code == 409 and "is not accepted now" in none.json()["detail"]

    assert _accept(client, finding, on_behalf_of="Dewi Lestari, Head of IT").status_code == 200
    got = client.get(f"/api/findings/{finding.id}/risk-acceptance/record")
    assert got.status_code == 200, got.text
    assert f"risk-acceptance-{finding.id}.json" in got.headers["content-disposition"]
    signed = got.json()
    said = json.loads(signed["statement"])
    (entry,) = _entries(db, risk_acceptance.ACCEPTED, finding)
    assert said["what"] == "riftscope.risk-acceptance/v1" and said["alg"] == signed["alg"]
    assert said["finding"] == {
        "id": str(finding.id),
        "project_id": str(finding.project_id),
        "target_id": str(finding.target_id),
        "fingerprint": finding.fingerprint,
        "title": "Missing rate limit",
        "severity": "high",
        "cwe": "CWE-521",
    }
    assert said["acceptance"] == {
        "accepted_by": "Lia Lead",
        "capacity": "Lead",
        "on_behalf_of": "Dewi Lestari, Head of IT",
        "until": UNTIL,
        "reason": "A compensating control is in place",
        "accepted_at": entry.created_at.isoformat(),
    }
    assert said["audit"] == {"accepted": {"id": entry.id, "hash": entry.hash}}
    assert "@" not in signed["statement"], "a statement carries names, not addresses"

    # It is this installation's, and it holds; a changed one does not.
    fingerprint = installation_key.fingerprint(installation_key.signer().public_key_pem())
    assert signed["key_fingerprint"] == fingerprint
    assert installation_key.holds(
        signed["statement"], signed["signature"], signed["public_key_pem"]
    )
    longer = signed["statement"].replace(UNTIL, "2099-12-31")
    assert not installation_key.holds(longer, signed["signature"], signed["public_key_pem"])

    # That a statement was made is on record, by its digest.
    (made,) = _entries(db, "finding.risk_accept_record", finding)
    assert made.details == {
        "statement_sha256": hashlib.sha256(signed["statement"].encode()).hexdigest(),
        "key_fingerprint": fingerprint,
    }

    # For those who may accept a risk.
    login(make_user(Role.TESTER, email="tess@example.test"))
    assert client.get(f"/api/findings/{finding.id}/risk-acceptance/record").status_code == 403


def test_a_row_changed_outside_the_product_gets_no_statement(
    client, db, make_user, login, make_target
) -> None:
    target = make_target(ready=True)
    finding = _finding(db, target, "Weak cipher offered")
    login(make_user(Role.LEAD))
    assert _accept(client, finding).status_code == 200

    row = db.get(Finding, finding.id)
    row.risk_accepted_until = date.today() + timedelta(days=3650)
    db.commit()
    refused = client.get(f"/api/findings/{finding.id}/risk-acceptance/record")
    assert (
        refused.status_code == 409
        and "no longer matches the audit entry" in refused.json()["detail"]
    )
    (noted,) = _entries(db, "finding.risk_accept_changed", finding)
    assert noted.details["field"] == "until" and noted.details["on_record"] == UNTIL
    assert _entries(db, "finding.risk_accept_record", finding) == []

    # Somebody named afterwards, with no acceptance behind the name.
    row.risk_accepted_until = date.fromisoformat(UNTIL)
    row.risk_accepted_on_behalf_of = "A director nobody asked"
    db.commit()
    refused = client.get(f"/api/findings/{finding.id}/risk-acceptance/record")
    assert refused.status_code == 409
    assert (
        _entries(db, "finding.risk_accept_changed", finding)[-1].details["field"] == "on_behalf_of"
    )

    # Accepted again: the newest entry is the one a statement is held to.
    row.risk_accepted_on_behalf_of = ""
    db.commit()
    assert client.patch(f"/api/findings/{finding.id}", json={"status": "open"}).status_code == 200
    assert _accept(client, finding, on_behalf_of="Dewi Lestari").status_code == 200
    again = client.get(f"/api/findings/{finding.id}/risk-acceptance/record")
    assert again.status_code == 200, again.text
    assert json.loads(again.json()["statement"])["acceptance"]["on_behalf_of"] == "Dewi Lestari"


def test_a_report_says_when_a_risk_was_accepted(client, db, make_user, login, make_target) -> None:
    target = make_target(ready=True)
    finding = _finding(db, target, "Missing rate limit")
    login(make_user(Role.LEAD))
    assert _accept(client, finding).status_code == 200
    (entry,) = _entries(db, risk_acceptance.ACCEPTED, finding)

    data = _dataset(db, target.project_id)
    (row,) = data["acceptances"]
    assert row["accepted_at"] == entry.created_at.isoformat() and row["until"] == UNTIL
    day = entry.created_at.strftime("%d %b %Y")
    page = _text(html_r.render_html(data, "technical", "en"))
    assert "Accepted on" in page and day in page[page.index("Accepted on") :]
    word = _docx_text(docx_report.render_docx(data, "technical", "en"))
    assert "accepted on" in word.lower() and day in word
    assert "Diterima pada" in _text(
        html_r.render_html(_dataset(db, target.project_id, "id"), "technical", "id")
    )
