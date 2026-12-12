"""A finding's retests on record are printed with it (app/reporting/dataset.py,
``_attach_retests``): how it was retested, by whom, when, in which round and
with what outcome, in the PDF's page, the Word report and the JSON export."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import select

from app import claims
from app.enums import ReportKind, ReportLang
from app.models import Finding, FindingRetest, Project, RetestRound, User
from app.rbac import Role
from app.reporting import docx_report
from app.reporting import html as html_r
from app.reporting.dataset import build_dataset
from tests.test_claim_words import _finding, _gen, _release
from tests.test_finding_work import _manual
from tests.test_report_firm import _docx_text, _text
from tests.test_retests import _by_hand

MEETS, _ATTESTED = claims.WORDS["en"]


def _dataset(db, project_id, lang: str = "en", by: User | None = None) -> dict:
    db.expire_all()
    return build_dataset(
        db,
        db.get(Project, project_id),
        lang,
        by or db.scalars(select(User)).first(),
        with_proof=True,
    )


def _scene(db, make_user, login, make_target):
    target = make_target(ready=True)
    lead = make_user(Role.LEAD, email="priya@example.test")
    lead.name = "Priya Raman"
    db.commit()
    c = login(lead)
    made = _manual(c, target, evidence="Order 8 came back to customer 7's session")
    return target, lead, c, uuid.UUID(made["id"])


def _round(db, target, lead, name: str) -> RetestRound:
    row = RetestRound(
        project_id=target.project_id,
        target_id=target.id,
        name=name,
        scope="target",
        statuses=[],
        started_by=lead.id,
    )
    db.add(row)
    db.commit()
    return row


def test_a_finding_s_retests_are_printed_with_who_when_round_and_outcome(
    client, db, make_user, login, make_target
) -> None:
    target, lead, c, fid = _scene(db, make_user, login, make_target)
    other = _manual(c, target, title="A second finding nobody retested", evidence="Seen once")

    note = "Asked for order 8 as the other customer: served."
    assert _by_hand(c, fid, "still_there", note).status_code == 201
    # The engine's, of a round: started by a person, ended with a verdict.
    round_ = _round(db, target, lead, "After the March fix")
    db.add(
        FindingRetest(
            finding_id=fid,
            kind="engine",
            outcome="fixed",
            performed_by=lead.id,
            round_id=round_.id,
            status_before="fix_claimed",
            status_after="remediated",
            created_at=datetime(2027, 3, 9, 8, 0, tzinfo=UTC),
            finished_at=datetime(2027, 3, 9, 8, 2, tzinfo=UTC),
        )
    )
    db.commit()

    data = _dataset(db, target.project_id)
    rows = {f["id"]: f for f in data["findings"] + data["leads"] + data["not_observed"]}
    mine = rows[str(fid)]["retests"]
    assert rows[other["id"]]["retests"] == []
    # Oldest first, each with how, who, when, round and outcome.
    by_hand, engine = sorted(mine, key=lambda r: r["kind"], reverse=True)
    assert (by_hand["kind"], by_hand["outcome"], by_hand["by"]) == (
        "person",
        "still_there",
        "Priya Raman",
    )
    assert by_hand["note"] == note and by_hand["round"] == "" and by_hand["round_id"] is None
    assert by_hand["started_at"] and by_hand["status_after"] == "open"
    assert engine == {
        "kind": "engine",
        "outcome": "fixed",
        "by": "Priya Raman",
        "started_at": "2027-03-09T08:00:00+00:00",
        "finished_at": "2027-03-09T08:02:00+00:00",
        "round_id": str(round_.id),
        "round": "After the March fix",
        "status_before": "fix_claimed",
        "status_after": "remediated",
        "note": "",
    }

    # The page the PDF is printed from.
    page = _text(html_r.render_html(data, "technical", "en"))
    assert page.count("Retest record") == 1  # the finding nobody retested has none
    for said in (
        "By hand",
        "Seen again",
        note,
        "The check, run again",
        "After the March fix",
        "09 Mar 2027",
        "Not seen again. Status Fix claimed → Remediated",
        "Priya Raman",
    ):
        assert said in page, said
    # The Word report says the same.
    word = _docx_text(docx_report.render_docx(data, "technical", "en"))
    for said in (
        "Retest record",
        "By hand",
        "Seen again",
        note,
        "The check, run again",
        "After the March fix",
        "09 Mar 2027",
        "Not seen again. Status Fix claimed → Remediated",
    ):
        assert said.lower() in word.lower(), said
    assert word.count("By hand") == 1

    # In Bahasa Indonesia, in both.
    data_id = _dataset(db, target.project_id, "id")
    page_id = _text(html_r.render_html(data_id, "technical", "id"))
    word_id = _docx_text(docx_report.render_docx(data_id, "technical", "id"))
    for said in ("Secara manual", "Terlihat lagi", "Pemeriksaan dijalankan lagi", "Putaran"):
        assert said in page_id and said.lower() in word_id.lower(), said

    # The JSON export carries the same records under the finding.
    made = c.post(
        f"/api/projects/{target.project_id}/reports",
        json={"kind": ReportKind.TECHNICAL.value, "format": "json", "lang": ReportLang.EN.value},
    )
    assert made.status_code == 201, made.text
    export = c.get(f"/api/reports/{made.json()['id']}/download").json()
    exported = {f["id"]: f for f in export["findings"] + export["leads"] + export["not_observed"]}
    assert exported[str(fid)]["retests"] == mine


def test_a_client_viewer_s_report_does_not_say_who_retested(
    client, db, make_user, login, make_target
) -> None:
    target, _lead, c, fid = _scene(db, make_user, login, make_target)
    assert _by_hand(c, fid, "still_there", "Asked for it again by hand: served.").status_code == 201
    viewer = make_user(Role.CLIENT_VIEWER, email="client@example.test")
    data = _dataset(db, target.project_id, by=viewer)
    rows = [f for f in data["findings"] + data["leads"] + data["not_observed"] if f["retests"]]
    assert [r["by"] for row in rows for r in row["retests"]] == [""]
    # The row names nobody: by whom and in which round are both a dash.
    assert "By hand — — Seen again" in _text(html_r.render_html(data, "technical", "en"))
    named = _dataset(db, target.project_id)
    assert "By hand Priya Raman — Seen again" in _text(html_r.render_html(named, "technical", "en"))


def test_a_retest_note_with_a_claim_word_holds_the_release(
    client, db, make_user, login, make_target
):
    lead = make_user(Role.LEAD)
    target = make_target(ready=True)
    login(lead)
    finding = _finding(db, target, "Weak password rule")
    db.add(
        FindingRetest(
            finding_id=finding.id,
            kind="person",
            outcome="still_there",
            note=f"Tried a one-letter password again: taken. Not PCI DSS {MEETS}.",
            performed_by=lead.id,
            status_before="open",
            status_after="open",
        )
    )
    # The engine's own reason is the product's text and is not read here.
    db.add(FindingRetest(finding_id=finding.id, kind="engine", outcome="inconclusive", note="x"))
    db.commit()
    made = _gen(client, target.project_id)
    refused = _release(client, made["id"])
    assert refused.status_code == 409, refused.text
    detail = refused.json()["detail"]
    assert f'"{MEETS}"' in detail
    assert 'the note of a retest of the finding "Weak password rule"' in detail

    row = db.scalars(select(FindingRetest).where(FindingRetest.kind == "person")).one()
    row.note = "Tried a one-letter password again: taken."
    db.commit()
    again = _gen(client, target.project_id)
    assert _release(client, again["id"]).status_code == 200
    assert db.get(Finding, finding.id) is not None
