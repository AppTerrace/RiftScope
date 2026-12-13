"""A lead is not a finding (app/triage.py, is_lead): what an engine reported
without being sure and nobody has looked at is listed apart, in the
application and in every report, and counted in nothing until a person
confirms it.
"""

import csv
import io
import json
import uuid
from datetime import UTC, datetime

from app import sarif, triage
from app.enums import Confidence, FindingStatus, ScanEngine, Severity
from app.models import Finding, Project, User
from app.rbac import Role
from app.reporting import dataset as dataset_mod
from app.reporting import delta as delta_mod
from app.reporting import docx_report, machine, tracker
from app.reporting import html as html_r
from app.reporting.dataset import build_dataset
from app.reporting.i18n import closure_summary
from tests import export_check


def _finding(db, target, title: str, confidence=Confidence.MEDIUM, **over) -> Finding:
    fields = {
        "project_id": target.project_id,
        "target_id": target.id,
        "fingerprint": "fp-" + uuid.uuid4().hex[:12],
        "title": title,
        "description": "What the check saw.",
        "evidence": "What the check kept of it.",
        "severity": Severity.HIGH,
        "confidence": confidence,
        "engine": ScanEngine.ZAP,
        "cwe": "CWE-89",
        "owasp_category": "A03:2021",
        "endpoint": "/orders",
        "param": "id",
        "status": FindingStatus.OPEN,
        "last_seen_at": datetime.now(UTC),
    }
    f = Finding(**{**fields, **over})
    db.add(f)
    db.commit()
    return f


def test_what_makes_a_lead() -> None:
    lead = triage.is_lead
    # Reported without certainty, and looked at by nobody.
    assert lead(FindingStatus.OPEN, Confidence.MEDIUM)
    assert lead(FindingStatus.OPEN, Confidence.LOW)
    # The engine was sure; or a person vouched for it (app/signoff.py); or a
    # person decided.
    assert not lead(FindingStatus.OPEN, Confidence.HIGH)
    assert not lead(FindingStatus.OPEN, Confidence.LOW, manual=True, signed_off=True)
    # What did not come from an engine, and nobody vouched for: an imported
    # finding, or one written with nothing behind it.
    assert lead(FindingStatus.OPEN, Confidence.HIGH, manual=True)
    for status in FindingStatus:
        if status != FindingStatus.OPEN:
            assert not lead(status, Confidence.LOW), status


def _five(db, target) -> dict[str, Finding]:
    return {
        "sure": _finding(db, target, "SQL injection, shown", Confidence.HIGH),
        "unsure": _finding(db, target, "Possible SQL injection"),
        "faint": _finding(db, target, "Digits that could be a date", Confidence.LOW),
        "confirmed": _finding(
            db, target, "Looked at and confirmed", status=FindingStatus.CONFIRMED
        ),
        # A person wrote it with its evidence, which is their sign-off.
        "by hand": _finding(
            db,
            target,
            "Written down by a tester",
            is_manual=True,
            signed_off_at=datetime.now(UTC),
            signed_off_origin="person",
        ),
    }


def test_a_report_carries_what_is_established_and_lists_the_leads_apart(
    make_user, make_target, db
) -> None:
    target = make_target(ready=True)
    made = _five(db, target)
    db.expire_all()
    project = db.get(Project, target.project_id)
    author = make_user(Role.LEAD)
    data = build_dataset(db, project, "en", author, with_proof=True)

    in_body = {f["title"] for f in data["findings"]}
    assert in_body == {made[k].title for k in ("sure", "confirmed", "by hand")}
    assert [f["title"] for f in data["leads"]] == [
        "Digits that could be a date",
        "Possible SQL injection",
    ]
    assert [f["ref"] for f in data["leads"]] == ["LEAD-001", "LEAD-002"]
    assert all(f["ref"].startswith("RS-") for f in data["findings"])
    # Counted in nothing: the totals, the open findings, the rating's
    # severities, the matrix and the categories are of the three.
    stats = data["stats"]
    assert (stats["total"], stats["open"], stats["leads"]) == (3, 3, 2)
    assert stats["by_severity"]["high"] == 3
    assert sum(sum(row.values()) for row in data["matrix"].values()) == 3
    assert sum(c["count"] for c in data["categories"]) == 3

    # The technical report: a section of their own, after the findings.
    technical = html_r.render_html(data, "technical", "en")
    assert "Leads — reported, not confirmed" in technical
    assert technical.index("Looked at and confirmed") < technical.index("LEAD-001")
    assert "They are not findings" in technical
    assert "Petunjuk — dilaporkan, belum dikonfirmasi" in html_r.render_html(
        build_dataset(db, project, "id", author), "technical", "id"
    )
    # The executive report says how many there are, and shows none of them.
    executive = html_r.render_html(data, "executive", "en")
    assert "2 further observation(s) are leads" in executive
    assert "Possible SQL injection" not in executive
    # The Word report, the same.
    from docx import Document

    doc = Document(io.BytesIO(docx_report.render_docx(data, "technical", "en")))
    text = "\n".join(p.text for p in doc.paragraphs)
    assert "Leads — reported, not confirmed (2)" in text
    cells = "\n".join(c.text for t in doc.tables for row in t.rows for c in row.cells)
    assert "LEAD-002" in cells and "Medium · OWASP ZAP" in cells
    # A closure letter says they were not reviewed.
    assert "2 lead(s)" in closure_summary("en", stats)

    # The tracker holds no lead: nobody's task yet.
    rows = list(csv.reader(io.StringIO(tracker.csv_bytes(data, "en").decode("utf-8-sig"))))
    assert {row[1] for row in rows[1:]} == in_body
    # The JSON export carries them under their own name; SARIF as results to
    # be reviewed, which fail no build.
    exported = json.loads(machine.json_bytes(export_check.whole(data)))
    assert len(exported["findings"]) == 3 and len(exported["leads"]) == 2
    results = json.loads(machine.sarif_bytes(data))["runs"][0]["results"]
    assert [(r.get("kind"), r["level"]) for r in results] == [
        (None, "error"),
        (None, "error"),
        (None, "error"),
        ("review", "none"),
        ("review", "none"),
    ]


def test_a_report_without_leads_says_nothing_of_them(make_user, make_target, db) -> None:
    """The sound twin: every finding established."""
    target = make_target(ready=True)
    _finding(db, target, "SQL injection, shown", Confidence.HIGH)
    db.expire_all()
    project = db.get(Project, target.project_id)
    data = build_dataset(db, project, "en", make_user(Role.LEAD))
    assert data["leads"] == [] and data["stats"]["leads"] == 0
    for kind in ("technical", "executive"):
        page = html_r.render_html(data, kind, "en")
        assert "Leads — reported" not in page and "are leads" not in page
    assert "lead(s)" not in closure_summary("en", data["stats"])


def test_confirming_a_lead_makes_it_a_finding_and_dismissing_it_keeps_the_record(
    client, make_user, login, make_target, db
) -> None:
    target = make_target(ready=True)
    made = _five(db, target)
    login(make_user(Role.LEAD))

    rows = {f["title"]: f for f in client.get(f"/api/targets/{target.id}/findings").json()}
    assert {t for t, f in rows.items() if f["lead"]} == {
        "Possible SQL injection",
        "Digits that could be a date",
    }
    # The queue asks for the leads alone, or for what is established.
    only = client.get("/api/findings?lead=true")
    assert {f["title"] for f in only.json()} == {
        "Possible SQL injection",
        "Digits that could be a date",
    }
    assert only.headers["X-Total-Count"] == "2"
    assert len(client.get("/api/findings?lead=false").json()) == 3
    summary = client.get("/api/findings/summary").json()
    assert (summary["total"], summary["leads"]) == (5, 2)
    one = client.get(f"/api/findings/{made['unsure'].id}").json()
    assert one["lead"] is True

    r = client.patch(f"/api/findings/{made['unsure'].id}", json={"status": "confirmed"})
    assert r.status_code == 200 and r.json()["lead"] is False
    r = client.patch(f"/api/findings/{made['faint'].id}", json={"status": "false_positive"})
    assert r.status_code == 200 and r.json()["lead"] is False

    db.expire_all()
    project = db.get(Project, target.project_id)
    data = build_dataset(db, project, "en", db.query(User).first())
    assert data["leads"] == []
    by_title = {f["title"]: f["status"] for f in data["findings"]}
    assert by_title["Possible SQL injection"] == "confirmed"
    # A person's "no" is part of the record, as it always was.
    assert by_title["Digits that could be a date"] == "false_positive"
    assert data["stats"]["false_positive"] == 1


def test_a_lead_the_newest_scan_no_longer_reports_is_in_no_list(
    make_user, make_target, db, monkeypatch
) -> None:
    target = make_target(ready=True)
    gone = _finding(db, target, "Possible SQL injection")
    stays = _finding(db, target, "SQL injection, shown", Confidence.HIGH)
    gone_id = gone.id
    monkeypatch.setattr(dataset_mod, "in_latest_scan", lambda f, latest, apk=None: f.id != gone_id)
    db.expire_all()
    project = db.get(Project, target.project_id)
    data = build_dataset(db, project, "en", make_user(Role.LEAD))
    assert [f["id"] for f in data["findings"]] == [str(stays.id)]
    assert data["leads"] == [] and data["not_observed"] == []


def test_a_delta_says_which_findings_of_the_earlier_report_are_leads_now() -> None:
    """A report made before leads were set apart counted them as open."""

    def row(fid: str, status: str = "open") -> dict:
        return {"id": fid, "status": status, "severity": "high", "priority": "p2", "title": fid}

    base = delta_mod.build_snapshot({"findings": [row("kept"), row("unsure")]})
    now = {"findings": [row("kept")], "not_observed": [], "leads": [row("unsure")]}
    d = delta_mod.compute_delta(now, base)
    assert [f["id"] for f in d["now_leads"]] == ["unsure"] and d["removed"] == []
    assert (d["open_base"], d["open_now"], d["net_change"]) == (2, 1, -1)
    assert delta_mod.left_the_body(d) == [("delta.now_leads", [row("unsure")])]
    # A lead no earlier report counted moves nothing.
    d = delta_mod.compute_delta(now, delta_mod.build_snapshot({"findings": [row("kept")]}))
    assert d["now_leads"] == [] and d["net_change"] == 0 and delta_mod.left_the_body(d) == []


def test_ci_sarif_marks_a_lead_for_review_and_fails_no_build_on_it(make_target, db) -> None:
    target = make_target(ready=True)
    sure = _finding(db, target, "SQL injection, shown", Confidence.HIGH)
    unsure = _finding(db, target, "Possible SQL injection")
    doc = sarif.build([sure, unsure], {target.id: target}, public_url="")
    by_id = {r["properties"]["id"]: r for r in doc["runs"][0]["results"]}
    first, second = by_id[str(sure.id)], by_id[str(unsure.id)]
    assert first["level"] == "error" and "kind" not in first
    assert first["properties"]["lead"] is False
    assert (second["kind"], second["level"]) == ("review", "none")
    assert second["properties"]["lead"] is True


def test_a_new_lead_leaves_a_report_up_to_date_and_confirming_one_does_not(
    make_user, make_target, db
) -> None:
    """A stored report is up to date while one made now would list the same
    findings in the same state (app/reporting/freshness.py). A lead is in no
    report's body, so it is not part of that comparison either."""
    from app.models import Report
    from app.reporting import freshness

    target = make_target(ready=True)
    _finding(db, target, "SQL injection, shown", Confidence.HIGH)
    unsure = _finding(db, target, "Possible SQL injection")
    db.expire_all()
    project = db.get(Project, target.project_id)
    data = build_dataset(db, project, "en", make_user(Role.LEAD))
    report = Report(snapshot=delta_mod.build_snapshot(data), scope_targets=[])
    assert freshness.up_to_date(report, freshness.current_findings(db, project.id))

    # Another lead arrives: the report still says what one made now would.
    _finding(db, target, "Digits that could be a date", Confidence.LOW)
    assert freshness.up_to_date(report, freshness.current_findings(db, project.id))

    # A person confirms one: a report made now would carry it.
    db.get(Finding, unsure.id).status = FindingStatus.CONFIRMED
    db.commit()
    assert not freshness.up_to_date(report, freshness.current_findings(db, project.id))
