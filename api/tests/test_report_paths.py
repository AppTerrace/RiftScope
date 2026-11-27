"""What a report says beyond its list of findings (plan item 5.3): which
finding was reached from what an earlier test had learned, how to see a
finding again, and a High or Critical lead described — as unconfirmed —
where a reader will meet it."""

from app.enums import Confidence, FindingStatus, Severity
from app.rbac import Role
from app.scanning import exchanges, followups
from tests.test_reports import _gen, _ready_scannable_target, _scan

LED = "the database an error named: MySQL @ GET /item id"


def _dataset(db, project_id, **kw):
    from app.models import Project, User
    from app.reporting.dataset import build_dataset

    db.expire_all()
    return build_dataset(db, db.get(Project, project_id), "en", db.query(User).first(), **kw)


def _scanned(client, make_user, login, make_project, db, vuln_server):
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.LEAD))
    _scan(client, target.id)
    return target


def test_what_led_to_a_finding_is_read_from_where_it_was_written() -> None:
    said = followups.reached("HTTP 500: You have an error in your SQL syntax", LED)
    assert followups.led_by(said) == LED
    # A finding nothing led to, and text that only looks like the sentence.
    assert followups.led_by("HTTP 500: You have an error in your SQL syntax") == ""
    assert followups.led_by("Reached by a follow-up: something else") == ""
    assert followups.led_by(None) == ""


def test_a_report_lists_the_findings_a_follow_up_reached_with_what_led_there(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    from app.models import Finding
    from app.reporting import html as html_r

    target = _scanned(client, make_user, login, make_project, db, vuln_server)
    plain = _dataset(db, target.project_id)
    assert plain["attack_paths"] == []
    assert "Attack paths" not in html_r.render_html(plain, "technical", "en")

    established = [f for f in plain["findings"]]
    reached = db.get(Finding, established[0]["id"])
    reached.evidence = followups.reached(reached.evidence or "seen", LED)
    db.commit()

    data = _dataset(db, target.project_id)
    (path,) = data["attack_paths"]
    assert path["led_by"] == LED and path["title"] == reached.title
    assert path["ref"] == next(f["ref"] for f in data["findings"] if f["id"] == str(reached.id))
    page = html_r.render_html(data, "technical", "en")
    assert "Attack paths" in page and "1 path" in page
    assert "Learned first" in page and "Then shown there" in page
    assert page.count("the database an error named: MySQL") >= 2  # the section, and the finding
    assert "What led to it" in page
    assert "Jalur serangan" in html_r.render_html(data, "technical", "id")
    # The executive report is not where a chain of tests is told.
    assert "Attack paths" not in html_r.render_html(data, "executive", "en")
    assert _gen(client, target.project_id, "technical", "docx").status_code == 201


def test_a_report_gives_the_steps_to_see_a_finding_again(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    from app.models import Finding, FindingExchange
    from app.reporting import html as html_r

    target = _scanned(client, make_user, login, make_project, db, vuln_server)
    first = _dataset(db, target.project_id)["findings"][0]
    finding = db.get(Finding, first["id"])
    db.query(FindingExchange).filter(FindingExchange.finding_id == finding.id).delete()
    db.add_all(
        [
            FindingExchange(
                finding_id=finding.id,
                position=0,
                role=exchanges.COMPARED,
                method="GET",
                url="http://localhost/item?id=5",
                request_headers=[["Cookie", "session=«masked»"]],
                status=200,
            ),
            FindingExchange(
                finding_id=finding.id,
                position=1,
                role=exchanges.PROOF,
                method="GET",
                url="http://localhost/item?id=5'",
                request_headers=[["Cookie", "session=«masked»"]],
                status=500,
            ),
        ]
    )
    db.commit()

    without = _dataset(db, target.project_id)
    assert all(f["steps"] == [] for f in without["findings"])  # only a report that prints proof
    data = _dataset(db, target.project_id, with_proof=True)
    steps = next(f for f in data["findings"] if f["id"] == str(finding.id))["steps"]
    assert [s["n"] for s in steps] == [1, 2]
    assert "compared with" in steps[0]["says"] and "HTTP 200" in steps[0]["says"]
    assert "shows it" in steps[1]["says"] and "HTTP 500" in steps[1]["says"]
    assert steps[1]["curl"].startswith("curl -i -X GET ") and "id=5" in steps[1]["curl"]
    page = html_r.render_html(data, "technical", "en")
    assert "To see it again" in page and "curl -i -X GET" in page
    # What was masked stays masked in a command a person is handed.
    assert "«masked»" in "".join(s["curl"] for s in steps) or "Cookie" not in steps[1]["curl"]


def test_a_high_lead_is_described_as_unconfirmed_and_counted_in_nothing(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    from app.models import Finding
    from app.reporting import html as html_r

    target = _scanned(client, make_user, login, make_project, db, vuln_server)
    before = _dataset(db, target.project_id)
    row = db.get(Finding, before["findings"][0]["id"])
    other = db.get(Finding, before["findings"][1]["id"])
    # An engine that was not sure, and nobody has looked: two leads, one High.
    for f, severity in ((row, Severity.HIGH), (other, Severity.LOW)):
        f.status, f.confidence, f.is_manual, f.severity = (
            FindingStatus.OPEN,
            Confidence.MEDIUM,
            False,
            severity,
        )
    db.commit()

    data = _dataset(db, target.project_id, with_proof=True)
    leads = {f["id"]: f for f in data["leads"]}
    already = {f["id"] for f in before["leads"]}
    assert set(leads) == already | {str(row.id), str(other.id)}
    assert leads[str(row.id)].get("unconfirmed") is True
    assert not leads[str(other.id)].get("unconfirmed")
    high_before = before["stats"]["leads_high"]
    assert data["stats"]["leads"] == len(already) + 2
    high = data["stats"]["leads_high"]
    assert high == high_before + 1
    # Counted in nothing: the figures are those of the established findings.
    assert data["stats"]["total"] == before["stats"]["total"] - 2
    assert str(row.id) not in {f["id"] for f in data["findings"]}

    page = html_r.render_html(data, "technical", "en")
    assert page.count('<article class="tic">') == len(data["findings"]) + high
    assert page.count("Unconfirmed</span>") == high
    assert "Each is unconfirmed" in page
    summary = html_r.render_html(data, "executive", "en")
    assert f"{high} of them are rated High or Critical" in summary
    assert _gen(client, target.project_id, "technical", "docx").status_code == 201
    assert _gen(client, target.project_id, "executive", "docx").status_code == 201
