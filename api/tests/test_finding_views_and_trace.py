"""What the web's Findings pages read: which runs report a finding (found by,
last seen by), the saved views of the queue and their counts, and the reports
of every project listed together."""

from app.enums import FindingStatus, ReportFormat, ReportKind, ReportLang
from app.models import Pentest, Report
from app.rbac import Role
from tests.test_scan_changes import _finding, _scan


def _pentest(db, target) -> Pentest:
    p = Pentest(project_id=target.project_id, target_id=target.id, status="open")
    db.add(p)
    db.flush()
    return p


def test_a_finding_says_which_runs_report_it(client, db, make_target, make_user, login) -> None:
    target = make_target(ready=True)
    target.label = "Shop web"
    p = _pentest(db, target)
    round_one = _scan(
        db, target, finished_minutes_ago=200, checks=["injection_probes"], pentest_id=p.id, round=1
    )
    later = _scan(db, target, finished_minutes_ago=10, checks=["injection_probes"])
    found = _finding(db, target, round_one, "SQL injection in search", "injection_probes")
    found.last_scan_id = later.id
    developer = make_user(Role.DEVELOPER, email="dev@example.test")
    found.assignee_id = developer.id
    manual = _finding(db, target, round_one, "Noted by hand", "", is_manual=True)
    manual.first_scan_id = manual.last_scan_id = None
    db.commit()
    login(make_user(Role.ADMIN, email="admin@example.test"))

    rows = {r["title"]: r for r in client.get(f"/api/targets/{target.id}/findings").json()}
    row = rows["SQL injection in search"]
    assert row["target_label"] == "Shop web"
    assert row["assignee_id"] == str(developer.id) and row["assignee_name"] == "Developer"
    assert row["found_by"]["scan_id"] == str(round_one.id)
    assert row["found_by"]["pentest_id"] == str(p.id) and row["found_by"]["round"] == 1
    assert row["last_seen_by"]["scan_id"] == str(later.id) and row["last_seen_by"]["round"] is None
    # Nothing ran to report it, so nothing is named.
    assert (
        rows["Noted by hand"]["found_by"] is None and rows["Noted by hand"]["assignee_name"] == ""
    )

    detail = client.get(f"/api/findings/{found.id}").json()
    assert detail["target_label"] == "Shop web" and detail["target_hostname"] == "api.example.test"
    assert detail["found_by"]["round"] == 1 and detail["last_seen_by"]["scan_id"] == str(later.id)
    assert detail["latest_run"] == "reported"


def test_the_queue_has_saved_views_and_says_how_many_each_holds(
    client, db, make_target, make_user, login
) -> None:
    target = make_target(ready=True)
    scan = _scan(db, target, finished_minutes_ago=5, checks=["security_headers"])
    me = make_user(Role.LEAD, email="lead@example.test")
    states = {
        "a": FindingStatus.OPEN,
        "b": FindingStatus.CONFIRMED,
        "c": FindingStatus.FIX_CLAIMED,
        "d": FindingStatus.RETEST,
        "e": FindingStatus.ASSIGNED,
        "f": FindingStatus.IN_PROGRESS,
        "g": FindingStatus.CLOSED,
        "h": FindingStatus.FALSE_POSITIVE,
    }
    for title, state in states.items():
        f = _finding(db, target, scan, title, "security_headers", status=state)
        if title == "e":
            f.assignee_id = me.id
    db.commit()
    login(me)

    views = client.get("/api/findings/views").json()
    assert views == {
        "open": 6,
        "triage": 1,
        "retest": 2,
        "developers": 2,
        "mine": 1,
        "not_retested": 0,
        "closed": 2,
        "all": 8,
    }
    r = client.get("/api/findings", params={"view": "retest"})
    assert r.headers["X-Total-Count"] == "2"
    assert sorted(f["title"] for f in r.json()) == ["c", "d"]
    assert [f["title"] for f in client.get("/api/findings", params={"view": "mine"}).json()] == [
        "e"
    ]
    closed = client.get("/api/findings/summary", params={"view": "closed"}).json()
    assert closed["total"] == 2
    assert client.get("/api/findings", params={"view": "nonsense"}).status_code == 422


def test_not_re_tested_holds_what_the_latest_run_did_not_check(
    client, db, make_target, make_user, login
) -> None:
    target = make_target(ready=True)
    p = _pentest(db, target)
    round_one = _scan(
        db, target, finished_minutes_ago=300, checks=["injection_probes"], pentest_id=p.id, round=1
    )
    # The latest run asked about headers only: the injection is neither seen nor gone.
    _scan(db, target, finished_minutes_ago=5, checks=["security_headers"])
    left = _finding(db, target, round_one, "SQL injection", "injection_probes")
    left.last_seen_at = round_one.finished_at
    db.commit()
    login(make_user(Role.ADMIN, email="admin@example.test"))

    r = client.get("/api/findings", params={"view": "not_retested"})
    assert r.headers["X-Total-Count"] == "1"
    assert [f["title"] for f in r.json()] == ["SQL injection"]
    assert r.json()[0]["latest_run"] == "not_checked"
    assert client.get("/api/findings/views").json()["not_retested"] == 1
    summary = client.get("/api/findings/summary", params={"view": "not_retested"}).json()
    assert summary["total"] == 1 and summary["by_severity"]["low"] == 1


def test_reports_of_every_visible_project_are_listed_newest_first(
    client, db, make_target, make_project, make_user, login
) -> None:
    admin = make_user(Role.ADMIN, email="admin@example.test")
    first = make_target(ready=True).project_id
    second = make_project().id
    for project_id, title in ((first, "Older"), (second, "Newer")):
        db.add(
            Report(
                project_id=project_id,
                kind=ReportKind.TECHNICAL,
                format=ReportFormat.PDF,
                lang=ReportLang.EN,
                title=title,
                filename=f"{title}.pdf",
                content_type="application/pdf",
                size=1,
                data=b"x",
                finding_count=0,
                generated_by=admin.id,
            )
        )
        db.commit()
    login(admin)

    listed = client.get("/api/reports").json()
    assert [r["title"] for r in listed] == ["Newer", "Older"]
    assert all(r["project_name"] == "Q4 External Assessment" for r in listed)

    # A client viewer of no organization sees no project, so no report.
    client.post("/api/auth/logout")
    login(make_user(Role.CLIENT_VIEWER, email="client@example.test"))
    assert client.get("/api/reports").json() == []


def test_a_scan_row_names_who_asked_for_it(client, db, make_target, make_user, login) -> None:
    target = make_target(ready=True)
    lead = make_user(Role.LEAD, email="asker@example.test")
    scan = _scan(db, target, finished_minutes_ago=5, checks=["security_headers"])
    scan.requested_by = lead.id
    db.commit()
    # A tester cannot read the list of users, and still sees who asked.
    login(make_user(Role.TESTER, email="tester@example.test"))
    rows = client.get(f"/api/targets/{target.id}/scans").json()
    assert [r["requested_by_name"] for r in rows] == ["Lead"]
