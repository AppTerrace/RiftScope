"""'What changed' on a completed scan, scan comparison, and paged scan lists."""

import uuid
from datetime import UTC, datetime, timedelta

from app.enums import (
    Confidence,
    FindingStatus,
    ScanEngine,
    ScanIntensity,
    ScanProfile,
    ScanStatus,
    Severity,
)
from app.models import Finding, Scan
from app.rbac import Role
from app.scanning import changes
from tests.test_scans import _ready_scannable_target, _run_full_scan


def _scan(db, target, *, finished_minutes_ago: int, checks: list[str], **kw) -> Scan:
    now = datetime.now(UTC)
    scan = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=target.created_by,
        status=ScanStatus.COMPLETED,
        profile=ScanProfile.FULL,
        intensity=ScanIntensity.ACTIVE,
        severity_floor=kw.pop("severity_floor", Severity.INFO),
        test_classes=checks,
        engines={c: {"available": True, "complete": True, "findings": 0} for c in checks},
        finished_at=now - timedelta(minutes=finished_minutes_ago),
        **kw,
    )
    db.add(scan)
    db.flush()
    return scan


def _finding(db, target, first_scan: Scan, title: str, test_class: str, **kw) -> Finding:
    f = Finding(
        project_id=target.project_id,
        target_id=target.id,
        fingerprint=uuid.uuid4().hex,
        title=title,
        severity=kw.pop("severity", Severity.LOW),
        confidence=Confidence.MEDIUM,
        engine=ScanEngine.BASELINE,
        test_class=test_class,
        endpoint=kw.pop("endpoint", "/"),
        first_scan_id=first_scan.id,
        last_scan_id=first_scan.id,
        last_seen_at=datetime.now(UTC),
        **kw,
    )
    db.add(f)
    db.flush()
    return f


def test_summary_tells_new_reopened_and_gone_apart(db, make_target) -> None:
    target = make_target(ready=True)
    both = ["security_headers", "open_redirect"]
    prev = _scan(db, target, finished_minutes_ago=60, checks=both)
    still = _finding(db, target, prev, "Missing header", "security_headers")
    fixed = _finding(db, target, prev, "Open redirect", "open_redirect", severity=Severity.HIGH)
    regressed = _finding(
        db, target, prev, "Cookie flag", "security_headers", status=FindingStatus.REOPENED
    )
    manual = _finding(db, target, prev, "Manual note", "", is_manual=True)
    prev.finding_ids = [str(still.id), str(fixed.id), str(manual.id)]
    now = _scan(db, target, finished_minutes_ago=0, checks=both)
    fresh = _finding(db, target, now, "Verbose error", "security_headers", severity=Severity.MEDIUM)
    now.finding_ids = [str(still.id), str(regressed.id), str(fresh.id)]
    db.commit()

    # `regressed` was closed as fixed before this run saw it again.
    before = {str(still.id): "open", str(fixed.id): "open", str(regressed.id): "closed"}
    summary = changes.summarize(db, now, before)

    assert summary["previous_scan_id"] == str(prev.id)
    assert summary["counts"] == {
        "new": 1,
        "reopened": 1,
        "no_longer_observed": 1,
        "unchanged": 1,
        "not_checked": 1,  # the manual finding: a scan never re-observes those
        # What the false-positive rules did with the new findings: nothing here.
        "suppressed_by_rule": 0,
        "rule_suggested": 0,
    }
    assert [f["title"] for f in summary["new"]] == ["Verbose error"]
    assert [f["title"] for f in summary["reopened"]] == ["Cookie flag"]
    gone = summary["no_longer_observed"]
    assert [f["title"] for f in gone] == ["Open redirect"]
    assert gone[0]["severity"] == "high" and gone[0]["id"] == str(fixed.id)


def test_a_narrower_scan_does_not_report_what_it_did_not_look_for_as_gone(db, make_target) -> None:
    target = make_target(ready=True)
    prev = _scan(db, target, finished_minutes_ago=60, checks=["security_headers", "open_redirect"])
    header = _finding(db, target, prev, "Missing header", "security_headers")
    redirect = _finding(db, target, prev, "Open redirect", "open_redirect")
    deep = _finding(db, target, prev, "Deep page header", "security_headers", endpoint="/admin")
    prev.finding_ids = [str(header.id), str(redirect.id), str(deep.id)]
    # This run: only the header check, High and above only, base URL only.
    quick = _scan(
        db,
        target,
        finished_minutes_ago=0,
        checks=["security_headers"],
        severity_floor=Severity.HIGH,
    )
    db.commit()
    summary = changes.summarize(db, quick, {})
    # Not run (redirect), below the floor (header), never visited (deep): none is "gone".
    assert summary["counts"]["no_longer_observed"] == 0
    assert summary["counts"]["not_checked"] == 3
    assert summary["no_longer_observed"] == []

    # The same findings, missed by a scan that did look: they are gone.
    quick.status = ScanStatus.FAILED  # so the next comparison is against `prev` again
    full = _scan(db, target, finished_minutes_ago=0, checks=["security_headers", "open_redirect"])
    db.commit()
    again = changes.summarize(db, full, {})
    assert {f["title"] for f in again["no_longer_observed"]} == {"Missing header", "Open redirect"}
    assert again["counts"]["not_checked"] == 1  # /admin was still not visited


def test_completed_scans_carry_their_change_summary(
    client, make_user, login, make_project, db, vuln_server
) -> None:
    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    first = _run_full_scan(client, target.id, intensity="passive")
    assert first["status"] == "completed"
    s1 = first["summary"]
    assert s1["previous_scan_id"] is None
    assert s1["counts"]["new"] == first["findings_total"] > 0
    assert s1["counts"]["reopened"] == s1["counts"]["no_longer_observed"] == 0
    assert len(s1["new"]) == first["findings_total"]

    # Someone closes one as fixed; the next run sees it again.
    closed = db.query(Finding).filter(Finding.target_id == target.id).first()
    closed.status = FindingStatus.CLOSED
    db.commit()

    second = _run_full_scan(client, target.id, intensity="passive")
    s2 = second["summary"]
    assert s2["previous_scan_id"] == first["id"]
    assert s2["counts"]["new"] == 0
    assert s2["counts"]["reopened"] == second["findings_reopened"] == 1
    assert s2["reopened"][0]["id"] == str(closed.id)
    assert s2["reopened"][0]["status"] == "reopened"
    assert s2["counts"]["unchanged"] == second["findings_total"] - 1
    assert s2["counts"]["no_longer_observed"] == 0

    # A Quick scan keeps only High and above: what it filtered out is not "gone".
    quick = _run_full_scan(client, target.id, profile="quick", intensity="passive")
    s3 = quick["summary"]
    assert s3["previous_scan_id"] == second["id"]
    assert s3["counts"]["no_longer_observed"] == 0
    assert s3["counts"]["not_checked"] == second["findings_total"] - quick["findings_total"] > 0
    # The row in a list carries it too.
    row = client.get(f"/api/targets/{target.id}/scans").json()[0]
    assert row["id"] == quick["id"] and row["summary"]["counts"] == s3["counts"]


def test_compare_two_scans_of_a_target(client, make_user, login, db, make_target) -> None:
    target = make_target(ready=True)
    a = _scan(db, target, finished_minutes_ago=60, checks=["security_headers"])
    b = _scan(db, target, finished_minutes_ago=0, checks=["security_headers"])
    shared = _finding(db, target, a, "Shared", "security_headers", severity=Severity.MEDIUM)
    only_a = _finding(db, target, a, "Only in A", "security_headers", status=FindingStatus.CLOSED)
    only_b = _finding(db, target, b, "Only in B", "security_headers", severity=Severity.CRITICAL)
    a.finding_ids = [str(shared.id), str(only_a.id), str(uuid.uuid4())]  # one since deleted
    b.finding_ids = [str(shared.id), str(only_b.id)]
    other_target = make_target(ready=True)
    elsewhere = _scan(db, other_target, finished_minutes_ago=0, checks=["security_headers"])
    db.commit()

    login(make_user(Role.TESTER))
    r = client.get(f"/api/scans/{a.id}/compare/{b.id}")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["a"]["id"] == str(a.id) and body["b"]["id"] == str(b.id)
    assert [(f["title"], f["status"]) for f in body["only_a"]] == [("Only in A", "closed")]
    assert [(f["title"], f["severity"]) for f in body["only_b"]] == [("Only in B", "critical")]
    assert [f["title"] for f in body["both"]] == ["Shared"]

    assert client.get(f"/api/scans/{a.id}/compare/{a.id}").status_code == 422
    assert client.get(f"/api/scans/{a.id}/compare/{elsewhere.id}").status_code == 422
    assert client.get(f"/api/scans/{a.id}/compare/{uuid.uuid4()}").status_code == 404


def test_compare_is_scope_checked(client, make_user, login, db, make_target) -> None:
    from app.models import Organization

    target = make_target(ready=True)
    a = _scan(db, target, finished_minutes_ago=60, checks=["security_headers"])
    b = _scan(db, target, finished_minutes_ago=0, checks=["security_headers"])
    other_org = Organization(name="Someone Else", notes="")
    db.add(other_org)
    db.commit()
    # A user pinned to another organization cannot see this target's scans.
    login(make_user(Role.TESTER, email="outsider@example.test", organization_id=other_org.id))
    assert client.get(f"/api/scans/{a.id}/compare/{b.id}").status_code == 404
    client.post("/api/auth/logout")
    # And comparing needs targets:read at all.
    login(make_user(Role.CLIENT_VIEWER))
    assert client.get(f"/api/scans/{a.id}/compare/{b.id}").status_code == 403


def test_scan_lists_are_paged_with_a_total(client, make_user, login, db, make_target) -> None:
    target = make_target(ready=True)
    now = datetime.now(UTC)
    for i in range(7):
        db.add(
            Scan(
                project_id=target.project_id,
                target_id=target.id,
                requested_by=target.created_by,
                status=ScanStatus.COMPLETED,
                created_at=now - timedelta(minutes=i),
                findings_total=i,
            )
        )
    db.commit()
    login(make_user(Role.TESTER))

    for url in (
        "/api/scans",
        f"/api/targets/{target.id}/scans",
        f"/api/projects/{target.project_id}/scans",
    ):
        # Without parameters: a plain list, as before, with the total alongside.
        r = client.get(url)
        assert r.status_code == 200 and isinstance(r.json(), list)
        assert len(r.json()) == 7 and r.headers["X-Total-Count"] == "7"
        assert [s["findings_total"] for s in r.json()] == list(range(7))  # newest first

        page = client.get(url, params={"limit": 3, "offset": 3})
        assert [s["findings_total"] for s in page.json()] == [3, 4, 5]
        assert page.headers["X-Total-Count"] == "7"
        assert client.get(url, params={"limit": 3, "offset": 6}).json()[0]["findings_total"] == 6
        assert client.get(url, params={"offset": 50}).json() == []
        assert client.get(url, params={"limit": 0}).status_code == 422
        assert client.get(url, params={"limit": 1001}).status_code == 422
        assert client.get(url, params={"offset": -1}).status_code == 422


def test_the_dashboard_list_keeps_a_kind_and_statuses(
    client, make_user, login, db, make_target
) -> None:
    """The Scans page lists the scans that stand alone and the rounds of
    pentests apart, each with its own total, and asks for the runs under way
    by their statuses."""
    from app.models import Pentest

    target = make_target(ready=True)
    pentest = Pentest(project_id=target.project_id, target_id=target.id, status="open")
    db.add(pentest)
    db.flush()
    now = datetime.now(UTC)

    def add(status: ScanStatus, minutes_ago: int, **kw) -> None:
        db.add(
            Scan(
                project_id=target.project_id,
                target_id=target.id,
                requested_by=target.created_by,
                status=status,
                created_at=now - timedelta(minutes=minutes_ago),
                **kw,
            )
        )

    add(ScanStatus.RUNNING, 0)
    add(ScanStatus.COMPLETED, 1)
    add(ScanStatus.QUEUED, 2)
    add(ScanStatus.COMPLETED, 3, pentest_id=pentest.id, round=1)
    add(ScanStatus.AWAITING_APPROVAL, 4, pentest_id=pentest.id, round=2)
    db.commit()
    login(make_user(Role.TESTER))

    def listed(**params) -> tuple[list[str], str]:
        r = client.get("/api/scans", params=params)
        assert r.status_code == 200, r.text
        return [s["status"] for s in r.json()], r.headers["X-Total-Count"]

    assert listed() == (["running", "completed", "queued", "completed", "awaiting_approval"], "5")
    assert listed(kind="scan") == (["running", "completed", "queued"], "3")
    assert listed(kind="pentest") == (["completed", "awaiting_approval"], "2")
    # A status given more than once keeps any of them; the total counts what is kept.
    assert listed(status=["running", "queued", "awaiting_approval"]) == (
        ["running", "queued", "awaiting_approval"],
        "3",
    )
    assert listed(kind="scan", status=["completed"]) == (["completed"], "1")
    assert listed(kind="scan", status=["completed"], limit=1, offset=1) == ([], "1")
    assert client.get("/api/scans", params={"kind": "round"}).status_code == 422
    assert client.get("/api/scans", params={"status": "sleeping"}).status_code == 422
