"""Cross-project report search, paging, and version labels for each reader."""

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import event

from app.enums import ReportFormat, ReportKind
from app.models import Report
from app.rbac import Role
from tests.test_sign_off import _finding


def _report(project, author, now, version=1, *, draft=False, title="Regular", **changes):
    return Report(
        id=uuid.uuid4(),
        project_id=project.id,
        generated_by=author.id,
        created_at=now,
        released_at=None if draft else now,
        version=version,
        title=title,
        filename="report.json",
        content_type="application/json",
        kind=ReportKind.TECHNICAL,
        format=ReportFormat.JSON,
        data=b"{}",
        **changes,
    )


def test_filters_precede_pagination_and_totals_follow_visibility(
    client, db, login, org, make_user, make_project
):
    author = make_user(Role.LEAD)
    author.name = ""
    viewer = make_user(Role.CLIENT_VIEWER, organization_id=org.id)
    current, old, draft, closed = (make_project() for _ in range(4))
    old.name = "Archive"
    closed.restricted = True
    now = datetime.now(UTC)
    recent = [_report(current, author, now, n) for n in range(1, 501)]
    oldest = _report(old, author, now - timedelta(days=3), title="Landmark 5%_review")
    db.add_all(recent)
    db.add_all([oldest, _report(draft, author, now, draft=True), _report(closed, author, now)])
    db.commit()
    login(viewer)
    projects = client.get("/api/reports/projects").json()
    assert projects == [
        {"id": str(old.id), "name": old.name, "count": 1},
        {"id": str(current.id), "name": current.name, "count": 500},
    ]
    # All 500 recent reports have the same timestamp. The ID breaks ties.
    ids = sorted((str(r.id) for r in recent), reverse=True)
    for offset in (0, 250):
        page = client.get(f"/api/reports?limit=250&offset={offset}")
        assert page.headers["x-total-count"] == "501"
        assert [r["id"] for r in page.json()] == ids[offset : offset + 250]
    for params in (
        {"offset": 500},
        {"q": "LANDMark technical ARCHIVE", "kind": "technical"},
        {"q": "%_"},
        {"project_id": str(old.id)},
    ):
        page = client.get("/api/reports", params=params)
        assert [r["id"] for r in page.json()] == [str(oldest.id)]
    for params in (
        {"project_id": str(draft.id)},
        {"project_id": str(closed.id)},
        {"q": author.email},  # No name and no fallback email for a client viewer.
        {"q": "Landmark", "kind": "executive"},
    ):
        page = client.get("/api/reports", params=params)
        assert page.headers["x-total-count"] == "0"
        assert page.json() == []
    page = client.get("/api/reports?offset=501")
    assert page.headers["x-total-count"] == "501" and page.json() == []


def test_version_labels_agree_on_the_latest_visible_rendition(
    client, db, make_user, org, make_project, login
):
    author = make_user(Role.LEAD)
    client_user = make_user(Role.CLIENT_VIEWER, organization_id=org.id)
    project = make_project()
    now = datetime.now(UTC)
    v1 = _report(project, author, now, title="Earlier")
    v2 = _report(project, author, now, 2)
    v3 = _report(project, author, now, 3, draft=True)
    other = _report(
        project, author, now, 4, scope_targets=[{"id": str(uuid.uuid4()), "hostname": "test"}]
    )
    db.add_all([v1, v2, v3, other])
    db.commit()
    for user, expected in [
        (client_user, {1: True, 2: False, 4: False}),
        (author, {1: True, 2: True, 3: False, 4: False}),
    ]:
        login(user)
        for path in ("/api/reports", f"/api/projects/{project.id}/reports"):
            rows = client.get(path).json()
            assert {r["version"]: r["superseded"] for r in rows} == expected
            for row in rows:
                detail = client.get(f"/api/reports/{row['id']}").json()
                assert detail["superseded"] == row["superseded"]
        # The successor need not match the filter or be on this page.
        assert client.get("/api/reports?q=Earlier&limit=1").json()[0]["superseded"] is True
        client.post("/api/auth/logout")


def test_report_page_batches_project_freshness_and_versions(
    client, db, make_user, make_project, make_target, login
):
    author = make_user(Role.LEAD)
    for _ in range(4):
        project = make_project()
        _finding(db, make_target(project=project))
        db.add(_report(project, author, datetime.now(UTC)))
    db.commit()
    login(author)

    def count(limit):
        queries = []

        def record(conn, cursor, statement, *args):
            if statement.lstrip().upper().startswith("SELECT"):
                queries.append(statement)

        engine = db.get_bind()
        event.listen(engine, "before_cursor_execute", record)
        try:
            rows = client.get(f"/api/reports?limit={limit}").json()
            assert len(rows) == limit
            assert all(not r["up_to_date"] for r in rows)
        finally:
            event.remove(engine, "before_cursor_execute", record)
        return len(queries)

    one = count(1)
    assert one and count(4) <= one
