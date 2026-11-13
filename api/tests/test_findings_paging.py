"""The triage queue comes a page at a time (GET /api/findings), with the
counts its pages show (GET /api/findings/summary)."""

import uuid
from datetime import UTC, datetime, timedelta

from app.enums import Confidence, FindingStatus, Priority, ScanEngine, Severity
from app.models import Finding, Organization, Project, Target
from app.rbac import Role


def _finding(db, target: Target, title: str, severity: Severity, **fields) -> Finding:
    f = Finding(
        project_id=target.project_id,
        target_id=target.id,
        fingerprint="fp-" + uuid.uuid4().hex[:10],
        title=title,
        description="",
        severity=severity,
        confidence=Confidence.MEDIUM,
        engine=ScanEngine.BASELINE,
        cwe=fields.pop("cwe", "CWE-79"),
        endpoint=fields.pop("endpoint", "/"),
        evidence="",
        test_class="input_reflection",
        **fields,
    )
    db.add(f)
    db.commit()
    return f


def _seed(db, target: Target) -> dict[str, Finding]:
    now = datetime.now(UTC)
    return {
        "sqli": _finding(
            db,
            target,
            "SQL injection",
            Severity.CRITICAL,
            cwe="CWE-89",
            endpoint="/login",
            priority=Priority.P1,
            cvss4_score=9.3,
            last_seen_at=now - timedelta(days=3),
        ),
        "xss": _finding(
            db,
            target,
            "Reflected XSS",
            Severity.HIGH,
            param="q_100%",
            priority=Priority.P2,
            cvss4_score=7.1,
            status=FindingStatus.FIX_CLAIMED,
            last_seen_at=now - timedelta(days=1),
        ),
        "hsts": _finding(
            db,
            target,
            "No HSTS header",
            Severity.LOW,
            cvss4_score=2.0,
            status=FindingStatus.CLOSED,
            last_seen_at=now - timedelta(days=2),
        ),
        "banner": _finding(db, target, "Server banner", Severity.INFO, last_seen_at=now),
        "csrf": _finding(
            db,
            target,
            "CSRF on profile",
            Severity.HIGH,
            priority=Priority.P2,
            cvss4_score=8.0,
            status=FindingStatus.CONFIRMED,
            last_seen_at=now - timedelta(days=4),
        ),
    }


def _titles(r) -> list[str]:
    assert r.status_code == 200, r.text
    return [f["title"] for f in r.json()]


def test_the_queue_is_paged_and_says_how_many_match(client, make_user, login, make_target, db):
    _seed(db, make_target(ready=True))
    login(make_user(Role.LEAD))

    r = client.get("/api/findings")
    # Most urgent first: by priority, then severity, then score; unrated last.
    assert _titles(r) == [
        "SQL injection",
        "CSRF on profile",
        "Reflected XSS",
        "No HSTS header",
        "Server banner",
    ]
    assert r.headers["X-Total-Count"] == "5"

    first = client.get("/api/findings", params={"limit": 2})
    second = client.get("/api/findings", params={"limit": 2, "offset": 2})
    last = client.get("/api/findings", params={"limit": 2, "offset": 4})
    assert _titles(first) + _titles(second) + _titles(last) == _titles(r)
    assert first.headers["X-Total-Count"] == last.headers["X-Total-Count"] == "5"
    assert client.get("/api/findings", params={"limit": 1001}).status_code == 422


def test_the_queue_is_sorted_by_the_server(client, make_user, login, make_target, db):
    _seed(db, make_target(ready=True))
    login(make_user(Role.LEAD))

    def titles(**params) -> list[str]:
        return _titles(client.get("/api/findings", params=params))

    assert titles(sort="severity")[0] == "SQL injection"  # worst first unless asked otherwise
    assert titles(sort="severity", dir="asc")[0] == "Server banner"
    assert titles(sort="title") == sorted(titles(), key=str.lower)
    assert titles(sort="last_seen")[0] == "Server banner"
    # Nothing in the column sorts last, whichever way it is sorted.
    assert titles(sort="cvss")[:2] == ["SQL injection", "CSRF on profile"]
    assert titles(sort="cvss")[-1] == titles(sort="cvss", dir="asc")[-1] == "Server banner"
    assert titles(sort="priority", dir="desc")[0] in {"CSRF on profile", "Reflected XSS"}
    assert titles(sort="priority", dir="desc")[-2:] != titles(sort="priority")[:2]
    assert set(titles(sort="priority", dir="desc")[-2:]) == {"No HSTS header", "Server banner"}
    assert titles(sort="status")[0] == "No HSTS header"  # closed
    assert client.get("/api/findings", params={"sort": "evidence"}).status_code == 422


def test_filters_and_search_apply_before_paging(client, make_user, login, make_target, db):
    target = make_target(ready=True)
    _seed(db, target)
    login(make_user(Role.LEAD))

    def get(**params):
        return client.get("/api/findings", params=params)

    assert set(_titles(get(unresolved="true"))) == {
        "SQL injection",
        "Reflected XSS",
        "Server banner",
        "CSRF on profile",
    }
    assert _titles(get(severity="high", status="confirmed")) == ["CSRF on profile"]
    assert _titles(get(q="cwe-89")) == ["SQL injection"]
    assert _titles(get(q="/LOGIN")) == ["SQL injection"]
    assert len(_titles(get(q=target.hostname))) == 5
    # The wildcard characters of LIKE are searched for as themselves.
    assert _titles(get(q="100%")) == ["Reflected XSS"]
    assert _titles(get(q="%")) == ["Reflected XSS"]
    assert _titles(get(q="q_1")) == ["Reflected XSS"]
    r = get(unresolved="true", limit=1, offset=1)
    assert len(r.json()) == 1 and r.headers["X-Total-Count"] == "4"


def test_the_summary_counts_what_the_list_would_show(client, make_user, login, make_target, db):
    _seed(db, make_target(ready=True))
    login(make_user(Role.LEAD))

    everything = client.get("/api/findings/summary").json()
    assert everything["total"] == 5
    assert everything["by_severity"] == {"critical": 1, "high": 2, "medium": 0, "low": 1, "info": 1}
    assert everything["by_status"]["closed"] == 1 and everything["by_status"]["retest"] == 0

    open_ = client.get("/api/findings/summary", params={"unresolved": "true"}).json()
    assert open_["total"] == 4
    assert open_["by_severity"]["critical"] == 1 and open_["by_severity"]["high"] == 2
    assert open_["by_status"]["fix_claimed"] == 1 and open_["by_status"]["closed"] == 0

    assert client.get("/api/findings/summary", params={"q": "xss"}).json()["total"] == 1


def test_a_client_viewer_counts_only_their_organization(
    client, make_user, login, make_target, make_project, db, org
):
    mine = make_target(ready=True)
    _finding(db, mine, "Ours", Severity.HIGH)
    creator = db.query(Project).first().created_by
    other_org = Organization(name="Other Corp", notes="")
    db.add(other_org)
    db.commit()
    theirs = db.get(Project, mine.project_id)
    other = Project(
        organization_id=other_org.id,
        name="Elsewhere",
        description="",
        window_start=theirs.window_start,
        window_end=theirs.window_end,
        created_by=creator,
    )
    db.add(other)
    db.commit()
    _finding(db, make_target(project=other, ready=True), "Not ours", Severity.CRITICAL)
    login(make_user(Role.CLIENT_VIEWER, email="v@client.test", organization_id=org.id))

    r = client.get("/api/findings")
    assert _titles(r) == ["Ours"] and r.headers["X-Total-Count"] == "1"
    summary = client.get("/api/findings/summary").json()
    assert summary["total"] == 1 and summary["by_severity"]["critical"] == 0
