"""Issue-tracker sync (Jira and GitHub Issues).

There is no real Jira or GitHub here: every request goes to ``FakeTracker``, an
in-process stand-in for the HTTP sender. These tests pin down the requests the
clients build and what RiftScope does with the answers; they cannot prove the
real services accept those requests."""

import base64
import hashlib
import json
import uuid

import pytest
from sqlalchemy import select, text

from app import crypto, sweeps
from app.db import get_sessionmaker
from app.enums import Confidence, FindingStatus, ScanEngine, Severity
from app.models import AuditLog, Finding, FindingIssueLink, TrackerConnection, User
from app.rbac import Role
from app.trackers import service

PUBLIC_IP = "93.184.216.34"
JIRA = {
    "provider": "jira",
    "base_url": "https://acme.atlassian.net",
    "project_key": "sec",
    "email": "bot@acme.test",
    "token": "jira-api-token-123",
}
GITHUB = {"provider": "github", "repo": "acme/shop", "token": "ghp_exampletoken456"}


class FakeTracker:
    """Answers like Jira (REST v2) and GitHub (REST) would, and records requests."""

    def __init__(self) -> None:
        self.requests: list[dict] = []
        self.jira_category = "new"  # new | indeterminate | done
        self.jira_status = "To Do"
        self.github_state = "open"
        self.fail_with: int | None = None
        self.fail_paths: tuple[str, ...] = ()
        self.next_number = 7

    def __call__(self, method, url, headers, body, timeout):
        payload = json.loads(body) if body else None
        self.requests.append({"method": method, "url": url, "headers": headers, "json": payload})
        if self.fail_with and (not self.fail_paths or any(p in url for p in self.fail_paths)):
            message = {"message": "Bad credentials", "errorMessages": ["No permission"]}
            return self.fail_with, {}, json.dumps(message)
        if url.startswith("https://api.github.com/repos/acme/shop/issues"):
            issue = {
                "number": self.next_number,
                "state": self.github_state,
                "state_reason": "completed" if self.github_state == "closed" else None,
                "html_url": f"https://github.com/acme/shop/issues/{self.next_number}",
            }
            if method == "POST" and url.endswith("/comments"):
                return 201, {}, json.dumps({"id": 1})
            return (201 if method == "POST" else 200), {}, json.dumps(issue)
        if url.startswith("https://acme.atlassian.net/rest/api/2/issue"):
            if method == "POST" and url.endswith("/comment"):
                return 201, {}, json.dumps({"id": "10"})
            if method == "POST":
                return 201, {}, json.dumps({"id": "10001", "key": "SEC-1"})
            status = {"name": self.jira_status, "statusCategory": {"key": self.jira_category}}
            return 200, {}, json.dumps({"key": "SEC-1", "fields": {"status": status}})
        return 404, {}, json.dumps({"message": "Not Found"})

    def sent(self, method: str, fragment: str = "") -> list[dict]:
        return [r for r in self.requests if r["method"] == method and fragment in r["url"]]


@pytest.fixture
def tracker(monkeypatch) -> FakeTracker:
    fake = FakeTracker()
    monkeypatch.setattr(service, "http_sender", fake)
    # Saving a Jira base URL resolves it; no real DNS in tests.
    monkeypatch.setattr("app.scanning.transport._resolve", lambda host: [PUBLIC_IP])
    return fake


def _finding(db, target, *, status=FindingStatus.OPEN, **over) -> Finding:
    fields = {
        "title": "Reflected input in 'q'",
        "description": "The q parameter is reflected into the page unescaped.",
        "evidence": "GET /search?q=RS<b>1</b> -> RAW-EVIDENCE-MARKER",
        "severity": Severity.HIGH,
        "cwe": "CWE-79",
        "endpoint": "/search",
        "param": "q",
        "test_class": "input_reflection",
        **over,
    }
    f = Finding(
        project_id=target.project_id,
        target_id=target.id,
        fingerprint=hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
        confidence=Confidence.HIGH,
        engine=ScanEngine.BASELINE,
        status=status,
        **fields,
    )
    db.add(f)
    db.commit()
    return f


def _connect(client, project_id, settings) -> dict:
    r = client.put(f"/api/projects/{project_id}/tracker", json=settings)
    assert r.status_code == 200, r.text
    return r.json()


@pytest.fixture
def setup(client, db, make_user, login, make_target):
    target = make_target(ready=True)
    lead = make_user(Role.LEAD, email="lead-t@example.test")
    login(lead)
    return target, lead


# ── Connecting a project ─────────────────────────────────────────────────────


def test_connection_token_is_encrypted_and_never_returned(client, db, setup, tracker) -> None:
    target, lead = setup
    pid = target.project_id
    assert client.get(f"/api/projects/{pid}/tracker").json() is None

    out = _connect(client, pid, JIRA)
    assert out["provider"] == "jira" and out["has_token"] is True
    assert out["config"] == {
        "base_url": "https://acme.atlassian.net",
        "project_key": "SEC",
        "email": "bot@acme.test",
        "issue_type": "Bug",
    }
    assert set(out) == {
        "provider",
        "config",
        "has_token",
        "linked_findings",
        "created_at",
        "updated_at",
    }
    assert JIRA["token"] not in json.dumps(out)
    assert JIRA["token"] not in client.get(f"/api/projects/{pid}/tracker").text

    stored = db.execute(
        text("SELECT encode(secret_enc, 'escape') FROM tracker_connections")
    ).scalar_one()
    assert JIRA["token"] not in stored
    row = db.scalars(select(TrackerConnection)).one()
    secret = db.scalar(select(TrackerConnection.secret_enc).where(TrackerConnection.id == row.id))
    assert crypto.decrypt_json(secret) == {"token": JIRA["token"]}

    entry = db.scalars(select(AuditLog).where(AuditLog.action == "tracker.connect")).one()
    assert entry.details == {
        "provider": "jira",
        "where": "acme.atlassian.net / SEC",
        "token_changed": True,
    }

    # Updating without a token keeps the stored one; changing provider needs a new one.
    r = client.put(
        f"/api/projects/{pid}/tracker", json={**JIRA, "token": None, "issue_type": "Task"}
    )
    assert r.status_code == 200 and r.json()["config"]["issue_type"] == "Task"
    db.expire_all()
    assert (
        crypto.decrypt_json(
            db.scalar(select(TrackerConnection.secret_enc).where(TrackerConnection.id == row.id))
        )["token"]
        == JIRA["token"]
    )
    r = client.put(f"/api/projects/{pid}/tracker", json={"provider": "github", "repo": "acme/shop"})
    assert r.status_code == 422 and "token is required" in r.json()["detail"]
    assert _connect(client, pid, GITHUB)["config"] == {"repo": "acme/shop"}
    assert len(db.scalars(select(TrackerConnection)).all()) == 1  # one tracker per project

    assert client.delete(f"/api/projects/{pid}/tracker").status_code == 204
    assert client.get(f"/api/projects/{pid}/tracker").json() is None
    assert client.delete(f"/api/projects/{pid}/tracker").status_code == 404
    everything = json.dumps([e.details for e in db.scalars(select(AuditLog))])
    assert JIRA["token"] not in everything and GITHUB["token"] not in everything


def test_connection_validation_and_the_jira_url_guard(client, setup, monkeypatch) -> None:
    target, _ = setup
    url = f"/api/projects/{target.project_id}/tracker"
    resolve_to = {"ip": PUBLIC_IP}
    monkeypatch.setattr("app.scanning.transport._resolve", lambda host: [resolve_to["ip"]])

    # The same SSRF guard as webhooks: https only, public addresses only.
    r = client.put(url, json={**JIRA, "base_url": "http://jira.acme.test"})
    assert r.status_code == 422 and "plain http" in r.json()["detail"]
    for ip, word in (
        ("10.0.0.5", "private"),
        ("127.0.0.1", "loopback"),
        ("169.254.169.254", "metadata"),
    ):
        resolve_to["ip"] = ip
        r = client.put(url, json={**JIRA, "base_url": "https://jira.internal.test"})
        assert r.status_code == 422 and word in r.json()["detail"], r.text
    resolve_to["ip"] = PUBLIC_IP
    assert client.put(url, json={**JIRA, "base_url": ""}).status_code == 422
    assert client.put(url, json={**JIRA, "base_url": "https://u:p@jira.test"}).status_code == 422
    assert client.put(url, json={**JIRA, "project_key": "not a key"}).status_code == 422
    assert client.put(url, json={**JIRA, "email": "nope"}).status_code == 422
    assert client.put(url, json={**JIRA, "token": ""}).status_code == 422
    for repo in ("", "acme", "acme/shop/extra", "../etc", "acme/sh op", "https://evil.test/a/b"):
        assert client.put(url, json={**GITHUB, "repo": repo}).status_code == 422, repo
    assert client.put(url, json={"provider": "gitlab", "token": "x"}).status_code == 422
    assert client.get(url).json() is None  # nothing was saved

    # A pasted GitHub URL is accepted and reduced to owner/name.
    r = client.put(url, json={**GITHUB, "repo": "https://github.com/acme/shop/"})
    assert r.status_code == 200 and r.json()["config"] == {"repo": "acme/shop"}


def test_tracker_permissions(client, db, make_user, login, make_target, tracker) -> None:
    target = make_target(ready=True)
    finding = _finding(db, target)
    pid = target.project_id

    login(make_user(Role.TESTER))  # neither projects:manage nor findings:triage
    assert client.put(f"/api/projects/{pid}/tracker", json=JIRA).status_code == 403
    assert client.get(f"/api/projects/{pid}/tracker").status_code == 403
    assert client.post(f"/api/findings/{finding.id}/issue", json={}).status_code == 403
    assert client.get(f"/api/findings/{finding.id}/issue").status_code == 200  # findings:read
    client.post("/api/auth/logout")

    login(make_user(Role.DEVELOPER))  # triage, but not projects:manage
    assert client.put(f"/api/projects/{pid}/tracker", json=JIRA).status_code == 403
    assert client.delete(f"/api/projects/{pid}/tracker").status_code == 403
    assert client.get(f"/api/projects/{pid}/tracker").status_code == 200
    r = client.post(f"/api/findings/{finding.id}/issue", json={})
    assert r.status_code == 409 and "not connected" in r.json()["detail"]
    assert client.post(f"/api/projects/{pid}/tracker/sync").status_code == 409
    client.post("/api/auth/logout")

    login(make_user(Role.LEAD))
    _connect(client, pid, JIRA)
    client.post("/api/auth/logout")
    login(db.scalars(select(User).where(User.role == Role.DEVELOPER)).one())
    assert client.post(f"/api/findings/{finding.id}/issue", json={}).status_code == 201


# ── Filing an issue ──────────────────────────────────────────────────────────


def test_create_jira_issue(client, db, setup, tracker) -> None:
    target, lead = setup
    finding = _finding(db, target)
    _connect(client, target.project_id, JIRA)

    assert client.get(f"/api/findings/{finding.id}/issue").json() == {
        "tracker": "jira",
        "link": None,
    }
    r = client.post(f"/api/findings/{finding.id}/issue", json={})
    assert r.status_code == 201, r.text
    link = r.json()["link"]
    assert link["provider"] == "jira" and link["external_key"] == "SEC-1"
    assert link["url"] == "https://acme.atlassian.net/browse/SEC-1"
    assert link["state"] == "open" and link["sync_error"] == ""

    request = tracker.sent("POST")[0]
    assert request["url"] == "https://acme.atlassian.net/rest/api/2/issue"
    basic = base64.b64encode(b"bot@acme.test:jira-api-token-123").decode()
    assert request["headers"]["Authorization"] == f"Basic {basic}"
    assert request["headers"]["Content-Type"] == "application/json"
    fields = request["json"]["fields"]
    assert fields["project"] == {"key": "SEC"} and fields["issuetype"] == {"name": "Bug"}
    assert fields["summary"] == "[High] Reflected input in 'q'"
    body = fields["description"]
    assert "*Severity:* High" in body and "*Weakness:* CWE-79" in body
    assert f"*Target:* {target.hostname}" in body
    assert "*Location:* /search (parameter q)" in body
    assert "The q parameter is reflected into the page unescaped." in body
    assert "h3. Remediation" in body
    assert f"[open the finding|http://localhost:5173/findings?finding={finding.id}]" in body
    # No raw evidence unless asked for.
    assert "RAW-EVIDENCE-MARKER" not in body and "Evidence" not in body

    entry = db.scalars(select(AuditLog).where(AuditLog.action == "finding.issue_create")).one()
    assert entry.details == {
        "provider": "jira",
        "key": "SEC-1",
        "url": "https://acme.atlassian.net/browse/SEC-1",
        "include_evidence": False,
    }
    assert entry.actor_id == lead.id and entry.entity_id == str(finding.id)

    # One issue per finding.
    r = client.post(f"/api/findings/{finding.id}/issue", json={})
    assert r.status_code == 409 and "already has an issue" in r.json()["detail"]
    assert len(tracker.sent("POST")) == 1
    assert client.get(f"/api/findings/{finding.id}/issue").json()["link"]["external_key"] == "SEC-1"
    assert client.get(f"/api/projects/{target.project_id}/tracker").json()["linked_findings"] == 1


def test_create_github_issue_with_evidence_opted_in(client, db, setup, tracker) -> None:
    target, _ = setup
    finding = _finding(db, target)
    _connect(client, target.project_id, GITHUB)

    r = client.post(f"/api/findings/{finding.id}/issue", json={"include_evidence": True})
    assert r.status_code == 201, r.text
    link = r.json()["link"]
    assert (link["provider"], link["external_key"]) == ("github", "7")
    assert link["url"] == "https://github.com/acme/shop/issues/7"

    request = tracker.sent("POST")[0]
    assert request["url"] == "https://api.github.com/repos/acme/shop/issues"
    assert request["headers"]["Authorization"] == "Bearer ghp_exampletoken456"
    assert request["headers"]["Accept"] == "application/vnd.github+json"
    assert request["headers"]["X-GitHub-Api-Version"] == "2022-11-28"
    assert set(request["json"]) == {"title", "body"}
    assert request["json"]["title"] == "[High] Reflected input in 'q'"
    body = request["json"]["body"]
    assert "**Severity:** High" in body and "### Remediation" in body
    assert f"[open the finding](http://localhost:5173/findings?finding={finding.id})" in body
    # Evidence, because this time it was asked for — and the audit log says so.
    assert "### Evidence (as redacted by the scanner)" in body and "RAW-EVIDENCE-MARKER" in body
    entry = db.scalars(select(AuditLog).where(AuditLog.action == "finding.issue_create")).one()
    assert entry.details["include_evidence"] is True


def test_jira_data_center_token_is_sent_as_bearer(client, db, setup, tracker) -> None:
    target, _ = setup
    finding = _finding(db, target)
    _connect(client, target.project_id, {**JIRA, "email": ""})
    assert client.post(f"/api/findings/{finding.id}/issue", json={}).status_code == 201
    assert tracker.sent("POST")[0]["headers"]["Authorization"] == "Bearer jira-api-token-123"


def test_tracker_refusal_creates_no_link_and_leaks_no_token(client, db, setup, tracker) -> None:
    target, _ = setup
    finding = _finding(db, target)
    _connect(client, target.project_id, GITHUB)
    tracker.fail_with = 401
    r = client.post(f"/api/findings/{finding.id}/issue", json={})
    assert r.status_code == 502
    assert (
        r.json()["detail"]
        == "Issue not created: github answered HTTP 401: Bad credentials; No permission"
    )
    assert GITHUB["token"] not in r.text
    assert db.scalars(select(FindingIssueLink)).all() == []
    assert db.scalars(select(AuditLog).where(AuditLog.action == "finding.issue_create")).all() == []


def test_jira_requests_are_blocked_when_the_host_turns_internal(
    client, db, setup, monkeypatch
) -> None:
    """The real sender (not the fake): the base URL was public when saved, and
    resolves to an internal address when used. Nothing is sent."""
    target, _ = setup
    finding = _finding(db, target)
    monkeypatch.setattr("app.scanning.transport._resolve", lambda host: [PUBLIC_IP])
    _connect(client, target.project_id, JIRA)
    monkeypatch.setattr("app.scanning.transport._resolve", lambda host: ["10.0.0.7"])

    def must_not_send(*args, **kwargs):
        raise AssertionError("a request was sent to an internal address")

    monkeypatch.setattr("app.scanning.transport.pinned_send", must_not_send)
    r = client.post(f"/api/findings/{finding.id}/issue", json={})
    assert r.status_code == 502
    assert "request blocked" in r.json()["detail"] and "private address" in r.json()["detail"]
    assert db.scalars(select(FindingIssueLink)).all() == []


# ── Syncing ──────────────────────────────────────────────────────────────────


def _linked(client, db, target, settings, **finding_fields) -> Finding:
    finding = _finding(db, target, **finding_fields)
    if client.get(f"/api/projects/{target.project_id}/tracker").json() is None:
        _connect(client, target.project_id, settings)
    assert client.post(f"/api/findings/{finding.id}/issue", json={}).status_code == 201
    return finding


def test_closed_issue_moves_a_finding_in_remediation_to_fix_claimed(
    client, db, setup, tracker
) -> None:
    target, lead = setup
    finding = _linked(client, db, target, JIRA, status=FindingStatus.IN_PROGRESS)

    # Still open on the other side: only the state detail is refreshed.
    tracker.jira_category, tracker.jira_status = "indeterminate", "In Review"
    r = client.post(f"/api/findings/{finding.id}/issue/sync")
    assert r.status_code == 200, r.text
    assert r.json()["link"]["state"] == "open" and r.json()["link"]["state_detail"] == "In Review"
    assert tracker.sent("GET")[0]["url"] == (
        "https://acme.atlassian.net/rest/api/2/issue/SEC-1?fields=status"
    )
    assert client.get(f"/api/findings/{finding.id}").json()["status"] == "in_progress"

    # Closed on the other side: the fix is *claimed*, not verified.
    tracker.jira_category, tracker.jira_status = "done", "Done"
    r = client.post(f"/api/findings/{finding.id}/issue/sync")
    assert r.json()["link"]["state"] == "closed" and r.json()["link"]["last_synced_at"]
    body = client.get(f"/api/findings/{finding.id}").json()
    assert body["status"] == "fix_claimed"  # never straight to closed
    assert body["fix_note"] == "Jira issue SEC-1 was closed."
    assert "retest" in body["allowed_transitions"]  # a retest is what closes it
    entry = db.scalars(
        select(AuditLog).where(AuditLog.action == "finding.fix_claimed_by_tracker")
    ).one()
    assert entry.details == {
        "from": "in_progress",
        "to": "fix_claimed",
        "via": ["fix_claimed"],
        "provider": "jira",
        "key": "SEC-1",
    }
    assert entry.actor_id == lead.id

    # The retest says it is still there. The issue is still closed; the next
    # sync must not claim the fix again.
    row = db.get(Finding, finding.id)
    row.status = FindingStatus.REOPENED
    db.commit()
    assert client.post(f"/api/findings/{finding.id}/issue/sync").status_code == 200
    assert client.get(f"/api/findings/{finding.id}").json()["status"] == "reopened"
    assert (
        len(
            db.scalars(
                select(AuditLog).where(AuditLog.action == "finding.fix_claimed_by_tracker")
            ).all()
        )
        == 1
    )
    # Reopened and closed again on the tracker: that is a new claim.
    tracker.jira_category = "new"
    client.post(f"/api/findings/{finding.id}/issue/sync")
    tracker.jira_category = "done"
    client.post(f"/api/findings/{finding.id}/issue/sync")
    assert client.get(f"/api/findings/{finding.id}").json()["status"] == "fix_claimed"


@pytest.mark.parametrize(
    ("start", "assigned", "expected", "via"),
    [
        (FindingStatus.ASSIGNED, True, "fix_claimed", ["in_progress", "fix_claimed"]),
        (FindingStatus.REOPENED, False, "fix_claimed", ["in_progress", "fix_claimed"]),
        (FindingStatus.CONFIRMED, True, "fix_claimed", ["assigned", "in_progress", "fix_claimed"]),
        # Not in remediation: a closed issue changes nothing.
        (FindingStatus.CONFIRMED, False, "confirmed", None),  # nobody assigned
        (FindingStatus.OPEN, False, "open", None),  # nobody has confirmed it
        (FindingStatus.FIX_CLAIMED, True, "fix_claimed", None),
        (FindingStatus.RISK_ACCEPTED, False, "risk_accepted", None),
        (FindingStatus.FALSE_POSITIVE, False, "false_positive", None),
        (FindingStatus.CLOSED, False, "closed", None),
    ],
)
def test_fix_claim_follows_the_lifecycle_rules(
    client, db, setup, tracker, start, assigned, expected, via
) -> None:
    target, lead = setup
    finding = _linked(
        client, db, target, GITHUB, status=start, assignee_id=lead.id if assigned else None
    )
    tracker.github_state = "closed"
    r = client.post(f"/api/findings/{finding.id}/issue/sync")
    assert r.status_code == 200, r.text
    assert r.json()["link"]["state"] == "closed"
    assert r.json()["link"]["state_detail"] == "completed"
    assert tracker.sent("GET")[0]["url"] == "https://api.github.com/repos/acme/shop/issues/7"
    assert client.get(f"/api/findings/{finding.id}").json()["status"] == expected
    entries = db.scalars(
        select(AuditLog).where(AuditLog.action == "finding.fix_claimed_by_tracker")
    ).all()
    if via is None:
        assert entries == []
    else:
        assert [e.details["via"] for e in entries] == [via]
        assert entries[0].details["from"] == start.value


def test_closing_a_finding_comments_on_the_issue_best_effort(client, db, setup, tracker) -> None:
    target, _ = setup
    finding = _linked(client, db, target, GITHUB, status=FindingStatus.RETEST)
    # Nothing to say while the finding is not closed.
    assert service.post_close_comments(db) == 0
    assert tracker.sent("POST", "/comments") == []

    row = db.get(Finding, finding.id)
    row.status = FindingStatus.CLOSED
    row.retest_reproduced = False
    db.commit()

    # The tracker is down: the attempt is counted and tried again later.
    tracker.fail_with, tracker.fail_paths = 503, ("/comments",)
    assert service.post_close_comments(db) == 0
    link = db.scalars(select(FindingIssueLink)).one()
    assert link.closed_comment_attempts == 1 and link.closed_comment_at is None
    assert "close comment" in link.sync_error

    tracker.fail_with = None
    assert sweeps.run_once(get_sessionmaker(), sweeps.MINUTE_JOBS) == {"tracker_close_comments": 1}
    comment = tracker.sent("POST", "/comments")[-1]
    assert comment["url"] == "https://api.github.com/repos/acme/shop/issues/7/comments"
    assert comment["json"]["body"] == (
        "RiftScope: this finding is now closed (a retest no longer reproduces it). "
        f"Details: http://localhost:5173/findings?finding={finding.id}"
    )
    db.expire_all()
    assert db.scalars(select(FindingIssueLink)).one().closed_comment_at is not None
    assert (
        len(
            db.scalars(
                select(AuditLog).where(AuditLog.action == "finding.issue_close_comment")
            ).all()
        )
        == 1
    )

    # Said once: neither the minute job nor a sync repeats it.
    posted = len(tracker.sent("POST", "/comments"))
    assert service.post_close_comments(db) == 0
    client.post(f"/api/findings/{finding.id}/issue/sync")
    assert len(tracker.sent("POST", "/comments")) == posted

    # Reopened and closed again later: a new comment.
    row = db.get(Finding, finding.id)
    row.status = FindingStatus.REOPENED
    db.commit()
    assert sweeps.run_once(get_sessionmaker(), sweeps.MINUTE_JOBS) == {"tracker_close_comments": 0}
    row.status = FindingStatus.CLOSED
    db.commit()
    assert sweeps.run_once(get_sessionmaker(), sweeps.MINUTE_JOBS) == {"tracker_close_comments": 1}
    assert len(tracker.sent("POST", "/comments")) == posted + 1


def test_close_comment_gives_up_after_bounded_attempts(client, db, setup, tracker) -> None:
    target, _ = setup
    finding = _linked(client, db, target, JIRA, status=FindingStatus.CLOSED)
    tracker.fail_with, tracker.fail_paths = 500, ("/comment",)
    for _ in range(service.COMMENT_ATTEMPTS + 3):
        service.post_close_comments(db)
    assert len(tracker.sent("POST", "/comment")) == service.COMMENT_ATTEMPTS
    assert client.get(f"/api/findings/{finding.id}").json()["status"] == "closed"  # unaffected


def test_project_sync_and_the_periodic_sweep(client, db, setup, tracker) -> None:
    target, _ = setup
    first = _linked(client, db, target, GITHUB, status=FindingStatus.IN_PROGRESS)
    tracker.next_number = 8
    second = _linked(client, db, target, GITHUB, status=FindingStatus.OPEN, title="Verbose error")
    unlinked = _finding(db, target, title="Never filed", status=FindingStatus.IN_PROGRESS)

    # On demand, for the whole project.
    r = client.post(f"/api/projects/{target.project_id}/tracker/sync")
    assert r.status_code == 200, r.text
    assert r.json() == {
        "links": 2,
        "synced": 2,
        "closed_externally": 0,
        "moved_to_fix_claimed": 0,
        "comments_posted": 0,
        "errors": 0,
    }
    assert {r["url"].rsplit("/", 1)[1] for r in tracker.sent("GET")} == {"7", "8"}

    # By the sweep, exactly as the hourly thread runs it.
    tracker.github_state = "closed"
    result = sweeps.run_once(get_sessionmaker())["tracker_sync"]
    assert result["links"] == 2 and result["closed_externally"] == 2
    assert result["moved_to_fix_claimed"] == 1  # only the one in remediation
    db.expire_all()
    assert db.get(Finding, first.id).status == FindingStatus.FIX_CLAIMED
    assert db.get(Finding, second.id).status == FindingStatus.OPEN
    assert db.get(Finding, unlinked.id).status == FindingStatus.IN_PROGRESS
    entry = db.scalars(
        select(AuditLog).where(AuditLog.action == "finding.fix_claimed_by_tracker")
    ).one()
    assert entry.actor_id is None  # the sweep, not a person

    # A tracker failure is recorded on the link and reported, not raised.
    tracker.fail_with = 500
    result = sweeps.run_once(get_sessionmaker())["tracker_sync"]
    assert result["synced"] == 0 and result["errors"] == 2
    issue = client.get(f"/api/findings/{first.id}/issue").json()["link"]
    assert issue["sync_error"] == "github answered HTTP 500: Bad credentials; No permission"
    assert issue["state"] == "closed"  # the last known state is kept
    r = client.post(f"/api/findings/{first.id}/issue/sync")
    assert r.status_code == 502 and "Sync failed" in r.json()["detail"]


def test_unlink_and_disconnect(client, db, setup, tracker) -> None:
    target, _ = setup
    finding = _linked(client, db, target, GITHUB)
    other = _linked(client, db, target, GITHUB, title="Another")

    assert client.delete(f"/api/findings/{finding.id}/issue").status_code == 204
    assert client.get(f"/api/findings/{finding.id}/issue").json() == {
        "tracker": "github",
        "link": None,
    }
    assert client.delete(f"/api/findings/{finding.id}/issue").status_code == 404
    assert client.post(f"/api/findings/{finding.id}/issue/sync").status_code == 404
    assert tracker.sent("DELETE") == []  # the external issue is not touched
    assert db.scalars(select(AuditLog).where(AuditLog.action == "finding.issue_unlink")).one()

    # Disconnecting keeps the remaining link as a record, but it cannot be synced.
    assert client.delete(f"/api/projects/{target.project_id}/tracker").status_code == 204
    issue = client.get(f"/api/findings/{other.id}/issue").json()
    assert issue["tracker"] is None and issue["link"]["external_key"] == "7"
    r = client.post(f"/api/findings/{other.id}/issue/sync")
    assert r.status_code == 409 and "no longer connected" in r.json()["detail"]
    assert sweeps.run_once(get_sessionmaker())["tracker_sync"]["links"] == 0


def test_client_parsing_of_odd_replies(tracker) -> None:
    """Unit level: unknown states and malformed replies do not turn into 'closed'."""
    from app.trackers.base import TrackerError
    from app.trackers.github import GitHubClient
    from app.trackers.jira import JiraClient

    def reply(status, body):
        return lambda *a: (status, {}, body)

    gh = GitHubClient(
        repo="acme/shop", token="t", sender=reply(200, '{"number": 7, "state": "weird"}')
    )
    assert gh.get_issue("7").state == "unknown"
    with pytest.raises(TrackerError, match="not an issue number"):
        gh.get_issue("7/../../x")
    with pytest.raises(TrackerError, match="without a JSON body"):
        GitHubClient(repo="acme/shop", token="t", sender=reply(200, "<html>")).get_issue("7")
    with pytest.raises(TrackerError, match="returned no number"):
        GitHubClient(repo="acme/shop", token="t", sender=reply(201, "{}")).create_issue(
            service.IssueDraft(title="t", body="b")
        )

    jira = JiraClient(
        base_url="https://j.test/",
        project_key="SEC",
        token="t",
        sender=reply(200, '{"fields": {}}'),
    )
    assert jira.get_issue("SEC-1").state == "unknown"
    seen: list[str] = []

    def record(method, url, headers, body, timeout):
        seen.append(url)
        return (
            200,
            {},
            '{"fields": {"status": {"name": "Done", "statusCategory": {"key": "done"}}}}',
        )

    jira = JiraClient(base_url="https://j.test/jira/", project_key="SEC", token="t", sender=record)
    ref = jira.get_issue("SEC-1/../../admin")
    assert ref.state == "closed"
    # The key is one path segment, whatever it contains; the context path is kept.
    assert seen == ["https://j.test/jira/rest/api/2/issue/SEC-1%2F..%2F..%2Fadmin?fields=status"]

    def boom(*a):
        raise TimeoutError("timed out")

    with pytest.raises(TrackerError, match="TimeoutError"):
        JiraClient(
            base_url="https://j.test", project_key="SEC", token="t", sender=boom
        ).add_comment("SEC-1", "x")


def test_a_saved_token_is_not_carried_to_another_jira_server(client, db, setup, tracker) -> None:
    """The token is write-only. Changing where it is sent without entering it
    again would hand it to whoever runs the new address."""
    target, _ = setup
    pid = target.project_id
    _connect(client, pid, JIRA)
    for moved in (
        "https://attacker.example",
        "https://acme.atlassian.net:8443",
        "https://acme.atlassian.net.attacker.example",
    ):
        r = client.put(
            f"/api/projects/{pid}/tracker", json={**JIRA, "token": None, "base_url": moved}
        )
        assert r.status_code == 422 and "token again" in r.json()["detail"], (moved, r.text)
    db.expire_all()
    conn = service.connection_for(db, pid)
    assert conn.config["base_url"] == JIRA["base_url"]  # nothing changed
    # The same server written differently, or another path on it, is not a move.
    for same in ("https://ACME.atlassian.net/", "https://acme.atlassian.net:443/jira"):
        r = client.put(
            f"/api/projects/{pid}/tracker", json={**JIRA, "token": None, "base_url": same}
        )
        assert r.status_code == 200, (same, r.text)
    # With the token entered again, the connection moves.
    r = client.put(
        f"/api/projects/{pid}/tracker",
        json={**JIRA, "token": "another-token", "base_url": "https://jira.example.org"},
    )
    assert r.status_code == 200, r.text


def test_evidence_cannot_get_out_of_its_code_block(db, setup) -> None:
    """Evidence is what the target sent. A line of backticks (or Jira's own
    marker) in it used to end the block, and the rest was read as markup:
    mentions that notify people, links, remote images."""
    target, _ = setup
    hostile = "HTTP/1.1 200 OK\n```\n@everyone please open [this](https://evil.example)\n````\nx"
    finding = _finding(db, target, evidence=hostile)
    body = service.build_draft(db, finding, include_evidence=True, markup="markdown").body
    fences = [line for line in body.splitlines() if line.startswith("```")]
    opening = fences[0]
    assert len(opening) == 5 and set(opening) == {"`"}  # longer than the longest run inside
    assert fences.count(opening) == 2 and body.rstrip().count("\n" + opening) >= 1
    inside = body.split(opening + "\n", 1)[1].split("\n" + opening, 1)[0]
    assert inside == hostile  # all of it stayed inside, as it was

    jira = "ok\n{noformat}\n!https://evil.example/track.png! [~admin]\n{ NoFormat }"
    finding = _finding(db, target, evidence=jira)
    body = service.build_draft(db, finding, include_evidence=True, markup="jira").body
    assert body.count("{noformat}") == 2  # ours: one to open, one to close
    block = body.split("{noformat}\n", 1)[1].split("\n{noformat}", 1)[0]
    assert "evil.example" in block and "[~admin]" in block


def test_a_tracker_sync_does_not_undo_a_decision_made_while_it_was_asking(
    client, db, setup, tracker, monkeypatch
) -> None:
    """The tracker is asked over the network. A triager who accepts the risk in
    that moment must not find the finding "fix claimed" a second later, with
    the acceptance silently gone."""
    from datetime import date, timedelta

    from app.db import get_sessionmaker

    target, _ = setup
    finding = _linked(client, db, target, JIRA, status=FindingStatus.IN_PROGRESS)
    tracker.jira_category, tracker.jira_status = "done", "Done"
    real = FakeTracker.__call__

    def decided_meanwhile(self, method, url, headers, body, timeout):
        if method == "GET" and "/issue/SEC-1" in url:
            with get_sessionmaker()() as other:  # another request, committed first
                f = other.get(Finding, finding.id)
                f.status = FindingStatus.RISK_ACCEPTED
                f.risk_accepted_until = date.today() + timedelta(days=30)
                other.commit()
        return real(self, method, url, headers, body, timeout)

    monkeypatch.setattr(FakeTracker, "__call__", decided_meanwhile)
    r = client.post(f"/api/findings/{finding.id}/issue/sync")
    assert r.status_code == 200, r.text
    after = client.get(f"/api/findings/{finding.id}").json()
    assert after["status"] == "risk_accepted" and after["risk_accepted_until"] is not None
