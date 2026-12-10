"""A webhook channel's format: plain as it always was, Slack, Microsoft Teams.

What is held here is the shape of each body against the service's published
incoming-webhook format, that a chat channel is not signed, and that what a
target wrote stays text. Nothing is posted to Slack or Teams: the sender is a
fake, as in tests/test_notifications.py."""

import hashlib
import hmac
import json

import pytest
from sqlalchemy import select

from app import notify, notify_layout
from app.models import AuditLog, NotificationChannel
from tests.test_notifications import (
    CHANNELS,
    FakeHttp,
    _admin,
    _deliveries,
    _email_channel,
    _webhook,
)

PAYLOAD = {
    "scan": {"id": "s1", "status": "completed", "profile": "full", "intensity": "passive"},
    "target": {"id": "t1", "hostname": "shop.example.test", "label": "Shop"},
    "project": {"id": "p1", "name": "Q4 retest"},
    "counts": {"findings_total": 9, "findings_new": 12, "findings_reopened": 1},
    "changes": {
        "new_by_severity": {"medium": 1, "high": 2},
        "new_leads": 1,
        "new_findings": [
            {
                "id": "f1",
                "title": "Open redirect",
                "severity": "medium",
                "lead": False,
                "url": "https://rs.example.test/findings?finding=f1",
            },
            {
                "id": "f2",
                "title": "Possible injection",
                "severity": "high",
                "lead": True,
                "url": "https://rs.example.test/findings?finding=f2",
            },
        ],
        "new_findings_not_listed": 10,
    },
    "partial": True,
    "partial_reason": "nuclei: connection refused by 10.0.0.9",
    "url": "https://rs.example.test/projects/p1/targets/t1",
}


@pytest.fixture
def fake_http(monkeypatch) -> FakeHttp:
    fake = FakeHttp(200)
    monkeypatch.setattr(notify, "http_send", fake)
    return fake


@pytest.fixture
def public_dns(monkeypatch):
    monkeypatch.setattr("app.scanning.transport._resolve", lambda host: ["93.184.216.34"])


def _read(request: dict) -> str:
    """A request's body as text, its characters as they are shown."""
    return json.dumps(json.loads(request["body"]), ensure_ascii=False)


def _sent(db, fake: FakeHttp, event: str = "scan.finished", payload: dict | None = None) -> dict:
    """Emit one event, deliver it, and give back the one request it made."""
    before = len(fake.requests)
    assert notify.emit(db, event, PAYLOAD if payload is None else payload) >= 1
    db.commit()
    notify.deliver_due(db)
    assert len(fake.requests) == before + 1
    return fake.requests[-1]


# ── The channel ──────────────────────────────────────────────────────────────


def test_a_channel_is_plain_unless_it_says_otherwise(client, db, make_user, login, public_dns):
    _admin(make_user, login)
    plain = _webhook(client)
    assert plain["format"] == "plain"
    # A channel made before formats existed reads as plain: the column's default.
    row = db.get(NotificationChannel, plain["id"])
    assert row.format == "plain"
    slack = _webhook(client, name="Slack", format="slack")
    teams = _webhook(client, name="Teams", format="teams")
    assert [c["format"] for c in client.get(CHANNELS).json()] == ["plain", "slack", "teams"]
    assert slack["has_secret"] is False and teams["has_secret"] is False
    meta = client.get("/api/notifications/meta").json()
    assert [f["id"] for f in meta["formats"]] == ["plain", "slack", "teams"]
    assert meta["formats"][2]["label"] == "Microsoft Teams"

    r = client.post(
        CHANNELS,
        json={"name": "x", "kind": "webhook", "url": plain["url"], "events": ["t"], "format": "x"},
    )
    assert r.status_code == 422

    # The audit entry says which format, as it says whether it is signed.
    entry = db.scalar(
        select(AuditLog)
        .where(AuditLog.action == "notification_channel.create", AuditLog.entity_id == slack["id"])
        .limit(1)
    )
    assert entry.details["format"] == "slack" and entry.details["signed"] is False


def test_a_chat_channel_is_not_signed(client, db, make_user, login, public_dns):
    """Slack and Teams check no signature of ours, so a secret on such a
    channel would say "signed" of requests nothing verifies: it is refused,
    at creation and at any change that would leave one."""
    _admin(make_user, login)
    url = "https://hooks.example.test/services/T000/X"
    base = {"name": "chat", "kind": "webhook", "url": url, "events": ["scan.finished"]}
    r = client.post(CHANNELS, json={**base, "format": "slack", "secret": "k3y"})
    assert r.status_code == 422 and "not signed" in r.json()["detail"]

    signed = _webhook(client, name="signed", secret="k3y")
    # The format alone, over a secret that is kept: refused, nothing changed.
    r = client.patch(f"{CHANNELS}/{signed['id']}", json={"format": "teams"})
    assert r.status_code == 422 and "Microsoft Teams" in r.json()["detail"]
    db.expire_all()
    row = db.get(NotificationChannel, signed["id"])
    assert (row.format, row.has_secret) == ("plain", True)
    # With the secret removed in the same change it is a Teams channel.
    r = client.patch(f"{CHANNELS}/{signed['id']}", json={"format": "teams", "secret": ""})
    assert r.status_code == 200, r.text
    assert (r.json()["format"], r.json()["has_secret"]) == ("teams", False)
    entry = db.scalar(
        select(AuditLog)
        .where(AuditLog.action == "notification_channel.update")
        .order_by(AuditLog.id.desc())
        .limit(1)
    )
    assert entry.details["changed"] == ["secret", "format"] and entry.details["format"] == "teams"
    # And a secret cannot be put back while it is one.
    r = client.patch(f"{CHANNELS}/{signed['id']}", json={"secret": "again"})
    assert r.status_code == 422
    # Back to plain, it can.
    r = client.patch(f"{CHANNELS}/{signed['id']}", json={"format": "plain", "secret": "again"})
    assert r.status_code == 200 and r.json()["has_secret"] is True


def test_only_a_webhook_has_a_format(client, make_user, login, monkeypatch):
    _admin(make_user, login)
    r = client.post(
        CHANNELS,
        json={
            "name": "Leads",
            "kind": "email",
            "recipients": ["lead@example.test"],
            "events": ["scan.finished"],
            "format": "slack",
        },
    )
    assert r.status_code == 422 and "webhook" in r.json()["detail"]
    email = _email_channel(client)
    assert email["format"] == "plain"
    assert client.patch(f"{CHANNELS}/{email['id']}", json={"format": "teams"}).status_code == 422
    # Saying "plain" of an email channel changes nothing, and what else the
    # change carries is still made.
    r = client.patch(
        f"{CHANNELS}/{email['id']}", json={"format": "plain", "recipients": ["a@example.test"]}
    )
    assert r.status_code == 200 and r.json()["recipients"] == ["a@example.test"]


# ── The plain format is what it was ──────────────────────────────────────────


def test_the_plain_body_and_its_signature_are_unchanged(
    client, db, make_user, login, public_dns, fake_http
):
    _admin(make_user, login)
    _webhook(client, secret="k3y", events=["scan.finished"])
    request = _sent(db, fake_http)
    document = json.loads(request["body"])
    assert set(document) == {"text", "event", "delivery_id", "created_at", "data"}
    assert document["data"] == PAYLOAD
    assert document["text"] == (
        "[RiftScope] Scan completed: shop.example.test — "
        "https://rs.example.test/projects/p1/targets/t1"
    )
    expected = hmac.new(b"k3y", request["body"], hashlib.sha256).hexdigest()
    assert request["headers"]["X-RiftScope-Signature"] == f"sha256={expected}"
    row = _deliveries(db)[0]
    assert request["body"] == notify.webhook_body(row) == notify.webhook_body(row, "plain")


# ── Slack ────────────────────────────────────────────────────────────────────


def test_the_slack_body_is_an_incoming_webhooks_message(
    client, db, make_user, login, public_dns, fake_http
):
    _admin(make_user, login)
    _webhook(client, format="slack", events=["scan.finished"])
    request = _sent(db, fake_http)
    # Never signed; the two headers that name the event are harmless and stay.
    assert "X-RiftScope-Signature" not in request["headers"]
    assert request["headers"]["Content-Type"] == "application/json"
    assert request["headers"]["X-RiftScope-Event"] == "scan.finished"

    body = json.loads(request["body"])
    assert set(body) == {"text", "blocks"}
    # ``text`` is what a notification shows: the plain format's one line.
    assert body["text"] == (
        "[RiftScope] Scan completed: shop.example.test — "
        "https://rs.example.test/projects/p1/targets/t1"
    )
    blocks = body["blocks"]
    assert [b["type"] for b in blocks] == ["header", "section", "section", "section", "context"]
    header = blocks[0]["text"]
    assert header == {
        "type": "plain_text",
        "text": "[RiftScope] Scan completed: shop.example.test",
        "emoji": False,
    }
    fields = [f["text"] for f in blocks[1]["fields"]]
    assert all(f["type"] == "mrkdwn" for f in blocks[1]["fields"])
    assert fields == [
        "*Target*\nShop (shop.example.test)",
        "*Project*\nQ4 retest",
        "*Scan*\nfull · passive",
        "*Findings*\n12 new · 1 reopened · 9 in all",
        "*New by severity*\n2 high · 1 medium",
        "*Leads among the new*\n1",
        "*Result*\npartial",
    ]
    assert blocks[2]["text"] == {
        "type": "mrkdwn",
        "text": (
            "• <https://rs.example.test/findings?finding=f1|Open redirect> (medium)\n"
            "• <https://rs.example.test/findings?finding=f2|Possible injection> (high, a lead)\n"
            "… and 10 more"
        ),
    }
    assert blocks[3]["text"]["text"] == (
        "<https://rs.example.test/projects/p1/targets/t1|Open in RiftScope>"
    )
    delivery = _deliveries(db)[0]
    assert blocks[4]["elements"] == [
        {"type": "mrkdwn", "text": f"RiftScope · scan.finished · delivery {delivery.id}"}
    ]
    # A run's outcome is a state and counts: what the run wrote of itself is
    # in the plain document and not in a chat message.
    assert b"connection refused" not in request["body"]


def test_what_a_target_wrote_stays_text_in_slack():
    """A finding's title may quote the target. In Slack's markup ``<…>`` is a
    link or a mention; escaped, it is the characters."""
    view = notify_layout.layout(
        "finding.reopened",
        "[RiftScope] Finding reopened: <!channel> & co",
        {
            "count": 1,
            "source": "scan",
            "finding": {
                "title": "Reflected <!channel> <https://evil.example|click> & more",
                "severity": "high",
                "url": "https://rs.example.test/findings?finding=f1",
            },
        },
        "d1",
    )
    body = notify_layout.slack(view)
    listed = body["blocks"][2]["text"]["text"]
    assert listed == (
        "• <https://rs.example.test/findings?finding=f1|Reflected &lt;!channel&gt; "
        "&lt;https://evil.example|click&gt; &amp; more> (high)"
    )
    # The only "<" left open are the links RiftScope made itself.
    text = json.dumps(body["blocks"][1:])
    assert text.count("<") == text.count("<https://rs.example.test/")


def test_slack_limits_are_kept():
    """A header of at most 150 characters, ten fields to a section, a section
    of at most 3,000 characters (Slack's Block Kit reference)."""
    findings = [
        {"title": f"Finding {n} " + "x" * 280, "severity": "low", "url": f"https://rs.test/f{n}"}
        for n in range(40)
    ]
    view = notify_layout.layout(
        "finding.reopened", "[RiftScope] " + "t" * 400, {"count": 40, "findings": findings}, "d1"
    )
    body = notify_layout.slack(view)
    assert len(body["blocks"][0]["text"]["text"]) <= 150
    for block in body["blocks"]:
        if block["type"] == "section" and "text" in block:
            assert len(block["text"]["text"]) <= 3000
        assert len(block.get("fields", [])) <= 10
    many = notify_layout.Layout("t", facts=[(f"k{n}", "v") for n in range(23)])
    sections = [b for b in notify_layout.slack(many)["blocks"] if "fields" in b]
    assert [len(s["fields"]) for s in sections] == [10, 10, 3]


# ── Microsoft Teams ──────────────────────────────────────────────────────────


def test_the_teams_body_is_a_message_with_one_adaptive_card(
    client, db, make_user, login, public_dns, fake_http
):
    _admin(make_user, login)
    _webhook(client, format="teams", events=["scan.finished"])
    request = _sent(db, fake_http)
    assert "X-RiftScope-Signature" not in request["headers"]
    body = json.loads(request["body"])
    assert set(body) == {"type", "attachments"} and body["type"] == "message"
    (attachment,) = body["attachments"]
    assert attachment["contentType"] == "application/vnd.microsoft.card.adaptive"
    assert attachment["contentUrl"] is None
    card = attachment["content"]
    assert card["type"] == "AdaptiveCard" and card["version"] == "1.4"
    assert card["$schema"] == "http://adaptivecards.io/schemas/adaptive-card.json"
    title, facts, listed, footer = card["body"]
    assert title["type"] == "TextBlock" and title["wrap"] is True
    assert title["text"] == "[RiftScope] Scan completed: shop.example.test"
    assert facts["type"] == "FactSet"
    assert facts["facts"][:2] == [
        {"title": "Target", "value": "Shop (shop.example.test)"},
        {"title": "Project", "value": "Q4 retest"},
    ]
    assert {"title": "Findings", "value": "12 new · 1 reopened · 9 in all"} in facts["facts"]
    assert {"title": "Result", "value": "partial"} in facts["facts"]
    assert listed["text"] == (
        "- [Open redirect](https://rs.example.test/findings?finding=f1) (medium)\n"
        "- [Possible injection](https://rs.example.test/findings?finding=f2) (high, a lead)\n"
        "- … and 10 more"
    )
    assert footer["isSubtle"] is True and "scan.finished" in footer["text"]
    assert card["actions"] == [
        {
            "type": "Action.OpenUrl",
            "title": "Open in RiftScope",
            "url": "https://rs.example.test/projects/p1/targets/t1",
        }
    ]
    assert b"connection refused" not in request["body"]


def test_what_a_target_wrote_makes_no_link_in_a_card():
    view = notify_layout.layout(
        "finding.reopened",
        "[RiftScope] Finding reopened: [x](https://evil.example)",
        {
            "count": 1,
            "target": {"hostname": "[a](https://evil.example)"},
            "finding": {
                "title": "See [here](https://evil.example) now",
                "severity": "high",
                "url": "https://rs.example.test/findings?finding=f1",
            },
        },
        "d1",
    )
    card = notify_layout.teams(view)["attachments"][0]["content"]
    text = json.dumps(card["body"])
    # The one "](" is the link RiftScope made to its own finding.
    assert text.count("](") == 1
    assert "](https://rs.example.test/findings?finding=f1)" in text
    assert "(here) (https://evil.example)" in text


# ── Every event has a layout ─────────────────────────────────────────────────


@pytest.mark.parametrize("format", ["slack", "teams"])
def test_every_event_is_laid_out(client, db, make_user, login, public_dns, fake_http, format):
    admin = _admin(make_user, login)
    channel = _webhook(client, format=format)
    finding = {
        "id": "f1",
        "title": "Open redirect",
        "severity": "medium",
        "url": "https://rs.example.test/findings?finding=f1",
    }
    payloads = {
        "scan.finished": PAYLOAD,
        "scan.awaiting_approval": {
            "target": {"hostname": "shop.example.test"},
            "estimated_requests": 12500,
            "second_approver_required": True,
            "url": "https://rs.example.test/projects/p1/targets/t1",
        },
        "finding.reopened": {"findings": [finding], "count": 3, "source": "apk"},
        "risk_acceptance.expiring": {"finding": finding, "accepted_until": "2027-01-01"},
        "risk_acceptance.expired": {"finding": finding, "accepted_until": "2026-12-01"},
        "cve_feed.matched": {
            "target": {"hostname": "app.example.test", "label": "Wallet"},
            "feed": "CVE database 2026.12.10",
            "counts": {"new": 12, "by_severity": {"critical": 1, "high": 11}, "known_exploited": 1},
            "findings": [{**finding, "known_exploited": True}],
            "url": "https://rs.example.test/projects/p1/targets/t1",
        },
        "assets.appeared": {
            "target": {"hostname": "10.20.30.0/29"},
            "counts": {"hosts": 1, "ports": 2, "functions": 0},
            "compared_scans": 3,
            "appeared": {"hosts": ["10.20.30.5"], "ports": ["10.20.30.5:8080/tcp"]},
            "url": "https://rs.example.test/scans/s1",
        },
    }
    assert set(payloads) == set(notify.EVENTS)
    for event, payload in payloads.items():
        raw = _read(_sent(db, fake_http, event, payload))
        named = "10.20.30.5:8080/tcp" if event == "assets.appeared" else "Open redirect"
        assert named in raw or event == "scan.awaiting_approval"
    awaiting = _read(fake_http.requests[1])
    assert "12,500" in awaiting and "needs a second person" in awaiting
    reopened = _read(fake_http.requests[2])
    assert "and 2 more" in reopened  # three reopened, one named
    matched = _read(fake_http.requests[5])
    assert "1 critical · 11 high" in matched and "known exploited" in matched
    assert "and 11 more" in matched and "CVE database 2026.12.10" in matched

    # The test message goes out in the channel's format too.
    r = client.post(f"{CHANNELS}/{channel['id']}/test")
    assert r.status_code == 200 and r.json()["status"] == "delivered"
    test = json.loads(fake_http.requests[-1]["body"])
    assert ("blocks" in test) == (format == "slack")
    assert "This is a test notification from RiftScope." in _read(fake_http.requests[-1])
    assert (admin.name or admin.email) in _read(fake_http.requests[-1])
