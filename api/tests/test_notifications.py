"""Notifications: channels, the SSRF guard on webhook delivery, signing,
retries with backoff, email through a fake sender, and the events the app emits.

Nothing here leaves the machine: webhooks go to a local receiver (or a fake
sender) and email to a fake SMTP class."""

import hashlib
import hmac
import http.server
import json
import threading
import time
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, text

from app import crypto, notify, outbound
from app.config import get_settings
from app.enums import ProjectStatus
from app.models import AuditLog, Finding, NotificationChannel, NotificationDelivery
from app.rbac import Role

CHANNELS = "/api/notifications/channels"
ALL_EVENTS = list(notify.EVENTS)
PUBLIC_IP = "93.184.216.34"


# ── Fixtures ─────────────────────────────────────────────────────────────────


@pytest.fixture
def public_dns(monkeypatch):
    """Every hostname resolves to a public address (no real DNS in tests)."""
    monkeypatch.setattr("app.scanning.transport._resolve", lambda host: [PUBLIC_IP])


class FakeHttp:
    """Stands in for notify.http_send: records requests, answers from a script."""

    def __init__(self, *statuses: int | Exception) -> None:
        self.script = list(statuses) or [200]
        self.requests: list[dict] = []

    def __call__(self, method, url, headers, body, timeout):
        self.requests.append({"method": method, "url": url, "headers": headers, "body": body})
        outcome = self.script.pop(0) if len(self.script) > 1 else self.script[0]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome, {}, ""


@pytest.fixture
def fake_http(monkeypatch) -> FakeHttp:
    fake = FakeHttp(200)
    monkeypatch.setattr(notify, "http_send", fake)
    return fake


class _Receiver(http.server.BaseHTTPRequestHandler):
    received: list[dict] = []

    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        type(self).received.append(
            {"path": self.path, "headers": dict(self.headers), "body": self.rfile.read(length)}
        )
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
            return
        self.send_response(204)
        self.end_headers()


@pytest.fixture
def receiver(monkeypatch):
    """A real local webhook receiver, for end-to-end delivery through pinned_send."""
    _Receiver.received = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Receiver)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    # This sandbox routes HTTP through a proxy; go direct, as production would.
    monkeypatch.setattr("app.scanning.transport._outbound_proxy_applies", lambda url: False)
    try:
        yield server.server_address[1], _Receiver.received
    finally:
        server.shutdown()


def _admin(make_user, login):
    admin = make_user(Role.ADMIN)
    login(admin)
    return admin


def _webhook(client, **over) -> dict:
    body = {
        "name": "Ops chat",
        "kind": "webhook",
        "url": "https://hooks.example.test/services/T000/SECRETPATH",
        "events": ALL_EVENTS,
        **over,
    }
    r = client.post(CHANNELS, json=body)
    assert r.status_code == 201, r.text
    return r.json()


def _deliveries(db, event: str | None = None) -> list[NotificationDelivery]:
    db.expire_all()
    stmt = select(NotificationDelivery).order_by(NotificationDelivery.created_at)
    if event:
        stmt = stmt.where(NotificationDelivery.event == event)
    return list(db.scalars(stmt))


def _wait_for(db, event: str, count: int = 1, timeout: float = 15.0) -> list[NotificationDelivery]:
    deadline = time.time() + timeout
    while time.time() < deadline:
        rows = _deliveries(db, event)
        if len(rows) >= count:
            return rows
        time.sleep(0.1)
    raise AssertionError(f"no {event} notification was queued")


# ── The SSRF guard ───────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("ip", "category"),
    [
        ("127.0.0.1", "loopback"),
        ("10.1.2.3", "private"),
        ("172.16.0.9", "private"),
        ("192.168.1.1", "private"),
        ("169.254.169.254", "metadata"),
        ("169.254.10.10", "link-local"),
        # How Python files these two varies by version; refused either way.
        ("0.0.0.0", None),  # noqa: S104
        ("240.0.0.1", None),
        ("100.64.0.1", "private"),  # carrier-grade NAT space (the policy calls it private)
        ("::1", "loopback"),
        ("fe80::1", "link-local"),
        ("fd00::1", "private"),
        ("fd00:ec2::254", "metadata"),
        ("::ffff:127.0.0.1", "loopback"),  # IPv4-mapped loopback
        ("::ffff:169.254.169.254", "metadata"),
    ],
)
def test_guard_refuses_non_public_addresses(ip: str, category: str | None) -> None:
    with pytest.raises(outbound.OutboundBlocked) as e:
        outbound.vet_url(
            "https://hook.example.test/x", resolver=lambda h: [ip], allow_private=False
        )
    assert ip in str(e.value)
    found = outbound.address_category(ip)
    assert found is not None and f"a {found} address" in str(e.value)
    assert category is None or found == category
    # The lab switch permits it.
    assert outbound.vet_url(
        "https://hook.example.test/x", resolver=lambda h: [ip], allow_private=True
    ) == [ip]


def test_guard_rules() -> None:
    def public(_host: str) -> list[str]:
        return [PUBLIC_IP]

    vet = outbound.vet_url
    assert vet("https://hook.example.test/x", resolver=public, allow_http=False) == [PUBLIC_IP]
    # One internal address among public ones is enough to refuse.
    with pytest.raises(outbound.OutboundBlocked, match="10.0.0.5"):
        vet("https://h.test/", resolver=lambda h: [PUBLIC_IP, "10.0.0.5"], allow_private=False)
    # https only, unless the switch is on.
    with pytest.raises(outbound.OutboundBlocked, match="plain http"):
        vet("http://hook.example.test/x", resolver=public, allow_http=False)
    assert vet("http://hook.example.test/x", resolver=public, allow_http=True) == [PUBLIC_IP]
    for bad in ("ftp://h.test/x", "file:///etc/passwd", "gopher://h.test", "//h.test/x", "h.test"):
        with pytest.raises(outbound.OutboundBlocked):
            vet(bad, resolver=public, allow_http=True)
    with pytest.raises(outbound.OutboundBlocked, match="username or password"):
        vet("https://user:pw@hook.example.test/x", resolver=public)
    with pytest.raises(outbound.OutboundBlocked, match="did not resolve"):
        vet("https://nowhere.example.test/x", resolver=lambda h: [])
    with pytest.raises(outbound.OutboundBlocked, match="no host"):
        vet("https:///x", resolver=public)
    with pytest.raises(outbound.OutboundBlocked):
        vet("https://hook.example.test:99999/x", resolver=public)
    # Defaults come from settings: http and private are both off.
    assert get_settings().notify_allow_http is False
    assert get_settings().notify_allow_private is False
    with pytest.raises(outbound.OutboundBlocked):
        vet("https://internal.test/x", resolver=lambda h: ["192.168.0.10"])


def test_send_connects_to_the_vetted_address_and_does_not_follow_redirects(
    receiver, monkeypatch
) -> None:
    """The name is resolved once, vetted, and that address is the one connected
    to (the hostname here exists nowhere else); a redirect is returned, not followed."""
    port, received = receiver
    monkeypatch.setattr(get_settings(), "notify_allow_http", True)
    monkeypatch.setattr(get_settings(), "notify_allow_private", True)
    lookups: list[str] = []

    def resolver(host: str) -> list[str]:
        lookups.append(host)
        return ["127.0.0.1"]

    status, _headers, _text = outbound.send(
        "POST", f"http://hooks.invalid:{port}/in", {"X-A": "1"}, b"{}", 5.0, resolver=resolver
    )
    assert status == 204 and lookups == ["hooks.invalid"]
    assert received[0]["headers"]["Host"] == f"hooks.invalid:{port}"
    assert received[0]["body"] == b"{}"

    status, headers, _ = outbound.send(
        "POST", f"http://hooks.invalid:{port}/redirect", {}, b"{}", 5.0, resolver=resolver
    )
    assert status == 302 and "169.254.169.254" in headers["location"]
    assert len(received) == 2  # the Location was never requested

    # With the switches off, nothing is sent at all.
    monkeypatch.setattr(get_settings(), "notify_allow_private", False)
    with pytest.raises(outbound.OutboundBlocked):
        outbound.send("POST", f"http://hooks.invalid:{port}/in", {}, b"{}", 5.0, resolver=resolver)
    monkeypatch.setattr(get_settings(), "notify_allow_private", True)
    monkeypatch.setattr(get_settings(), "notify_allow_http", False)
    with pytest.raises(outbound.OutboundBlocked):
        outbound.send("POST", f"http://hooks.invalid:{port}/in", {}, b"{}", 5.0, resolver=resolver)
    assert len(received) == 2


# ── Channels API ─────────────────────────────────────────────────────────────


def test_channels_are_admin_only(client, make_user, login) -> None:
    login(make_user(Role.LEAD))
    assert client.get(CHANNELS).status_code == 403
    assert client.post(CHANNELS, json={}).status_code == 403
    assert client.get("/api/notifications/deliveries").status_code == 403
    assert client.get("/api/notifications/meta").status_code == 403


def test_webhook_secret_is_encrypted_and_never_returned(
    client, db, make_user, login, public_dns
) -> None:
    _admin(make_user, login)
    created = _webhook(client, secret="s3cr3t-signing-key")
    assert created["has_secret"] is True and "secret" not in created
    assert created["configured"] is True and created["enabled"] is True
    assert "s3cr3t-signing-key" not in json.dumps(client.get(CHANNELS).json())

    # At rest: ciphertext only.
    stored = db.execute(
        text("SELECT encode(secret_enc, 'escape') FROM notification_channels")
    ).scalar_one()
    assert "s3cr3t-signing-key" not in stored
    row = db.scalars(select(NotificationChannel)).one()
    assert crypto.decrypt_json(row.secret_enc) == {"secret": "s3cr3t-signing-key"}

    # The audit entry names the host — not the URL (it embeds a token) or the secret.
    entry = db.scalars(
        select(AuditLog).where(AuditLog.action == "notification_channel.create")
    ).one()
    assert entry.details["host"] == "hooks.example.test" and entry.details["signed"] is True
    assert "SECRETPATH" not in json.dumps(entry.details)
    assert "s3cr3t" not in json.dumps(entry.details)

    # Update: a null/omitted secret keeps it, "" removes it.
    r = client.patch(f"{CHANNELS}/{created['id']}", json={"name": "Ops", "enabled": False})
    assert r.status_code == 200 and r.json()["has_secret"] is True and r.json()["name"] == "Ops"
    assert r.json()["enabled"] is False
    r = client.patch(f"{CHANNELS}/{created['id']}", json={"secret": ""})
    assert r.json()["has_secret"] is False
    db.expire_all()
    assert db.scalars(select(NotificationChannel)).one().secret_enc is None

    assert client.delete(f"{CHANNELS}/{created['id']}").status_code == 204
    assert client.get(CHANNELS).json() == []
    actions = [e.action for e in db.scalars(select(AuditLog).order_by(AuditLog.id))]
    assert actions[-3:] == [
        "notification_channel.update",
        "notification_channel.update",
        "notification_channel.delete",
    ]


def test_channel_validation(client, make_user, login, monkeypatch) -> None:
    _admin(make_user, login)
    resolve_to = {"ip": PUBLIC_IP}
    monkeypatch.setattr("app.scanning.transport._resolve", lambda host: [resolve_to["ip"]])
    base = {"name": "x", "kind": "webhook", "events": ["scan.finished"]}

    # A webhook that points inside is refused when it is saved, with the reason.
    resolve_to["ip"] = "169.254.169.254"
    r = client.post(CHANNELS, json={**base, "url": "https://metadata.test/x"})
    assert r.status_code == 422 and "metadata" in r.json()["detail"]
    resolve_to["ip"] = "10.0.0.8"
    r = client.post(CHANNELS, json={**base, "url": "https://intranet.test/x"})
    assert r.status_code == 422 and "private" in r.json()["detail"]
    resolve_to["ip"] = PUBLIC_IP
    r = client.post(CHANNELS, json={**base, "url": "http://hooks.example.test/x"})
    assert r.status_code == 422 and "plain http" in r.json()["detail"]
    assert client.post(CHANNELS, json={**base, "url": ""}).status_code == 422
    assert (
        client.post(CHANNELS, json={**base, "url": "https://h.test/", "events": []}).status_code
        == 422
    )
    r = client.post(CHANNELS, json={**base, "url": "https://h.test/", "events": ["scan.exploded"]})
    assert r.status_code == 422
    assert (
        client.post(CHANNELS, json={**base, "kind": "pager", "url": "https://h.test/"}).status_code
        == 422
    )

    # Email: at least one valid recipient.
    email = {"name": "Leads", "kind": "email", "events": ["scan.finished"]}
    assert client.post(CHANNELS, json={**email, "recipients": []}).status_code == 422
    assert (
        client.post(CHANNELS, json={**email, "recipients": ["not-an-address"]}).status_code == 422
    )
    r = client.post(
        CHANNELS,
        json={**email, "recipients": ["a@example.test", " A@example.test ", "b@example.test"]},
    )
    assert r.status_code == 201 and r.json()["recipients"] == ["a@example.test", "b@example.test"]
    assert client.get(CHANNELS).json()[0]["url"] == ""

    # Changing a URL is vetted too.
    hook = client.post(CHANNELS, json={**base, "url": "https://hooks.example.test/x"}).json()
    resolve_to["ip"] = "127.0.0.1"
    r = client.patch(f"{CHANNELS}/{hook['id']}", json={"url": "https://localhost.test/x"})
    assert r.status_code == 422 and "loopback" in r.json()["detail"]
    assert client.get(CHANNELS).json()[1]["url"] == "https://hooks.example.test/x"


# ── Delivery ─────────────────────────────────────────────────────────────────


def test_emit_queues_for_subscribed_enabled_channels_and_delivery_is_signed(
    client, db, make_user, login, public_dns, fake_http
) -> None:
    _admin(make_user, login)
    signed = _webhook(client, name="signed", secret="k3y", events=["scan.finished"])
    _webhook(client, name="other event", events=["finding.reopened"])
    _webhook(client, name="disabled", events=["scan.finished"], enabled=False)

    queued = notify.emit(db, "scan.finished", {"scan": {"id": "s1"}, "counts": {"findings_new": 2}})
    db.commit()
    assert queued == 1
    rows = _deliveries(db)
    assert [str(r.channel_id) for r in rows] == [signed["id"]]
    assert rows[0].status == "pending" and rows[0].attempts == 0

    assert notify.deliver_due(db) == 1
    request = fake_http.requests[0]
    assert request["method"] == "POST"
    assert request["url"] == "https://hooks.example.test/services/T000/SECRETPATH"
    document = json.loads(request["body"])
    assert document["event"] == "scan.finished"
    assert document["data"] == {"scan": {"id": "s1"}, "counts": {"findings_new": 2}}
    assert document["delivery_id"] == str(rows[0].id)
    assert set(document) == {"text", "event", "delivery_id", "created_at", "data"}
    assert document["text"] == "[RiftScope] Scan finished:"  # one line, for chat tools
    headers = request["headers"]
    assert headers["Content-Type"] == "application/json"
    assert headers["X-RiftScope-Event"] == "scan.finished"
    # The signature is the HMAC-SHA256 of the exact body, under the channel secret.
    expected = hmac.new(b"k3y", request["body"], hashlib.sha256).hexdigest()
    assert headers["X-RiftScope-Signature"] == f"sha256={expected}"

    row = _deliveries(db)[0]
    assert row.status == "delivered" and row.attempts == 1 and row.response_status == 200
    assert row.delivered_at is not None and row.last_error == ""
    assert notify.deliver_due(db) == 0  # nothing left to do


def test_unsigned_webhook_has_no_signature_header(
    client, db, make_user, login, public_dns, fake_http
) -> None:
    _admin(make_user, login)
    _webhook(client)
    notify.emit(db, "scan.finished", {})
    db.commit()
    notify.deliver_due(db)
    assert "X-RiftScope-Signature" not in fake_http.requests[0]["headers"]


def test_failed_delivery_is_retried_with_backoff_then_given_up(
    client, db, make_user, login, public_dns, monkeypatch
) -> None:
    _admin(make_user, login)
    _webhook(client)
    fake = FakeHttp(500, ConnectionError("refused"), 503, 500, 500, 200)
    monkeypatch.setattr(notify, "http_send", fake)
    notify.emit(db, "scan.finished", {})
    db.commit()

    now = datetime.now(UTC)
    assert notify.deliver_due(db, now=now) == 1
    row = _deliveries(db)[0]
    assert (row.status, row.attempts, row.response_status) == ("pending", 1, 500)
    assert row.last_error == "HTTP 500"
    assert row.next_attempt_at == now + timedelta(seconds=30)

    # Not due yet: nothing is sent.
    assert notify.deliver_due(db, now=now + timedelta(seconds=29)) == 0
    assert len(fake.requests) == 1

    waits = [30, 120, 600, 1800]
    clock = now
    errors: list[str] = []
    for attempt_no, wait in enumerate(waits, start=2):
        clock += timedelta(seconds=wait)
        assert notify.deliver_due(db, now=clock) == 1
        row = _deliveries(db)[0]
        assert row.attempts == attempt_no
        errors.append(row.last_error)
        if attempt_no < notify.MAX_ATTEMPTS:
            assert row.status == "pending"
            assert row.next_attempt_at == clock + timedelta(seconds=waits[attempt_no - 1])
    assert errors == ["ConnectionError: refused", "HTTP 503", "HTTP 500", "HTTP 500"]

    # Five attempts, then it stops for good — the sixth (which would succeed) never happens.
    row = _deliveries(db)[0]
    assert (row.status, row.attempts) == ("failed", notify.MAX_ATTEMPTS)
    assert notify.deliver_due(db, now=clock + timedelta(days=1)) == 0
    assert len(fake.requests) == notify.MAX_ATTEMPTS


def test_delivery_is_blocked_by_the_guard_at_send_time(
    client, db, make_user, login, receiver, monkeypatch
) -> None:
    """A channel saved while its name was public, whose name now points inside
    (or a rebinding name): refused when sending, without a request, and not retried."""
    port, received = receiver
    _admin(make_user, login)
    monkeypatch.setattr("app.scanning.transport._resolve", lambda host: [PUBLIC_IP])
    monkeypatch.setattr(get_settings(), "notify_allow_http", True)
    _webhook(client, url=f"http://rebind.invalid:{port}/in")
    monkeypatch.setattr("app.scanning.transport._resolve", lambda host: ["127.0.0.1"])

    notify.emit(db, "scan.finished", {})
    db.commit()
    assert notify.deliver_due(db) == 1
    row = _deliveries(db)[0]
    assert row.status == "failed" and row.attempts == 1
    assert "blocked" in row.last_error and "loopback" in row.last_error
    assert received == []

    # With internal destinations allowed (a lab), the same channel delivers for real.
    monkeypatch.setattr(get_settings(), "notify_allow_private", True)
    notify.emit(db, "scan.finished", {"n": 1})
    db.commit()
    notify.deliver_due(db)
    assert _deliveries(db)[1].status == "delivered"
    assert len(received) == 1 and json.loads(received[0]["body"])["data"] == {"n": 1}
    assert received[0]["headers"]["X-RiftScope-Event"] == "scan.finished"


def test_redirect_response_is_a_permanent_failure(
    client, db, make_user, login, receiver, monkeypatch
) -> None:
    port, received = receiver
    _admin(make_user, login)
    monkeypatch.setattr("app.scanning.transport._resolve", lambda host: ["127.0.0.1"])
    monkeypatch.setattr(get_settings(), "notify_allow_http", True)
    monkeypatch.setattr(get_settings(), "notify_allow_private", True)
    _webhook(client, url=f"http://hooks.invalid:{port}/redirect")
    notify.emit(db, "scan.finished", {})
    db.commit()
    notify.deliver_due(db)
    row = _deliveries(db)[0]
    assert row.status == "failed" and row.response_status == 302
    assert "redirects are not followed" in row.last_error
    assert [r["path"] for r in received] == ["/redirect"]


def test_test_message_and_delivery_log(client, db, make_user, login, public_dns, fake_http) -> None:
    _admin(make_user, login)
    channel = _webhook(client, enabled=False)  # a disabled channel can still be tried
    r = client.post(f"{CHANNELS}/{channel['id']}/test")
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "delivered" and r.json()["event"] == "test"
    sent = json.loads(fake_http.requests[0]["body"])
    assert sent["event"] == "test" and sent["data"]["channel"] == "Ops chat"
    assert sent["text"] == (
        "[RiftScope] Test notification — http://localhost:5173/system/notifications"
    )

    fake_http.script = [502]
    r = client.post(f"{CHANNELS}/{channel['id']}/test")
    assert r.json()["status"] == "failed" and r.json()["last_error"] == "HTTP 502"
    assert (
        r.json()["attempts"] == 1 and r.json()["next_attempt_at"] is None
    )  # a test is not retried

    log = client.get("/api/notifications/deliveries").json()
    assert [d["status"] for d in log] == ["failed", "delivered"]  # newest first
    assert log[0]["channel_name"] == "Ops chat" and log[0]["response_status"] == 502
    assert log[0]["max_attempts"] == notify.MAX_ATTEMPTS
    assert len(client.get(f"/api/notifications/deliveries?channel_id={channel['id']}").json()) == 2
    entries = db.scalars(
        select(AuditLog).where(AuditLog.action == "notification_channel.test")
    ).all()
    assert [e.details["result"] for e in entries] == ["delivered", "failed"]


# ── Email ────────────────────────────────────────────────────────────────────


def _email_channel(client, **over) -> dict:
    body = {
        "name": "Leads",
        "kind": "email",
        "recipients": ["lead@example.test", "ciso@example.test"],
        "events": ALL_EVENTS,
        **over,
    }
    r = client.post(CHANNELS, json=body)
    assert r.status_code == 201, r.text
    return r.json()


def test_email_channel_without_smtp_is_shown_as_not_configured(
    client, db, make_user, login
) -> None:
    _admin(make_user, login)
    assert get_settings().smtp_configured is False
    channel = _email_channel(client)
    assert channel["configured"] is False  # the UI shows "not configured"
    meta = client.get("/api/notifications/meta").json()
    assert meta["smtp_configured"] is False
    assert [e["id"] for e in meta["events"]] == ALL_EVENTS

    # A delivery says why it failed, at once, instead of retrying into the void.
    notify.emit(db, "scan.finished", {})
    db.commit()
    notify.deliver_due(db)
    row = _deliveries(db)[0]
    assert row.status == "failed" and row.attempts == 1
    assert "SMTP is not configured" in row.last_error
    r = client.post(f"{CHANNELS}/{channel['id']}/test")
    assert r.json()["status"] == "failed" and "RS_SMTP_HOST" in r.json()["last_error"]


def test_email_delivery_through_a_fake_sender(client, db, make_user, login, monkeypatch) -> None:
    _admin(make_user, login)
    monkeypatch.setattr(get_settings(), "smtp_host", "smtp.example.test")
    sent: list[tuple[list[str], str, str]] = []
    monkeypatch.setattr(
        notify, "email_send", lambda to, subject, body: sent.append((to, subject, body))
    )
    channel = _email_channel(client, events=["scan.finished"])
    assert channel["configured"] is True

    notify.emit(
        db,
        "scan.finished",
        {
            "scan": {"id": "s1", "status": "completed"},
            "target": {"hostname": "shop.example.test"},
            "counts": {"findings_new": 2, "findings_reopened": 0},
            "changes": {
                "new_findings": [
                    {"id": "f1", "title": "Open redirect", "severity": "medium", "lead": False},
                    {"id": "f2", "title": "Possible injection", "severity": "high", "lead": True},
                ]
            },
            "url": "http://localhost:5173/projects/p/targets/t",
        },
    )
    db.commit()
    assert notify.deliver_due(db) == 1
    to, subject, body = sent[0]
    assert to == ["lead@example.test", "ciso@example.test"]
    assert subject == "[RiftScope] Scan completed: shop.example.test"
    assert "findings new: 2" in body and "- Open redirect (medium)\n" in body
    assert "- Possible injection (high) — a lead, not confirmed" in body
    assert "Open in RiftScope: http://localhost:5173/projects/p/targets/t" in body
    assert _deliveries(db)[0].status == "delivered"

    # An SMTP failure is retried like any other.
    def boom(to, subject, body):
        raise OSError("connection reset")

    monkeypatch.setattr(notify, "email_send", boom)
    notify.emit(db, "scan.finished", {})
    db.commit()
    notify.deliver_due(db)
    row = _deliveries(db)[1]
    assert row.status == "pending" and "connection reset" in row.last_error


def test_send_email_speaks_smtp_with_starttls_and_login(monkeypatch) -> None:
    """The standard-library path, against a fake SMTP class (no network)."""
    calls: list[tuple] = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            calls.append(("connect", host, port))

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            calls.append(("quit",))

        def starttls(self, context=None):
            calls.append(("starttls", context is not None))

        def login(self, user, password):
            calls.append(("login", user, password))

        def send_message(self, message):
            calls.append(("send", message["From"], message["To"], message["Subject"]))
            calls.append(("body", message.get_content().strip()))

    s = get_settings()
    monkeypatch.setattr(notify.smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(s, "smtp_host", "smtp.example.test")
    monkeypatch.setattr(s, "smtp_port", 587)
    monkeypatch.setattr(s, "smtp_user", "mailer")
    monkeypatch.setattr(s, "smtp_password", "pw")
    monkeypatch.setattr(s, "smtp_from", "RiftScope <rs@example.test>")
    notify.send_email(["a@example.test", "b@example.test"], "[RiftScope] Hi", "Body text")
    assert calls == [
        ("connect", "smtp.example.test", 587),
        ("starttls", True),
        ("login", "mailer", "pw"),
        ("send", "RiftScope <rs@example.test>", "a@example.test, b@example.test", "[RiftScope] Hi"),
        ("body", "Body text"),
        ("quit",),
    ]
    calls.clear()
    monkeypatch.setattr(s, "smtp_starttls", False)
    monkeypatch.setattr(s, "smtp_user", None)
    notify.send_email(["a@example.test"], "s", "b")
    assert [c[0] for c in calls] == ["connect", "send", "body", "quit"]

    monkeypatch.setattr(s, "smtp_host", None)
    with pytest.raises(notify.DeliveryError, match="not configured"):
        notify.send_email(["a@example.test"], "s", "b")


# ── emit() itself ────────────────────────────────────────────────────────────


def test_emit_drops_secret_looking_keys_and_never_raises(
    client, db, make_user, login, public_dns
) -> None:
    _admin(make_user, login)
    _webhook(client)
    payload = {
        "finding": {
            "id": "f1",
            "title": "Cookie without Secure",
            "evidence": "Set-Cookie: sid=abc",
        },
        "auth": {"password": "hunter2", "api_key": "k", "Authorization": "Bearer x"},
        "nested": [{"session_cookie": "sid=abc", "ok": 1}],
        "token": "t",
    }
    assert notify.emit(db, "scan.finished", payload) == 1
    db.commit()
    stored = _deliveries(db)[0].payload
    assert stored == {
        "finding": {"id": "f1", "title": "Cookie without Secure"},
        "auth": {},
        "nested": [{"ok": 1}],
    }
    # An unknown event is ignored; a session-less call uses its own transaction.
    assert notify.emit(db, "scan.exploded", {}) == 0
    assert notify.emit(None, "finding.reopened", {"count": 1}) == 1
    assert len(_deliveries(db)) == 2


def test_background_threads_are_not_started_by_the_test_client(client) -> None:
    client.get("/api/health")
    assert notify._started is False


# ── Events emitted by the app ────────────────────────────────────────────────


def _scannable_target(db, make_project, vuln_server):
    from app.enums import TargetStatus, VerificationMethod, VerificationStatus
    from app.models import Target, User

    project = make_project(status=ProjectStatus.ACTIVE)
    project.allow_private_ips = True
    db.commit()
    creator = db.query(User).first()
    target = Target(
        project_id=project.id,
        type="web_app",
        label="Local test app",
        base_url=f"http://localhost:{vuln_server}",
        hostname="localhost",
        verification_token="x",
        created_by=creator.id,
        verification_status=VerificationStatus.VERIFIED,
        verification_method=VerificationMethod.SIGNED_LETTER,
        verified_at=datetime.now(UTC),
        verified_by=creator.id,
        status=TargetStatus.READY,
    )
    db.add(target)
    db.commit()
    return target


def _run_scan(client, target_id) -> dict:
    r = client.post(
        f"/api/targets/{target_id}/scans", json={"profile": "full", "intensity": "thorough"}
    )
    assert r.status_code == 201, r.text
    scan = r.json()
    assert client.post(f"/api/scans/{scan['id']}/approve", json={}).status_code == 200
    deadline = time.time() + 30
    while time.time() < deadline:
        s = client.get(f"/api/scans/{scan['id']}").json()
        if s["status"] in ("completed", "failed", "killed", "cancelled"):
            return s
        time.sleep(0.2)
    raise AssertionError("scan did not finish")


def test_plan_emits_awaiting_approval_with_the_second_approver_flag(
    client, db, make_user, login, make_target, public_dns
) -> None:
    target = make_target(ready=True)
    admin = _admin(make_user, login)
    _webhook(client, events=["scan.awaiting_approval"])

    r = client.post(f"/api/targets/{target.id}/scans", json={"profile": "quick"})
    assert r.status_code == 201, r.text
    first = _deliveries(db, "scan.awaiting_approval")[0].payload
    assert first["scan"]["id"] == r.json()["id"] and first["scan"]["status"] == "awaiting_approval"
    assert first["second_approver_required"] is False
    assert first["target"]["hostname"] == target.hostname
    assert first["project"]["name"] == "Q4 External Assessment"
    assert first["requested_by"] == str(admin.id)
    assert first["url"] == f"http://localhost:5173/projects/{target.project_id}/targets/{target.id}"

    # When the policy wants a second person, the notification says so.
    settings = client.get("/api/system/scan-settings").json()["settings"]
    client.put("/api/system/scan-settings", json={**settings, "second_approver": "always"})
    client.post(f"/api/targets/{target.id}/scans", json={"profile": "quick"})
    assert _deliveries(db, "scan.awaiting_approval")[1].payload["second_approver_required"] is True


def test_scan_finish_regression_and_retest_events(
    client, db, make_user, login, make_project, vuln_server, public_dns
) -> None:
    target = _scannable_target(db, make_project, vuln_server)
    _admin(make_user, login)
    _webhook(client, events=["scan.finished", "finding.reopened"])

    scan = _run_scan(client, target.id)
    assert scan["status"] == "completed" and scan["findings_new"] > 0
    finished = _wait_for(db, "scan.finished")[0].payload
    assert finished["scan"]["id"] == scan["id"] and finished["scan"]["status"] == "completed"
    assert finished["counts"]["findings_new"] == scan["findings_new"]
    assert finished["counts"]["findings_total"] == scan["findings_total"]
    assert finished["counts"]["findings_reopened"] == 0
    assert finished["counts"]["requests_made"] == scan["requests_made"]
    assert finished["partial"] is False
    listed = finished["changes"]["new_findings"]
    assert 0 < len(listed) <= 10
    assert len(listed) + finished["changes"]["new_findings_not_listed"] == scan["findings_new"]
    assert sum(finished["changes"]["new_by_severity"].values()) == scan["findings_new"]
    assert all(set(f) == {"id", "title", "severity", "lead", "url"} for f in listed)
    # Which of the new ones no report counts yet is said, of each and in all.
    rows = {r["id"]: r for r in client.get(f"/api/targets/{target.id}/findings").json()}
    assert all(f["lead"] == rows[f["id"]]["lead"] for f in listed)
    assert finished["changes"]["new_leads"] == sum(1 for r in rows.values() if r["lead"]) > 0
    assert listed[0]["url"].startswith("http://localhost:5173/findings?finding=")
    assert finished["url"].endswith(f"/projects/{target.project_id}/targets/{target.id}")
    assert _deliveries(db, "finding.reopened") == []
    # Ids, titles, counts and links — never evidence or cookie values.
    everything = json.dumps([d.payload for d in _deliveries(db)])
    # (Evidence that the finding's own title already says — a CORS policy's
    # one header, named in its title — is a title, and titles are sent.)
    evidence = [
        f.evidence
        for f in db.scalars(select(Finding))
        if f.evidence and f.evidence not in (f.title or "")
    ]
    assert evidence and not any(e in everything for e in evidence)
    assert "sid=abc123" not in everything and "evidence" not in everything

    # A finding closed as fixed that the next scan sees again: a regression.
    finding = db.scalars(select(Finding).where(Finding.title.ilike("%security header%"))).first()
    finding.status = "closed"
    db.commit()
    rescan = _run_scan(client, target.id)
    assert rescan["findings_reopened"] == 1
    reopened = _wait_for(db, "finding.reopened")[0].payload
    assert reopened["source"] == "scan" and reopened["count"] == 1
    assert reopened["scan"]["id"] == rescan["id"]
    assert [f["id"] for f in reopened["findings"]] == [str(finding.id)]
    assert len(_wait_for(db, "scan.finished", 2)) == 2

    # A retest that still reproduces the finding reopens it: announced too.
    r = client.post(f"/api/findings/{finding.id}/retest")
    assert r.status_code == 200, r.text
    by_retest = _wait_for(db, "finding.reopened", 2)[1].payload
    assert by_retest["source"] == "retest" and by_retest["count"] == 1
    assert by_retest["finding"]["id"] == str(finding.id)
    assert by_retest["url"].endswith(f"/findings?finding={finding.id}")
