"""Notifications: tell people when something needs them.

``emit(db, event, payload)`` records one delivery row per enabled channel that
subscribed to the event and hands it to the background sender, which attempts
it, retries a failure a bounded number of times with growing pauses, and keeps
the outcome (attempts, status, last error) for the admin delivery log.

Two channel kinds:
  - **webhook** — ``POST`` of a JSON document, signed with
    ``X-RiftScope-Signature: sha256=<hmac>`` when the channel has a secret. The
    URL is admin-supplied, so the request goes through the SSRF guard in
    ``app/outbound.py``. A webhook channel has a **format**: ``plain`` is that
    document; ``slack`` and ``teams`` are the bodies those services' incoming
    webhooks display (app/notify_layout.py). The signature is the plain
    format's: it is for a receiver that checks it, and a chat service checks
    nothing of ours, so a Slack or Teams channel carries no secret and its
    requests no signature.
  - **email** — plain text through the SMTP relay in ``RS_SMTP_*``.

A payload carries ids, titles, counts and links built from ``RS_PUBLIC_URL`` —
never evidence, credentials or cookie values. The builders below are the only
producers, and :func:`_scrub` drops any key that looks like one of those as a
second line of defence.

The sender thread starts only from the app's startup hook; everything it does is
also callable synchronously (:func:`deliver_due`, :func:`deliver_now`).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import smtplib
import ssl
import threading
import uuid
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from email.message import EmailMessage
from typing import Any

from sqlalchemy import event as sa_event
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import crypto, notify_layout, outbound, triage
from app.config import get_settings
from app.enums import FindingStatus, ScanStatus
from app.models import (
    Finding,
    NotificationChannel,
    NotificationDelivery,
    Project,
    Scan,
    Target,
)

log = logging.getLogger("riftscope.notify")

SCAN_FINISHED = "scan.finished"
SCAN_AWAITING_APPROVAL = "scan.awaiting_approval"
FINDING_REOPENED = "finding.reopened"
RISK_EXPIRING = "risk_acceptance.expiring"
RISK_EXPIRED = "risk_acceptance.expired"
CVE_FEED_MATCHED = "cve_feed.matched"
ASSETS_APPEARED = "assets.appeared"
TEST_EVENT = "test"

# Event id -> what the admin sees when choosing what a channel receives.
EVENTS: dict[str, str] = {
    SCAN_FINISHED: "A scan finished (completed, failed, killed or cancelled)",
    SCAN_AWAITING_APPROVAL: "A scan plan is waiting for approval",
    FINDING_REOPENED: "A finding closed as fixed was observed again (regression)",
    RISK_EXPIRING: "A risk acceptance expires within 7 days",
    RISK_EXPIRED: "A risk acceptance expired and the finding is open again",
    CVE_FEED_MATCHED: (
        "A newer CVE feed matched versions already on record (nothing was sent to the target)"
    ),
    ASSETS_APPEARED: (
        "Something new appeared on a target: a host, an open port or an API function "
        "its earlier scans had not seen"
    ),
}

MAX_ATTEMPTS = 5
# Pause before attempt 2, 3, 4, 5.
BACKOFF_SECONDS = (30, 120, 600, 1800)
# Scans that finish, as far as a notification is concerned.
_FINISHED = (ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.KILLED, ScanStatus.CANCELLED)
_LISTED = 10  # findings named in one payload; the rest are a count

# Keys that must never appear in a payload, whatever a caller passes.
_FORBIDDEN_KEYS = (
    "evidence",
    "secret",
    "password",
    "passwd",
    "token",
    "cookie",
    "authorization",
    "credential",
    "api_key",
    "apikey",
)


def _scrub(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(k): _scrub(v)
            for k, v in value.items()
            if not any(bad in str(k).lower() for bad in _FORBIDDEN_KEYS)
        }
    if isinstance(value, (list, tuple)):
        return [_scrub(v) for v in value]
    if isinstance(value, (uuid.UUID, datetime, date)):
        return str(value)
    return value


# ── Emitting ─────────────────────────────────────────────────────────────────


def _subscribed(db: Session, event: str) -> list[NotificationChannel]:
    channels = db.scalars(select(NotificationChannel).where(NotificationChannel.enabled.is_(True)))
    return [c for c in channels if event in (c.events or [])]


def anyone_told(db: Session, *events: str) -> bool:
    """Whether some enabled channel receives one of ``events``."""
    return any(_subscribed(db, event) for event in events)


def emit(db: Session | None, event: str, payload: dict[str, Any]) -> int:
    """Queue ``event`` for every enabled channel subscribed to it.

    With a session, the delivery rows join the caller's transaction (they exist
    only if the change they announce is committed) and the caller commits.
    With ``None`` a short transaction of its own is used. Returns how many
    deliveries were queued. Never raises: a notification problem must not undo
    or fail the work it reports on."""
    if event not in EVENTS:
        log.warning("notify.emit: unknown event %r ignored", event)
        return 0
    if db is None:
        from app.db import get_sessionmaker

        try:
            with get_sessionmaker()() as own:
                count = emit(own, event, payload)
                own.commit()
            return count
        except Exception:
            log.exception("could not queue %s notifications", event)
            return 0
    try:
        # A savepoint, so a failure here cannot poison the caller's transaction.
        with db.begin_nested():
            channels = _subscribed(db, event)
            clean = _scrub(payload)
            for channel in channels:
                db.add(NotificationDelivery(channel_id=channel.id, event=event, payload=clean))
            db.flush()
    except Exception:
        log.exception("could not queue %s notifications", event)
        return 0
    if channels:
        # Wake the sender once the rows are visible to it.
        sa_event.listen(db, "after_commit", _wake_after_commit, once=True)
    return len(channels)


def _wake_after_commit(_: Session) -> None:
    _wake.set()


# ── Payloads ─────────────────────────────────────────────────────────────────


def _link(path: str) -> str:
    return get_settings().public_url.rstrip("/") + path


def _target_ref(target: Target | None) -> dict[str, Any]:
    if target is None:
        return {}
    return {"id": str(target.id), "hostname": target.hostname, "label": target.label}


def _project_ref(db: Session, project_id: uuid.UUID) -> dict[str, Any]:
    project = db.get(Project, project_id)
    if project is None:
        return {"id": str(project_id)}
    return {"id": str(project.id), "name": project.name}


def _finding_ref(finding: Finding) -> dict[str, Any]:
    return {
        "id": str(finding.id),
        "title": finding.title,
        "severity": finding.severity.value,
        # Not a finding yet: reported without certainty, looked at by nobody.
        "lead": triage.is_lead(finding.status, finding.confidence, finding.is_manual),
        "url": _link(f"/findings?finding={finding.id}"),
    }


def _scan_base(db: Session, scan: Scan) -> dict[str, Any]:
    return {
        "scan": {
            "id": str(scan.id),
            "status": scan.status.value,
            "profile": scan.profile.value,
            "intensity": scan.intensity.value,
            "destructive": scan.destructive,
        },
        "target": _target_ref(scan.target),
        "project": _project_ref(db, scan.project_id),
        "url": _link(f"/projects/{scan.project_id}/targets/{scan.target_id}"),
    }


def scan_awaiting_approval(db: Session, scan: Scan) -> int:
    """A plan was created and waits for a human. Says when the approval policy
    wants a second person, so the right people look."""
    payload = _scan_base(db, scan)
    plan = scan.plan or {}
    payload["second_approver_required"] = bool(plan.get("second_approver_required"))
    payload["estimated_requests"] = plan.get("estimated_requests")
    payload["requested_by"] = str(scan.requested_by)
    return emit(db, SCAN_AWAITING_APPROVAL, payload)


def scan_finished(db: Session, scan: Scan) -> int:
    """A run ended. Emits ``scan.finished`` with the counts and what changed,
    and — when the run observed findings that had been closed as fixed —
    ``finding.reopened`` for those regressions (read from the scan's own
    ``findings_reopened`` count, so the runner needs no hook)."""
    if scan.status not in _FINISHED:
        return 0
    payload = _scan_base(db, scan)
    created = list(
        db.scalars(
            select(Finding).where(Finding.first_scan_id == scan.id).order_by(Finding.created_at)
        )
    )
    # Findings a false-positive rule marked on arrival are counted, not listed.
    new = [f for f in created if f.suppressed_by_rule_id is None]
    by_severity: dict[str, int] = {}
    for f in new:
        by_severity[f.severity.value] = by_severity.get(f.severity.value, 0) + 1
    payload["counts"] = {
        "findings_total": scan.findings_total,
        "findings_new": scan.findings_new,
        "findings_reopened": scan.findings_reopened,
        "requests_made": scan.requests_made,
        "requests_blocked": scan.requests_blocked,
    }
    payload["changes"] = {
        "new_by_severity": by_severity,
        # How many of the new ones are leads, which no report counts.
        "new_leads": sum(1 for f in new if triage.is_lead(f.status, f.confidence, f.is_manual)),
        "new_findings": [_finding_ref(f) for f in new[:_LISTED]],
        "new_findings_not_listed": max(0, len(new) - _LISTED),
        "suppressed_by_rule": len(created) - len(new),
    }
    payload["partial"] = bool(scan.partial_reason)
    payload["partial_reason"] = scan.partial_reason
    queued = emit(db, SCAN_FINISHED, payload)

    if scan.findings_reopened > 0:
        ids = [uuid.UUID(i) for i in (scan.finding_ids or [])]
        reopened = (
            list(
                db.scalars(
                    select(Finding).where(
                        Finding.id.in_(ids), Finding.status == FindingStatus.REOPENED
                    )
                )
            )
            if ids
            else []
        )
        regress = _scan_base(db, scan)
        regress["source"] = "scan"
        regress["count"] = scan.findings_reopened
        regress["findings"] = [_finding_ref(f) for f in reopened[:_LISTED]]
        queued += emit(db, FINDING_REOPENED, regress)
    return queued


# Hosts and open ports named in one "something new appeared" payload.
_ASSETS_LISTED = 10


def assets_appeared(db: Session, scan: Scan, appeared: dict[str, Any]) -> int:
    """A completed scan saw a host, an open port or an API function the
    target's earlier scans had not (app/scanning/appeared.py). One
    notification for the run: the counts, and the first hosts and ports by
    name. The API functions are counted and not named — a path is text the
    target chose, and the list is on the scan's page."""
    stored = appeared.get("counts")
    counts: dict[str, Any] = stored if isinstance(stored, dict) else {}
    kept = {k: n for k in ("hosts", "ports", "functions") if isinstance(n := counts.get(k), int)}
    if sum(kept.values()) <= 0:
        return 0
    payload = _scan_base(db, scan)
    payload["counts"] = kept
    payload["compared_scans"] = appeared.get("compared_scans")
    payload["not_compared"] = [str(k) for k in appeared.get("not_compared") or []]
    payload["appeared"] = {
        kind: [str(name) for name in (appeared.get(kind) or [])[:_ASSETS_LISTED]]
        for kind in ("hosts", "ports")
    }
    payload["url"] = _link(f"/scans/{scan.id}")
    return emit(db, ASSETS_APPEARED, payload)


def _finding_payload(db: Session, finding: Finding) -> dict[str, Any]:
    return {
        "finding": _finding_ref(finding),
        "target": _target_ref(db.get(Target, finding.target_id)),
        "project": _project_ref(db, finding.project_id),
        "url": _link(f"/findings?finding={finding.id}"),
    }


def finding_reopened(db: Session, finding: Finding, *, source: str = "retest") -> int:
    """A retest reproduced a finding that was claimed fixed."""
    payload = _finding_payload(db, finding)
    payload["source"] = source
    payload["count"] = 1
    payload["findings"] = [payload["finding"]]
    return emit(db, FINDING_REOPENED, payload)


def findings_reopened(db: Session, findings: list[Finding], *, source: str) -> int:
    """One run that is not a scan (an APK analysis) observed findings again
    that had been closed as fixed."""
    if not findings:
        return 0
    payload = _finding_payload(db, findings[0])
    payload["source"] = source
    payload["count"] = len(findings)
    payload["findings"] = [_finding_ref(f) for f in findings[:_LISTED]]
    return emit(db, FINDING_REOPENED, payload)


_SEVERITY_RANK = {s: i for i, s in enumerate(("info", "low", "medium", "high", "critical"))}


def feed_matched(db: Session, target: Target, findings: list[Finding], feed: str) -> int:
    """A newer CVE feed gave new findings for versions already on record for
    one target (app/scanning/rematch.py): one notification for the target,
    however many matches, the worst of them named."""
    # Findings a false-positive rule marked on arrival are counted, not listed.
    new = [f for f in findings if f.suppressed_by_rule_id is None]
    if not new:
        return 0
    by_severity: dict[str, int] = {}
    for f in new:
        by_severity[f.severity.value] = by_severity.get(f.severity.value, 0) + 1
    # Known to be exploited first, then the worst first.
    listed = sorted(
        new,
        key=lambda f: (not f.known_exploited, -_SEVERITY_RANK.get(f.severity.value, 0), f.title),
    )
    payload = {
        "source": "feed",
        "feed": feed,
        "target": _target_ref(target),
        "project": _project_ref(db, target.project_id),
        "counts": {
            "new": len(new),
            "by_severity": by_severity,
            "known_exploited": sum(1 for f in new if f.known_exploited),
            "suppressed_by_rule": len(findings) - len(new),
        },
        "findings": [
            {**_finding_ref(f), "known_exploited": f.known_exploited} for f in listed[:_LISTED]
        ],
        "url": _link(f"/projects/{target.project_id}/targets/{target.id}"),
    }
    return emit(db, CVE_FEED_MATCHED, payload)


def risk_acceptance(db: Session, event: str, finding: Finding, until: date) -> int:
    """``risk_acceptance.expiring`` / ``risk_acceptance.expired`` for one finding."""
    payload = _finding_payload(db, finding)
    payload["accepted_until"] = until.isoformat()
    return emit(db, event, payload)


# ── Sending ──────────────────────────────────────────────────────────────────


class DeliveryError(Exception):
    """One attempt failed. ``permanent`` = retrying cannot help."""

    def __init__(self, message: str, *, status: int | None = None, permanent: bool = False):
        super().__init__(message)
        self.status = status
        self.permanent = permanent


def channel_secret(channel: NotificationChannel) -> str:
    try:
        return str(crypto.decrypt_json(channel.secret_enc).get("secret") or "")
    except crypto.SecretDecryptError as e:
        raise DeliveryError("the signing secret could not be decrypted", permanent=True) from e


def sign(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def webhook_body(delivery: NotificationDelivery, format: str = notify_layout.PLAIN) -> bytes:
    """What is POSTed for a delivery: RiftScope's own document, or — for a
    channel whose format is Slack or Teams — the body that service displays."""
    if format in notify_layout.CHAT_FORMATS:
        view = notify_layout.layout(
            delivery.event, _subject(delivery), delivery.payload or {}, str(delivery.id)
        )
        lay_out = notify_layout.slack if format == notify_layout.SLACK else notify_layout.teams
        chat = lay_out(view)
        return json.dumps(chat, separators=(",", ":"), sort_keys=True).encode("utf-8")
    url = (delivery.payload or {}).get("url")
    document = {
        # One human-readable line. Chat tools' incoming webhooks display a
        # top-level "text"; everything else is for programs.
        "text": _subject(delivery) + (f" — {url}" if url else ""),
        "event": delivery.event,
        "delivery_id": str(delivery.id),
        "created_at": (delivery.created_at or datetime.now(UTC)).astimezone(UTC).isoformat(),
        "data": delivery.payload,
    }
    return json.dumps(document, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _send_webhook(channel: NotificationChannel, delivery: NotificationDelivery) -> int:
    format = channel.format or notify_layout.PLAIN
    body = webhook_body(delivery, format)
    headers = {
        "Content-Type": "application/json",
        "X-RiftScope-Event": delivery.event,
        "X-RiftScope-Delivery": str(delivery.id),
    }
    # The signature belongs to the plain document: a receiver of ours checks
    # it. A chat service does not, and a channel in its format has no secret
    # (the API refuses one); should a row hold one all the same, no header
    # that nobody reads is made from it.
    plain = format not in notify_layout.CHAT_FORMATS
    secret = channel_secret(channel) if channel.has_secret and plain else ""
    if secret:
        headers["X-RiftScope-Signature"] = sign(secret, body)
    try:
        status, _headers, _text = http_send(
            "POST", channel.url, headers, body, get_settings().notify_timeout_seconds
        )
    except outbound.OutboundBlocked as e:
        # The guard refused the URL: a retry would be refused the same way.
        raise DeliveryError(f"blocked: {e}", permanent=True) from e
    except Exception as e:  # network errors of any shape
        raise DeliveryError(f"{type(e).__name__}: {e}"[:500]) from e
    if 200 <= status < 300:
        return status
    if 300 <= status < 400:
        raise DeliveryError(
            f"HTTP {status}: redirects are not followed", status=status, permanent=True
        )
    raise DeliveryError(f"HTTP {status}", status=status)


def _subject(delivery: NotificationDelivery) -> str:
    data = delivery.payload or {}
    host = (data.get("target") or {}).get("hostname") or ""
    finding = (data.get("finding") or {}).get("title") or ""
    what = {
        SCAN_FINISHED: f"Scan {(data.get('scan') or {}).get('status', 'finished')}: {host}",
        SCAN_AWAITING_APPROVAL: f"Scan plan awaiting approval: {host}",
        FINDING_REOPENED: f"Finding reopened: {finding or host}",
        RISK_EXPIRING: f"Risk acceptance expiring: {finding}",
        RISK_EXPIRED: f"Risk acceptance expired: {finding}",
        CVE_FEED_MATCHED: (
            f"CVE feed: {(data.get('counts') or {}).get('new', 0)} new match(es) on {host}"
        ),
        ASSETS_APPEARED: f"Something new appeared on {host}",
        TEST_EVENT: "Test notification",
    }.get(delivery.event, delivery.event)
    # A header value: one line, bounded.
    return ("[RiftScope] " + " ".join(what.split()))[:200]


def email_text(delivery: NotificationDelivery) -> str:
    """The plain-text body: the event, then the payload as indented lines."""
    data = delivery.payload or {}
    lines = [EVENTS.get(delivery.event, "Test notification from RiftScope"), ""]

    def walk(value: Any, indent: int, label: str) -> None:
        pad = "  " * indent
        if isinstance(value, dict):
            if label:
                lines.append(f"{pad}{label}:")
            for k, v in value.items():
                walk(v, indent + (1 if label else 0), str(k).replace("_", " "))
        elif isinstance(value, list):
            lines.append(f"{pad}{label}:" if value else f"{pad}{label}: none")
            for item in value:
                if isinstance(item, dict):
                    title = item.get("title") or item.get("id") or ""
                    extra = f" ({item['severity']})" if item.get("severity") else ""
                    if item.get("lead") is True:
                        extra += " — a lead, not confirmed"
                    lines.append(f"{pad}  - {title}{extra}")
                    if item.get("url"):
                        lines.append(f"{pad}    {item['url']}")
                else:
                    lines.append(f"{pad}  - {item}")
        else:
            lines.append(f"{pad}{label}: {value}")

    walk({k: v for k, v in data.items() if k != "url"}, 0, "")
    if data.get("url"):
        lines += ["", f"Open in RiftScope: {data['url']}"]
    lines += ["", f"Delivery {delivery.id}"]
    return "\n".join(lines)


def send_email(recipients: list[str], subject: str, body: str) -> None:
    """Send one plain-text message through the configured SMTP relay."""
    settings = get_settings()
    if not settings.smtp_host:
        raise DeliveryError("SMTP is not configured (set RS_SMTP_HOST)", permanent=True)
    message = EmailMessage()
    message["From"] = settings.smtp_from
    message["To"] = ", ".join(recipients)
    message["Subject"] = subject
    message.set_content(body)
    timeout = settings.notify_timeout_seconds
    context = ssl.create_default_context()
    # TLS from the first byte: port 465, or a relay said to speak it elsewhere.
    implicit = (
        settings.smtp_port == 465
        if settings.smtp_implicit_tls is None
        else settings.smtp_implicit_tls
    )
    smtp: smtplib.SMTP
    if implicit:
        smtp = smtplib.SMTP_SSL(
            settings.smtp_host, settings.smtp_port, timeout=timeout, context=context
        )
    else:
        smtp = smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=timeout)
    with smtp:
        if not implicit and settings.smtp_starttls:
            smtp.starttls(context=context)
        if settings.smtp_user:
            smtp.login(settings.smtp_user, settings.smtp_password or "")
        smtp.send_message(message)


def _send_email(channel: NotificationChannel, delivery: NotificationDelivery) -> None:
    if not get_settings().smtp_configured:
        raise DeliveryError("SMTP is not configured (set RS_SMTP_HOST)", permanent=True)
    recipients = [r for r in (channel.recipients or []) if r]
    if not recipients:
        raise DeliveryError("the channel has no recipients", permanent=True)
    try:
        email_send(recipients, _subject(delivery), email_text(delivery))
    except DeliveryError:
        raise
    except Exception as e:  # SMTP and socket errors of any shape
        raise DeliveryError(f"{type(e).__name__}: {e}"[:500]) from e


# The two senders, as module attributes so tests can put fakes in their place.
http_send: outbound.HttpSender = outbound.send
email_send: Callable[[list[str], str, str], None] = send_email


def attempt(db: Session, delivery: NotificationDelivery, now: datetime | None = None) -> None:
    """Try one delivery once and record the outcome on its row."""
    now = now or datetime.now(UTC)
    channel = delivery.channel
    delivery.attempts += 1
    delivery.last_attempt_at = now
    try:
        if channel.kind == "webhook":
            delivery.response_status = _send_webhook(channel, delivery)
        else:
            _send_email(channel, delivery)
    except DeliveryError as e:
        delivery.last_error = str(e)[:1000]
        if e.status is not None:
            delivery.response_status = e.status
        if e.permanent or delivery.attempts >= MAX_ATTEMPTS:
            delivery.status = "failed"
        else:
            pause = BACKOFF_SECONDS[min(delivery.attempts, len(BACKOFF_SECONDS)) - 1]
            delivery.next_attempt_at = now + timedelta(seconds=pause)
    else:
        delivery.status = "delivered"
        delivery.delivered_at = now
        delivery.last_error = ""
    db.flush()


def deliver_due(db: Session, *, now: datetime | None = None, limit: int = 50) -> int:
    """Attempt every pending delivery whose time has come; returns how many
    were tried. Commits. Safe to call from several workers (rows are locked)."""
    now = now or datetime.now(UTC)
    due = list(
        db.scalars(
            select(NotificationDelivery)
            .where(
                NotificationDelivery.status == "pending",
                NotificationDelivery.next_attempt_at <= now,
            )
            .order_by(NotificationDelivery.created_at)
            .limit(limit)
            .with_for_update(skip_locked=True, of=NotificationDelivery)
        )
    )
    for delivery in due:
        if not delivery.channel.enabled:
            delivery.status = "failed"
            delivery.last_error = "the channel was disabled before this was sent"
            continue
        attempt(db, delivery, now)
    db.commit()
    return len(due)


def deliver_now(db: Session, channel: NotificationChannel, actor_name: str) -> NotificationDelivery:
    """Send a test message through ``channel`` right away (one attempt, no
    retries) and return its delivery row. The caller commits."""
    delivery = NotificationDelivery(
        channel_id=channel.id,
        event=TEST_EVENT,
        payload={
            "message": "This is a test notification from RiftScope.",
            "channel": channel.name,
            "sent_by": actor_name,
            "url": _link("/system/notifications"),
        },
    )
    delivery.channel = channel
    db.add(delivery)
    db.flush()
    attempt(db, delivery)
    if delivery.status == "pending":
        delivery.status = "failed"  # a test is not retried
    db.flush()
    return delivery


# ── Background sender ────────────────────────────────────────────────────────

_wake = threading.Event()
_halt = threading.Event()
_started = False
_thread: threading.Thread | None = None
_lock = threading.Lock()
POLL_SECONDS = 15.0


def start_worker(sessionmaker: Callable[[], Session]) -> bool:
    """Start the sender thread (once per process). Called from app startup only."""
    global _started, _thread
    with _lock:
        if _started:
            return False
        _started = True
        _halt.clear()

    def _loop() -> None:
        while not _halt.is_set():
            _wake.wait(POLL_SECONDS)
            _wake.clear()
            if _halt.is_set():
                return
            try:
                with sessionmaker() as db:
                    while deliver_due(db):
                        pass
            except Exception:  # the sender must outlive a bad cycle
                log.exception("notification sender cycle failed")

    _thread = threading.Thread(target=_loop, name="riftscope-notify", daemon=True)
    _thread.start()
    return True


def stop_worker(wait: float = 5.0) -> None:
    """End the sender thread at shutdown, giving a delivery in progress
    ``wait`` seconds. What is still queued stays in the database and is sent
    when the service is back."""
    global _started, _thread
    with _lock:
        thread, _thread = _thread, None
        _started = False
        _halt.set()
        _wake.set()
    if thread is not None and thread is not threading.current_thread():
        thread.join(wait)
