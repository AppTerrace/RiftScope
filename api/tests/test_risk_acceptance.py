"""Risk-acceptance expiry: an acceptance past its date returns the finding to
open, with an audit entry and notifications; the week before, a notice."""

import hashlib
import uuid
from datetime import UTC, date, datetime, timedelta

from sqlalchemy import select

from app import risk_acceptance, sweeps
from app.db import get_sessionmaker
from app.enums import Confidence, FindingStatus, ScanEngine, Severity
from app.models import AuditLog, Finding, NotificationChannel, NotificationDelivery, User
from app.rbac import Role


def _finding(db, target, *, status=FindingStatus.OPEN, title="Missing header", **kw) -> Finding:
    f = Finding(
        project_id=target.project_id,
        target_id=target.id,
        fingerprint=hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
        title=title,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        engine=ScanEngine.BASELINE,
        status=status,
        evidence="Set-Cookie: sid=SECRETVALUE",
        **kw,
    )
    db.add(f)
    db.commit()
    return f


def _accepted(db, target, until: date, **kw) -> Finding:
    approver = db.scalars(select(User)).first()
    return _finding(
        db,
        target,
        status=FindingStatus.RISK_ACCEPTED,
        risk_accepted_until=until,
        risk_accepted_by=approver.id,
        **kw,
    )


def _channel(db, events: list[str]) -> NotificationChannel:
    owner = db.scalars(select(User)).first()
    channel = NotificationChannel(
        name="ops",
        kind="webhook",
        url="https://hooks.example.test/x",
        events=events,
        created_by=owner.id,
    )
    db.add(channel)
    db.commit()
    return channel


def _deliveries(db) -> list[NotificationDelivery]:
    db.expire_all()
    return list(db.scalars(select(NotificationDelivery).order_by(NotificationDelivery.created_at)))


def test_expired_acceptance_returns_the_finding_to_open(db, make_target) -> None:
    target = make_target(ready=True)
    today = date(2026, 6, 15)
    expired = _accepted(db, target, today - timedelta(days=1))
    last_day = _accepted(db, target, today)  # valid through its date
    later = _accepted(db, target, today + timedelta(days=30))

    result = risk_acceptance.sweep(db, today=today)
    assert result["expired"] == 1

    db.expire_all()
    f = db.get(Finding, expired.id)
    assert f.status == FindingStatus.OPEN
    assert f.risk_accepted_until is None and f.risk_accepted_by is None
    assert db.get(Finding, last_day.id).status == FindingStatus.RISK_ACCEPTED
    assert db.get(Finding, later.id).status == FindingStatus.RISK_ACCEPTED

    entries = list(
        db.scalars(select(AuditLog).where(AuditLog.action == "finding.risk_acceptance_expired"))
    )
    assert len(entries) == 1
    entry = entries[0]
    assert entry.entity_id == str(expired.id)
    assert entry.actor_id is None  # the system did this, not a person
    assert entry.details["until"] == (today - timedelta(days=1)).isoformat()
    assert entry.details["to"] == "open"
    assert entry.project_id == target.project_id

    # Running it again changes nothing.
    assert risk_acceptance.sweep(db, today=today) == {"expired": 0, "expiring": 0}


def test_sweep_emits_expiring_once_and_expired(db, make_target) -> None:
    target = make_target(ready=True)
    _channel(db, ["risk_acceptance.expiring", "risk_acceptance.expired"])
    today = date(2026, 6, 15)
    soon = _accepted(db, target, today + timedelta(days=7), title="Soon")
    _accepted(db, target, today + timedelta(days=8), title="Not yet")
    gone = _accepted(db, target, today - timedelta(days=3), title="Gone")

    assert risk_acceptance.sweep(db, today=today) == {"expired": 1, "expiring": 1}
    rows = _deliveries(db)
    by_event = {d.event: d for d in rows}
    assert set(by_event) == {"risk_acceptance.expiring", "risk_acceptance.expired"}
    expiring = by_event["risk_acceptance.expiring"].payload
    assert expiring["finding"]["id"] == str(soon.id)
    assert expiring["finding"]["title"] == "Soon"
    assert expiring["accepted_until"] == (today + timedelta(days=7)).isoformat()
    assert expiring["url"].endswith(f"/findings?finding={soon.id}")
    assert by_event["risk_acceptance.expired"].payload["finding"]["id"] == str(gone.id)
    # Never the evidence.
    assert "SECRETVALUE" not in str([d.payload for d in rows])

    # The hourly sweep does not repeat the notice…
    assert risk_acceptance.sweep(db, today=today + timedelta(days=1)) == {
        "expired": 0,
        "expiring": 1,  # …but "Not yet" has now come within the week
    }
    assert risk_acceptance.sweep(db, today=today + timedelta(days=1)) == {
        "expired": 0,
        "expiring": 0,
    }
    assert len(_deliveries(db)) == 3

    # A renewed acceptance (a later date) is announced again when its time comes.
    f = db.get(Finding, soon.id)
    f.risk_accepted_until = today + timedelta(days=40)
    db.commit()
    assert risk_acceptance.sweep(db, today=today + timedelta(days=35))["expiring"] == 1


def test_expiry_through_the_api_and_the_periodic_sweep(
    client, db, make_user, login, make_target
) -> None:
    """Accept a risk through the API, let the date pass, run the sweep the way
    the hourly thread does, and read the finding back."""
    target = make_target(ready=True)
    finding = _finding(db, target)
    lead = make_user(Role.LEAD, email="lead2@example.test")
    login(lead)
    until = datetime.now(UTC).date() + timedelta(days=30)
    r = client.post(
        f"/api/findings/{finding.id}/risk-accept",
        json={"until": until.isoformat(), "reason": "compensating control"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "risk_accepted"

    # Nothing is due yet.
    assert sweeps.run_once(get_sessionmaker())["risk_acceptance"] == {"expired": 0, "expiring": 0}
    assert client.get(f"/api/findings/{finding.id}").json()["status"] == "risk_accepted"

    # The acceptance date passes.
    f = db.get(Finding, finding.id)
    f.risk_accepted_until = datetime.now(UTC).date() - timedelta(days=1)
    db.commit()
    assert sweeps.run_once(get_sessionmaker())["risk_acceptance"]["expired"] == 1

    body = client.get(f"/api/findings/{finding.id}").json()
    assert body["status"] == "open"
    assert body["risk_accepted_until"] is None and body["risk_accepted_by"] is None
    # It can be accepted again from open.
    assert "risk_accepted" in body["allowed_transitions"]
    # And the audit trail shows the expiry.
    actions = [e["action"] for e in client.get("/api/audit").json()["items"]]
    assert "finding.risk_acceptance_expired" in actions
    assert client.get("/api/audit/verify").json()["ok"] is True


def test_one_failing_sweep_job_does_not_stop_the_others(db, monkeypatch) -> None:
    ran: list[str] = []

    def boom(_db):
        raise RuntimeError("nope")

    monkeypatch.setitem(sweeps.JOBS, "aaa_broken", boom)
    monkeypatch.setitem(sweeps.JOBS, "zzz_after", lambda _db: ran.append("after") or {"ok": 1})
    results = sweeps.run_once(get_sessionmaker())
    assert "error" in results["aaa_broken"]
    assert results["zzz_after"] == {"ok": 1} and ran == ["after"]
    assert results["risk_acceptance"] == {"expired": 0, "expiring": 0}


def test_sweep_thread_is_not_started_by_the_test_client(client) -> None:
    client.get("/api/health")
    assert sweeps._started is False
