"""The append-only, hash-chained audit log."""

import pytest
from sqlalchemy import text

from app import audit
from app.models import AuditLog
from app.rbac import Role


def test_actions_are_recorded_with_a_chain(client, make_user, login, org) -> None:
    login(make_user(Role.ADMIN))
    client.post("/api/organizations", json={"name": "Globex"})
    entries = client.get("/api/audit").json()
    actions = [e["action"] for e in entries]
    assert "organization.create" in actions


def test_chain_verifies_clean(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    for i in range(3):
        client.post("/api/organizations", json={"name": f"Org{i}"})
    r = client.get("/api/audit/verify").json()
    assert r["ok"] is True and r["entries"] >= 3 and r["first_bad_id"] is None


def test_tampering_breaks_the_chain(client, make_user, login, db) -> None:
    login(make_user(Role.ADMIN))
    for i in range(3):
        client.post("/api/organizations", json={"name": f"Org{i}"})
    # Forge a row's content directly, bypassing the append-only trigger.
    victim = db.query(AuditLog).order_by(AuditLog.id).offset(1).first()
    db.execute(text("ALTER TABLE audit_log DISABLE TRIGGER USER"))
    db.execute(
        text("UPDATE audit_log SET details = '{\"forged\": true}' WHERE id = :i"),
        {"i": victim.id},
    )
    db.execute(text("ALTER TABLE audit_log ENABLE TRIGGER USER"))
    db.commit()
    r = client.get("/api/audit/verify").json()
    assert r["ok"] is False and r["first_bad_id"] == victim.id


def test_audit_log_is_append_only_at_the_database(db, make_user) -> None:
    make_user(Role.ADMIN)
    entry = audit.record(db, action="test.event", entity_type="test", entity_id="1")
    db.commit()
    with pytest.raises(Exception, match="append-only"):
        db.execute(text("UPDATE audit_log SET action = 'x' WHERE id = :i"), {"i": entry.id})
        db.commit()
    db.rollback()
    with pytest.raises(Exception, match="append-only"):
        db.execute(text("DELETE FROM audit_log WHERE id = :i"), {"i": entry.id})
        db.commit()
    db.rollback()


def test_filtering_by_target_and_action(client, make_user, login, make_target, monkeypatch) -> None:
    from app import verification
    from tests.conftest import FakeResolver

    target = make_target(verified=False)
    monkeypatch.setattr(verification, "default_resolver", FakeResolver({}))
    login(make_user(Role.LEAD))
    client.post(f"/api/targets/{target.id}/verify/dns")  # records target.verify.dns_txt
    by_target = client.get(f"/api/audit?target_id={target.id}").json()
    assert by_target and all(e["target_id"] == str(target.id) for e in by_target)
    filtered = client.get("/api/audit?action=target.verify.dns_txt").json()
    assert all(e["action"] == "target.verify.dns_txt" for e in filtered)


def test_audit_requires_permission(client, make_user, login) -> None:
    login(make_user(Role.TESTER))  # Tester lacks audit:read
    assert client.get("/api/audit").status_code == 403
    assert client.get("/api/audit/verify").status_code == 403


def test_developer_cannot_read_audit(client, make_user, login) -> None:
    login(make_user(Role.DEVELOPER))
    assert client.get("/api/audit").status_code == 403
