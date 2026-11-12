"""The append-only, hash-chained audit log."""

import pytest
from sqlalchemy import text

from app import audit
from app.models import AuditLog
from app.rbac import Role


def test_actions_are_recorded_with_a_chain(client, make_user, login, org) -> None:
    login(make_user(Role.ADMIN))
    client.post("/api/organizations", json={"name": "Globex"})
    entries = client.get("/api/audit").json()["items"]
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
    by_target = client.get(f"/api/audit?target_id={target.id}").json()["items"]
    assert by_target and all(e["target_id"] == str(target.id) for e in by_target)
    filtered = client.get("/api/audit?action=target.verify.dns_txt").json()["items"]
    assert all(e["action"] == "target.verify.dns_txt" for e in filtered)


def _seed(db, n: int, **kw) -> None:
    for i in range(n):
        audit.record(
            db,
            action=kw.get("action", "test.event"),
            entity_type=kw.get("entity_type", "test"),
            entity_id=str(i),
            details=kw.get("details", {"n": i}),
        )
    db.commit()


def test_offset_paging_is_newest_first_with_a_total(client, make_user, login, db) -> None:
    login(make_user(Role.ADMIN))
    _seed(db, 7)
    first = client.get("/api/audit?limit=3").json()
    second = client.get("/api/audit?limit=3&offset=3").json()
    last = client.get("/api/audit?limit=3&offset=6").json()
    assert len(last["items"]) == 2
    # The seven seeded entries, and the admin's own sign-in.
    assert first["total"] == second["total"] == last["total"] == 8
    ids = [e["id"] for page in (first, second, last) for e in page["items"]]
    assert ids == sorted(ids, reverse=True) and len(set(ids)) == 8
    assert (first["limit"], second["offset"]) == (3, 3)


def test_keyset_paging_with_before_id(client, make_user, login, db) -> None:
    login(make_user(Role.ADMIN))
    _seed(db, 5)
    page = client.get("/api/audit?limit=2").json()["items"]
    nxt = client.get(f"/api/audit?limit=2&before_id={page[-1]['id']}").json()["items"]
    assert [e["id"] for e in nxt] == [page[-1]["id"] - 1, page[-1]["id"] - 2]


def test_page_size_is_bounded(client, make_user, login) -> None:
    login(make_user(Role.ADMIN))
    assert client.get("/api/audit?limit=0").status_code == 422
    assert client.get("/api/audit?limit=501").status_code == 422
    assert client.get("/api/audit?offset=-1").status_code == 422


def test_search_matches_every_term_across_fields(client, make_user, login, db) -> None:
    login(make_user(Role.ADMIN))
    _seed(db, 2, action="scan.executed", entity_type="scan", details={"status": "completed"})
    _seed(db, 2, action="scan.plan", entity_type="scan", details={"profile": "full"})
    # Terms match the action's words in any case, so the UI label works as a query.
    r = client.get("/api/audit", params={"q": "Scan Executed"}).json()
    assert r["total"] == 2 and all(e["action"] == "scan.executed" for e in r["items"])
    # Detail values are searchable too, combined with structured filters.
    r = client.get("/api/audit", params={"q": "full", "entity_type": "scan"}).json()
    assert r["total"] == 2 and all(e["action"] == "scan.plan" for e in r["items"])


def test_search_treats_like_wildcards_literally(client, make_user, login, db) -> None:
    login(make_user(Role.ADMIN))
    _seed(db, 1, details={"findings_new": 0})
    _seed(db, 1, details={"findingsXnew": 0})
    assert client.get("/api/audit", params={"q": "findings_new"}).json()["total"] == 1
    assert client.get("/api/audit", params={"q": "100%"}).json()["total"] == 0


def test_filters_by_actor_and_time(client, make_user, login, db) -> None:
    admin = make_user(Role.ADMIN)
    login(admin)
    client.post("/api/organizations", json={"name": "Globex"})
    _seed(db, 2)  # system entries, no actor
    mine = client.get("/api/audit", params={"actor": admin.email}).json()
    assert mine["total"] >= 1 and all(e["actor_email"] == admin.email for e in mine["items"])
    assert client.get("/api/audit", params={"actor": ""}).json()["total"] == 2
    assert client.get("/api/audit", params={"since": "2999-01-01T00:00:00Z"}).json()["total"] == 0
    assert client.get("/api/audit", params={"until": "2000-01-01T00:00:00Z"}).json()["total"] == 0


def test_facets_list_distinct_values(client, make_user, login, db) -> None:
    admin = make_user(Role.ADMIN)
    login(admin)
    _seed(db, 3, action="b.event", entity_type="scan")
    _seed(db, 1, action="a.event", entity_type="report")
    f = client.get("/api/audit/facets").json()
    # What was seeded, and the admin's own sign-in.
    assert f["actions"] == ["a.event", "auth.login", "b.event"]
    assert f["entity_types"] == ["report", "scan", "user"]
    assert f["actors"] == ["", admin.email]


def test_search_uses_the_trigram_index(db) -> None:
    from sqlalchemy import select

    from app.models import AuditLog

    db.execute(text("SET LOCAL enable_seqscan = off"))
    stmt = select(AuditLog.id).where(audit.search_text().ilike("%needle%"))
    compiled = stmt.compile(db.get_bind(), compile_kwargs={"literal_binds": True})
    plan = "\n".join(db.scalars(text(f"EXPLAIN {compiled}")))
    db.rollback()
    assert "ix_audit_log_search" in plan


def test_audit_requires_permission(client, make_user, login) -> None:
    login(make_user(Role.TESTER))  # Tester lacks audit:read
    assert client.get("/api/audit").status_code == 403
    assert client.get("/api/audit/verify").status_code == 403
    assert client.get("/api/audit/facets").status_code == 403


def test_developer_cannot_read_audit(client, make_user, login) -> None:
    login(make_user(Role.DEVELOPER))
    assert client.get("/api/audit").status_code == 403


def test_hash_format_is_frozen() -> None:
    """Rows written by every earlier release must keep verifying.

    The expected value was computed with the pre-rename code (when the column was
    still engagement_id). If this fails, the hashed content changed shape and
    every existing audit row would now read as tampered.
    """
    import uuid
    from datetime import UTC, datetime

    fields = {
        "created_at": datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC),
        "actor_id": uuid.UUID(int=1),
        "actor_email": "a@b.c",
        "action": "engagement.activate",
        "entity_type": "engagement",
        "entity_id": str(uuid.UUID(int=2)),
        "project_id": uuid.UUID(int=2),
        "target_id": uuid.UUID(int=3),
        "ip": "10.0.0.1",
        "details": {"k": [1, "v"]},
    }
    assert (
        audit._hash(audit.GENESIS, audit._content(fields))
        == "96a14745bb847847e99d3c306b6a10b06bff1d089c3bf7a1a361ea4069a85ae8"
    )


def test_entries_from_before_the_project_rename_still_filter(client, make_user, login, db) -> None:
    login(make_user(Role.ADMIN))
    _seed(db, 1, action="engagement.close", entity_type="engagement")
    _seed(db, 1, action="project.close", entity_type="project")
    by_action = client.get("/api/audit", params={"action": "project.close"}).json()
    assert by_action["total"] == 2
    assert client.get("/api/audit", params={"entity_type": "project"}).json()["total"] == 2
    assert client.get("/api/audit", params={"q": "project close"}).json()["total"] == 2
    facets = client.get("/api/audit/facets").json()
    # (The admin's sign-in is in the log as well.)
    assert facets["actions"] == ["auth.login", "project.close"]
    assert facets["entity_types"] == ["project", "user"]
