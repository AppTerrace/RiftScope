"""The audit log, handed over whole for a copy kept elsewhere (R4).

The screen lists the log with names in place of ids, a page at a time. A
SIEM or an archive wants the record itself: every entry with its hashes, in
order, so that the chain can be checked without asking the installation
that wrote it.
"""

from __future__ import annotations

import json

from app import audit
from app.rbac import Role


def _lines(response) -> list[dict]:
    return [json.loads(line) for line in response.text.splitlines() if line]


def test_the_export_is_the_chain_in_order_and_can_be_checked_elsewhere(
    client, make_user, login, db
) -> None:
    admin = make_user(Role.ADMIN)
    for n in range(5):
        audit.record(db, actor=admin, action=f"test.event{n}", entity_type="x", entity_id=str(n))
    db.commit()
    login(admin)
    r = client.get("/api/audit/export")
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/x-ndjson")
    entries = _lines(r)
    assert [e["id"] for e in entries] == sorted(e["id"] for e in entries)
    assert {f"test.event{n}" for n in range(5)} <= {e["action"] for e in entries}
    # Each entry names the hash of the one before it: the chain, as stored.
    for before, after in zip(entries, entries[1:], strict=False):
        assert after["prev_hash"] == before["hash"]
    assert r.headers["x-audit-last-id"] == str(entries[-1]["id"])
    assert r.headers["x-audit-more"] == "false"


def test_it_is_handed_over_in_lots_and_asking_for_it_is_on_record(
    client, make_user, login, db
) -> None:
    admin = make_user(Role.ADMIN)
    for n in range(6):
        audit.record(db, actor=admin, action="test.event", entity_type="x", entity_id=str(n))
    db.commit()
    login(admin)
    first = client.get("/api/audit/export?limit=4")
    held = _lines(first)
    assert len(held) == 4 and first.headers["x-audit-more"] == "true"
    rest = client.get(f"/api/audit/export?after={first.headers['x-audit-last-id']}")
    more = _lines(rest)
    assert more[0]["id"] > held[-1]["id"]
    # The first asking is itself an entry of the second lot.
    assert "audit.export" in {e["action"] for e in more}
    assert client.get("/api/audit/verify").json()["ok"] is True


def test_only_who_may_read_the_log_may_take_it(client, make_user, login) -> None:
    login(make_user(Role.TESTER))
    assert client.get("/api/audit/export").status_code == 403
    login(make_user(Role.CLIENT_VIEWER))
    assert client.get("/api/audit/export").status_code == 403


def test_export_with_fixed_upper_id_finishes_even_while_events_arrive(
    client, make_user, login, db
) -> None:
    admin = make_user(Role.ADMIN)
    login(admin)
    for _ in range(3):
        audit.record(db, actor=admin, action="before", entity_type="x")
    db.commit()
    page = client.get("/api/audit/export?limit=1")
    bound = int(page.headers["x-audit-through"])
    entries = _lines(page)
    for _ in range(10):
        if page.headers["x-audit-more"] == "false":
            break
        audit.record(db, actor=admin, action="later", entity_type="x")
        db.commit()
        page = client.get(
            "/api/audit/export",
            params={"after": entries[-1]["id"], "limit": 1, "through": bound},
        )
        assert int(page.headers["x-audit-through"]) == bound
        entries.extend(_lines(page))
    assert page.headers["x-audit-more"] == "false"
    assert entries[-1]["id"] == bound
    assert [e["action"] for e in entries].count("before") == 3
    assert all(a["hash"] == b["prev_hash"] for a, b in zip(entries, entries[1:], strict=False))
    assert not {"later", "audit.export"}.intersection(e["action"] for e in entries)
    empty = client.get(f"/api/audit/export?after={bound}&through={bound}")
    assert not empty.content and empty.headers["x-audit-more"] == "false"
    next_batch = client.get(f"/api/audit/export?after={bound}")
    assert {"later", "audit.export"} <= {e["action"] for e in _lines(next_batch)}
    assert client.get("/api/audit/export?through=-1").status_code == 422
