"""New audit entries name a person by account id and a keyed pseudonym of the
address, not by the address (roadmap decision 7, matrix row E7b).

An entry written before migration 0088 keeps the address it was written
with: the chain cannot be rewritten without losing what it proves. Both
kinds verify in one chain, and an export says which is which by what a line
holds."""

import hashlib
import json
from datetime import UTC, datetime

from sqlalchemy import String, cast, or_, select

from app import audit, keys
from app.models import AuditLog, User
from app.rbac import Role
from tests.conftest import PASSWORD


def _earlier_entry(db, user: User, action: str = "test.earlier") -> AuditLog:
    """An entry as the versions before migration 0088 wrote it: the actor's
    address in it, no pseudonym, and a hash over the fields it then had."""
    prev = db.scalar(select(AuditLog.hash).order_by(AuditLog.id.desc()).limit(1)) or audit.GENESIS
    fields = {
        "created_at": datetime.now(UTC),
        "actor_id": user.id,
        "actor_email": user.email,
        "action": action,
        "entity_type": "test",
        "entity_id": "1",
        "project_id": None,
        "target_id": None,
        "ip": "",
        "details": {},
    }
    content = audit._content(fields)
    assert "actor_pseudonym" not in content
    entry = AuditLog(**fields, prev_hash=prev, hash=audit._hash(prev, content))
    db.add(entry)
    db.commit()
    return entry


def test_a_new_entry_names_its_actor_by_id_and_pseudonym(db, make_user) -> None:
    lead = make_user(Role.LEAD)
    entry = audit.record(db, actor=lead, action="test.event", entity_type="test")
    db.commit()
    assert entry.actor_id == lead.id and entry.actor_email == ""
    assert entry.actor_pseudonym == audit.pseudonym(lead.email)
    key_id, _, digest = entry.actor_pseudonym.partition(":")
    assert key_id == keys.data_key().id and len(digest) == 24
    assert lead.email not in json.dumps(audit.export_line(entry))
    # What no account did has neither.
    system = audit.record(db, action="test.event", entity_type="test")
    assert (system.actor_id, system.actor_email, system.actor_pseudonym) == (None, "", "")


def test_the_pseudonym_is_keyed_and_of_the_address_as_written_any_way(monkeypatch) -> None:
    one = audit.pseudonym("Ana@Example.Test")
    assert one == audit.pseudonym("  ana@example.test ") and one
    assert audit.pseudonym("") == ""
    assert audit.pseudonym("ana@example.test") != audit.pseudonym("ana@example.tes")
    # Not a plain hash of the address: someone without the key cannot make it.
    assert hashlib.sha256(b"ana@example.test").hexdigest()[:24] not in one
    other = keys.Key(keys.DATA, b"another key's material, 32 bytes", "000000000000")
    under_other = audit.pseudonym("ana@example.test", other)
    assert under_other.startswith("000000000000:")
    assert under_other.partition(":")[2] != one.partition(":")[2]


def test_every_held_key_gives_a_pseudonym_the_one_in_use_first() -> None:
    held = audit.pseudonyms("ana@example.test")
    assert held[0] == audit.pseudonym("ana@example.test")
    assert len(held) == len(keys.data_keys()) and len(set(held)) == len(held)


def test_earlier_and_new_entries_verify_in_one_chain(db, make_user) -> None:
    lead = make_user(Role.LEAD)
    audit.record(db, actor=lead, action="test.one", entity_type="test")
    db.commit()
    earlier = _earlier_entry(db, lead)
    audit.record(db, actor=lead, action="test.two", entity_type="test")
    db.commit()
    ok, first_bad, entries = audit.verify_chain(db)
    assert (ok, first_bad, entries) == (True, None, 3)
    # The earlier entry keeps its address, and its line has no pseudonym.
    assert earlier.actor_email == lead.email
    line = audit.export_line(earlier)
    assert line["actor_email"] == lead.email and "actor_pseudonym" not in line


def test_an_exported_line_checks_with_the_rule_the_guide_gives(
    client, db, make_user, login
) -> None:
    """The rule of docs/guide/install.md: the hash covers the line's fields,
    ``at`` named ``created_at`` and ``project_id`` named ``engagement_id``,
    with ``actor_pseudonym`` where the line has one."""
    admin = make_user(Role.ADMIN)
    _earlier_entry(db, admin)
    login(admin)
    lines = [json.loads(x) for x in client.get("/api/audit/export").text.splitlines() if x]
    assert any("actor_pseudonym" in x for x in lines)
    assert any("actor_pseudonym" not in x and x["actor_email"] for x in lines)
    previous = "genesis"
    for line in lines:
        fields = {
            k: line[k]
            for k in (
                "actor_id",
                "actor_email",
                "action",
                "entity_type",
                "entity_id",
                "target_id",
                "ip",
                "details",
            )
        }
        fields["created_at"], fields["engagement_id"] = line["at"], line["project_id"]
        if "actor_pseudonym" in line:
            fields["actor_pseudonym"] = line["actor_pseudonym"]
        body = json.dumps(fields, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(f"{previous}\n{body}".encode()).hexdigest()
        assert line["prev_hash"] == previous and line["hash"] == digest, line["id"]
        previous = line["hash"]


def test_the_list_shows_who_it_was_as_the_account_is_now(client, db, make_user, login) -> None:
    admin = make_user(Role.ADMIN)
    lead = make_user(Role.LEAD, email="lead.one@example.test")
    lead.name = "Lead One"
    db.commit()
    audit.record(db, actor=lead, action="test.new", entity_type="test")
    db.commit()
    _earlier_entry(db, lead)
    login(admin)

    def entries(**params):
        return client.get("/api/audit", params=params).json()["items"]

    both = [e for e in entries() if e["action"].startswith("test.")]
    assert {e["action"] for e in both} == {"test.new", "test.earlier"}
    assert all(e["actor_email"] == lead.email and e["actor_name"] == "Lead One" for e in both)
    assert all(e["actor_id"] == str(lead.id) for e in both)
    # Asked for by address, and searched for by name or address: both kinds.
    by_address = {e["action"] for e in entries(actor=lead.email)}
    assert by_address == {"test.new", "test.earlier"}
    assert {"test.new", "test.earlier"} <= {e["action"] for e in entries(q="Lead One")}
    assert {"test.new", "test.earlier"} <= {e["action"] for e in entries(q="lead.one@example")}
    assert lead.email in client.get("/api/audit/facets").json()["actors"]
    # The address changes: the new entry follows the account, the earlier
    # one says what it was written with.
    lead.email = "renamed@example.test"
    db.commit()
    now = {e["action"]: e["actor_email"] for e in entries() if e["action"].startswith("test.")}
    assert now == {"test.new": "renamed@example.test", "test.earlier": "lead.one@example.test"}


def test_no_entry_about_an_account_holds_its_address(client, db, make_user, login) -> None:
    """Signing in, failing to, being locked out, being made, changed, reset
    and deleted: the entries name the account by id (and a deleted one by a
    pseudonym), in no column and in no detail by address."""
    admin = make_user(Role.ADMIN)
    tester = make_user(Role.TESTER, email="t.person@example.test")
    for _ in range(2):
        r = client.post("/api/auth/login", json={"email": tester.email, "password": "wrong-one"})
        assert r.status_code == 401
    login(admin)
    made = client.post(
        "/api/users",
        json={
            "email": "new.person@example.test",
            "name": "New Person",
            "role": "Tester",
            "password": PASSWORD,
        },
    )
    assert made.status_code == 201, made.text
    new_id = made.json()["id"]
    assert client.patch(f"/api/users/{new_id}", json={"role": "Lead"}).status_code == 200
    assert client.post(f"/api/users/{new_id}/reset-password").status_code == 200
    assert client.patch(f"/api/users/{new_id}", json={"is_active": False}).status_code == 200
    assert client.delete(f"/api/users/{new_id}").status_code == 204
    client.post("/api/auth/logout")

    addresses = (admin.email, tester.email, "new.person@example.test")
    held = db.scalars(
        select(AuditLog).where(
            or_(
                *(AuditLog.actor_email == a for a in addresses),
                *(cast(AuditLog.details, String).contains(a) for a in addresses),
                *(AuditLog.entity_id.contains(a) for a in addresses),
            )
        )
    ).all()
    assert [(e.action, e.details) for e in held] == []
    actions = set(db.scalars(select(AuditLog.action)))
    assert {
        "auth.login_failed",
        "auth.login",
        "auth.logout",
        "user.create",
        "user.role_change",
        "user.password_reset",
        "user.deactivate",
        "user.delete",
    } <= actions
    deleted = db.scalars(select(AuditLog).where(AuditLog.action == "user.delete")).one()
    assert deleted.entity_id == new_id
    assert deleted.details["account"] == audit.pseudonym("new.person@example.test")
