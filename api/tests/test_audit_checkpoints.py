"""Signed checkpoints of the audit log (app/audit_checkpoints.py): a chain
recomputed after a change verifies by itself and is caught at the entry a
checkpoint signed; a checkpoint cannot be forged, changed or taken out of
the middle without it showing."""

import base64
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app import audit, audit_checkpoints, sweeps, system_check
from app.config import get_settings
from app.models import AuditCheckpoint, AuditLog
from app.offline import signing
from app.rbac import Role


def _seed(db, n: int, action: str = "test.event") -> None:
    for i in range(n):
        audit.record(db, action=action, entity_type="thing", entity_id=str(i))
    db.commit()


def _checkpoint(db, **kw) -> AuditCheckpoint | None:
    row = audit_checkpoints.make(db, **kw)
    db.commit()
    return row


def _as_the_table_owner(db, *statements: tuple[str, dict]) -> None:
    """What someone with the owner's rights on the tables can do: switch the
    append-only triggers off, write, and switch them on again."""
    for table in ("audit_log", "audit_checkpoints"):
        db.execute(text(f"ALTER TABLE {table} DISABLE TRIGGER USER"))
    for sql, params in statements:
        db.execute(text(sql), params)
    for table in ("audit_log", "audit_checkpoints"):
        db.execute(text(f"ALTER TABLE {table} ENABLE TRIGGER USER"))
    db.commit()
    db.expire_all()


def _rewrite(db, entry_id: int, prev: str | None = None, **changed) -> None:
    """Change one audit entry and recompute its hash and every later one: the
    chain that is left is a valid chain. ``prev`` links it to another entry
    than the one it followed."""
    rows = list(db.query(AuditLog).filter(AuditLog.id >= entry_id).order_by(AuditLog.id))
    prev = rows[0].prev_hash if prev is None else prev
    statements = []
    for row in rows:
        fields = {
            "created_at": row.created_at,
            "actor_id": row.actor_id,
            "actor_email": row.actor_email,
            "actor_pseudonym": row.actor_pseudonym,
            "action": row.action,
            "entity_type": row.entity_type,
            "entity_id": row.entity_id,
            "project_id": row.project_id,
            "target_id": row.target_id,
            "ip": row.ip,
            "details": row.details,
        }
        if row.id == entry_id:
            fields.update(changed)
        new_hash = audit._hash(prev, audit._content(fields))
        statements.append(
            (
                "UPDATE audit_log SET actor_email = :email, prev_hash = :prev, hash = :hash "
                "WHERE id = :id",
                {"email": fields["actor_email"], "prev": prev, "hash": new_hash, "id": row.id},
            )
        )
        prev = new_hash
    _as_the_table_owner(db, *statements)


def test_the_first_checkpoint_signs_where_the_whole_chain_stands(db) -> None:
    _seed(db, 5)
    row = _checkpoint(db)
    assert row is not None and row.seq == 1 and row.scope == "full" and row.chain_ok
    said = json.loads(row.statement)
    newest = db.query(AuditLog).filter(AuditLog.action == "test.event").order_by(AuditLog.id.desc())
    tip = newest.first()
    assert said["through_id"] == tip.id == row.through_id
    assert said["through_hash"] == tip.hash
    assert said["entries"] == 5 and said["prev"] == "genesis" and said["alg"] == "ed25519/v1"
    assert said["key"] == row.key_fingerprint == audit_checkpoints.fingerprint(row.public_key)

    # Anyone with the public key can check it, without this installation.
    assert signing.verify(
        row.public_key.encode(), row.statement.encode(), base64.b64decode(row.signature)
    )
    # It is an entry of the log too, with the signature: exported and forwarded.
    entry = db.query(AuditLog).filter(AuditLog.action == "audit.checkpoint").one()
    assert entry.details["signature"] == row.signature
    assert entry.details["through_hash"] == tip.hash and entry.details["seq"] == 1

    found = audit_checkpoints.standing(db)
    assert found.ok and found.count == 1 and found.entries_after == 0
    assert audit.verify_chain(db)[0] is True


def test_a_checkpoint_is_written_when_the_log_has_grown_or_a_day_has_passed(db) -> None:
    _seed(db, 2)
    first = _checkpoint(db)
    assert first is not None
    # Its own announcement is not growth.
    assert _checkpoint(db) is None
    late = first.created_at + timedelta(hours=25)
    daily = _checkpoint(db, now=late)
    assert daily is not None and daily.seq == 2 and daily.scope == "full"
    _seed(db, 3)
    third = _checkpoint(db, now=late + timedelta(hours=1))
    assert third is not None and third.seq == 3
    # A whole walk is on record within the day: only what is new is walked.
    assert third.scope == "since_last" and third.chain_ok
    said = json.loads(third.statement)
    assert said["prev"] == audit_checkpoints.link(daily.statement, daily.signature)
    assert audit_checkpoints.standing(db).ok


def test_a_row_changed_with_every_later_hash_recomputed_is_caught(db) -> None:
    _seed(db, 6)
    assert _checkpoint(db) is not None
    _seed(db, 2)
    victim = db.query(AuditLog).order_by(AuditLog.id).offset(2).first()
    _rewrite(db, victim.id, actor_email="someone-else@example.test")

    # The chain alone says nothing: it was recomputed.
    assert audit.verify_chain(db) == (True, None, db.query(AuditLog).count())
    # The checkpoint does.
    found = audit_checkpoints.standing(db)
    assert not found.ok
    (problem,) = found.problems
    assert problem.startswith("Checkpoint 1: the log no longer has, at entry ")
    # And the next checkpoint signs that the log was found changed.
    after = _checkpoint(db)
    assert after is not None and after.chain_ok is False
    assert json.loads(after.statement)["problem"] == "checkpoint 1 no longer matches the log"
    entry = db.query(AuditLog).filter(AuditLog.action == "audit.checkpoint").order_by(AuditLog.id)
    assert entry.all()[-1].details["chain_ok"] is False
    # Found broken once, the chain is walked whole each time after.
    _seed(db, 1)
    again = _checkpoint(db)
    assert again is not None and again.scope == "full" and again.chain_ok is False


def test_a_row_changed_after_the_newest_checkpoint_is_not_caught_by_it(db) -> None:
    """The limit, as a test: entries after the newest checkpoint are held by
    the chain only until the next one."""
    _seed(db, 3)
    assert _checkpoint(db) is not None
    _seed(db, 3)
    newest = db.query(AuditLog).order_by(AuditLog.id.desc()).first()
    _rewrite(db, newest.id, actor_email="someone-else@example.test")
    assert audit.verify_chain(db)[0] is True
    found = audit_checkpoints.standing(db)
    assert found.ok and found.entries_after == 3


def test_an_entry_removed_before_a_checkpoint_is_caught(db) -> None:
    _seed(db, 4)
    assert _checkpoint(db) is not None
    first = db.query(AuditLog).order_by(AuditLog.id).first()
    _as_the_table_owner(db, ("DELETE FROM audit_log WHERE id = :id", {"id": first.id}))
    second = db.query(AuditLog).order_by(AuditLog.id).first()
    # What is left is relinked from the start: a valid chain, one entry short.
    _rewrite(db, second.id, prev=audit.GENESIS)
    assert audit.verify_chain(db)[0] is True
    found = audit_checkpoints.standing(db)
    assert not found.ok and "changed or removed after it was signed" in found.problems[0]


def test_a_checkpoint_signed_with_another_key_is_not_accepted(db, monkeypatch) -> None:
    _seed(db, 3)
    real = _checkpoint(db)
    assert real is not None
    # Whoever can write the table writes a checkpoint of their own, validly
    # signed with a key of their own.
    forger = signing.LocalSigner.generate()
    pem = forger.public_key_pem().decode()
    said = json.loads(real.statement)
    said.update(seq=2, prev=audit_checkpoints.link(real.statement, real.signature))
    said["key"] = audit_checkpoints.fingerprint(pem)
    statement = audit_checkpoints._canonical(said)
    db.add(
        AuditCheckpoint(
            seq=2,
            created_at=datetime.now(UTC),
            through_id=real.through_id,
            scope="full",
            chain_ok=True,
            statement=statement,
            signature=base64.b64encode(forger.sign(statement.encode())).decode(),
            public_key=pem,
            key_fingerprint=audit_checkpoints.fingerprint(pem),
        )
    )
    db.commit()
    found = audit_checkpoints.standing(db)
    assert not found.ok
    assert "Checkpoint 2: signed with a key this installation does not hold" in found.problems[0]
    check = system_check._audit_checkpoints(db)
    assert check.state == "problem" and "was not signed with a key" in check.says

    # The same key, named by the operator as an earlier key of this
    # installation (the secret was changed), is accepted.
    monkeypatch.setenv("RS_AUDIT_CHECKPOINT_KEYS", audit_checkpoints.fingerprint(pem))
    get_settings.cache_clear()
    try:
        assert audit_checkpoints.standing(db).ok
    finally:
        monkeypatch.delenv("RS_AUDIT_CHECKPOINT_KEYS")
        get_settings.cache_clear()


def test_a_changed_statement_and_a_checkpoint_taken_out_of_the_middle_show(db) -> None:
    _seed(db, 2)
    first = _checkpoint(db)
    _seed(db, 2)
    second = _checkpoint(db)
    _seed(db, 2)
    third = _checkpoint(db)
    assert first and second and third and audit_checkpoints.standing(db).ok

    changed = second.statement.replace('"chain_ok":true', '"chain_ok":false')
    assert changed != second.statement
    _as_the_table_owner(
        db, ("UPDATE audit_checkpoints SET statement = :s WHERE seq = 2", {"s": changed})
    )
    found = audit_checkpoints.standing(db)
    assert "Checkpoint 2: its signature is not of its statement." in found.problems
    # ...and the one after no longer follows it.
    assert any(p.startswith("Checkpoint 3: it does not follow") for p in found.problems)

    _as_the_table_owner(db, ("DELETE FROM audit_checkpoints WHERE seq = 2", {}))
    found = audit_checkpoints.standing(db)
    assert found.problems == [
        "Checkpoint 3: it does not follow checkpoint 1: one was removed or replaced."
    ]


def test_checkpoints_removed_from_the_end_leave_a_stretch_without_any(db) -> None:
    """The other limit, as a test: the newest checkpoints can be removed by
    whoever can delete rows here, and what remains verifies. What shows is
    the time without a checkpoint."""
    start = datetime.now(UTC) - timedelta(days=5)
    _seed(db, 2)
    for day in range(4):
        assert _checkpoint(db, now=start + timedelta(days=day)) is not None
    assert audit_checkpoints.standing(db).gaps == []
    _as_the_table_owner(db, ("DELETE FROM audit_checkpoints WHERE seq > 1", {}))
    assert _checkpoint(db, now=start + timedelta(days=4)) is not None
    found = audit_checkpoints.standing(db)
    assert found.ok  # nothing in the table says otherwise
    assert found.gaps == [(start, start + timedelta(days=4))]
    # The log itself still holds the announcements of the removed ones.
    announced = db.query(AuditLog).filter(AuditLog.action == "audit.checkpoint").count()
    assert announced == 5 and found.count == 2


def test_the_table_is_append_only(db) -> None:
    _seed(db, 1)
    assert _checkpoint(db) is not None
    for sql in (
        "UPDATE audit_checkpoints SET chain_ok = false",
        "DELETE FROM audit_checkpoints",
        "TRUNCATE audit_checkpoints",
    ):
        with pytest.raises(DBAPIError, match="append-only"):
            db.execute(text(sql))
        db.rollback()


def test_an_empty_log_gets_no_checkpoint(db) -> None:
    assert _checkpoint(db) is None
    assert audit_checkpoints.standing(db).count == 0
    assert system_check._audit_checkpoints(db).state == "ok"


def test_the_hourly_sweep_signs_and_the_system_check_says_how_it_stands(db) -> None:
    assert "audit_checkpoint" in sweeps.JOBS
    _seed(db, 2)
    waiting = system_check._audit_checkpoints(db)
    assert waiting.state == "warning" and "No checkpoint has been signed yet" in waiting.says
    assert sweeps.JOBS["audit_checkpoint"](db) == {
        "written": True,
        "seq": 1,
        "chain_ok": True,
        "scope": "full",
    }
    assert sweeps.JOBS["audit_checkpoint"](db) == {"written": False}
    fine = system_check._audit_checkpoints(db)
    assert fine.state == "ok"
    assert audit_checkpoints.fingerprint(audit_checkpoints.signer().public_key_pem()) in fine.says

    victim = db.query(AuditLog).order_by(AuditLog.id).first()
    _rewrite(db, victim.id, actor_email="someone-else@example.test")
    broken = system_check._audit_checkpoints(db)
    assert broken.state == "problem" and "does not match checkpoint 1" in broken.says


def test_the_verify_route_holds_the_checkpoints_against_the_log(
    client, make_user, login, db
) -> None:
    login(make_user(Role.ADMIN))
    _seed(db, 3)
    assert _checkpoint(db) is not None
    body = client.get("/api/audit/verify").json()
    assert body["ok"] is True and body["chain_ok"] is True
    assert body["checkpoints"]["ok"] is True and body["checkpoints"]["count"] == 1
    key = client.get("/api/audit/checkpoints/key").json()
    assert (
        key["alg"] == "ed25519/v1" and key["fingerprint"] == body["checkpoints"]["key_fingerprint"]
    )
    (listed,) = client.get("/api/audit/checkpoints").json()
    assert signing.verify(
        key["public_key_pem"].encode(),
        listed["statement"].encode(),
        base64.b64decode(listed["signature"]),
    )

    victim = db.query(AuditLog).order_by(AuditLog.id).first()
    _rewrite(db, victim.id, actor_email="someone-else@example.test")
    body = client.get("/api/audit/verify").json()
    assert body["chain_ok"] is True, "the recomputed chain is a valid chain"
    assert body["ok"] is False
    assert body["checkpoints"]["problems"][0].startswith("Checkpoint 1: the log no longer has")


def test_the_install_guides_own_check_of_a_checkpoint_runs_as_printed(
    client, make_user, login, db
) -> None:
    """docs/guide/install.md, "Signed checkpoints of the audit log": the
    function there, taken from the page, against an export and a checkpoint."""
    page = (Path(__file__).parents[2] / "docs" / "guide" / "install.md").read_text()
    section = page[page.index("## Signed checkpoints of the audit log") :]
    code = section[section.index("```python") + len("```python") : section.index("```\n\n## ")]
    scope: dict = {}
    exec(code, scope)  # noqa: S102 (the guide's own text)

    login(make_user(Role.ADMIN))
    _seed(db, 4)
    assert _checkpoint(db) is not None
    lines = [json.loads(line) for line in client.get("/api/audit/export").text.splitlines() if line]
    (checkpoint,) = client.get("/api/audit/checkpoints").json()
    pem = client.get("/api/audit/checkpoints/key").json()["public_key_pem"]
    scope["check"](checkpoint, pem, lines)

    forged = {**checkpoint, "statement": checkpoint["statement"].replace("true", "false")}
    with pytest.raises(InvalidSignature):
        scope["check"](forged, pem, lines)
    # An export whose entry at the checkpoint is not the one that was signed.
    signed = json.loads(checkpoint["statement"])["through_id"]
    for line in lines:
        if line["id"] == signed:
            line["hash"] = "0" * 64
    with pytest.raises(AssertionError):
        scope["check"](checkpoint, pem, lines)


def test_reading_the_checkpoints_takes_the_audit_permission(client, make_user, login) -> None:
    login(make_user(Role.DEVELOPER))
    for path in ("/api/audit/checkpoints", "/api/audit/checkpoints/key", "/api/audit/verify"):
        assert client.get(path).status_code == 403


def test_the_key_is_the_same_each_time_and_not_the_one_that_protects_stored_secrets() -> None:
    one, two = audit_checkpoints.signer(), audit_checkpoints.signer()
    assert one.public_key_pem() == two.public_key_pem()
    assert len(audit_checkpoints.fingerprint(one.public_key_pem())) == 64
    assert audit_checkpoints.fingerprint("not a key") == ""
