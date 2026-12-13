"""The database accounts of the scanner and the callback listener
(app/dbroles.py): what each can and cannot do, checked against PostgreSQL as
that role, and the real scanner process running a scan as its role."""

import os
import subprocess
import sys
import uuid

import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import OperationalError, ProgrammingError
from sqlalchemy.orm import Session

from app import audit, dbroles, system_check
from app.config import get_settings
from app.models import AuditLog, OobHit, Organization, Scan
from app.oast import store
from app.rbac import Role
from tests.test_scan_queue import approve, plan, wait_for
from tests.test_scans import _ready_scannable_target


def _url(role: str, password: str):
    return make_url(get_settings().database_url).set(username=role, password=password)


@pytest.fixture
def role_of(db):
    """Roles made as the shipped stack makes them (``ensure``), each with a
    session connected as it. Removed afterwards."""
    if not dbroles._may_create_roles(db):
        pytest.skip("the test database's role cannot create a role")
    made: list[tuple[str, object]] = []

    def _make(kind: str) -> tuple[str, str, Session]:
        role = f"rs_{kind[:4]}_" + uuid.uuid4().hex[:12]
        password = uuid.uuid4().hex
        assert dbroles.ensure(db, role, password, kind) == "created"
        db.commit()
        engine = create_engine(_url(role, password))
        made.append((role, engine))
        return role, password, Session(engine)

    yield _make
    db.rollback()
    for role, engine in made:
        engine.dispose()  # type: ignore[attr-defined]
        db.execute(text(f'DROP OWNED BY "{role}"'))
        db.execute(text(f'DROP ROLE "{role}"'))
    db.commit()


def _denied(session: Session, sql: str) -> str:
    with pytest.raises(ProgrammingError) as refused:
        session.execute(text(sql))
    session.rollback()
    return str(refused.value.orig)


# ── The callback listener ───────────────────────────────────────────────────


def test_the_listeners_role_does_the_listeners_work(db, role_of) -> None:
    _role, _password, as_listener = role_of(dbroles.LISTENER_KIND)
    with as_listener:
        assert store.record(as_listener, "a" * 32, "10.0.0.9", "GET", "/c/" + "a" * 32, "curl")
        assert store.record(as_listener, "a" * 32, "10.0.0.9", "", "", "", kind=store.DNS)
        as_listener.commit()
        store.beat(as_listener, 8787)
        as_listener.commit()
        store.beat(as_listener, 8787)  # the second beat updates the row
        as_listener.commit()
        store.purge(as_listener)
        as_listener.commit()
    assert store.listening(db)
    assert len(db.scalars(select(OobHit)).all()) == 2


def test_the_listeners_role_reaches_nothing_else(db, role_of, make_user) -> None:
    make_user(Role.ADMIN)
    _role, _password, as_listener = role_of(dbroles.LISTENER_KIND)
    with as_listener:
        tables = db.execute(
            text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
        ).scalars()
        for table in tables:
            if table in dbroles.LISTENER:
                continue
            reading = f'SELECT 1 FROM "{table}"'  # noqa: S608  (a table's name, from the catalog)
            assert "permission denied" in _denied(as_listener, reading), table
        for refused in (
            "INSERT INTO audit_log (action) VALUES ('x')",
            "UPDATE users SET name = 'x'",
            "UPDATE oob_hits SET token = 'x'",
            "INSERT INTO oob_probes (token) VALUES ('x')",
            "TRUNCATE oob_hits",
            "CREATE TABLE public.other (id int)",
        ):
            assert "permission denied" in _denied(as_listener, refused), refused
        assert dbroles.reach(as_listener) == {"accounts": [], "beyond": []}
    # The owner's account, which the listener used to be given, reaches all.
    assert "users" in dbroles.reach(db)["beyond"]


def test_a_table_an_upgrade_adds_is_not_the_listeners(db, role_of) -> None:
    role, _password, as_listener = role_of(dbroles.LISTENER_KIND)
    db.execute(text("CREATE TABLE added_by_an_upgrade (id int)"))
    db.commit()
    try:
        with as_listener:
            assert "permission denied" in _denied(as_listener, "SELECT 1 FROM added_by_an_upgrade")
            # Handed more by mistake, the grant run again takes it back.
            db.execute(text(f'GRANT SELECT ON users TO "{role}"'))
            db.commit()
            assert dbroles.reach(as_listener)["beyond"] == ["users"]
            dbroles.grant(db, role, dbroles.LISTENER_KIND)
            db.commit()
            assert dbroles.reach(as_listener)["beyond"] == []
    finally:
        db.execute(text("DROP TABLE added_by_an_upgrade"))
        db.commit()


# ── The scanner ─────────────────────────────────────────────────────────────


def test_the_scanners_role_cannot_touch_accounts_or_what_vouches_for_the_installation(
    db, role_of, make_user
) -> None:
    make_user(Role.ADMIN)
    _role, _password, as_scanner = role_of(dbroles.SCANNER)
    with as_scanner:
        for refused in (
            "UPDATE users SET name = 'x'",
            "UPDATE users SET password_hash = 'x'",
            "INSERT INTO users (id, email) VALUES (gen_random_uuid(), 'x@example.test')",
            "DELETE FROM users",
            "SELECT 1 FROM api_tokens",
            "INSERT INTO api_tokens (id) VALUES (gen_random_uuid())",
            "SELECT 1 FROM user_recovery_codes",
            "SELECT 1 FROM saml_replay",
            "SELECT 1 FROM user_sessions",
            "SELECT 1 FROM pentest_round_reviews",
            "UPDATE pentest_round_reviews SET note = 'x'",
            "UPDATE sign_in_settings SET group_mapping_enabled = true",
            "UPDATE agent_access_settings SET id = id",
            "DELETE FROM license_records",
            "INSERT INTO license_records (id) VALUES (gen_random_uuid())",
            "INSERT INTO authorizations (id) VALUES (gen_random_uuid())",
            "INSERT INTO audit_checkpoints (seq) VALUES (1)",
            "UPDATE audit_log SET ip = ip",
            "DELETE FROM audit_log",
            "UPDATE alembic_version SET version_num = 'x'",
            "CREATE TABLE public.other (id int)",
        ):
            assert "permission denied" in _denied(as_scanner, refused), refused
        assert "must be owner" in _denied(as_scanner, "ALTER TABLE users DISABLE TRIGGER USER")
        assert dbroles.reach(as_scanner)["accounts"] == []
        assert dbroles.standing(as_scanner).separated


def test_the_scanners_role_reads_accounts_and_writes_its_work(db, role_of, make_user) -> None:
    person = make_user(Role.TESTER)
    _role, _password, as_scanner = role_of(dbroles.SCANNER)
    with as_scanner:
        assert as_scanner.execute(text("SELECT count(*) FROM users")).scalar() == 1
        assert as_scanner.execute(text("SELECT count(*) FROM license_records")).scalar() == 0
        assert as_scanner.execute(text("SELECT count(*) FROM authorizations")).scalar() == 0
        audit.record(as_scanner, action="scan.executed", entity_type="scan", entity_id="1")
        as_scanner.add(Organization(name="written by a scan"))
        as_scanner.commit()
    assert db.scalar(select(AuditLog).where(AuditLog.action == "scan.executed")) is not None
    assert person.id is not None


def test_the_system_check_names_a_scanner_account_that_can_change_accounts(db, role_of) -> None:
    role, _password, as_scanner = role_of(dbroles.SCANNER)
    with as_scanner:
        fine = system_check._scanner_role(
            {"role": role, "accounts": dbroles.reach(as_scanner)["accounts"]}, "worker w1", "r:w1"
        )
    assert fine.state == system_check.OK and role in fine.says
    owner = system_check._scanner_role(
        {"role": "riftscope", "accounts": dbroles.reach(db)["accounts"]}, "worker w1", "r:w1"
    )
    assert owner.state == system_check.WARNING and "users: INSERT" in owner.says
    assert "grant-scanner" in owner.fix and "RS_WORKER_DB_PASSWORD" in owner.fix
    # What the scanner reports of itself is made of the same look.
    assert set(system_check.database_facts()) == {"role", "accounts"}


# ── Making the roles ────────────────────────────────────────────────────────


def test_only_a_hash_of_the_password_is_sent_and_kept(db, role_of) -> None:
    role, password, as_scanner = role_of(dbroles.SCANNER)
    as_scanner.close()
    kept = db.execute(
        text("SELECT rolpassword FROM pg_authid WHERE rolname = :r"), {"r": role}
    ).scalar()
    assert kept.startswith("SCRAM-SHA-256$") and password not in kept
    # The password works, and a second run sets a new one.
    with create_engine(_url(role, password)).connect() as conn:
        assert conn.execute(text("SELECT current_user")).scalar() == role
    other = uuid.uuid4().hex
    assert dbroles.ensure(db, role, other, dbroles.SCANNER) == "updated"
    db.commit()
    with create_engine(_url(role, other)).connect() as conn:
        assert conn.execute(text("SELECT current_user")).scalar() == role
    method = db.execute(
        text(
            "SELECT auth_method FROM pg_hba_file_rules "
            "WHERE type IN ('host', 'hostssl') AND auth_method <> 'reject' LIMIT 1"
        )
    ).scalar()
    if method != "trust":  # where the server asks for a password at all
        with pytest.raises(OperationalError), create_engine(_url(role, password)).connect():
            pass


def test_a_password_cannot_carry_sql(db, role_of) -> None:
    if not dbroles._may_create_roles(db):
        pytest.skip("the test database's role cannot create a role")
    role = "rs_odd_" + uuid.uuid4().hex[:12]
    odd = "it's'; DROP TABLE users; -- :name %s $1"
    try:
        dbroles.ensure(db, role, odd, dbroles.LISTENER_KIND)
        db.commit()
        assert db.execute(text("SELECT count(*) FROM users")).scalar() == 0
        with create_engine(_url(role, odd)).connect() as conn:
            assert conn.execute(text("SELECT current_user")).scalar() == role
    finally:
        db.rollback()
        db.execute(text(f'DROP OWNED BY "{role}"'))
        db.execute(text(f'DROP ROLE "{role}"'))
        db.commit()


def test_ensure_makes_the_roles_whose_passwords_are_given(db, monkeypatch, capsys) -> None:
    if not dbroles._may_create_roles(db):
        pytest.skip("the test database's role cannot create a role")
    scanner, listener = "rs_w_" + uuid.uuid4().hex[:10], "rs_c_" + uuid.uuid4().hex[:10]
    settings = get_settings()
    monkeypatch.setattr(settings, "worker_db_role", scanner)
    monkeypatch.setattr(settings, "callback_db_role", listener)
    monkeypatch.setattr(settings, "worker_db_password", "")
    monkeypatch.setattr(settings, "callback_db_password", "")
    try:
        assert dbroles.main(["ensure"]) == 0
        assert capsys.readouterr().out == ""  # nothing asked for, nothing said
        assert (
            db.execute(
                text("SELECT count(*) FROM pg_roles WHERE rolname IN (:a, :b)"),
                {"a": scanner, "b": listener},
            ).scalar()
            == 0
        )

        secret = uuid.uuid4().hex
        monkeypatch.setattr(settings, "worker_db_password", secret)
        monkeypatch.setattr(settings, "callback_db_password", secret + "c")
        assert dbroles.main(["ensure"]) == 0
        said = capsys.readouterr().out
        assert f"role {scanner} created" in said and f"role {listener} created" in said
        assert secret not in said
        assert dbroles.main(["ensure"]) == 0  # every start: nothing breaks
        assert f"role {scanner} updated" in capsys.readouterr().out
        with Session(create_engine(_url(listener, secret + "c"))) as as_listener:
            assert dbroles.reach(as_listener) == {"accounts": [], "beyond": []}
    finally:
        db.rollback()
        for role in (scanner, listener):
            if db.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role}).first():
                db.execute(text(f'DROP OWNED BY "{role}"'))
                db.execute(text(f'DROP ROLE "{role}"'))
        db.commit()


def test_the_commands_say_how_to_use_them(capsys) -> None:
    assert dbroles.main([]) == 2 and dbroles.main(["grant-everything", "x"]) == 2
    said = capsys.readouterr().err
    assert "grant-scanner" in said and "grant-listener" in said and "ensure" in said


# ── The scanner itself, as its role ─────────────────────────────────────────


def test_the_scanner_process_runs_a_scan_as_its_own_role_without_the_session_key(
    client, make_user, login, make_project, db, vuln_server, monkeypatch, role_of
) -> None:
    """The real ``python -m app.worker``, given what the shipped stack gives
    it: the scanner's database account and the data key, and no session key.
    It claims the scan this (API) process queued and runs it to the end."""
    from app.scanning import dispatch

    monkeypatch.setattr(dispatch, "is_external", lambda: True)
    data_key = "data-key-for-this-test-" + uuid.uuid4().hex
    monkeypatch.setattr(get_settings(), "data_key", data_key)
    role, password, as_scanner = role_of(dbroles.SCANNER)
    as_scanner.close()

    target = _ready_scannable_target(db, make_project, vuln_server)
    login(make_user(Role.TESTER))
    scan = plan(client, target)
    assert approve(client, scan)["status"] == "queued"

    env = {k: v for k, v in os.environ.items() if k != "RS_SECRET_KEY"}
    env.update(
        RS_DATABASE_URL=_url(role, password).render_as_string(hide_password=False),
        RS_DATA_KEY=data_key,
        RS_SCAN_WORKER="external",
        RS_SCAN_WORKER_ID="worker-role",
        RS_SCAN_POLL_SECONDS="0.3",
    )
    proc = subprocess.Popen(  # noqa: S603  (this interpreter, this module)
        [sys.executable, "-m", "app.worker"],
        cwd=os.path.join(os.path.dirname(__file__), ".."),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        done = wait_for(client, scan["id"], timeout=60)
        assert done["status"] == "completed", done
        assert done["findings_total"] > 0 and done["requests_made"] > 0
        row = db.get(Scan, scan["id"])
        db.refresh(row)
        assert row.claimed_by == "worker-role"
    finally:
        proc.terminate()
        try:
            output, _ = proc.communicate(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()
            output, _ = proc.communicate()
    assert "permission denied" not in output, output
    assert "scan worker 'worker-role' started" in output, output
    assert proc.returncode == 0, output
