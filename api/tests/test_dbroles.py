"""A database role for the application that cannot rewrite the audit log
(app/dbroles.py): what it can and cannot do, checked against PostgreSQL as
that role."""

import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import Session

from app import audit, audit_checkpoints, dbroles, system_check
from app.config import get_settings
from app.models import AuditLog, Organization


@pytest.fixture
def app_role(db):
    """A role as an operator would create it, given the application's rights,
    and a session connected as it. Removed afterwards."""
    role = "rs_app_" + uuid.uuid4().hex[:12]
    password = uuid.uuid4().hex
    if not db.execute(
        text("SELECT rolsuper OR rolcreaterole FROM pg_roles WHERE rolname = current_user")
    ).scalar():
        pytest.skip("the test database's role cannot create a role")
    db.execute(text(f"CREATE ROLE \"{role}\" LOGIN PASSWORD '{password}'"))
    dbroles.grant(db, role)
    db.commit()
    url = make_url(get_settings().database_url).set(username=role, password=password)
    engine = create_engine(url)
    try:
        with Session(engine) as as_app:
            yield role, as_app
    finally:
        engine.dispose()
        db.rollback()
        db.execute(text(f'DROP OWNED BY "{role}"'))
        db.execute(text(f'DROP ROLE "{role}"'))
        db.commit()


def _denied(session: Session, sql: str) -> str:
    with pytest.raises(ProgrammingError) as refused:
        session.execute(text(sql))
    session.rollback()
    return str(refused.value.orig)


def test_the_applications_role_appends_to_the_audit_log_and_cannot_rewrite_it(db, app_role) -> None:
    _role, as_app = app_role
    audit.record(as_app, action="test.event", entity_type="thing", entity_id="1")
    as_app.commit()
    assert audit_checkpoints.make(as_app) is not None
    as_app.commit()
    assert audit.verify_chain(as_app)[0] is True
    assert audit_checkpoints.standing(as_app).ok

    for refused in (
        "UPDATE audit_log SET ip = ip",
        "DELETE FROM audit_log",
        "TRUNCATE audit_log CASCADE",
        "UPDATE audit_checkpoints SET seq = seq",
        "DELETE FROM audit_checkpoints",
        "TRUNCATE audit_checkpoints",
        "UPDATE authorizations SET id = id",
        "DELETE FROM authorizations",
        "TRUNCATE authorizations CASCADE",
    ):
        assert "permission denied" in _denied(as_app, refused), refused
    # What the owner can do and this role cannot: switch the guard off.
    for refused in (
        "ALTER TABLE audit_log DISABLE TRIGGER USER",
        "ALTER TABLE audit_checkpoints DISABLE TRIGGER USER",
        "ALTER TABLE authorizations DISABLE TRIGGER USER",
    ):
        assert "must be owner" in _denied(as_app, refused), refused
    assert set(dbroles.APPEND_ONLY) == {"audit_log", "audit_checkpoints", "authorizations"}
    assert "must be owner" in _denied(as_app, "DROP TABLE audit_checkpoints")
    assert "permission denied" in _denied(as_app, "UPDATE alembic_version SET version_num = 'x'")
    assert "permission denied" in _denied(as_app, "CREATE TABLE public.other (id int)")
    assert as_app.query(AuditLog).count() == 2  # the entry and the checkpoint's


def test_the_applications_role_reads_and_writes_ordinary_rows(app_role) -> None:
    _role, as_app = app_role
    as_app.add(Organization(name="Acme"))
    as_app.commit()
    org = as_app.query(Organization).one()
    org.name = "Acme Ltd"
    as_app.commit()
    as_app.delete(org)
    as_app.commit()
    assert as_app.query(Organization).count() == 0


def test_the_system_check_says_which_kind_of_role_it_is(db, app_role) -> None:
    role, as_app = app_role
    owner = system_check._database_role(db)
    assert owner.state == "warning"
    assert "can switch the append-only triggers off" in owner.says
    assert "A database role for the application" in owner.fix
    separated = system_check._database_role(as_app)
    assert separated.state == "ok" and f"connects as {role}" in separated.says
    assert dbroles.standing(as_app).separated

    # A right handed back by mistake is named.
    db.execute(text(f'GRANT UPDATE ON audit_log TO "{role}"'))
    db.commit()
    again = system_check._database_role(as_app)
    assert again.state == "warning" and "audit_log: UPDATE" in again.says
    assert f"python -m app.dbroles grant {role}" in again.fix
    # ...and running the grant again takes it away.
    dbroles.grant(db, role)
    db.commit()
    assert system_check._database_role(as_app).state == "ok"


def test_a_grant_is_refused_for_the_owner_a_missing_role_and_an_odd_name(db) -> None:
    me = db.execute(text("SELECT current_user")).scalar_one()
    with pytest.raises(dbroles.RoleError, match="owns the tables"):
        dbroles.grant(db, me)
    with pytest.raises(dbroles.RoleError, match="There is no role rs_nobody_here"):
        dbroles.grant(db, "rs_nobody_here")
    for odd in ('app"; DROP TABLE audit_log; --', "App", "", "a b"):
        with pytest.raises(dbroles.RoleError, match="lower-case letters"):
            dbroles.grant(db, odd)
    assert dbroles.main(["grant"]) == 2
