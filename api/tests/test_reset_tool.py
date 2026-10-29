"""tools/riftreset.py: clears project data, keeps users and their access."""

import importlib.util
import os
import sys

import pytest
from sqlalchemy import text

from app import audit
from app.models import AuditLog, Organization, Project, Target, User
from app.rbac import Role

_PATH = os.path.join(os.path.dirname(__file__), "..", "tools", "riftreset.py")


def _load():
    spec = importlib.util.spec_from_file_location("riftreset", _PATH)
    assert spec and spec.loader
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    return tool


def _run(monkeypatch, *argv: str) -> int:
    monkeypatch.setattr(sys, "argv", ["riftreset", *argv])
    return _load().main()


@pytest.fixture
def populated(db, make_user, make_target, org):
    """A target in a project, a ClientViewer pinned to its organization, and a
    second organization nobody is pinned to."""
    make_target(verified=True)
    make_user(Role.CLIENT_VIEWER, email="viewer@example.test", organization_id=org.id)
    db.add(Organization(name="Unused", notes=""))
    audit.record(db, action="test.event", entity_type="test")
    db.commit()
    db.rollback()  # leave no transaction open for the tool to wait on


def _counts(db) -> dict[str, int]:
    db.expire_all()
    counts = {
        "projects": db.query(Project).count(),
        "targets": db.query(Target).count(),
        "users": db.query(User).count(),
        "orgs": db.query(Organization).count(),
        "audit": db.query(AuditLog).count(),
    }
    # End the read transaction: the tool locks these tables and would wait on it.
    db.rollback()
    return counts


def test_dry_run_deletes_nothing(db, populated, monkeypatch, capsys) -> None:
    before = _counts(db)
    assert _run(monkeypatch) == 0
    assert _counts(db) == before
    assert "Dry run" in capsys.readouterr().out


def test_execute_needs_confirmation(db, populated, monkeypatch) -> None:
    before = _counts(db)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    assert _run(monkeypatch, "--execute") == 1
    assert _counts(db) == before


def test_reset_keeps_users_their_orgs_and_the_audit_chain(db, populated, monkeypatch) -> None:
    before = _counts(db)
    assert _run(monkeypatch, "--execute", "--yes") == 0
    after = _counts(db)
    assert after["projects"] == after["targets"] == 0
    assert after["users"] == before["users"] and after["orgs"] == before["orgs"]
    assert after["audit"] == before["audit"] + 1
    last = db.query(AuditLog).order_by(AuditLog.id.desc()).first()
    assert last.action == "system.data_reset" and last.details["deleted"]["targets"] == 1
    assert audit.verify_chain(db)[0] is True
    db.rollback()


def test_gives_up_when_the_tables_stay_busy(db, populated, monkeypatch, capsys) -> None:
    # Another session holding a lock on a project table, like a stuck request.
    db.execute(text("LOCK TABLE targets IN ACCESS SHARE MODE"))
    tool = _load()
    monkeypatch.setattr(tool, "LOCK_TIMEOUT", "200ms")
    monkeypatch.setattr(sys, "argv", ["riftreset", "--execute", "--yes"])
    assert tool.main() == 1
    assert "Nothing deleted" in capsys.readouterr().err
    db.rollback()
    assert _counts(db)["targets"] == 1


def test_optional_orgs_and_audit_log(db, populated, org, monkeypatch) -> None:
    db.rollback()
    flags = ("--execute", "--yes", "--include-organizations", "--include-audit-log")
    assert _run(monkeypatch, *flags) == 0
    db.expire_all()
    # The pinned organization stays: dropping it would widen the viewer's access.
    assert [o.name for o in db.query(Organization)] == [org.name]
    assert [e.action for e in db.query(AuditLog)] == ["system.data_reset"]
    assert audit.verify_chain(db) == (True, None, 1)
    # The append-only guard is back on.
    with pytest.raises(Exception, match="append-only"):
        db.execute(text("DELETE FROM audit_log"))
        db.commit()
    db.rollback()
