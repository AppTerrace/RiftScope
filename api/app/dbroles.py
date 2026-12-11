"""A database role for the application that cannot rewrite its own records.

Three tables are append-only: the audit log, its signed checkpoints and the
authorization records. Triggers reject UPDATE, DELETE and TRUNCATE on them.
A trigger holds against the application's own code. It does not hold against
the role that owns the table: an owner can switch a trigger off. Where the
application connects as the owner (the default: one role that also runs the
migrations), whoever gets to run SQL as the application can do that too.
Signed checkpoints then show a change to the audit log afterwards
(app/audit_checkpoints.py); they do not prevent it.

With two roles it is prevented. The owner runs the migrations and nothing
else. The application connects as a second role that may read and write
rows, may only read and append on the three tables, and owns nothing, so it
cannot touch a trigger. This module gives that second role its rights
(``python -m app.dbroles grant <role>``, run as the owner after each
upgrade) and says which kind of role a connection is (the system check).
docs/guide/install.md has the steps.

Creating the role and choosing its password is the operator's: this module
grants, it does not create.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field

from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from app.config import get_settings

# Read and append, nothing else, for the application's role.
APPEND_ONLY = ("audit_log", "audit_checkpoints", "authorizations")
# What a role must not hold on them. TRIGGER and REFERENCES are not needed by
# anything the application does.
WITHHELD = ("UPDATE", "DELETE", "TRUNCATE", "TRIGGER", "REFERENCES")

_ROLE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


class RoleError(ValueError):
    """The role cannot be given the application's rights, and why."""


def _quoted(role: str) -> str:
    if not _ROLE.match(role):
        raise RoleError(
            "A role name here is lower-case letters, digits and underscores, "
            "starting with a letter or an underscore."
        )
    return f'"{role}"'


def statements(role: str) -> list[str]:
    """What gives ``role`` the application's rights, in order. Safe to run
    again: after an upgrade it covers the tables the upgrade added."""
    r = _quoted(role)
    append_only = ", ".join(APPEND_ONLY)
    return [
        f"GRANT USAGE ON SCHEMA public TO {r}",
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {r}",
        f"GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO {r}",
        # Tables a later upgrade adds are usable at once; this is run again
        # after it for the rest (an append-only table among them).
        "ALTER DEFAULT PRIVILEGES IN SCHEMA public "
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {r}",
        "ALTER DEFAULT PRIVILEGES IN SCHEMA public "
        f"GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO {r}",
        # The three records: read and append.
        f"REVOKE ALL ON {append_only} FROM {r}",
        f"GRANT SELECT, INSERT ON {append_only} TO {r}",
        # Which migration the schema is at: read only.
        f"REVOKE ALL ON alembic_version FROM {r}",
        f"GRANT SELECT ON alembic_version TO {r}",
    ]


def grant(db: Session, role: str) -> None:
    """Give ``role`` the application's rights. Run as the owner of the tables.
    The caller commits."""
    quoted = _quoted(role)
    me = db.execute(text("SELECT current_user")).scalar_one()
    if role == me:
        raise RoleError(
            f"{role} is the role this connection uses, which owns the tables. Name the "
            "application's own role: a second one, created for it."
        )
    found = db.execute(
        text("SELECT rolsuper FROM pg_roles WHERE rolname = :role"), {"role": role}
    ).first()
    if found is None:
        raise RoleError(
            f"There is no role {role}. Create it first, as a database administrator: "
            f"CREATE ROLE {quoted} LOGIN PASSWORD '...';"
        )
    if found.rolsuper:
        raise RoleError(f"{role} is a superuser: no grant or trigger holds for it.")
    for statement in statements(role):
        db.execute(text(statement))


@dataclass
class Standing:
    """What the role of a connection can do to the append-only tables."""

    role: str = ""
    superuser: bool = False
    # Tables of the three it owns (directly or through a role it is in).
    owns: list[str] = field(default_factory=list)
    # "table: PRIVILEGE" for each withheld right it holds.
    holds: list[str] = field(default_factory=list)

    @property
    def separated(self) -> bool:
        return not (self.superuser or self.owns or self.holds)


def standing(db: Session) -> Standing:
    out = Standing(role=db.execute(text("SELECT current_user")).scalar_one())
    out.superuser = bool(
        db.execute(text("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")).scalar()
    )
    for table in APPEND_ONLY:
        owned = db.execute(
            text(
                "SELECT pg_has_role(current_user, c.relowner, 'MEMBER') FROM pg_class c "
                "JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE c.relname = :t AND n.nspname = current_schema()"
            ),
            {"t": table},
        ).scalar()
        if owned is None:
            continue  # a schema from before this table
        if owned:
            out.owns.append(table)
            continue
        for privilege in WITHHELD:
            if db.execute(
                text("SELECT has_table_privilege(current_user, :t, :p)"),
                {"t": table, "p": privilege},
            ).scalar():
                out.holds.append(f"{table}: {privilege}")
    return out


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2 or args[0] != "grant":
        print("usage: python -m app.dbroles grant <application-role>", file=sys.stderr)
        return 2
    settings = get_settings()
    engine = create_engine(settings.migration_database_url or settings.database_url)
    try:
        with Session(engine) as db:
            grant(db, args[1])
            db.commit()
    except RoleError as e:
        print(str(e), file=sys.stderr)
        return 1
    finally:
        engine.dispose()
    print(
        f"{args[1]} may read and write rows, and only read and append on {', '.join(APPEND_ONLY)}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
