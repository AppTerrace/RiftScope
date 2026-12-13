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

Creating that role and choosing its password is the operator's: ``grant``
grants, it does not create.

The scanner and the callback listener
-------------------------------------
Two more processes connect to the database, and neither needs what the API
needs. The scanner runs a browser on pages a target wrote; the callback
listener is reached by the targets themselves. Each gets a role of its own:

- the scanner's (``grant-scanner``) has the application's rights, less the
  accounts and what vouches for the installation: it cannot change a user,
  read or write an API token or a recovery code, change how people sign in,
  change the license, write an authorization record or sign a checkpoint;
- the listener's (``grant-listener``) reaches the three tables of the
  out-of-band check and nothing else.

``ensure`` does both for the shipped stack: where the passwords of the two
roles are given (``RS_WORKER_DB_PASSWORD``, ``RS_CALLBACK_DB_PASSWORD``) and
this connection may create roles, it creates them or sets their passwords,
and grants. The API's start command runs it after the migrations. The
password is hashed here (SCRAM-SHA-256) and only the hash is sent.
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

# The scanner's role: nothing at all on these…
SCANNER_NOTHING = (
    "user_recovery_codes",
    "api_tokens",
    "saml_replay",
    "user_sessions",
    "pentest_round_reviews",
)
# …and read only on these. (The audit log it reads and appends to, as the
# application does: it writes what a scan did.)
SCANNER_READ_ONLY = (
    "users",
    "sign_in_settings",
    "agent_access_settings",
    "license_records",
    "authorizations",
    "audit_checkpoints",
)
# The callback listener's role: these rights and no other.
LISTENER = {
    "oob_hits": "SELECT, INSERT, DELETE",
    "oob_probes": "SELECT, DELETE",
    "oob_listener": "SELECT, INSERT, UPDATE",
}
LISTENER_SEQUENCE = "oob_hits_id_seq"

APPLICATION, SCANNER, LISTENER_KIND = "application", "scanner", "listener"

_ROLE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
_SCRAM = re.compile(r"^SCRAM-SHA-256\$[0-9]+:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$")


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


def scanner_statements(role: str) -> list[str]:
    """What gives ``role`` the scanner's rights: the application's, less the
    accounts and what vouches for the installation."""
    r = _quoted(role)
    nothing = ", ".join(SCANNER_NOTHING)
    read_only = ", ".join(SCANNER_READ_ONLY)
    return [
        *statements(role),
        f"REVOKE ALL ON {nothing} FROM {r}",
        f"REVOKE ALL ON {read_only} FROM {r}",
        f"GRANT SELECT ON {read_only} TO {r}",
    ]


def listener_statements(role: str) -> list[str]:
    """What leaves ``role`` with the callback listener's rights and no other.
    Run again after an upgrade, it takes away whatever a default gave it."""
    r = _quoted(role)
    return [
        f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {r}",
        f"REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {r}",
        f"GRANT USAGE ON SCHEMA public TO {r}",
        *(f"GRANT {rights} ON {table} TO {r}" for table, rights in LISTENER.items()),
        f"GRANT USAGE, SELECT ON SEQUENCE {LISTENER_SEQUENCE} TO {r}",
    ]


_STATEMENTS = {
    APPLICATION: statements,
    SCANNER: scanner_statements,
    LISTENER_KIND: listener_statements,
}


def grant(db: Session, role: str, kind: str = APPLICATION) -> None:
    """Give ``role`` the rights of its kind: the application's, the scanner's
    or the callback listener's. Run as the owner of the tables. The caller
    commits."""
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
    for statement in _STATEMENTS[kind](role):
        db.execute(text(statement))


def _may_create_roles(db: Session) -> bool:
    return bool(
        db.execute(
            text("SELECT rolsuper OR rolcreaterole FROM pg_roles WHERE rolname = current_user")
        ).scalar()
    )


def _verifier(db: Session, role: str, password: str) -> str:
    """The SCRAM-SHA-256 verifier of ``password``, made on this side of the
    connection: the password itself is never part of a statement."""
    raw = db.connection().connection.driver_connection
    made = raw.pgconn.encrypt_password(  # type: ignore[union-attr]
        password.encode("utf-8"), role.encode("utf-8"), b"scram-sha-256"
    ).decode("ascii")
    if not _SCRAM.match(made):
        raise RoleError("The database driver did not return a SCRAM-SHA-256 verifier.")
    return made


def ensure(db: Session, role: str, password: str, kind: str) -> str:
    """Create ``role`` with ``password``, or set its password, and give it
    the rights of its kind. Returns what was done, in a word. The caller
    commits."""
    quoted = _quoted(role)
    if not _may_create_roles(db):
        raise RoleError(
            "This connection may not create roles. As a database administrator: "
            f"CREATE ROLE {quoted} LOGIN PASSWORD '...'; then "
            f"python -m app.dbroles grant-{kind} {role}"
        )
    exists = db.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role}).first()
    verifier = _verifier(db, role, password)
    verb = "ALTER" if exists else "CREATE"
    # exec_driver_sql: the verifier holds ``:`` and ``$``, which are not
    # parameters. It matched _SCRAM above, so it holds no quote.
    db.connection().exec_driver_sql(f"{verb} ROLE {quoted} LOGIN PASSWORD '{verifier}'")
    grant(db, role, kind)
    return "updated" if exists else "created"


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


def reach(db: Session) -> dict[str, list[str]]:
    """What the role of this connection can do that a scanner's or a
    listener's role should not: ``accounts`` (the tables a scanner must not
    write, with the right held) and ``beyond`` (tables other than the
    listener's three that it can read)."""
    accounts: list[str] = []
    for table in (*SCANNER_NOTHING, *SCANNER_READ_ONLY):
        for privilege in ("INSERT", "UPDATE", "DELETE"):
            if db.execute(
                text("SELECT has_table_privilege(current_user, :t, :p)"),
                {"t": table, "p": privilege},
            ).scalar():
                accounts.append(f"{table}: {privilege}")
                break
    beyond = [
        str(name)
        for name in db.execute(
            text(
                "SELECT tablename FROM pg_tables WHERE schemaname = current_schema() "
                "AND has_table_privilege(current_user, "
                "quote_ident(schemaname) || '.' || quote_ident(tablename), 'SELECT') "
                "ORDER BY tablename"
            )
        ).scalars()
        if name not in LISTENER
    ]
    return {"accounts": accounts, "beyond": beyond}


_SAYS = {
    APPLICATION: "may read and write rows, and only read and append on "
    + ", ".join(APPEND_ONLY)
    + ".",
    SCANNER: "has the scanner's rights: the application's, without writing accounts, "
    "sign-in settings, the license, authorization records or checkpoints, and without "
    "any access to API tokens and recovery codes.",
    LISTENER_KIND: "reaches the callback tables (" + ", ".join(LISTENER) + ") and nothing else.",
}
_COMMANDS = {"grant": APPLICATION, "grant-scanner": SCANNER, "grant-listener": LISTENER_KIND}
USAGE = (
    "usage: python -m app.dbroles grant <application-role>\n"
    "       python -m app.dbroles grant-scanner <scanner-role>\n"
    "       python -m app.dbroles grant-listener <listener-role>\n"
    "       python -m app.dbroles ensure"
)


def _ensure_from_settings(db: Session) -> list[str]:
    """What ``ensure`` did, a line per role. Never raises for a role it
    could not make: the API starts all the same, and the line says why."""
    settings = get_settings()
    out: list[str] = []
    wanted = (
        (settings.worker_db_role, settings.worker_db_password, SCANNER),
        (settings.callback_db_role, settings.callback_db_password, LISTENER_KIND),
    )
    may_create = _may_create_roles(db)
    for role, password, kind in wanted:
        if not password.strip():
            continue  # not asked for: a stack without that process
        exists = db.execute(
            text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role.strip()}
        ).first()
        if exists and not may_create:
            continue  # made by a database administrator, who also grants
        try:
            done = ensure(db, role.strip(), password.strip(), kind)
            db.commit()
            out.append(f"{kind}: role {role} {done}. It {_SAYS[kind]}")
        except RoleError as e:
            db.rollback()
            out.append(f"{kind}: {e}")
    return out


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    ensure_all = args == ["ensure"]
    if not ensure_all and (len(args) != 2 or args[0] not in _COMMANDS):
        print(USAGE, file=sys.stderr)
        return 2
    settings = get_settings()
    engine = create_engine(settings.migration_database_url or settings.database_url)
    try:
        with Session(engine) as db:
            if ensure_all:
                for line in _ensure_from_settings(db):
                    print(line)
                return 0
            kind = _COMMANDS[args[0]]
            grant(db, args[1], kind)
            db.commit()
    except RoleError as e:
        print(str(e), file=sys.stderr)
        return 1
    finally:
        engine.dispose()
    print(f"{args[1]} {_SAYS[kind]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
