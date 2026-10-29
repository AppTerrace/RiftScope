#!/usr/bin/env python3
"""riftreset — clear a RiftScope deployment's working data, keeping user access.

Deletes every project and everything hanging off it: targets, verification
history, RoE and authorization-letter documents, scans and their request logs,
findings, specs and function catalogs, reports and AI proposals.

Keeps:
  - users, and the organizations a user is pinned to (a ClientViewer's
    organization is what limits what they can see; dropping it would widen
    their access to every project)
  - the resolution library, scan-tuning wordlists, licenses, offline bundles
    and the kill-switch state
  - the audit log, by default (see --include-audit-log)

The reset itself is recorded in the audit log as system.data_reset.

  riftreset                          # dry run: show what would be deleted
  riftreset --execute                # ask for confirmation, then delete
  riftreset --execute --yes          # no prompt (scripts, CI)
  riftreset --execute --include-organizations --include-audit-log

Run from api/ (uses RS_DATABASE_URL, like the API):
  uv run python tools/riftreset.py
or in Docker Compose:
  docker compose exec api python tools/riftreset.py
"""

import argparse
import getpass
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sqlalchemy import select, text  # noqa: E402
from sqlalchemy.engine import make_url  # noqa: E402
from sqlalchemy.exc import OperationalError  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app import audit  # noqa: E402
from app.config import get_settings  # noqa: E402
from app.db import get_sessionmaker  # noqa: E402
from app.models import User  # noqa: E402

# Project data, children before parents. Truncated together and without
# CASCADE, so a kept table that ever gains a reference to one of these makes
# the reset fail loudly instead of silently emptying that table too.
DATA_TABLES = (
    "ai_proposals",
    "reports",
    "findings",
    "catalog_functions",
    "spec_documents",
    "scan_requests",
    "scans",
    "verification_attempts",
    "targets",
    "projects",
    "documents",
)

LOCK_TIMEOUT = "30s"

# Organizations no user is pinned to.
_UNPINNED_ORGS = (
    "FROM organizations o WHERE NOT EXISTS (SELECT 1 FROM users u WHERE u.organization_id = o.id)"  # noqa: E501
)


def _count(db: Session, table: str) -> int:
    # Table names come from the constants above, never from input.
    return db.scalar(text(f"SELECT count(*) FROM {table}")) or 0  # noqa: S608


def _plan(db: Session, args: argparse.Namespace) -> dict[str, int]:
    counts = {t: _count(db, t) for t in DATA_TABLES}
    if args.include_organizations:
        counts["organizations (no user pinned)"] = (
            db.scalar(text(f"SELECT count(*) {_UNPINNED_ORGS}")) or 0  # noqa: S608
        )
    if args.include_audit_log:
        counts["audit_log"] = _count(db, "audit_log")
    return counts


def _confirm(database: str) -> bool:
    if not sys.stdin.isatty():
        print("Not a terminal: pass --yes to confirm.", file=sys.stderr)
        return False
    prompt = (
        f"This permanently deletes the data above. Type the database name ({database}) to go on: "
    )
    return input(prompt).strip() == database


def _reset(db: Session, args: argparse.Namespace) -> dict[str, int]:
    """Delete in one transaction; returns what was deleted. Recounts under the
    lock, so the audit entry matches exactly even if the app wrote meanwhile."""
    # Waits for in-flight API requests on these tables; gives up rather than hang.
    db.execute(text(f"SET LOCAL lock_timeout = '{LOCK_TIMEOUT}'"))
    db.execute(text(f"LOCK TABLE {', '.join(DATA_TABLES)} IN ACCESS EXCLUSIVE MODE"))
    counts = _plan(db, args)
    db.execute(text(f"TRUNCATE {', '.join(DATA_TABLES)}"))
    if args.include_organizations:
        db.execute(text(f"DELETE {_UNPINNED_ORGS}"))  # noqa: S608
    if args.include_audit_log:
        # The append-only triggers refuse TRUNCATE; only the table owner can lift
        # them, and only inside this transaction. A new chain starts at genesis.
        db.execute(text("ALTER TABLE audit_log DISABLE TRIGGER USER"))
        db.execute(text("TRUNCATE audit_log RESTART IDENTITY"))
        db.execute(text("ALTER TABLE audit_log ENABLE TRIGGER USER"))

    actor = None
    if args.actor:
        actor = db.scalar(select(User).where(User.email == args.actor.lower()))
        if actor is None:
            raise SystemExit(f"No user with email {args.actor}")
    audit.record(
        db,
        actor=actor,
        action="system.data_reset",
        entity_type="system",
        details={
            "deleted": counts,
            "audit_log_cleared": args.include_audit_log,
            "operator": getpass.getuser(),
        },
    )
    return counts


def main() -> int:
    p = argparse.ArgumentParser(
        prog="riftreset",
        description="Clear projects and all their data, keeping users and their access.",
    )
    p.add_argument("--execute", action="store_true", help="delete (default is a dry run)")
    p.add_argument("--yes", action="store_true", help="skip the confirmation prompt")
    p.add_argument(
        "--include-organizations",
        action="store_true",
        help="also delete organizations no user is pinned to",
    )
    p.add_argument(
        "--include-audit-log",
        action="store_true",
        help="also wipe the audit log and start a new chain (needs the table owner)",
    )
    p.add_argument(
        "--actor", metavar="EMAIL", help="user to attribute the reset to in the audit log"
    )
    args = p.parse_args()

    database = make_url(get_settings().database_url).database or "?"
    with get_sessionmaker()() as db:
        counts = _plan(db, args)
        width = max(len(k) for k in counts)
        print(f"Database: {database}")
        for name, n in counts.items():
            print(f"  {name:<{width}}  {n:>9,}")
        print(f"  {'total':<{width}}  {sum(counts.values()):>9,}")
        print("Kept: users, their organizations, resolution library, scan tuning, licenses,")
        print(
            f"      offline bundles, kill switch{'' if args.include_audit_log else ', audit log'}."
        )
        db.rollback()  # release the counting snapshot while the prompt waits

        if not args.execute:
            print("\nDry run: nothing deleted. Add --execute to delete.")
            return 0
        if not args.yes and not _confirm(database):
            print("Aborted: nothing deleted.")
            return 1
        try:
            counts = _reset(db, args)
            db.commit()
        except OperationalError as e:
            db.rollback()
            if "lock timeout" not in str(e):
                raise
            print(
                f"Could not lock the tables within {LOCK_TIMEOUT}: the app is busy with them. "
                "Retry, or stop the API first. Nothing deleted.",
                file=sys.stderr,
            )
            return 1
        except Exception:
            db.rollback()
            raise
    print(
        f"\nDeleted {sum(counts.values()):,} rows. Recorded as system.data_reset in the audit log."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
