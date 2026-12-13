"""a finding stores the check that filed it, its version, and the definitions version

Matrix rows B1a and TR2: a finding said which stage of a scan filed it
(``test_class``) and nothing of which check, in which version. Roadmap
package P1-1, migration M9.

  - ``findings.check_id``: the id of the registered check that filed it
    (app/scanning/check_registry.yaml).
  - ``findings.check_version``: that check's version when it filed it.
  - ``findings.definitions_version``: the version of the registry file it
    was filed under.

Each is added with a constant default, which rewrites no row. Then the
findings that exist are told what can honestly be said of them: their check
is the stage that filed them, and its version is "before registry". Their
definitions version stays empty: there was none. A finding with no stage (one
a person wrote) keeps all three empty.

The downgrade drops the three columns.

Revision ID: 0089
Revises: 0088
Create Date: 2026-12-12 07:30:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0089"
down_revision: str | None = "0088"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

BEFORE = "before registry"
# What the findings that exist are told: their check is the stage that filed
# them. Only rows no registered check has stamped (a second run changes none).
BACKFILL = (
    "UPDATE findings SET check_id = test_class, check_version = :before "
    "WHERE test_class <> '' AND check_id = ''"
)


def upgrade() -> None:
    for name, width in (("check_id", 120), ("check_version", 40), ("definitions_version", 40)):
        op.add_column(
            "findings",
            sa.Column(name, sa.String(width), nullable=False, server_default=""),
        )
    op.execute(sa.text(BACKFILL).bindparams(before=BEFORE))
    op.create_index("ix_findings_check_id", "findings", ["check_id"])


def downgrade() -> None:
    op.drop_index("ix_findings_check_id", table_name="findings")
    for name in ("definitions_version", "check_version", "check_id"):
        op.drop_column("findings", name)
