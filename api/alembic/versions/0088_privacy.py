"""retention periods, an erasure marker on accounts, a pseudonym on audit entries

Matrix rows E7a, E7b and E7c: only the request log had a retention period, a
person with history could be disabled and not erased, and the audit log named
every actor by e-mail address for good. Roadmap package P0-13, migration M8.

  - ``retention_settings``: one row, a number of days per class of data
    (proof, reports, findings, AI logs). 0 keeps a class for good, and every
    column starts at 0: nothing is removed from an installation until an
    administrator sets a period.
  - ``users.erased_at``: when an account's personal data was erased. The row
    stays, because work records refer to it by id; what named the person is
    gone from it.
  - ``audit_log.actor_pseudonym``: new entries name their actor by account
    id and by a keyed pseudonym of the address in place of the address
    (roadmap decision 7). Empty on every entry that exists: those keep the
    address they were written with, because an entry cannot be rewritten
    without breaking the chain that shows it was not. The column is added
    with a constant default, which changes no row and fires no trigger.

The downgrade drops the three. Entries written meanwhile then no longer
verify: their hash covers a pseudonym the table no longer holds. Take the
audit export first (docs/guide/install.md, *Personal data*).

Revision ID: 0088
Revises: 0087
Create Date: 2026-12-11 09:30:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0088"
down_revision: str | None = "0087"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _days(name: str) -> sa.Column:
    return sa.Column(name, sa.Integer(), nullable=False, server_default="0")


def upgrade() -> None:
    op.create_table(
        "retention_settings",
        sa.Column("id", sa.Integer(), primary_key=True),
        _days("proof_days"),
        _days("report_days"),
        _days("finding_days"),
        _days("ai_log_days"),
        sa.Column(
            "updated_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column("users", sa.Column("erased_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "audit_log",
        sa.Column("actor_pseudonym", sa.String(64), nullable=False, server_default=""),
    )


def downgrade() -> None:
    op.drop_column("audit_log", "actor_pseudonym")
    op.drop_column("users", "erased_at")
    op.drop_table("retention_settings")
