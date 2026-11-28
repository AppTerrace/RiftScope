"""how far the audit log has been pushed to the operator's collector

One row: the newest entry the collector took, how many it has taken, and
how the last push went (app/audit_forward.py).

Revision ID: 0075r
Revises: 0074d
Create Date: 2026-11-28 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0075r"
down_revision: str | None = "0074d"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "audit_forward_state",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=False),
        sa.Column("destination", sa.String(64), nullable=False, server_default=""),
        sa.Column("last_id", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("sent", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("failures", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("next_try_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_try_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_ok_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("failing_since", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=False, server_default=""),
        sa.CheckConstraint("id = 1", name="ck_audit_forward_state_single"),
    )


def downgrade() -> None:
    op.drop_table("audit_forward_state")
