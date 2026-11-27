"""scan_checkpoints: what each stage of a running scan found, kept as it ends

A run's findings were in the memory of the process running it until one write
at its end: a worker that was killed at minute 55 took all of them with it.
Each stage's findings — fitted to the profile, masked, with their proof — are
now written here as the stage ends, in a transaction of their own. A run that
ends as it should stores its findings as it always did and takes its rows
away; one whose executor is gone, or whose own store failed, is closed out
with what the rows hold (app/scanning/checkpoints.py).

Revision ID: 0059
Revises: 0058
Create Date: 2026-11-26 00:00:04.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0059"
down_revision: str | None = "0058"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "scan_checkpoints",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), primary_key=True),
        sa.Column(
            "scan_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("scans.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("seq", sa.Integer(), nullable=False),
        sa.Column("stage", sa.String(64), nullable=False, server_default=""),
        sa.Column("authenticated", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column(
            "findings",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default="[]",
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.UniqueConstraint("scan_id", "seq", name="uq_scan_checkpoint_seq"),
    )
    op.create_index("ix_scan_checkpoints_scan_id", "scan_checkpoints", ["scan_id"])


def downgrade() -> None:
    op.drop_index("ix_scan_checkpoints_scan_id", table_name="scan_checkpoints")
    op.drop_table("scan_checkpoints")
