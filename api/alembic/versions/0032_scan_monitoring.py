"""scan monitoring

Adds what it takes to watch a scan from outside the process that runs it:

  - ``scans.timeline``: the stages a run went through, each with its start,
    duration, requests and outcome;
  - ``scan_executors``: one row per process that executes scans, refreshed on
    every poll, so a scan whose executor has gone can be told from one that
    is running.

Revision ID: 0032
Revises: 0031
Create Date: 2026-11-12 00:00:01.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0032"
down_revision: str | None = "0031"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "scans",
        sa.Column(
            "timeline",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
    )
    op.create_table(
        "scan_executors",
        sa.Column("owner", sa.String(64), primary_key=True),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("hostname", sa.String(255), nullable=False, server_default=""),
        sa.Column("pid", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("poll_seconds", sa.Float(), nullable=False, server_default="2"),
        sa.Column("running", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("stopped", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )


def downgrade() -> None:
    op.drop_table("scan_executors")
    op.drop_column("scans", "timeline")
