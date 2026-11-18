"""network scan: a project's port-scan authorization, and network range targets

Adds ``projects.allow_port_scan`` (default false): whether the project's Rules
of Engagement authorize a port scan of its targets' hosts. Without it no plan
includes one.

Adds the value 'network_range' to the target_type enum: a target that is a
range of addresses (``10.0.0.0/24``), whose hosts are found and whose services
are listed.

Revision ID: 0041
Revises: 0040
Create Date: 2026-11-18 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0041"
down_revision: str | None = "0040"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "projects",
        sa.Column("allow_port_scan", sa.Boolean(), nullable=False, server_default="false"),
    )
    op.execute("ALTER TYPE target_type ADD VALUE IF NOT EXISTS 'network_range'")


def downgrade() -> None:
    # PostgreSQL cannot drop a value from an enum, and the older code does not
    # know 'network_range'. The range targets go, with what hangs off them;
    # the unused value stays in the type.
    ranges = "(SELECT id FROM targets WHERE type::text = 'network_range')"
    for table in ("findings", "scans", "verification_attempts"):
        op.execute(f"DELETE FROM {table} WHERE target_id IN {ranges}")  # noqa: S608
    op.execute("DELETE FROM targets WHERE type::text = 'network_range'")
    op.drop_column("projects", "allow_port_scan")
