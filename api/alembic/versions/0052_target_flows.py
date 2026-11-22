"""target flows: a recorded flow of a target, learned, reviewed and tested

Adds ``target_flows``: per target, the flows a person recorded (a purchase,
a transfer, an approval) — the recording's plain steps, the chain of
requests a walk of it was made of, and what a reviewer said the tests may
rest on (app/scanning/flows.py).

Revision ID: 0052
Revises: 0051
Create Date: 2026-11-21 00:00:06.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0052"
down_revision: str | None = "0051"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    jsonb = postgresql.JSONB(astext_type=sa.Text())
    uuid = postgresql.UUID(as_uuid=True)
    op.create_table(
        "target_flows",
        sa.Column("id", uuid, nullable=False),
        sa.Column("project_id", uuid, nullable=False),
        sa.Column("target_id", uuid, nullable=False),
        sa.Column("name", sa.String(length=80), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="recorded"),
        sa.Column("steps", jsonb, nullable=False, server_default="[]"),
        sa.Column("chain", jsonb, nullable=False, server_default="[]"),
        sa.Column("shows", sa.Text(), nullable=False, server_default=""),
        sa.Column("marks", jsonb, nullable=False, server_default="{}"),
        sa.Column("created_by", uuid, nullable=True),
        sa.Column("learned_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("learned_by_scan", uuid, nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("approved_by", uuid, nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["target_id"], ["targets.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["approved_by"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["learned_by_scan"], ["scans.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("target_id", "name", name="uq_target_flow_name"),
    )
    op.create_index("ix_target_flows_project_id", "target_flows", ["project_id"])
    op.create_index("ix_target_flows_target_id", "target_flows", ["target_id"])


def downgrade() -> None:
    op.drop_index("ix_target_flows_target_id", table_name="target_flows")
    op.drop_index("ix_target_flows_project_id", table_name="target_flows")
    op.drop_table("target_flows")
