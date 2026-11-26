"""engagements: the limits of a pentest, approved once

A pentest is a chain of rounds, and a person approved each. An engagement
states the limits of one pentest — rounds, requests in all, whether a round
may carry both keys, which families, how much AI, when it stops by itself —
and a person approves them once. Inside them the next round is designed and
started by the system, each still an ordinary scan through the gate
(app/engagements.py). ``scans.engagement_id`` says which rounds those were.

Revision ID: 0066
Revises: 0065
Create Date: 2026-11-26 00:00:11.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0066"
down_revision: str | None = "0065"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "engagements",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "pentest_id",
            sa.Uuid(),
            sa.ForeignKey("pentests.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "project_id",
            sa.Uuid(),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "target_id", sa.Uuid(), sa.ForeignKey("targets.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("status", sa.String(16), nullable=False, server_default="draft"),
        sa.Column("paused_reason", sa.String(500), nullable=False, server_default=""),
        sa.Column("max_rounds", sa.Integer(), nullable=False, server_default="5"),
        sa.Column("max_requests", sa.Integer(), nullable=False, server_default="20000"),
        sa.Column("both_keys", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("families", postgresql.JSONB(), nullable=False, server_default="[]"),
        sa.Column("ai_level", sa.String(8), nullable=True),
        sa.Column("stop_on_critical", sa.Boolean(), nullable=False, server_default="true"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolved_ips", postgresql.JSONB(), nullable=False, server_default="[]"),
        sa.Column(
            "created_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True
        ),
        sa.Column(
            "approved_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True
        ),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "status IN ('draft', 'approved', 'paused', 'done', 'cancelled')",
            name="ck_engagement_status",
        ),
    )
    op.create_index("ix_engagements_pentest_id", "engagements", ["pentest_id"])
    op.add_column(
        "scans",
        sa.Column(
            "engagement_id",
            sa.Uuid(),
            sa.ForeignKey("engagements.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.create_index("ix_scans_engagement_id", "scans", ["engagement_id"])


def downgrade() -> None:
    op.drop_index("ix_scans_engagement_id", table_name="scans")
    op.drop_column("scans", "engagement_id")
    op.drop_index("ix_engagements_pentest_id", table_name="engagements")
    op.drop_table("engagements")
