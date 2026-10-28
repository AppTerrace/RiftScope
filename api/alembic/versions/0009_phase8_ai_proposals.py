"""phase8 AI layer — propose-only agent suggestions awaiting human approval

Revision ID: 0009
Revises: 0008
Create Date: 2026-10-27 20:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0009"
down_revision: str | None = "0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    sa.Enum("spec", "planner", "triage", "reporter", "remediation", name="ai_agent_kind").create(
        bind, checkfirst=True
    )
    sa.Enum("pending", "applied", "approved", "rejected", name="ai_proposal_status").create(
        bind, checkfirst=True
    )

    op.create_table(
        "ai_proposals",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column(
            "agent",
            postgresql.ENUM(name="ai_agent_kind", create_type=False),
            nullable=False,
        ),
        sa.Column(
            "status",
            postgresql.ENUM(name="ai_proposal_status", create_type=False),
            nullable=False,
            server_default="pending",
        ),
        sa.Column("subject_type", sa.String(length=40), nullable=False),
        sa.Column("subject_id", sa.UUID(), nullable=False),
        sa.Column("engagement_id", sa.UUID(), nullable=True),
        sa.Column("title", sa.String(length=300), nullable=False, server_default=""),
        sa.Column("summary", sa.Text(), nullable=False, server_default=""),
        sa.Column("proposed", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("rationale", sa.Text(), nullable=False, server_default=""),
        sa.Column("mode", sa.String(length=20), nullable=False, server_default="heuristic"),
        sa.Column("model", sa.String(length=80), nullable=False, server_default=""),
        sa.Column("redaction", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("usage", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("apply_ref", sa.String(length=200), nullable=False, server_default=""),
        sa.Column("created_by", sa.UUID(), nullable=False),
        sa.Column("reviewed_by", sa.UUID(), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decision_note", sa.Text(), nullable=False, server_default=""),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(["engagement_id"], ["engagements.id"]),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["reviewed_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ai_proposals_subject_id", "ai_proposals", ["subject_id"])
    op.create_index("ix_ai_proposals_engagement_id", "ai_proposals", ["engagement_id"])


def downgrade() -> None:
    op.drop_index("ix_ai_proposals_engagement_id", table_name="ai_proposals")
    op.drop_index("ix_ai_proposals_subject_id", table_name="ai_proposals")
    op.drop_table("ai_proposals")
    bind = op.get_bind()
    sa.Enum(name="ai_proposal_status").drop(bind, checkfirst=True)
    sa.Enum(name="ai_agent_kind").drop(bind, checkfirst=True)
