"""ai decisions: what a run's director decided, and what a model was shown

Where the AI level allows, a model may put a run's allowed moves in order
(app/ai/director.py). Each decision is stored: the class, how many moves
there were, which the model named, its one line of why, the model, the
tokens, what it was shown (shapes and facts, masked) and the hash of the
whole prompt — and, where a model was to be asked and did not answer, why
the engine's own order stood.

Revision ID: 0067
Revises: 0066
Create Date: 2026-11-26 00:00:12.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0067"
down_revision: str | None = "0066"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "ai_decisions",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "scan_id", sa.Uuid(), sa.ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column(
            "project_id",
            sa.Uuid(),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("position", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("family", sa.String(64), nullable=False),
        sa.Column("tier", sa.String(16), nullable=False),
        sa.Column("by", sa.String(16), nullable=False),
        sa.Column("fell_back", sa.String(300), nullable=False, server_default=""),
        sa.Column("candidates", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("chosen", postgresql.JSONB(), nullable=False, server_default="[]"),
        sa.Column("why", sa.String(300), nullable=False, server_default=""),
        sa.Column("mode", sa.String(32), nullable=False, server_default=""),
        sa.Column("model", sa.String(80), nullable=False, server_default=""),
        sa.Column("usage", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("prompt", sa.Text(), nullable=False, server_default=""),
        sa.Column("prompt_sha256", sa.String(64), nullable=False, server_default=""),
        sa.Column("answer", sa.Text(), nullable=False, server_default=""),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )
    op.create_index("ix_ai_decisions_scan_id", "ai_decisions", ["scan_id"])
    op.create_index("ix_ai_decisions_project_id", "ai_decisions", ["project_id"])


def downgrade() -> None:
    op.drop_index("ix_ai_decisions_project_id", table_name="ai_decisions")
    op.drop_index("ix_ai_decisions_scan_id", table_name="ai_decisions")
    op.drop_table("ai_decisions")
