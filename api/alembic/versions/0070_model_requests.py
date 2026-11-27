"""model-written requests: the project's switch, and each step on record

Where a project's Rules of Engagement allow it and a round asks for it, a
model may write requests the engine screens, sends and judges
(app/ai/composer.py, app/scanning/composed.py). The switch is the project's
(off by default). Every step is stored: what the model was shown, what it
wrote, whether it was sent or refused and why, and what the oracle said.

Revision ID: 0070
Revises: 0069
Create Date: 2026-11-27 00:00:03.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0070"
down_revision: str | None = "0069"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "projects",
        sa.Column("allow_model_requests", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.create_table(
        "ai_steps",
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
        sa.Column("case_no", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("step_no", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("about", sa.String(300), nullable=False, server_default=""),
        sa.Column("end", sa.String(16), nullable=False, server_default=""),
        sa.Column("oracle", sa.String(40), nullable=False, server_default=""),
        sa.Column("refused", sa.String(400), nullable=False, server_default=""),
        sa.Column("said", sa.String(400), nullable=False, server_default=""),
        sa.Column("requests", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("finding", sa.String(300), nullable=False, server_default=""),
        sa.Column("note", sa.Text(), nullable=False, server_default=""),
        sa.Column("asked", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("fell_back", sa.String(300), nullable=False, server_default=""),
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
    op.create_index("ix_ai_steps_scan_id", "ai_steps", ["scan_id"])
    op.create_index("ix_ai_steps_project_id", "ai_steps", ["project_id"])


def downgrade() -> None:
    op.drop_index("ix_ai_steps_project_id", table_name="ai_steps")
    op.drop_index("ix_ai_steps_scan_id", table_name="ai_steps")
    op.drop_table("ai_steps")
    op.drop_column("projects", "allow_model_requests")
