"""methodology marks: what a person recorded about a test case of a target

Adds ``methodology_marks`` — one row per test case of a target's coverage
matrix (app/methodology.py) that a person marked as tested by hand or as not
applicable, with a note and the finding it led to. What scans say of a case
is derived, and has no table.

Revision ID: 0046
Revises: 0045
Create Date: 2026-11-21 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0046"
down_revision: str | None = "0045"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "methodology_marks",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "project_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "target_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("targets.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("item_id", sa.String(32), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("note", sa.Text(), nullable=False, server_default=""),
        sa.Column(
            "finding_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("findings.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "marked_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.UniqueConstraint("target_id", "item_id", name="uq_methodology_mark_target_item"),
        sa.CheckConstraint(
            "status IN ('tested', 'not_applicable')", name="ck_methodology_mark_status"
        ),
    )
    op.create_index("ix_methodology_marks_project_id", "methodology_marks", ["project_id"])
    op.create_index("ix_methodology_marks_target_id", "methodology_marks", ["target_id"])


def downgrade() -> None:
    op.drop_index("ix_methodology_marks_target_id", table_name="methodology_marks")
    op.drop_index("ix_methodology_marks_project_id", table_name="methodology_marks")
    op.drop_table("methodology_marks")
