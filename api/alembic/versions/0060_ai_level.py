"""ai level: how much of the AI layer's work a model does, and what it may spend

With a model configured every agent asked it: one switch for all of them.
The level (No AI, Less, Half, Full — app/ai/levels.py) says which roles ask.

- ``ai_settings.level``: the installation's level; NULL follows RS_AI_LEVEL.
- ``ai_settings.bulk_model``: a second model for the roles that read findings
  (triage, fix advice, compliance mapping); NULL uses the one model for all.
- ``ai_settings.monthly_token_cap``: the most tokens a calendar month may
  spend on models; NULL follows RS_AI_MONTHLY_TOKEN_CAP, 0 is no cap.
- ``projects.ai_level``: a project's own level, never above the
  installation's; NULL follows it.
- ``ai_proposals.level``: the level in force when the proposal was made, and
  ``ai_proposals.note``: why the built-in form answered where a model was
  configured (the level, a cap that was reached).

Revision ID: 0060
Revises: 0059
Create Date: 2026-11-26 00:00:05.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0060"
down_revision: str | None = "0059"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("ai_settings", sa.Column("level", sa.String(8), nullable=True))
    op.add_column("ai_settings", sa.Column("bulk_model", sa.String(120), nullable=True))
    op.add_column("ai_settings", sa.Column("monthly_token_cap", sa.BigInteger(), nullable=True))
    op.add_column("projects", sa.Column("ai_level", sa.String(8), nullable=True))
    op.add_column(
        "ai_proposals", sa.Column("level", sa.String(8), nullable=False, server_default="")
    )
    op.add_column(
        "ai_proposals", sa.Column("note", sa.String(400), nullable=False, server_default="")
    )


def downgrade() -> None:
    op.drop_column("ai_proposals", "note")
    op.drop_column("ai_proposals", "level")
    op.drop_column("projects", "ai_level")
    op.drop_column("ai_settings", "monthly_token_cap")
    op.drop_column("ai_settings", "bulk_model")
    op.drop_column("ai_settings", "level")
