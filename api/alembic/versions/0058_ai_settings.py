"""ai_settings: what an administrator set for the AI layer on the Admin screen

One row (id=1): the mode, the model, and the hosted model's API key, encrypted
(app/crypto.py), with its last characters beside it. A NULL column follows the
environment (RS_AI_MODE, RS_AI_MODEL, RS_AI_API_KEY), which is what an
installation without the row does.

Revision ID: 0058
Revises: 0057
Create Date: 2026-11-26 00:00:03.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0058"
down_revision: str | None = "0057"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "ai_settings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("mode", sa.String(16), nullable=True),
        sa.Column("model", sa.String(120), nullable=True),
        sa.Column("api_key_enc", sa.LargeBinary(), nullable=True),
        sa.Column("api_key_hint", sa.String(8), nullable=False, server_default=""),
        sa.Column(
            "updated_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=True
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )


def downgrade() -> None:
    op.drop_table("ai_settings")
