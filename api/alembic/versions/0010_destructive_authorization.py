"""destructive testing authorization

Adds the two-key authorization for destructive testing:
  - engagements.allow_destructive (RoE-gated via a check constraint) plus who/when
    granted it;
  - scans.destructive (per-scan opt-in).

Revision ID: 0010
Revises: 0009
Create Date: 2026-10-28 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0010"
down_revision: str | None = "0009"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "engagements",
        sa.Column(
            "allow_destructive",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
    )
    op.add_column(
        "engagements",
        sa.Column("destructive_authorized_by", sa.UUID(), nullable=True),
    )
    op.add_column(
        "engagements",
        sa.Column("destructive_authorized_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_foreign_key(
        "fk_engagements_destructive_authorized_by",
        "engagements",
        "users",
        ["destructive_authorized_by"],
        ["id"],
    )
    op.create_check_constraint(
        "ck_engagement_destructive_requires_roe",
        "engagements",
        "NOT allow_destructive OR roe_document_id IS NOT NULL",
    )

    op.add_column(
        "scans",
        sa.Column(
            "destructive",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
    )


def downgrade() -> None:
    op.drop_column("scans", "destructive")
    op.drop_constraint("ck_engagement_destructive_requires_roe", "engagements", type_="check")
    op.drop_constraint(
        "fk_engagements_destructive_authorized_by", "engagements", type_="foreignkey"
    )
    op.drop_column("engagements", "destructive_authorized_at")
    op.drop_column("engagements", "destructive_authorized_by")
    op.drop_column("engagements", "allow_destructive")
