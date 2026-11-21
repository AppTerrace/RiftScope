"""target identities: further accounts of a target, to ask as someone else

Adds ``target_identities`` — the accounts of a target's application beside
the one its scans sign in with (app/target_identities.py): a label, a rank
among the target's accounts, and a login kept as the target's own is (plain
configuration, an encrypted secret). They are what the access matrix asks as
(app/scanning/access_matrix.py).

Revision ID: 0048
Revises: 0047
Create Date: 2026-11-21 00:00:02.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0048"
down_revision: str | None = "0047"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "target_identities",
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
        sa.Column("label", sa.String(40), nullable=False),
        sa.Column("rank", sa.Integer(), nullable=False, server_default="50"),
        sa.Column(
            "auth_kind",
            # The type the target's own login uses (migration 0019).
            postgresql.ENUM(name="target_auth_kind", create_type=False),
            nullable=False,
            server_default="none",
        ),
        sa.Column(
            "auth_config",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("auth_secret_enc", sa.LargeBinary(), nullable=True),
        sa.Column("auth_updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "auth_updated_by",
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
        sa.UniqueConstraint("target_id", "label", name="uq_target_identity_label"),
        sa.CheckConstraint("rank >= 0 AND rank <= 1000", name="ck_target_identity_rank"),
    )
    op.create_index("ix_target_identities_project_id", "target_identities", ["project_id"])
    op.create_index("ix_target_identities_target_id", "target_identities", ["target_id"])


def downgrade() -> None:
    op.drop_index("ix_target_identities_target_id", table_name="target_identities")
    op.drop_index("ix_target_identities_project_id", table_name="target_identities")
    op.drop_table("target_identities")
