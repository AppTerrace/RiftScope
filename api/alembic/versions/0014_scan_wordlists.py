"""scan wordlist entries

Adds scan_wordlist_entries: operator-managed additions to (and removals from) the
directory / sensitive-file / redirect-param / reflection-param probe lists the
deterministic checks use. See app/scanning/wordlists.py.

Revision ID: 0014
Revises: 0013
Create Date: 2026-10-28 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0014"
down_revision: str | None = "0013"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "scan_wordlist_entries",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("category", sa.String(length=32), nullable=False),
        sa.Column("value", sa.String(length=2048), nullable=False),
        sa.Column("signature", sa.String(length=256), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_by", sa.UUID(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("category", "value", name="uq_wordlist_category_value"),
    )
    op.create_index("ix_scan_wordlist_entries_category", "scan_wordlist_entries", ["category"])


def downgrade() -> None:
    op.drop_index("ix_scan_wordlist_entries_category", table_name="scan_wordlist_entries")
    op.drop_table("scan_wordlist_entries")
