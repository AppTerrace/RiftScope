"""definition revocations

Adds ``definition_revocations``: every release the vendor has withdrawn, as its
signed revocation lists said, whether or not the release was installed here.

Revision ID: 0036
Revises: 0035
Create Date: 2026-11-13 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0036"
down_revision: str | None = "0035"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "definition_revocations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("package", sa.String(41), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.UniqueConstraint("package", "sequence", name="uq_definition_revocation_sequence"),
    )
    # Releases already marked withdrawn were installed here; the list starts with them.
    op.execute(
        "INSERT INTO definition_revocations (id, package, sequence, reason) "
        "SELECT gen_random_uuid(), package, sequence, revoked_reason "
        "FROM definition_packages WHERE revoked"
    )


def downgrade() -> None:
    op.drop_table("definition_revocations")
