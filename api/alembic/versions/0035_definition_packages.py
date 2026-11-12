"""definition packages

Adds ``definition_packages``: the releases of each definition package this
install has taken from the Update Server (as a v2 bundle), one of them active
per package. And ``security_header_rules.base``: the vendor's rule an operator's
override was made against, so that an update to a field the operator did not
change is followed, and one to a field they did change is flagged.

Revision ID: 0035
Revises: 0034
Create Date: 2026-11-12 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0035"
down_revision: str | None = "0034"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "definition_packages",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("package", sa.String(41), nullable=False),
        sa.Column("version", sa.String(32), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("released_at", sa.Date(), nullable=False),
        sa.Column("key_id", sa.String(32), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("counts", postgresql.JSONB(), nullable=False),
        sa.Column("notes", sa.Text(), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False),
        sa.Column("revoked", sa.Boolean(), nullable=False),
        sa.Column("revoked_reason", sa.Text(), nullable=False),
        sa.Column("installed_by", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(["installed_by"], ["users.id"]),
        sa.UniqueConstraint("package", "sequence", name="uq_definition_package_sequence"),
    )
    op.create_index(
        "uq_definition_package_active",
        "definition_packages",
        ["package"],
        unique=True,
        postgresql_where=sa.text("active"),
    )
    op.add_column("security_header_rules", sa.Column("base", postgresql.JSONB(), nullable=True))


def downgrade() -> None:
    op.drop_column("security_header_rules", "base")
    op.drop_index("uq_definition_package_active", table_name="definition_packages")
    op.drop_table("definition_packages")
