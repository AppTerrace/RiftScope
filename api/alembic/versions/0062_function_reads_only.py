"""catalog functions: a person's word that a POST only reads

A scan that may not change anything sends GET and nothing else, so a search
or a filter that an API takes by POST was never asked about without the
project's destructive authorization — which is far more than asking a search
a question needs. ``catalog_functions.reads_only`` is a person's word, given
one function at a time in the Function Catalog, that a function sent by POST
changes nothing: the read-only probes may then send it a body.

False for every function there is: nothing changes until somebody says so.

Revision ID: 0062
Revises: 0061
Create Date: 2026-11-26 00:00:07.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0062"
down_revision: str | None = "0061"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "catalog_functions",
        sa.Column("reads_only", sa.Boolean(), nullable=False, server_default="false"),
    )
    op.add_column(
        "catalog_functions",
        sa.Column("reads_only_by", sa.Uuid(), sa.ForeignKey("users.id"), nullable=True),
    )
    op.add_column(
        "catalog_functions",
        sa.Column("reads_only_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("catalog_functions", "reads_only_at")
    op.drop_column("catalog_functions", "reads_only_by")
    op.drop_column("catalog_functions", "reads_only")
