"""finding remediation from the engine

Adds findings.remediation and findings.reference_links: a scan engine's own fix
advice and links (Nuclei templates carry both). Reports fall back to them when
the resolution library has no guide for the finding's CWE.

Revision ID: 0016
Revises: 0015
Create Date: 2026-10-28 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0016"
down_revision: str | None = "0015"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "findings", sa.Column("remediation", sa.Text(), nullable=False, server_default="")
    )
    op.add_column(
        "findings",
        sa.Column(
            "reference_links",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default="[]",
        ),
    )


def downgrade() -> None:
    op.drop_column("findings", "reference_links")
    op.drop_column("findings", "remediation")
