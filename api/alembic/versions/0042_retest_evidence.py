"""retest evidence: what the last retest of a finding saw

Adds ``findings.retest_evidence``: for a Nuclei finding, the request its
template made when the finding was last retested or verified and what the
target answered, with credentials masked. Empty for a finding that was never
retested, and for a retest that keeps none.

Revision ID: 0042
Revises: 0041
Create Date: 2026-11-19 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0042"
down_revision: str | None = "0041"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "findings",
        sa.Column("retest_evidence", sa.Text(), nullable=False, server_default=""),
    )


def downgrade() -> None:
    op.drop_column("findings", "retest_evidence")
