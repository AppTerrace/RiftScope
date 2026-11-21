"""project compliance frameworks: which standards an engagement is held to

Adds ``projects.compliance_frameworks``: the compliance frameworks a project
chose (app/compliance.py) — what a finding of it may be mapped to and what
its reports list. Empty for every project there is: empty means the four the
catalog has always carried, so nothing changes for a project that chooses
nothing.

Revision ID: 0053
Revises: 0052
Create Date: 2026-11-21 00:00:07.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0053"
down_revision: str | None = "0052"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "projects",
        sa.Column(
            "compliance_frameworks",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default="[]",
        ),
    )


def downgrade() -> None:
    op.drop_column("projects", "compliance_frameworks")
