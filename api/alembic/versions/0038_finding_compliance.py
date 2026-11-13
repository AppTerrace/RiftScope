"""finding compliance mapping

A finding can carry the controls of the compliance frameworks it bears on
(PCI DSS, ISO/IEC 27001 Annex A, OWASP ASVS or MASVS): ``findings.compliance``,
a list of ``{"framework", "control"}`` references into the catalog in
``app/compliance.py``. It is empty until a person approves a mapping.

Adds the value 'compliance' to the ai_agent_kind enum: the agent that proposes
such a mapping.

Revision ID: 0038
Revises: 0037
Create Date: 2026-11-13 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0038"
down_revision: str | None = "0037"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("ALTER TYPE ai_agent_kind ADD VALUE IF NOT EXISTS 'compliance'")
    op.add_column(
        "findings",
        sa.Column(
            "compliance",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default="[]",
        ),
    )


def downgrade() -> None:
    op.drop_column("findings", "compliance")
    # PostgreSQL cannot drop a value from an enum; 'compliance' stays, unused.
