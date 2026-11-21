"""reach: a browser's recording as a specification, and one a scan found

Adds ``har`` to ``spec_format``: the functions of a target read off a
recording of its traffic (app/specs/parsers.py, ``parse_har``). Only the
shape of each request is kept — its method, its path, the names of its
parameters and of the fields of its body; the recording itself is not stored.

Adds ``scans.found_spec``: the machine-readable description of its own API
that a scan's API-exposure check was served (``{"path", "text", "sha256"}``),
kept so that a person can send it to the Function Catalog without the scan's
client having to ask for it again outside a scan. NULL when none was found.

Revision ID: 0049
Revises: 0048
Create Date: 2026-11-21 00:00:03.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0049"
down_revision: str | None = "0048"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("ALTER TYPE spec_format ADD VALUE IF NOT EXISTS 'har'")
    op.add_column(
        "scans", sa.Column("found_spec", postgresql.JSONB(astext_type=sa.Text()), nullable=True)
    )


def downgrade() -> None:
    op.drop_column("scans", "found_spec")
    # PostgreSQL cannot drop a value from an enum; 'har' stays, unused.
