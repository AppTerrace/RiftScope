"""scans: the calls the scan's browser saw the pages' scripts make

Adds ``scans.seen_api``: the requests a rendering crawl saw the application's
own scripts make to its API, as a recording without values
(app/scanning/seen_api.py). A person sends them to the Function Catalog, where
each waits for approval. NULL for every scan before this, and for a run whose
browser saw none.

Revision ID: 0055
Revises: 0054
Create Date: 2026-11-22 00:00:01.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0055"
down_revision: str | None = "0054"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("scans", sa.Column("seen_api", postgresql.JSONB(), nullable=True))


def downgrade() -> None:
    op.drop_column("scans", "seen_api")
