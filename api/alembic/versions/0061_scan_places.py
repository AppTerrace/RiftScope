"""scan places: every spot of the target a value can be put in, as a run knew them

A scan knew the places it could test in five shapes — the parameters of a
page, of a function, the fields of a function's body, the names a crawl saw,
the calls its browser saw — and stored only two of them (``inputs``,
``seen_api``). ``scans.places`` holds them as one list
(app/scanning/places.py): a query parameter, a form field, a JSON field, a
path segment, a request header, a cookie; where each is, how it was learned
and what kind of value was seen there. No value is kept.

NULL for a scan made before this, and for a run that knew none.

Revision ID: 0061
Revises: 0060
Create Date: 2026-11-26 00:00:06.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0061"
down_revision: str | None = "0060"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("scans", sa.Column("places", postgresql.JSONB(), nullable=True))


def downgrade() -> None:
    op.drop_column("scans", "places")
