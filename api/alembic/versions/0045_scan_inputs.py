"""scan inputs

The input inventory of a scan that crawled — every control its pages ask a
visitor to fill in (app/scanning/inputs.py) — is stored on the scan in a
column of its own: ``scans.inputs``, ``{"entries": […], "truncated": bool}``,
NULL for a scan that did not crawl.

It was first written into the crawl's coverage (``scans.engines``), which is
returned with every scan in every list of scans: an inventory can be a few
hundred entries, and a page of scans two hundred rows. The coverage now
carries the inventory's counts. An inventory an earlier build wrote there is
moved over.

Revision ID: 0045
Revises: 0044
Create Date: 2026-11-20 00:00:01.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0045"
down_revision: str | None = "0044"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "scans",
        sa.Column("inputs", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )
    # What an earlier build of this feature stored in the coverage: the list
    # moves to the new column, and its place takes the count.
    op.execute(
        """
        UPDATE scans
        SET inputs = jsonb_build_object(
                'entries', engines #> '{crawl,inputs}',
                'truncated', COALESCE(engines #> '{crawl,inputs_truncated}', 'false'::jsonb)
            ),
            engines = jsonb_set(
                engines,
                '{crawl,inputs}',
                jsonb_build_object('found', jsonb_array_length(engines #> '{crawl,inputs}'))
            )
        WHERE jsonb_typeof(engines #> '{crawl,inputs}') = 'array'
        """
    )


def downgrade() -> None:
    op.drop_column("scans", "inputs")
