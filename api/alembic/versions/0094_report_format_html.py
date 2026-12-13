"""a report can be stored as HTML: the document the PDF is printed from

Matrix row D5a: the owner's requirement is PDF and HTML for people. The HTML
existed only as the step before the PDF. Storing it as a deliverable of its
own needs one more value in the ``report_format`` enum.

  - ``report_format`` gains ``html``.

Nothing is backfilled and no existing row changes.

The downgrade leaves the value in the type: PostgreSQL has no way to drop
one (as with ``sysreptor``, migration 0074b). An older version of the
application cannot read a report stored in this format, and this migration
deletes nothing, so the downgrade stops while such a report exists and says
how many there are; whoever runs it decides what becomes of them.

Revision ID: 0094
Revises: 0093
Create Date: 2026-12-12 13:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0094"
down_revision: str | None = "0093"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("ALTER TYPE report_format ADD VALUE IF NOT EXISTS 'html'")


def downgrade() -> None:
    held = op.get_bind().scalar(sa.text("SELECT count(*) FROM reports WHERE format::text = 'html'"))
    if held:
        raise RuntimeError(
            f"{held} report(s) are stored as HTML, which the version before this one cannot "
            "read. Nothing was changed. Remove those reports, or keep this version."
        )
