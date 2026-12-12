"""an attached file says what it is: evidence of the finding, or a signed acceptance

Matrix row D9: a client's signed risk-acceptance document could only be put
on file as an attachment of the finding, and every attachment counted as
evidence of the finding (app/signoff.py). A finding with nothing behind it
but the client's letter was then "recorded".

  - ``finding_attachments.kind``: ``evidence`` (what every row was, and what
    a file is unless it says otherwise) or ``acceptance`` (a document in
    which the client accepts the finding's risk). A check constraint holds
    the column to the two.

The column is added with a constant default, which rewrites no row: every
file attached before this is evidence, as it was. Nothing else is backfilled.

The downgrade drops the column. A file put on file as an acceptance is then
an attachment like any other again, and counts as evidence as before this
migration; no file is deleted.

Revision ID: 0093
Revises: 0091
Create Date: 2026-12-12 11:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0093"
down_revision: str | None = "0091"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "finding_attachments",
        sa.Column("kind", sa.String(20), nullable=False, server_default="evidence"),
    )
    op.create_check_constraint(
        "ck_finding_attachment_kind",
        "finding_attachments",
        "kind IN ('evidence', 'acceptance')",
    )


def downgrade() -> None:
    op.drop_constraint("ck_finding_attachment_kind", "finding_attachments", type_="check")
    op.drop_column("finding_attachments", "kind")
    # A file that was an acceptance now counts as evidence again.
    op.execute(
        """
        UPDATE findings f SET evidence_state = 'recorded'
        WHERE f.evidence_state <> 'recorded'
          AND EXISTS (SELECT 1 FROM finding_attachments a
                      WHERE a.finding_id = f.id AND a.retest_id IS NULL)
        """
    )
