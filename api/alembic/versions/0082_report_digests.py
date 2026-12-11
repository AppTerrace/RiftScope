"""a stored report carries the digest of its file

Nothing recorded what bytes a report had when it was generated or released,
so a file handed over could not be shown to be the one that was released
(matrix row D5b; NIST SP 800-115 §7.4.2 lists the "Assessment results
report" among what is stored as an audit trail). Each report now has:

  - ``sha256``: of ``data``, the document as released;
  - ``draft_sha256``: of ``draft_data``, the rendition marked "Draft" that a
    download gets until release ("" where there is none: a data export, or
    a report already released, whose draft rendition is dropped);
  - ``digest_origin``: ``capture`` where they were taken as the report was
    generated, ``migration`` for a report that was here before — hashed as
    this migration found it.

Revision ID: 0082
Revises: 0081
Create Date: 2026-12-11 18:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0082"
down_revision: str | None = "0081"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("reports", sa.Column("sha256", sa.String(64), nullable=False, server_default=""))
    op.add_column(
        "reports", sa.Column("draft_sha256", sa.String(64), nullable=False, server_default="")
    )
    op.add_column(
        "reports", sa.Column("digest_origin", sa.String(12), nullable=False, server_default="")
    )
    op.get_bind().execute(
        sa.text(
            "UPDATE reports SET sha256 = encode(sha256(data), 'hex'), "
            "draft_sha256 = CASE WHEN draft_data IS NULL THEN '' "
            "ELSE encode(sha256(draft_data), 'hex') END, "
            "digest_origin = 'migration'"
        )
    )


def downgrade() -> None:
    op.drop_column("reports", "digest_origin")
    op.drop_column("reports", "draft_sha256")
    op.drop_column("reports", "sha256")
