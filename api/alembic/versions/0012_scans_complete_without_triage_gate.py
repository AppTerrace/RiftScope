"""retire the scan-level triage gate

Scans now finish as completed and findings are reviewed one by one through
their own status, so release any run still parked in awaiting_triage. The enum
value stays (Postgres can't drop it cleanly); nothing enters it any more.

Revision ID: 0012
Revises: 0011
Create Date: 2026-10-28 00:00:00.000000
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0012"
down_revision: str | None = "0011"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Compare as text: on a fresh database 0004 added 'awaiting_triage' in this same
    # transaction, and Postgres refuses to use a just-added enum label.
    op.execute("UPDATE scans SET status = 'completed' WHERE status::text = 'awaiting_triage'")


def downgrade() -> None:
    # Which runs were released isn't recorded; they stay completed.
    pass
