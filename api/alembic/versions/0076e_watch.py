"""watching a target: the schedules Watch made, findings from the feed, channel formats

Three things the Watch part of the plan of 10 December 2026 keeps:

- ``scan_schedules.watch``: the recipe that made a schedule, so that
  switching Watch off removes those and leaves a person's own alone
  (app/scanning/watch.py);
- ``findings.feed_matched_at`` and ``cve_feed_rematches``: a finding a newer
  CVE feed gave for a version already on record, with no request to the
  target, and which feeds were passed over what is on record
  (app/scanning/rematch.py);
- ``notification_channels.format``: how a webhook's body is laid out (plain,
  as before and for every channel there is; Slack; Microsoft Teams).

Revision ID: 0076e
Revises: 0075e
Create Date: 2026-12-10 09:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0076e"
down_revision: str | None = "0075e"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("scan_schedules", sa.Column("watch", sa.String(40), nullable=True))
    op.add_column(
        "findings", sa.Column("feed_matched_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column(
        "notification_channels",
        sa.Column("format", sa.String(16), nullable=False, server_default="plain"),
    )
    op.create_table(
        "cve_feed_rematches",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("feed_key", sa.String(120), nullable=False, unique=True),
        sa.Column("feed_label", sa.String(200), nullable=False, server_default=""),
        sa.Column(
            "started_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("counts", postgresql.JSONB(), nullable=False, server_default="{}"),
    )


def downgrade() -> None:
    op.drop_table("cve_feed_rematches")
    op.drop_column("notification_channels", "format")
    op.drop_column("findings", "feed_matched_at")
    op.drop_column("scan_schedules", "watch")
