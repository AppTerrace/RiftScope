"""a project's time zone: the zone its window is entered and shown in

The authorization window is two instants, and stays two instants: the gate
compares them with the clock. ``projects.timezone`` is the zone they were
agreed in ("Asia/Jakarta"), so that the window is typed and read on that
clock and not on whichever clock a reader's browser has. A project that was
there before has UTC, which is how its window was stored and is what the
server compares against.

Revision ID: 0077a
Revises: 0076c
Create Date: 2026-12-10 16:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0077a"
down_revision: str | None = "0076c"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "projects",
        sa.Column("timezone", sa.String(length=64), nullable=False, server_default="UTC"),
    )


def downgrade() -> None:
    op.drop_column("projects", "timezone")
