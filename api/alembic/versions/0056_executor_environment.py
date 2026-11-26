"""scan_executors: what an executor found of the host it runs on

Adds ``scan_executors.environment``: whether the scan's browser starts where
this executor runs, and with its sandbox, and which engines its image has
(app/system_check.py). An executor writes it once after it starts; the system
check reads it, so that it speaks of the process that runs the scans and not
only of the API that is asked. NULL until an executor of this version reports.

Revision ID: 0056
Revises: 0055
Create Date: 2026-11-26 00:00:01.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0056"
down_revision: str | None = "0055"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("scan_executors", sa.Column("environment", postgresql.JSONB(), nullable=True))


def downgrade() -> None:
    op.drop_column("scan_executors", "environment")
