"""which edition of the OWASP Top 10 a project's reports count findings by

A finding stores its category of the 2021 list; its category of the 2025
list is worked out from its weakness when it is shown (app/top10.py). A
report's table of findings by category is of one edition, and a project says
which: the projects there are keep 2021, which is what they had, and a new
one starts with 2025 (app/routers/projects.py).

Revision ID: 0074c
Revises: 0073
Create Date: 2026-11-28 00:00:01.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0074c"
down_revision: str | None = "0073"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "projects",
        sa.Column("owasp_top10", sa.String(4), nullable=False, server_default="2021"),
    )


def downgrade() -> None:
    op.drop_column("projects", "owasp_top10")
