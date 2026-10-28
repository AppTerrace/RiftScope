"""finding CVE ids

Adds findings.cve: the CVE ids a finding maps to, from Nuclei template
classification or the version-banner check (built-in list / imported NVD feed).
Backfills banner findings, which already carried their CVE id in ``param``.

Revision ID: 0015
Revises: 0014
Create Date: 2026-10-28 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0015"
down_revision: str | None = "0014"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "findings", sa.Column("cve", sa.String(length=200), nullable=False, server_default="")
    )
    op.execute(
        "UPDATE findings SET cve = upper(param) "
        "WHERE NOT is_manual AND param ~* '^CVE-[0-9]{4}-[0-9]{4,}$'"
    )


def downgrade() -> None:
    op.drop_column("findings", "cve")
