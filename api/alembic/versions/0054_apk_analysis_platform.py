"""apk analyses: the platform an analysed app is built for

Adds ``apk_analyses.platform``: "android" for an APK, "ios" for an IPA
(app/ipa). Every analysis there is was of an APK, so the column takes
"android" for them and for anything stored without it.

Revision ID: 0054
Revises: 0053
Create Date: 2026-11-21 00:00:08.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0054"
down_revision: str | None = "0053"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "apk_analyses",
        sa.Column("platform", sa.String(length=8), nullable=False, server_default="android"),
    )


def downgrade() -> None:
    op.drop_column("apk_analyses", "platform")
