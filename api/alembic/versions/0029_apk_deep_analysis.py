"""apk deep analysis

An APK analysis no longer ends with the built-in checks. After them, a
background job runs the stages that take minutes — MobSF, decompiling with
jadx/apktool, and an AI code review — and adds what they find.

Adds to ``apk_analyses``:
  - ``job_status`` / ``job_owner`` / ``job_attempts``: the job's place in the
    queue, and which executor claimed it;
  - ``stages``: per stage, where it is and what came of it;
  - ``endpoints``: the URLs and API paths the app names, by host;
  - ``code_excerpts``: the decompiled code chosen for review (bounded, with
    secrets masked) — what the AI layer is given.

Adds the value 'apk_review' to the ai_agent_kind enum.

Revision ID: 0029
Revises: 0028
Create Date: 2026-11-11 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0029"
down_revision: str | None = "0028"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _jsonb(name: str, default: str) -> sa.Column:
    return sa.Column(
        name, postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=default
    )


def upgrade() -> None:
    op.execute("ALTER TYPE ai_agent_kind ADD VALUE IF NOT EXISTS 'apk_review'")
    # An analysis made before this has no job: nothing is waiting to run.
    op.add_column(
        "apk_analyses",
        sa.Column("job_status", sa.String(length=16), nullable=False, server_default="none"),
    )
    op.add_column(
        "apk_analyses",
        sa.Column("job_owner", sa.String(length=64), nullable=False, server_default=""),
    )
    op.add_column(
        "apk_analyses",
        sa.Column("job_attempts", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column("apk_analyses", _jsonb("stages", "{}"))
    op.add_column("apk_analyses", _jsonb("endpoints", "{}"))
    op.add_column("apk_analyses", _jsonb("code_excerpts", "[]"))
    op.create_index("ix_apk_analyses_job_status", "apk_analyses", ["job_status"])


def downgrade() -> None:
    op.drop_index("ix_apk_analyses_job_status", table_name="apk_analyses")
    for column in (
        "code_excerpts",
        "endpoints",
        "stages",
        "job_attempts",
        "job_owner",
        "job_status",
    ):
        op.drop_column("apk_analyses", column)
    # PostgreSQL cannot drop a value from an enum; 'apk_review' stays, unused.
