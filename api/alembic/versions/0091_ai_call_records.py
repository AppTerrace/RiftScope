"""a model call's record says which prompt version asked and on whose account

Matrix row C6: a director's decision and a composer's step held the prompt,
its hash, the answer and the model, and said nothing of which version of the
prompt asked or whose scan it was; a proposal held neither what the model
was shown nor what it answered. Roadmap package P1-9, migration M11.

  - ``ai_decisions.prompt_version``, ``ai_steps.prompt_version``,
    ``ai_proposals.prompt_version``: the version of the role's prompt in
    force when the model was asked (app/ai/prompt_versions.yaml), with the
    first characters of its digest. Empty on what was stored before.
  - ``ai_decisions.triggered_by``, ``ai_steps.triggered_by``: the account
    that asked for the scan the call was made in.
  - ``ai_proposals.prompt``, ``ai_proposals.answer``,
    ``ai_proposals.prompt_sha256``: what the model was sent, after the step
    that masks secrets and personal data, what it answered, and the digest
    of the whole prompt. Empty where the built-in form answered.

Every column is added with a constant default or as NULL, which rewrites no
row, and nothing is backfilled: what was not recorded then cannot be said
now. The downgrade drops the columns, and with them the texts.

Revision ID: 0091
Revises: 0090
Create Date: 2026-12-12 09:30:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0091"
down_revision: str | None = "0090"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

RUN_TABLES = ("ai_decisions", "ai_steps")


def upgrade() -> None:
    for table in (*RUN_TABLES, "ai_proposals"):
        op.add_column(
            table,
            sa.Column("prompt_version", sa.String(40), nullable=False, server_default=""),
        )
    for table in RUN_TABLES:
        op.add_column(
            table,
            sa.Column(
                "triggered_by",
                postgresql.UUID(as_uuid=True),
                sa.ForeignKey("users.id", name=f"fk_{table}_triggered_by_users"),
                nullable=True,
            ),
        )
    for name in ("prompt", "answer"):
        op.add_column("ai_proposals", sa.Column(name, sa.Text(), nullable=False, server_default=""))
    op.add_column(
        "ai_proposals",
        sa.Column("prompt_sha256", sa.String(64), nullable=False, server_default=""),
    )


def downgrade() -> None:
    for name in ("prompt_sha256", "answer", "prompt"):
        op.drop_column("ai_proposals", name)
    for table in RUN_TABLES:
        op.drop_constraint(f"fk_{table}_triggered_by_users", table, type_="foreignkey")
        op.drop_column(table, "triggered_by")
    for table in ("ai_proposals", *RUN_TABLES):
        op.drop_column(table, "prompt_version")
