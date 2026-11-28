"""catalog functions: a person's word that a function takes a prompt

Which function of a target hands what it is sent to a language model — a
chat, a "summarize this", an assistant — cannot be read off its address.
``catalog_functions.takes_prompt`` is a person's word, given one function at
a time in the Function Catalog, that a function does. A scan that carries
both keys then sends that function three fixed instructions that ask for a
made-up word and nothing else (app/scanning/prompt_canary.py).

False for every function there is: nothing is sent an instruction until
somebody says so.

Revision ID: 0074h
Revises: 0075f
Create Date: 2026-11-28 00:00:08.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0074h"
down_revision: str | None = "0075f"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "catalog_functions",
        sa.Column("takes_prompt", sa.Boolean(), nullable=False, server_default="false"),
    )
    op.add_column(
        "catalog_functions",
        sa.Column("takes_prompt_by", sa.Uuid(), sa.ForeignKey("users.id"), nullable=True),
    )
    op.add_column(
        "catalog_functions",
        sa.Column("takes_prompt_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("catalog_functions", "takes_prompt_at")
    op.drop_column("catalog_functions", "takes_prompt_by")
    op.drop_column("catalog_functions", "takes_prompt")
