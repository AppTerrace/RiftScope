"""input tests

The AI input-test designer: the agent that proposes, for the inputs a scan's
crawl found (``coverage["crawl"]["inputs"]``, app/scanning/inputs.py), what
each holds and which validation tests of the catalog to send it
(app/scanning/input_tests.py). An approved proposal makes a scan plan with
the ``input_validation`` check, which is stored as text like every other
check: no column changes.

Adds the value 'input_tests' to the ai_agent_kind enum.

Revision ID: 0044
Revises: 0043
Create Date: 2026-11-20 00:00:00.000000
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0044"
down_revision: str | None = "0043"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("ALTER TYPE ai_agent_kind ADD VALUE IF NOT EXISTS 'input_tests'")


def downgrade() -> None:
    # PostgreSQL cannot drop a value from an enum; 'input_tests' stays, unused.
    pass
