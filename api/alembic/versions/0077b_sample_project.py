"""the sample project: a practice target that comes with the install

A new install shows nothing until a project has a signed RoE and a verified
target. The sample project is a way to see a scan and its findings before
that paperwork: one project, made by the system, around the practice target
the install is configured with (RS_PRACTICE_TARGET_URL), and nothing else.

- ``projects.is_sample`` and ``organizations.is_sample`` mark it and the
  organization it sits in. At most one project is the sample.
- An active project must have a signed RoE on file; the sample project is the
  one exception, and the gate holds it to the practice target's address.
- ``verification_method`` gains ``practice``: how the practice target is
  verified, which opens the gate nowhere but in the sample project.

Revision ID: 0077b
Revises: 0077a
Create Date: 2026-12-10 18:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0077b"
down_revision: str | None = "0077a"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("ALTER TYPE verification_method ADD VALUE IF NOT EXISTS 'practice'")
    for table in ("projects", "organizations"):
        op.add_column(
            table,
            sa.Column("is_sample", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        )
    op.drop_constraint("ck_project_active_has_roe", "projects", type_="check")
    op.create_check_constraint(
        "ck_project_active_has_roe",
        "projects",
        "status <> 'active' OR roe_document_id IS NOT NULL OR is_sample",
    )
    op.create_index(
        "uq_project_one_sample",
        "projects",
        ["is_sample"],
        unique=True,
        postgresql_where=sa.text("is_sample"),
    )


def downgrade() -> None:
    # The sample project cannot exist under the older rule: it goes, with what
    # was recorded under it, as deleting it would take it.
    op.execute(
        "DELETE FROM verification_attempts WHERE target_id IN (SELECT t.id FROM targets t "
        "JOIN projects p ON p.id = t.project_id WHERE p.is_sample)"
    )
    for table in ("findings", "scans", "targets"):
        op.execute(
            f"DELETE FROM {table} WHERE project_id IN "  # noqa: S608  (fixed names)
            "(SELECT id FROM projects WHERE is_sample)"
        )
    op.execute("DELETE FROM projects WHERE is_sample")
    op.execute("DELETE FROM organizations WHERE is_sample")
    op.drop_index("uq_project_one_sample", table_name="projects")
    op.drop_constraint("ck_project_active_has_roe", "projects", type_="check")
    op.create_check_constraint(
        "ck_project_active_has_roe",
        "projects",
        "status <> 'active' OR roe_document_id IS NOT NULL",
    )
    for table in ("projects", "organizations"):
        op.drop_column(table, "is_sample")
    # The enum value 'practice' stays: PostgreSQL cannot drop one, and nothing uses it now.
