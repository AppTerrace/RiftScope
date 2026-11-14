"""what a finding was seen as, and how far a false-positive rule reaches

``findings.engine_severity``: the severity the engine gave the finding the last
time it reported it. A person can confirm another one (``severity``); a scan's
severity floor is applied to the engine's, so "would this scan have reported
it?" has to be asked of the engine's as well. Filled in here for every finding
whose severity nobody confirmed (it still is the engine's), null for the rest
until a scan sees them again.

``findings.seen_authenticated``: whether only scans that carried a session have
reported the finding. A scan without one cannot say such a finding is gone.
Null until a scan sees the finding again.

``suppression_rules.scope`` with ``project_id``, ``target_id`` and
``endpoint_prefix``: a false-positive rule applies to one target, one project
or the whole organization, optionally only under a path. The rules that exist
keep the reach they had: the organization.

Revision ID: 0039
Revises: 0038
Create Date: 2026-11-13 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0039"
down_revision: str | None = "0038"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    severity = postgresql.ENUM(name="finding_severity", create_type=False)
    op.add_column("findings", sa.Column("engine_severity", severity, nullable=True))
    op.add_column("findings", sa.Column("seen_authenticated", sa.Boolean(), nullable=True))
    op.execute(
        "UPDATE findings SET engine_severity = severity "
        "WHERE NOT severity_confirmed AND NOT is_manual"
    )

    op.add_column(
        "suppression_rules",
        sa.Column("scope", sa.String(length=16), nullable=False, server_default="organization"),
    )
    op.add_column("suppression_rules", sa.Column("project_id", sa.UUID(), nullable=True))
    op.add_column("suppression_rules", sa.Column("target_id", sa.UUID(), nullable=True))
    op.add_column(
        "suppression_rules",
        sa.Column("endpoint_prefix", sa.String(length=2048), nullable=False, server_default=""),
    )
    op.create_check_constraint(
        "ck_suppression_rule_scope",
        "suppression_rules",
        "scope IN ('target', 'project', 'organization')",
    )
    op.create_foreign_key(
        "fk_suppression_rules_project",
        "suppression_rules",
        "projects",
        ["project_id"],
        ["id"],
        ondelete="CASCADE",
    )
    op.create_foreign_key(
        "fk_suppression_rules_target",
        "suppression_rules",
        "targets",
        ["target_id"],
        ["id"],
        ondelete="CASCADE",
    )


def downgrade() -> None:
    op.drop_constraint("fk_suppression_rules_target", "suppression_rules", type_="foreignkey")
    op.drop_constraint("fk_suppression_rules_project", "suppression_rules", type_="foreignkey")
    op.drop_constraint("ck_suppression_rule_scope", "suppression_rules", type_="check")
    op.drop_column("suppression_rules", "endpoint_prefix")
    op.drop_column("suppression_rules", "target_id")
    op.drop_column("suppression_rules", "project_id")
    op.drop_column("suppression_rules", "scope")
    op.drop_column("findings", "seen_authenticated")
    op.drop_column("findings", "engine_severity")
