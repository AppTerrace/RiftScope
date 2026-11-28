"""the report is the testing firm's: identity, a person's texts, testers, release

Whose report it is (the firm's name, logo, contact line, confidentiality
marking, signatories, cover text) is one row an administrator sets. What a
person writes for a project's reports (executive summary, conclusion,
limitations) and who tested in it are kept with the project. A report is a
draft until a person releases it, has a version, and names the version it
replaces. A risk acceptance may name the client's person it was accepted on
behalf of. And a report may be exported for SysReptor.

Reports that exist when this runs were handed out before there were drafts:
they are marked released at the time they were made, with no releaser named,
so nobody loses a report they could read. Their versions are counted from the
order they were generated in.

Revision ID: 0074b
Revises: 0074a
Create Date: 2026-11-27 00:00:07.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0074b"
down_revision: str | None = "0074a"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _stamps() -> list[sa.Column]:
    return [
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    ]


def _number_existing_reports() -> None:
    """Give each report that exists its version and the one it replaces: the
    same kind, format, language and targets of a project, oldest first."""
    bind = op.get_bind()
    rows = bind.execute(
        sa.text(
            "SELECT id, project_id, kind::text, format::text, lang::text, scope_targets "
            "FROM reports ORDER BY created_at, id"
        )
    ).all()
    last: dict[tuple, tuple] = {}
    for report_id, project_id, kind, fmt, lang, scope in rows:
        targets = ",".join(sorted(str(t.get("id")) for t in scope or []))
        key = (project_id, kind, fmt, lang, targets)
        version, previous = last.get(key, (0, None))
        bind.execute(
            sa.text("UPDATE reports SET version = :v, replaces_report_id = :p WHERE id = :id"),
            {"v": version + 1, "p": previous, "id": report_id},
        )
        last[key] = (version + 1, report_id)


def upgrade() -> None:
    op.execute("ALTER TYPE report_format ADD VALUE IF NOT EXISTS 'sysreptor'")

    op.create_table(
        "report_settings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("firm_name", sa.String(200), nullable=False, server_default=""),
        sa.Column("contact_line", sa.String(400), nullable=False, server_default=""),
        sa.Column("confidentiality", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("cover_text", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("signatories", postgresql.JSONB(), nullable=False, server_default="[]"),
        sa.Column("logo", sa.LargeBinary(), nullable=True),
        sa.Column("logo_content_type", sa.String(20), nullable=False, server_default=""),
        sa.Column(
            "require_separate_releaser", sa.Boolean(), nullable=False, server_default=sa.false()
        ),
        sa.Column("updated_by", sa.Uuid(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )

    op.create_table(
        "project_report_texts",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "project_id",
            sa.Uuid(),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("section", sa.String(32), nullable=False),
        sa.Column("lang", sa.String(8), nullable=False),
        sa.Column("text", sa.Text(), nullable=False, server_default=""),
        sa.Column("written_by", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column(
            "from_proposal_id",
            sa.Uuid(),
            sa.ForeignKey("ai_proposals.id", ondelete="SET NULL"),
            nullable=True,
        ),
        *_stamps(),
        sa.UniqueConstraint("project_id", "section", "lang", name="uq_project_report_text"),
    )
    op.create_index("ix_project_report_texts_project_id", "project_report_texts", ["project_id"])

    op.create_table(
        "project_testers",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "project_id",
            sa.Uuid(),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("role_in_test", sa.String(120), nullable=False, server_default=""),
        sa.Column("qualifications", sa.Text(), nullable=False, server_default=""),
        sa.Column("added_by", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        *_stamps(),
        sa.UniqueConstraint("project_id", "user_id", name="uq_project_tester"),
    )
    op.create_index("ix_project_testers_project_id", "project_testers", ["project_id"])

    op.add_column("reports", sa.Column("version", sa.Integer(), nullable=False, server_default="1"))
    op.add_column(
        "reports",
        sa.Column(
            "replaces_report_id",
            sa.Uuid(),
            sa.ForeignKey("reports.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.add_column("reports", sa.Column("released_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "reports", sa.Column("released_by", sa.Uuid(), sa.ForeignKey("users.id"), nullable=True)
    )
    op.add_column("reports", sa.Column("draft_data", sa.LargeBinary(), nullable=True))
    op.execute("UPDATE reports SET released_at = created_at")
    _number_existing_reports()

    op.add_column(
        "findings",
        sa.Column("risk_accepted_on_behalf_of", sa.String(200), nullable=False, server_default=""),
    )


def downgrade() -> None:
    op.drop_column("findings", "risk_accepted_on_behalf_of")
    for column in ("draft_data", "released_by", "released_at", "replaces_report_id", "version"):
        op.drop_column("reports", column)
    op.drop_index("ix_project_testers_project_id", table_name="project_testers")
    op.drop_table("project_testers")
    op.drop_index("ix_project_report_texts_project_id", table_name="project_report_texts")
    op.drop_table("project_report_texts")
    op.drop_table("report_settings")
    # The 'sysreptor' value of report_format stays: PostgreSQL has no way to
    # drop one, and no row of an older version uses it.
