"""the mappings a finding was issued under, and a report's standards manifest

A finding stored its CWE and a category of the Top 10 of 2021. Its category
of 2025, of the API Security Top 10, and the version of each framework its
controls belong to were worked out when it was shown, from the tables of the
release that showed it: a changed table refiled every old finding without a
trace, and a stored report did not say which version of a standard it was
issued under (matrix rows TR1 and F1c).

  - ``finding_mappings``: one row for each mapping a finding was issued
    under: the standard, its version, the item, and where it came from (how
    it was arrived at, and from what), with when it was issued
    (app/mappings.py).
  - ``reports.standards``: the manifest of every standard and version a
    stored report used. Null on a report generated before this: what it was
    issued under was not recorded, and is not made up here.

What this migration fills in, for the findings already here: the mappings
each has under the tables of the release that runs it, with the origin
``migration``, and the controls a person approved for it, with the version
each framework has in that release. This is the one migration that reads the
application's tables (app/top10.py, app/compliance.py) while it runs: they
are data of the release, and a copy frozen here would file old findings under
tables no release ships. The basis of each mapping (the weakness, or the 2021
category it was carried on from) is stored as for a new one.

The downgrade drops the table and the column.

Revision ID: 0085
Revises: 0084
Create Date: 2026-12-11 23:30:00.000000
"""

import uuid
from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0085"
down_revision: str | None = "0084"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_LISTS = {
    "2021": ("owasp_top10", "2021"),
    "2025": ("owasp_top10", "2025"),
    "api_2023": ("owasp_api_top10", "2023"),
}
_BATCH = 2000


def fill_in(bind: sa.engine.Connection) -> int:
    """File every finding under today's tables, marked as derived here.
    Returns how many mappings were written."""
    from app import compliance, top10

    table = sa.table(
        "finding_mappings",
        sa.column("id", postgresql.UUID(as_uuid=True)),
        sa.column("finding_id", postgresql.UUID(as_uuid=True)),
        sa.column("standard", sa.String),
        sa.column("version", sa.String),
        sa.column("item", sa.String),
        sa.column("origin", sa.String),
        sa.column("basis", sa.String),
    )
    found = bind.execute(
        sa.text(
            "SELECT f.id, f.cwe, f.owasp_category, f.compliance, t.type::text = 'api' "
            "FROM findings f JOIN targets t ON t.id = f.target_id "
            "WHERE NOT EXISTS (SELECT 1 FROM finding_mappings m WHERE m.finding_id = f.id) "
            "ORDER BY f.created_at, f.id"
        )
    )
    written = 0
    rows: list[dict] = []

    def flush() -> None:
        nonlocal written
        if rows:
            bind.execute(sa.insert(table), rows)
            written += len(rows)
            rows.clear()

    for finding_id, cwe, category, controls, api in found:
        seen: set[tuple[str, str, str]] = set()
        derived = top10.derived(cwe or "", category or "", api=bool(api))
        for key, (item, _how, basis) in derived.items():
            standard, version = _LISTS[key]
            seen.add((standard, version, item))
            rows.append(
                {
                    "id": uuid.uuid4(),
                    "finding_id": finding_id,
                    "standard": standard,
                    "version": version,
                    "item": item,
                    "origin": "migration",
                    "basis": basis,
                }
            )
        for ref in controls if isinstance(controls, list) else []:
            if not isinstance(ref, dict) or not ref.get("framework") or not ref.get("control"):
                continue
            framework, control = str(ref["framework"])[:32], str(ref["control"])[:64]
            fw = compliance.FRAMEWORKS.get(framework)
            named = (framework, fw.version if fw else "", control)
            if named in seen:
                continue
            seen.add(named)
            rows.append(
                {
                    "id": uuid.uuid4(),
                    "finding_id": finding_id,
                    "standard": named[0],
                    "version": named[1],
                    "item": named[2],
                    "origin": "migration",
                    "basis": "",
                }
            )
        if len(rows) >= _BATCH:
            flush()
    flush()
    return written


def upgrade() -> None:
    op.create_table(
        "finding_mappings",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "finding_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("findings.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("standard", sa.String(32), nullable=False),
        sa.Column("version", sa.String(120), nullable=False),
        sa.Column("item", sa.String(64), nullable=False),
        sa.Column("origin", sa.String(16), nullable=False),
        sa.Column("basis", sa.String(64), nullable=False, server_default=""),
        sa.Column(
            "issued_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.UniqueConstraint("finding_id", "standard", "version", "item", name="uq_finding_mapping"),
    )
    op.create_index("ix_finding_mappings_finding_id", "finding_mappings", ["finding_id"])
    op.add_column("reports", sa.Column("standards", postgresql.JSONB(), nullable=True))
    fill_in(op.get_bind())


def downgrade() -> None:
    op.drop_column("reports", "standards")
    op.drop_index("ix_finding_mappings_finding_id", table_name="finding_mappings")
    op.drop_table("finding_mappings")
