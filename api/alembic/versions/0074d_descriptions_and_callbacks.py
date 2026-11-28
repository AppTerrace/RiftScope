"""more kinds of description, and callbacks that are matched after the run

Descriptions: three more kinds a target's description can be (a WSDL, a
GraphQL schema file, a gRPC ``.proto``); what reading one came to, kept with
it (how many functions it holds, how many were kept, the warnings); and on a
function how it is spoken to (``transport``), the security schemes its
description asks for, and what its request is made of beside its parameters
(an XML body's template, a SOAPAction).

Callbacks: how a callback came (a request, or a lookup of the token's name by
DNS), and ``oob_probes`` — what each token was for, kept as long as callbacks
are, so that one that arrives after its run has ended is filed with the place
it belongs to (app/oast/late.py).

Revision ID: 0074d
Revises: 0074b
Create Date: 2026-11-27 00:00:10.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0074d"
down_revision: str | None = "0074b"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    for value in ("wsdl", "graphql", "grpc"):
        op.execute(f"ALTER TYPE spec_format ADD VALUE IF NOT EXISTS '{value}'")
    op.add_column("spec_documents", sa.Column("ingest", postgresql.JSONB(), nullable=True))
    op.add_column(
        "catalog_functions",
        sa.Column("transport", sa.String(16), nullable=False, server_default="http"),
    )
    op.add_column(
        "catalog_functions",
        sa.Column("security", postgresql.JSONB(), nullable=False, server_default="[]"),
    )
    op.add_column(
        "catalog_functions",
        sa.Column("request", postgresql.JSONB(), nullable=False, server_default="{}"),
    )
    # A function the engine does not send is never approved, whoever asks.
    op.create_check_constraint(
        "ck_catalog_fn_approved_is_http",
        "catalog_functions",
        "status <> 'approved' OR transport = 'http'",
    )

    op.add_column(
        "oob_hits", sa.Column("kind", sa.String(8), nullable=False, server_default="http")
    )
    # What was heard before this revision belongs to runs that have ended and
    # to no token on record: it is not looked at again.
    op.add_column(
        "oob_hits", sa.Column("checked", sa.Boolean(), nullable=False, server_default="true")
    )
    op.alter_column("oob_hits", "checked", server_default="false")
    op.create_index("ix_oob_hits_checked", "oob_hits", ["checked"])
    op.add_column(
        "oob_listener", sa.Column("dns_port", sa.Integer(), nullable=False, server_default="0")
    )
    op.create_table(
        "oob_probes",
        sa.Column("token", sa.String(64), primary_key=True),
        sa.Column(
            "target_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("targets.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "scan_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("scans.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("owner", sa.String(40), nullable=False, server_default=""),
        sa.Column("endpoint", sa.String(2048), nullable=False, server_default=""),
        sa.Column("param", sa.String(200), nullable=False, server_default=""),
        sa.Column("sent", sa.Text(), nullable=False, server_default=""),
        sa.Column(
            "sent_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column("target_ips", postgresql.JSONB(), nullable=False, server_default="[]"),
        sa.Column("filed", sa.String(8), nullable=False, server_default=""),
    )
    op.create_index("ix_oob_probes_target_id", "oob_probes", ["target_id"])
    op.create_index("ix_oob_probes_scan_id", "oob_probes", ["scan_id"])


def downgrade() -> None:
    op.drop_index("ix_oob_probes_scan_id", table_name="oob_probes")
    op.drop_index("ix_oob_probes_target_id", table_name="oob_probes")
    op.drop_table("oob_probes")
    op.drop_column("oob_listener", "dns_port")
    op.drop_index("ix_oob_hits_checked", table_name="oob_hits")
    op.drop_column("oob_hits", "checked")
    op.drop_column("oob_hits", "kind")
    op.drop_constraint("ck_catalog_fn_approved_is_http", "catalog_functions", type_="check")
    op.drop_column("catalog_functions", "request")
    op.drop_column("catalog_functions", "security")
    op.drop_column("catalog_functions", "transport")
    op.drop_column("spec_documents", "ingest")
    # The three spec_format values stay: PostgreSQL cannot drop a value of a type.
