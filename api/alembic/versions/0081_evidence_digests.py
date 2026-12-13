"""evidence carries a digest and the time it was sent, and is kept per scan

Proof of a finding (``finding_exchanges``) and what the scan's browser
showed (``finding_screenshots``) had neither a digest nor the time the
request was sent, and a newer scan deleted what an earlier one kept (matrix
row A8; NIST SP 800-115 §7.4). Each row now has:

  - ``digest`` and ``digest_alg``: SHA-256 of the row's stored content in a
    canonical form (app/evidence_integrity.py), and the name of that form;
  - ``digest_origin``: ``capture`` where it was taken as the row was stored,
    ``migration`` for a row that was here before this migration — hashed as
    this migration found it, which shows nothing about the time before;
  - ``sent_at`` (exchanges): when the request was sent. Empty for older rows:
    their ``created_at`` is when the finding was stored, and says so;
  - ``superseded_at``: set, instead of the row being deleted, when a newer
    scan or retest stores proof of the same finding. A finding has one
    current screenshot; the uniqueness that said so is now of current rows.

Downgrade removes the columns, and with them the rows a newer scan
superseded: the older schema has room for one set of proof per finding.

Revision ID: 0081
Revises: 0080
Create Date: 2026-12-11 16:00:00.000000
"""

import hashlib
import json
from collections.abc import Sequence
from datetime import UTC

import sqlalchemy as sa

from alembic import op

revision: str = "0081"
down_revision: str | None = "0080"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# The canonical form "sha-256/v1", as app/evidence_integrity.py has it. Kept
# here by value: a migration says what it did, whatever the module becomes.
# (tests/test_evidence_integrity.py holds the two to each other.)
ALG = "sha-256/v1"
FIELDS = (
    "role",
    "who",
    "method",
    "url",
    "request_headers",
    "request_body",
    "request_body_bytes",
    "request_body_cut",
    "status",
    "response_headers",
    "response_body",
    "response_body_bytes",
    "response_body_cut",
    "elapsed_ms",
    "note",
    "position",
)
BATCH = 500


def exchange_digest(row: dict) -> str:
    content = {name: row[name] for name in FIELDS}
    content["finding_id"] = str(row["finding_id"])
    sent_at = row.get("sent_at")
    if sent_at is not None:
        if sent_at.tzinfo is None:
            sent_at = sent_at.replace(tzinfo=UTC)
        sent_at = sent_at.astimezone(UTC).isoformat(timespec="microseconds")
    content["sent_at"] = sent_at
    content["v"] = 1
    text = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _digest_columns() -> list[sa.Column]:
    return [
        sa.Column("digest", sa.String(64), nullable=False, server_default=""),
        sa.Column("digest_alg", sa.String(20), nullable=False, server_default=""),
        sa.Column("digest_origin", sa.String(12), nullable=False, server_default=""),
        sa.Column("superseded_at", sa.DateTime(timezone=True), nullable=True),
    ]


def upgrade() -> None:
    op.add_column(
        "finding_exchanges", sa.Column("sent_at", sa.DateTime(timezone=True), nullable=True)
    )
    for column in _digest_columns():
        op.add_column("finding_exchanges", column)
    for column in _digest_columns():
        op.add_column("finding_screenshots", column)
    op.drop_constraint("uq_finding_screenshot_finding", "finding_screenshots", type_="unique")
    op.create_index(
        "uq_finding_screenshot_current",
        "finding_screenshots",
        ["finding_id"],
        unique=True,
        postgresql_where=sa.text("superseded_at IS NULL"),
    )
    op.create_index(
        "ix_finding_exchanges_current",
        "finding_exchanges",
        ["finding_id"],
        postgresql_where=sa.text("superseded_at IS NULL"),
    )

    hash_existing(op.get_bind())


def hash_existing(bind: sa.Connection) -> None:
    """Give every row that has no digest one, taken now and marked so."""
    columns = ", ".join(("id", "finding_id", "sent_at", *FIELDS))
    last = "00000000-0000-0000-0000-000000000000"
    while True:
        rows = (
            bind.execute(
                sa.text(
                    f"SELECT {columns} FROM finding_exchanges "  # noqa: S608 (fixed names)
                    "WHERE id > :last AND digest = '' ORDER BY id LIMIT :n"
                ),
                {"last": last, "n": BATCH},
            )
            .mappings()
            .all()
        )
        if not rows:
            break
        bind.execute(
            sa.text(
                "UPDATE finding_exchanges SET digest = :digest, digest_alg = :alg, "
                "digest_origin = 'migration' WHERE id = :id"
            ),
            [{"id": r["id"], "digest": exchange_digest(dict(r)), "alg": ALG} for r in rows],
        )
        last = str(rows[-1]["id"])
    # A picture's digest is of its bytes: the database can take it itself.
    bind.execute(
        sa.text(
            "UPDATE finding_screenshots SET digest = encode(sha256(data), 'hex'), "
            "digest_alg = :alg, digest_origin = 'migration' WHERE digest = ''"
        ),
        {"alg": ALG},
    )


def downgrade() -> None:
    bind = op.get_bind()
    bind.execute(sa.text("DELETE FROM finding_exchanges WHERE superseded_at IS NOT NULL"))
    bind.execute(sa.text("DELETE FROM finding_screenshots WHERE superseded_at IS NOT NULL"))
    op.drop_index("ix_finding_exchanges_current", "finding_exchanges")
    op.drop_index("uq_finding_screenshot_current", "finding_screenshots")
    op.create_unique_constraint(
        "uq_finding_screenshot_finding", "finding_screenshots", ["finding_id"]
    )
    for table in ("finding_screenshots", "finding_exchanges"):
        for name in ("superseded_at", "digest_origin", "digest_alg", "digest"):
            op.drop_column(table, name)
    op.drop_column("finding_exchanges", "sent_at")
