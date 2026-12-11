"""Tool pins and probe results on server (M2c: LIFE-002, REG-009).

Revision ID: 0002
Revises: 0001
"""

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("server") as t:
        t.add_column(sa.Column("pinned_tools", sa.JSON(), nullable=True))
        t.add_column(sa.Column("probe_at", sa.DateTime(timezone=True), nullable=True))
        t.add_column(sa.Column("probe_protocol_version", sa.String(20), nullable=True))
        t.add_column(sa.Column("probe_server_info", sa.JSON(), nullable=True))
        t.add_column(sa.Column("probe_latency_ms", sa.Float(), nullable=True))
        t.add_column(sa.Column("probe_error", sa.String(255), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("server") as t:
        for col in (
            "probe_error",
            "probe_latency_ms",
            "probe_server_info",
            "probe_protocol_version",
            "probe_at",
            "pinned_tools",
        ):
            t.drop_column(col)
