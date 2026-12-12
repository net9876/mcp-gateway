"""Shared admission counters (M6c: POL-005, POL-010, NFR-SCAL-001; ADR 0011).

Revision ID: 0006
Revises: 0005
"""

import sqlalchemy as sa
from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "admission_counter",
        sa.Column("key", sa.String(512), primary_key=True),
        sa.Column("a", sa.Float(), nullable=True),
        sa.Column("b", sa.Float(), nullable=False, server_default="0"),
    )


def downgrade() -> None:
    op.drop_table("admission_counter")
