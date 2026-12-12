"""Concurrency leases (M6d: POL-012; ADR 0011).

Revision ID: 0007
Revises: 0006
"""

import sqlalchemy as sa
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "admission_lease",
        sa.Column("counter_key", sa.String(512), primary_key=True),
        sa.Column("lease_id", sa.String(64), primary_key=True),
        sa.Column("expires_at", sa.Float(), nullable=False),
    )
    op.create_index("ix_admission_lease_lease_id", "admission_lease", ["lease_id"])


def downgrade() -> None:
    op.drop_index("ix_admission_lease_lease_id", table_name="admission_lease")
    op.drop_table("admission_lease")
