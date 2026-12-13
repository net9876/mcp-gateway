"""Per-server DLP actions (M6f: SEC-010; ADR 0014).

Revision ID: 0009
Revises: 0008
"""

import sqlalchemy as sa
from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("server") as t:
        t.add_column(sa.Column("dlp", sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("server") as t:
        t.drop_column("dlp")
