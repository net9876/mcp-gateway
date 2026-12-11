"""Upstream credential reference and static headers (M3: IDN-003).

Revision ID: 0004
Revises: 0003
"""

import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("server") as t:
        t.add_column(sa.Column("credential", sa.JSON(), nullable=True))
        t.add_column(sa.Column("upstream_headers", sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("server") as t:
        t.drop_column("upstream_headers")
        t.drop_column("credential")
