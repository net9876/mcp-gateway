"""Release of the registry last applied at start-up (REG-010, ADR 0017).

Revision ID: 0012
Revises: 0011
"""

import sqlalchemy as sa
from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("registry_state") as t:
        t.add_column(sa.Column("release", sa.BigInteger(), nullable=False, server_default="0"))


def downgrade() -> None:
    with op.batch_alter_table("registry_state") as t:
        t.drop_column("release")
