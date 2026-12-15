"""Users and agents acting for users (R2: IDN-005, IDN-007, AUZ-005; ADR 0016).

Revision ID: 0010
Revises: 0009
"""

import sqlalchemy as sa
from alembic import op

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("server") as t:
        t.add_column(sa.Column("user_roles", sa.JSON(), nullable=True))
    with op.batch_alter_table("agent") as t:
        t.add_column(
            sa.Column("on_behalf_of", sa.Boolean(), nullable=False, server_default=sa.false())
        )


def downgrade() -> None:
    with op.batch_alter_table("agent") as t:
        t.drop_column("on_behalf_of")
    with op.batch_alter_table("server") as t:
        t.drop_column("user_roles")
