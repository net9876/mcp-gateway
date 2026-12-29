"""Agents that work only on an authorized task (ADR 0019).

``agent.requires_grant``: a delegation assertion is not enough, it must carry a task grant.
Existing agents keep working (false).
"""

import sqlalchemy as sa
from alembic import op

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("agent") as t:
        t.add_column(
            sa.Column("requires_grant", sa.Boolean(), nullable=False, server_default=sa.false())
        )


def downgrade() -> None:
    with op.batch_alter_table("agent") as t:
        t.drop_column("requires_grant")
