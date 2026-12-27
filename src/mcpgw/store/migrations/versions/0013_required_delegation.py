"""Agents that must present signed delegation limits (ADR 0018).

``agent.requires_delegation``: the agent works only for a signed-in user and only with a
valid delegation assertion from the A2A gateway. Existing agents keep working (false).
The ``obo`` credential mode needs no column: ``server.credential`` is a JSON document.
"""

import sqlalchemy as sa
from alembic import op

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("agent") as t:
        t.add_column(
            sa.Column(
                "requires_delegation", sa.Boolean(), nullable=False, server_default=sa.false()
            )
        )


def downgrade() -> None:
    with op.batch_alter_table("agent") as t:
        t.drop_column("requires_delegation")
