"""Client sessions for 2025-era clients across replicas (M5: PROTO-003).

Revision ID: 0005
Revises: 0004
"""

import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "client_session",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("owner", sa.String(255), nullable=False),
        sa.Column("endpoint", sa.String(40), nullable=False),
        sa.Column("protocol_version", sa.String(20), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_client_session_last_seen", "client_session", ["last_seen"])


def downgrade() -> None:
    op.drop_index("ix_client_session_last_seen", "client_session")
    op.drop_table("client_session")
