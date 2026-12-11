"""Initial registry schema (M2).

Revision ID: 0001
Revises:
"""

import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def _ts(name: str, nullable: bool = False) -> sa.Column:  # type: ignore[type-arg]
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable)


def upgrade() -> None:
    op.create_table(
        "server",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("alias", sa.String(40), nullable=False, unique=True),
        sa.Column("name", sa.String(200), nullable=False, unique=True),
        sa.Column("lifecycle", sa.String(20), nullable=False),
        sa.Column("tier", sa.String(2), nullable=False),
        sa.Column("hosting", sa.String(30), nullable=False),
        sa.Column("private_network", sa.Boolean(), nullable=False),
        sa.Column("egress_hosts", sa.JSON(), nullable=False),
        sa.Column("destructive_tools", sa.JSON(), nullable=False),
        sa.Column("test_agents", sa.JSON(), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("version", sa.String(255), nullable=False),
        sa.Column("manifest", sa.JSON(), nullable=False),
        sa.Column("manifest_hash", sa.String(64), nullable=False),
        sa.Column("source", sa.String(255), nullable=False),
        _ts("created_at"),
        _ts("updated_at"),
    )
    op.create_table(
        "server_version",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "server_id",
            sa.Integer(),
            sa.ForeignKey("server.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("version", sa.String(255), nullable=False),
        sa.Column("manifest_hash", sa.String(64), nullable=False),
        sa.Column("manifest", sa.JSON(), nullable=False),
        _ts("created_at"),
        sa.UniqueConstraint("server_id", "manifest_hash"),
    )
    op.create_table(
        "endpoint",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "server_id",
            sa.Integer(),
            sa.ForeignKey("server.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("transport", sa.String(30), nullable=False),
        sa.Column("url", sa.String(2048), nullable=False),
        sa.UniqueConstraint("server_id", "url"),
    )
    op.create_table(
        "tool",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "server_id",
            sa.Integer(),
            sa.ForeignKey("server.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("definition", sa.JSON(), nullable=False),
        sa.Column("definition_hash", sa.String(64), nullable=False),
        sa.Column("pinned_hash", sa.String(64), nullable=True),
        sa.Column("status", sa.String(20), nullable=False),
        _ts("first_seen"),
        _ts("last_seen"),
        sa.UniqueConstraint("server_id", "name"),
    )
    op.create_table(
        "agent",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(64), nullable=False, unique=True),
        sa.Column("owner", sa.String(255), nullable=False),
        sa.Column("purpose", sa.Text(), nullable=False),
        sa.Column("client_id", sa.String(255), nullable=True),
        sa.Column("client_id_env", sa.String(255), nullable=True),
    )
    op.create_table(
        "role_grant",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "agent_id", sa.Integer(), sa.ForeignKey("agent.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("server_alias", sa.String(40), nullable=False),
        sa.Column("allow_destructive", sa.Boolean(), nullable=False),
        sa.UniqueConstraint("agent_id", "server_alias"),
    )
    op.create_table(
        "suspension",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("kind", sa.String(10), nullable=False),
        sa.Column("target", sa.String(300), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("actor", sa.String(255), nullable=False),
        _ts("created_at"),
        _ts("lifted_at", nullable=True),
        sa.Column("lifted_by", sa.String(255), nullable=True),
    )
    op.create_index("ix_suspension_active", "suspension", ["kind", "target", "lifted_at"])
    op.create_table(
        "admin_audit",
        sa.Column("id", sa.Integer(), primary_key=True),
        _ts("time"),
        sa.Column("actor", sa.String(255), nullable=False),
        sa.Column("action", sa.String(50), nullable=False),
        sa.Column("target", sa.String(300), nullable=False),
        sa.Column("before", sa.JSON(), nullable=True),
        sa.Column("after", sa.JSON(), nullable=True),
    )
    op.create_index("ix_admin_audit_time", "admin_audit", ["time"])
    op.create_table(
        "registry_state",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("generation", sa.Integer(), nullable=False),
        _ts("updated_at"),
    )


def downgrade() -> None:
    for table in (
        "registry_state",
        "admin_audit",
        "suspension",
        "role_grant",
        "agent",
        "tool",
        "endpoint",
        "server_version",
        "server",
    ):
        op.drop_table(table)
