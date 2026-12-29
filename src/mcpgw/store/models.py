"""Registry database schema (SQLAlchemy 2). PostgreSQL in deployments, SQLite in tests.

The database is a cache of the Git manifests plus runtime state (DEC-08): everything
except tool inventory, suspensions, the admin audit and the audit chain can be rebuilt with
``mcpgw manifest apply --all``.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, ClassVar

from sqlalchemy import (
    JSON,
    BigInteger,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    type_annotation_map: ClassVar[dict[Any, Any]] = {
        dict[str, Any]: JSON,
        list[str]: JSON,
        datetime: DateTime(timezone=True),
    }


class Server(Base):
    __tablename__ = "server"

    id: Mapped[int] = mapped_column(primary_key=True)
    alias: Mapped[str] = mapped_column(String(40), unique=True)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    lifecycle: Mapped[str] = mapped_column(String(20))
    tier: Mapped[str] = mapped_column(String(2))
    hosting: Mapped[str] = mapped_column(String(30))
    private_network: Mapped[bool] = mapped_column(default=False)
    egress_hosts: Mapped[list[str]]
    destructive_tools: Mapped[list[str]]
    test_agents: Mapped[list[str]]
    description: Mapped[str] = mapped_column(Text, default="")
    version: Mapped[str] = mapped_column(String(255))
    manifest: Mapped[dict[str, Any]]
    manifest_hash: Mapped[str] = mapped_column(String(64))
    pinned_tools: Mapped[dict[str, Any] | None] = mapped_column(JSON, default=None)
    limits: Mapped[dict[str, Any] | None] = mapped_column(JSON, default=None)
    credential: Mapped[dict[str, Any] | None] = mapped_column(JSON, default=None)
    upstream_headers: Mapped[dict[str, Any] | None] = mapped_column(JSON, default=None)
    dlp: Mapped[dict[str, Any] | None] = mapped_column(JSON, default=None)  # SEC-010
    user_roles: Mapped[list[str] | None] = mapped_column(JSON, default=None)  # IDN-005
    # Last intake/refresh probe (REG-009)
    probe_at: Mapped[datetime | None] = mapped_column(default=None)
    probe_protocol_version: Mapped[str | None] = mapped_column(String(20), default=None)
    probe_server_info: Mapped[dict[str, Any] | None] = mapped_column(JSON, default=None)
    probe_latency_ms: Mapped[float | None] = mapped_column(Float, default=None)
    probe_error: Mapped[str | None] = mapped_column(String(255), default=None)
    source: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)

    endpoints: Mapped[list[Endpoint]] = relationship(
        back_populates="server", cascade="all, delete-orphan", order_by="Endpoint.id"
    )


class ServerVersion(Base):
    """Every distinct manifest a server has had (history, LIFE-002 evidence)."""

    __tablename__ = "server_version"
    __table_args__ = (UniqueConstraint("server_id", "manifest_hash"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    server_id: Mapped[int] = mapped_column(ForeignKey("server.id", ondelete="CASCADE"))
    version: Mapped[str] = mapped_column(String(255))
    manifest_hash: Mapped[str] = mapped_column(String(64))
    manifest: Mapped[dict[str, Any]]
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class Endpoint(Base):
    __tablename__ = "endpoint"
    __table_args__ = (UniqueConstraint("server_id", "url"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    server_id: Mapped[int] = mapped_column(ForeignKey("server.id", ondelete="CASCADE"))
    transport: Mapped[str] = mapped_column(String(30))
    url: Mapped[str] = mapped_column(String(2048))

    server: Mapped[Server] = relationship(back_populates="endpoints")


class Tool(Base):
    """Tool inventory per server with definition hashes (REG-004, LIFE-002). Filled by M2c."""

    __tablename__ = "tool"
    __table_args__ = (UniqueConstraint("server_id", "name"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    server_id: Mapped[int] = mapped_column(ForeignKey("server.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(255))
    definition: Mapped[dict[str, Any]]
    definition_hash: Mapped[str] = mapped_column(String(64))
    pinned_hash: Mapped[str | None] = mapped_column(String(64), default=None)
    status: Mapped[str] = mapped_column(String(20), default="pending")
    first_seen: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(default=utcnow)


class Agent(Base):
    __tablename__ = "agent"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    owner: Mapped[str] = mapped_column(String(255))
    purpose: Mapped[str] = mapped_column(Text, default="")
    # Either a literal client ID or the name of the environment variable holding it.
    client_id: Mapped[str | None] = mapped_column(String(255), default=None)
    client_id_env: Mapped[str | None] = mapped_column(String(255), default=None)
    on_behalf_of: Mapped[bool] = mapped_column(default=False)  # IDN-007
    requires_delegation: Mapped[bool] = mapped_column(default=False)  # ADR 0018
    requires_grant: Mapped[bool] = mapped_column(default=False)  # ADR 0019

    grants: Mapped[list[RoleGrant]] = relationship(
        back_populates="agent", cascade="all, delete-orphan", order_by="RoleGrant.server_alias"
    )


class RoleGrant(Base):
    __tablename__ = "role_grant"
    __table_args__ = (UniqueConstraint("agent_id", "server_alias"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    agent_id: Mapped[int] = mapped_column(ForeignKey("agent.id", ondelete="CASCADE"))
    server_alias: Mapped[str] = mapped_column(String(40))
    allow_destructive: Mapped[bool] = mapped_column(default=False)
    # AUZ-003: upstream tool names the grant covers; NULL = every tool of the server.
    tools: Mapped[list[str] | None] = mapped_column(JSON(none_as_null=True), default=None)

    agent: Mapped[Agent] = relationship(back_populates="grants")


class Suspension(Base):
    """Kill switch entries (LIFE-003). Filled by M2d."""

    __tablename__ = "suspension"
    __table_args__ = (Index("ix_suspension_active", "kind", "target", "lifted_at"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(10))  # server | tool | agent | user
    target: Mapped[str] = mapped_column(String(300))
    reason: Mapped[str] = mapped_column(Text)
    actor: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    lifted_at: Mapped[datetime | None] = mapped_column(default=None)
    lifted_by: Mapped[str | None] = mapped_column(String(255), default=None)


class AdminAudit(Base):
    """Every administrative and governance action with before/after state (AUD-002)."""

    __tablename__ = "admin_audit"

    id: Mapped[int] = mapped_column(primary_key=True)
    time: Mapped[datetime] = mapped_column(default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(255))
    action: Mapped[str] = mapped_column(String(50))
    target: Mapped[str] = mapped_column(String(300))
    before: Mapped[dict[str, Any] | None] = mapped_column(JSON, default=None)
    after: Mapped[dict[str, Any] | None] = mapped_column(JSON, default=None)


class RegistryState(Base):
    """Single row; ``generation`` increases on every change so replicas can poll it.
    ``release`` is the newest registry release applied at start-up (ADR 0017)."""

    __tablename__ = "registry_state"

    id: Mapped[int] = mapped_column(primary_key=True)
    generation: Mapped[int] = mapped_column(default=0)
    release: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)


class ClientSession(Base):
    """2025-era client sessions (PROTO-003) when ``MCPGW_STATE_STORE=database``."""

    __tablename__ = "client_session"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    owner: Mapped[str] = mapped_column(String(255))
    endpoint: Mapped[str] = mapped_column(String(40))
    protocol_version: Mapped[str] = mapped_column(String(20))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(default=utcnow, index=True)


class AdmissionCounter(Base):
    """Shared rate and quota counters (POL-005, ADR 0011). ``key`` names the counter, e.g.
    ``r|agent/a1/server/mslearn|120/min``; ``a``/``b`` are its state (see admission.py).
    One row per counter, not per window, so the table stays as large as the set of keys."""

    __tablename__ = "admission_counter"

    key: Mapped[str] = mapped_column(String(512), primary_key=True)
    a: Mapped[float | None] = mapped_column(Float, nullable=True)
    b: Mapped[float] = mapped_column(Float, default=0.0)


class AdmissionLease(Base):
    """A call in flight under a concurrency limit (POL-012, ADR 0011). One row per
    (counter, lease); ``expires_at`` (epoch seconds) frees the slot if a replica dies."""

    __tablename__ = "admission_lease"

    counter_key: Mapped[str] = mapped_column(String(512), primary_key=True)
    lease_id: Mapped[str] = mapped_column(String(64), primary_key=True, index=True)
    expires_at: Mapped[float] = mapped_column(Float, nullable=False)


class AuditRecord(Base):
    """The audit hash chain (AUD-003, ADR 0012). ``line`` is the exact JSON line the
    replica wrote to stdout; ``hash`` = SHA-256(previous hash + "\\n" + line). ``seq`` has
    no gaps: writers append under the lock on ``audit_chain_head``. On PostgreSQL a
    trigger refuses UPDATE, DELETE and TRUNCATE (migration 0008)."""

    __tablename__ = "audit_record"

    seq: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer(), "sqlite"), primary_key=True, autoincrement=False
    )
    recorded_at: Mapped[datetime] = mapped_column(default=utcnow, index=True)
    instance: Mapped[str] = mapped_column(String(128))
    line: Mapped[str] = mapped_column(Text)
    hash: Mapped[str] = mapped_column(String(64))


class AuditChainHead(Base):
    """Single row (id 1): the last ``seq`` and ``hash``. Locked while a batch is appended."""

    __tablename__ = "audit_chain_head"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    seq: Mapped[int] = mapped_column(BigInteger().with_variant(Integer(), "sqlite"), default=0)
    hash: Mapped[str] = mapped_column(String(64))
