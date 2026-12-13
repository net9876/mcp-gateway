"""Engine, sessions and migrations for the registry database."""

from __future__ import annotations

import os
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from importlib import resources
from typing import Any

from sqlalchemy import event
from sqlalchemy.engine import Connection
from sqlalchemy.exc import DisconnectionError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

PG_ENTRA_SCOPE = "https://ossrdbms-aad.database.windows.net/.default"
# A pooled connection idle longer than this is pinged before use. ``pool_pre_ping`` pinged
# on every checkout: one extra round trip per transaction, three per tools/call on the
# admission path (NFR-PERF-001). Busy connections skip it; the registry refresh keeps
# some of them busy anyway.
PING_IF_IDLE_SECONDS = 30.0


def entra_password(
    azure_client_id: str | None = None, *, credential: Any = None
) -> Callable[[], Awaitable[str]]:
    """asyncpg password callable: a fresh Entra token per new connection.

    Azure Database for PostgreSQL with Entra-only auth (no password exists). Uses the
    gateway's user-assigned managed identity when ``azure_client_id`` is set, otherwise
    ``DefaultAzureCredential`` (Azure CLI sign-in on a developer machine).
    """
    holder: list[Any] = [credential] if credential is not None else []

    async def password() -> str:
        import anyio

        if not holder:
            from azure.identity import DefaultAzureCredential, ManagedIdentityCredential

            holder.append(
                ManagedIdentityCredential(client_id=azure_client_id)
                if azure_client_id
                else DefaultAzureCredential(exclude_interactive_browser_credential=True)
            )
        token = await anyio.to_thread.run_sync(holder[0].get_token, PG_ENTRA_SCOPE)
        return str(token.token)

    return password


def _truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in ("1", "true", "yes", "on")


def make_engine(
    url: str, *, entra_auth: bool | None = None, azure_client_id: str | None = None
) -> AsyncEngine:
    """``postgresql+asyncpg://…`` in deployments, ``sqlite+aiosqlite://…`` in tests.

    ``entra_auth`` (default: ``MCPGW_DATABASE_ENTRA_AUTH``) signs in with an Entra token
    instead of a password; the URL then names the Entra principal as the user.
    """
    if entra_auth is None:
        entra_auth = _truthy(os.environ.get("MCPGW_DATABASE_ENTRA_AUTH"))
    if azure_client_id is None:
        azure_client_id = os.environ.get("MCPGW_AZURE_CLIENT_ID") or None
    connect_args: dict[str, Any] = {}
    if entra_auth:
        if not url.startswith("postgresql"):
            raise ValueError("Entra database authentication needs a postgresql+asyncpg URL")
        connect_args = {"password": entra_password(azure_client_id), "ssl": "require"}
    # Tokens are checked at sign-in only; recycling keeps connections well inside a day.
    engine = create_async_engine(url, pool_recycle=3600, connect_args=connect_args)
    ping_when_idle(engine, PING_IF_IDLE_SECONDS)
    if engine.dialect.name == "sqlite":

        @event.listens_for(engine.sync_engine, "connect")
        def _fk_on(dbapi_conn: Any, _record: Any) -> None:  # pragma: no cover - driver hook
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()

    return engine


_IDLE_SINCE = "mcpgw_idle_since"


def ping_when_idle(
    engine: AsyncEngine, idle_seconds: float, *, clock: Callable[[], float] = time.monotonic
) -> None:
    """Pessimistic disconnect handling, but only for connections that sat in the pool for
    ``idle_seconds``: a dead one is replaced before use (the pool retries the checkout),
    a recently used one goes straight to work."""

    @event.listens_for(engine.sync_engine, "checkin")
    def _checkin(_dbapi_conn: Any, record: Any) -> None:  # pyright: ignore[reportUnusedFunction]
        record.info[_IDLE_SINCE] = clock()

    @event.listens_for(engine.sync_engine, "checkout")
    def _checkout(dbapi_conn: Any, record: Any, _proxy: Any) -> None:  # pyright: ignore[reportUnusedFunction]
        since = record.info.pop(_IDLE_SINCE, None)
        if since is None or clock() - since < idle_seconds:
            return  # a new connection, or one used moments ago
        try:
            engine.dialect.do_ping(dbapi_conn)
        except Exception as exc:
            raise DisconnectionError("idle connection failed its ping") from exc


def sessionmaker(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False)


@asynccontextmanager
async def transaction(
    factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    async with factory() as session, session.begin():
        yield session


def _alembic_config(connection: Connection) -> Any:
    from alembic.config import Config

    cfg = Config()
    cfg.set_main_option(
        "script_location", str(resources.files("mcpgw.store").joinpath("migrations"))
    )
    cfg.attributes["connection"] = connection
    return cfg


def run_migrations(sync_conn: Connection, revision: str = "head") -> None:
    """Run Alembic migrations on an open (sync) connection."""
    from alembic import command

    command.upgrade(_alembic_config(sync_conn), revision)


async def upgrade(engine: AsyncEngine, revision: str = "head") -> None:
    """Run Alembic migrations up to ``revision`` (``mcpgw db upgrade``)."""
    async with engine.begin() as conn:
        await conn.run_sync(run_migrations, revision)
